//! Detection engine: runs every detector once per pass and returns findings.

pub mod accounts;
pub mod fim;
pub mod honeytokens;
pub mod logins;
pub mod net;
pub mod playbook;
pub mod procs;

use crate::config::{Config, Profile};
use crate::state::State;
use excubitor_common::{Context, Finding, Severity};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

const CONTEXT_MAX_PROCS: usize = 500;

pub struct Engine {
    cfg: Config,
    pub state: State,
    fim: fim::Fim,
    procs: procs::ProcMon,
    logins: logins::LoginMon,
    last_slow: Option<Instant>,
    modules: Option<BTreeSet<String>>,
    context: Context,
}

impl Engine {
    pub fn new(cfg: Config, mut state: State) -> Engine {
        if state.first_seen_ts == 0 {
            state.first_seen_ts = excubitor_common::now();
            state.touch();
        }
        Engine {
            fim: fim::Fim::new(&cfg),
            cfg,
            state,
            procs: procs::ProcMon::default(),
            logins: logins::LoginMon::new(),
            last_slow: None,
            modules: None,
            context: Context::default(),
        }
    }

    /// Snapshot of the host as of the last pass, for the evidence call.
    pub fn context(&self) -> Context {
        self.context.clone()
    }

    /// One detection pass.
    pub fn tick(&mut self) -> Vec<Finding> {
        let mut out = Vec::new();

        let mut plist = procs::list();
        out.extend(self.procs.scan(&self.cfg, &mut plist));

        let listeners = net::list(&plist);
        out.extend(net::scan(&self.cfg, &mut self.state, &listeners));

        let sessions = logins::sessions(&plist);
        out.extend(self.logins.scan(&self.cfg, &sessions));

        out.extend(self.fim.scan_canaries(&mut self.state));
        out.extend(honeytokens::scan(&self.cfg, &mut self.state));

        let slow_due = self
            .last_slow
            .map(|t| t.elapsed() >= Duration::from_secs(self.cfg.detect.fim_interval_secs))
            .unwrap_or(true);
        if slow_due {
            self.last_slow = Some(Instant::now());
            out.extend(self.fim.scan(&mut self.state));
            if let Some(users) = accounts::current() {
                out.extend(accounts::scan(&mut self.state, &users));
            }
            if let Some(admins) = accounts::current_admins() {
                out.extend(accounts::scan_admins(&mut self.state, &admins));
            }
            out.extend(self.kernel_modules());
        }

        if self.state.baseline_ts == 0 {
            self.state.baseline_ts = excubitor_common::now();
            self.state.touch();
        }
        self.state.save();

        let mut processes = plist;
        processes.truncate(CONTEXT_MAX_PROCS);
        for p in &mut processes {
            p.cmdline = crate::util::clip(&p.cmdline, 300);
        }
        self.context = Context {
            sessions,
            processes,
            listeners,
        };

        apply_rule_overrides(&self.cfg, out)
    }

    fn kernel_modules(&mut self) -> Vec<Finding> {
        let mut out = Vec::new();
        if !cfg!(target_os = "linux") {
            return out;
        }
        let Ok(text) = std::fs::read_to_string("/proc/modules") else {
            return out;
        };
        let now: BTreeSet<String> = text
            .lines()
            .filter_map(|l| l.split_whitespace().next())
            .map(|s| s.to_string())
            .collect();
        if let Some(prev) = &self.modules {
            for m in now.difference(prev) {
                out.push(
                    Finding::new("kernel.module_loaded", Severity::Low, format!("Kernel module loaded: {}", m))
                        .key(m)
                        .detail("A kernel module was loaded after the agent started. Usually hardware or filesystem support; rarely a rootkit.")
                        .ev("module", m),
                );
            }
        }
        self.modules = Some(now);
        out
    }
}

/// The default rule set: detections that are almost never benign.
pub const HIGH_CERTAINTY: &[&str] = &[
    "honeytoken.tripped",
    "canary.tripped",
    "account.uid0",
    "account.admin_added",
    "log.cleared",
    "log.truncated",
    "proc.service_shell",
    "fim.sudoers",
    "fim.authorized_keys",
    "agent.stopped",
    "test.alert",
];

/// Apply the detection profile and per-rule overrides, and attach the
/// "what to check" steps.
pub fn apply_rule_overrides(cfg: &Config, findings: Vec<Finding>) -> Vec<Finding> {
    findings
        .into_iter()
        .filter_map(|mut f| {
            let over = cfg.rules.get(&f.rule);
            match over.and_then(|r| r.enabled) {
                Some(false) => return None,
                Some(true) => {}
                None => {
                    if cfg.detect.profile == Profile::HighCertainty
                        && !HIGH_CERTAINTY.contains(&f.rule.as_str())
                    {
                        return None;
                    }
                }
            }
            if let Some(s) = over.and_then(|r| r.severity) {
                f.severity = s;
            }
            playbook::annotate(&mut f);
            Some(f)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RuleCfg;

    #[test]
    fn overrides() {
        let mut cfg = Config::default();
        cfg.detect.profile = Profile::Extended;
        cfg.rules.insert(
            "a.off".into(),
            RuleCfg {
                enabled: Some(false),
                severity: None,
            },
        );
        cfg.rules.insert(
            "a.low".into(),
            RuleCfg {
                enabled: None,
                severity: Some(Severity::Low),
            },
        );
        let f = apply_rule_overrides(
            &cfg,
            vec![
                Finding::new("a.off", Severity::Critical, "x"),
                Finding::new("a.low", Severity::Critical, "y"),
                Finding::new("a.keep", Severity::High, "z"),
            ],
        );
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].severity, Severity::Low);
        assert_eq!(f[1].severity, Severity::High);
        assert!(!f[0].next_steps.is_empty());
    }

    #[test]
    fn high_certainty_profile_is_the_default() {
        let mut cfg = Config::default();
        let all = || {
            vec![
                Finding::new("honeytoken.tripped", Severity::Critical, "a"),
                Finding::new("fim.sudoers", Severity::Critical, "b"),
                Finding::new("net.new_listener", Severity::Medium, "c"),
                Finding::new("proc.suspicious_path", Severity::High, "d"),
            ]
        };
        let kept: Vec<String> = apply_rule_overrides(&cfg, all())
            .into_iter()
            .map(|f| f.rule)
            .collect();
        assert_eq!(kept, vec!["honeytoken.tripped", "fim.sudoers"]);
        // One extended rule can be switched on individually.
        cfg.rules.insert(
            "net.new_listener".into(),
            RuleCfg {
                enabled: Some(true),
                severity: None,
            },
        );
        assert_eq!(apply_rule_overrides(&cfg, all()).len(), 3);
        cfg.detect.profile = Profile::Extended;
        assert_eq!(apply_rule_overrides(&cfg, all()).len(), 4);
    }
}
