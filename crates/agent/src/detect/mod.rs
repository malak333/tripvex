//! Detection engine: runs every detector once per pass and returns findings.

pub mod accounts;
pub mod fim;
pub mod honeytokens;
pub mod kevents;
pub mod logins;
pub mod net;
pub mod playbook;
pub mod procs;

use crate::config::{Config, Profile};
use crate::state::State;
use std::collections::BTreeSet;
use std::time::{Duration, Instant};
use tripvex_common::{Context, Finding, Severity};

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
    /// The next pass is the first of this run.
    first: bool,
}

impl Engine {
    pub fn new(cfg: Config, mut state: State) -> Engine {
        fix_first_seen(&mut state, tripvex_common::now());
        Engine {
            fim: fim::Fim::new(&cfg),
            cfg,
            state,
            procs: procs::ProcMon::default(),
            logins: logins::LoginMon::new(),
            last_slow: None,
            modules: None,
            context: Context::default(),
            first: true,
        }
    }

    /// Snapshot of the host as of the last pass, for the evidence call.
    pub fn context(&self) -> Context {
        self.context.clone()
    }

    /// One detection pass.
    pub fn tick(&mut self) -> Vec<Finding> {
        let mut out = Vec::new();
        fix_first_seen(&mut self.state, tripvex_common::now());

        // Started since the last pass, captured as they started.
        let started = kevents::take_execs();
        let mut plist = procs::list();
        out.extend(self.procs.scan(&self.cfg, &mut plist, started));

        let listeners = net::list(&plist);
        out.extend(net::scan(&self.cfg, &mut self.state, &listeners));

        let sessions = logins::sessions(&plist);
        self.logins.syslog_running = logins::syslog_daemon(&plist);
        out.extend(self.logins.scan(&self.cfg, &sessions));

        out.extend(self.fim.scan_canaries(&mut self.state));
        out.extend(honeytokens::scan(&self.cfg, &mut self.state));

        // Every fim_interval_secs, or as soon as the kernel reports that a
        // watched file changed (at most once a second).
        let slow_due = self
            .last_slow
            .map(|t| {
                t.elapsed() >= Duration::from_secs(self.cfg.detect.fim_interval_secs)
                    || (kevents::fim_dirty() && t.elapsed() >= Duration::from_secs(1))
            })
            .unwrap_or(true);
        if slow_due {
            self.last_slow = Some(Instant::now());
            kevents::clear_fim_dirty();
            out.extend(self.fim.scan(&mut self.state));
            kevents::watch_dirs(&self.fim.watch_dirs());
            if let Some(users) = accounts::current() {
                out.extend(accounts::scan(&mut self.state, &users));
            }
            if let Some(admins) = accounts::current_admins() {
                out.extend(accounts::scan_admins(&mut self.state, &admins));
            }
            if let Some(members) = accounts::current_root_groups() {
                out.extend(accounts::scan_root_groups(&mut self.state, &members));
            }
            out.extend(self.kernel_modules());
        }

        if self.state.baseline_ts == 0 {
            self.state.baseline_ts = tripvex_common::now();
            self.state.touch();
        }
        let out = apply_rule_overrides(&self.cfg, out);
        // Saved together with the baseline that makes them "seen": if the
        // agent is killed before handling them, the next start does.
        self.state.pending = out
            .iter()
            .filter(|f| f.severity >= self.cfg.alert.min_severity)
            .cloned()
            .collect();
        self.state.pending_startup = std::mem::take(&mut self.first);
        if !self.state.pending.is_empty() {
            self.state.touch();
        }
        self.state.save();

        let mut processes = evidence_first(plist, &out);
        processes.truncate(CONTEXT_MAX_PROCS);
        for p in &mut processes {
            p.cmdline = crate::util::clip(&p.cmdline, 300);
        }
        self.context = Context {
            sessions,
            processes,
            listeners,
        };

        out
    }

    /// The findings of the last pass have been handled.
    pub fn handled(&mut self) {
        if !self.state.pending.is_empty() {
            self.state.pending.clear();
            self.state.touch();
            self.state.save();
        }
    }

    /// These have been dealt with, as far as they can be: called before the
    /// response, which may power the host off and never return.
    pub fn handled_these(&mut self, done: &[Finding]) {
        let before = self.state.pending.len();
        self.state
            .pending
            .retain(|p| !done.iter().any(|d| d.rule == p.rule && d.key == p.key));
        if self.state.pending.len() != before {
            self.state.touch();
            self.state.save();
        }
    }

    /// Findings an earlier run saw but did not get to handle, as (to act on,
    /// only to report). Forgotten before they are handled, so they cannot
    /// crash the agent in a loop. Only recent findings that were not from a
    /// start-up scan may still contain the host: days later someone has dealt
    /// with it, and powering it off again would be wrong.
    pub fn take_pending(&mut self, now: u64) -> (Vec<Finding>, Vec<Finding>) {
        let p = std::mem::take(&mut self.state.pending);
        if !p.is_empty() {
            self.state.touch();
            self.state.save();
        }
        let startup = self.state.pending_startup;
        p.into_iter()
            .partition(|f| !startup && now.saturating_sub(f.ts) <= LEFTOVER_SECS)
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

/// How old a finding left over from the previous run may be to act on it.
const LEFTOVER_SECS: u64 = 600;

/// Before this the clock has not been set (no battery, no NTP yet).
const CLOCK_SANE: u64 = 1_700_000_000;

/// The alert-only period counts from the first start. A first start with a
/// wrong clock (1970, or far ahead) must neither end it at once when the
/// clock is corrected, nor make it last for years.
fn fix_first_seen(state: &mut State, now: u64) {
    let wrong = state.first_seen_ts == 0
        || (now >= CLOCK_SANE
            && (state.first_seen_ts < CLOCK_SANE || state.first_seen_ts > now + 86_400));
    if wrong {
        state.first_seen_ts = now;
        state.touch();
    }
}

/// Processes for the evidence call: those the findings name, with their
/// ancestors, then the newest. Only so many fit, and an attacker can make
/// any number of others.
fn evidence_first(
    procs: Vec<tripvex_common::ProcInfo>,
    findings: &[Finding],
) -> Vec<tripvex_common::ProcInfo> {
    use std::collections::{HashMap, HashSet};
    let parent: HashMap<u32, u32> = procs.iter().map(|p| (p.pid, p.ppid)).collect();
    let mut named: HashSet<u32> = HashSet::new();
    for f in findings {
        for k in ["pid", "service_pid"] {
            let mut cur = f.evidence.get(k).and_then(|v| v.parse::<u32>().ok());
            for _ in 0..8 {
                let Some(pid) = cur.filter(|p| *p != 0 && named.insert(*p)) else {
                    break;
                };
                cur = parent.get(&pid).copied();
            }
        }
    }
    let mut procs = procs;
    procs.sort_by_key(|p| (!named.contains(&p.pid), std::cmp::Reverse((p.start, p.pid))));
    procs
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
    "proc.socket_shell",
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
    fn a_wrong_clock_at_first_start_neither_arms_nor_disarms() {
        const NOW: u64 = 1_800_000_000;
        let first = |seen: u64, now: u64| {
            let mut st = State::default();
            st.first_seen_ts = seen;
            fix_first_seen(&mut st, now);
            st.first_seen_ts
        };
        assert_eq!(first(0, NOW), NOW);
        assert_eq!(first(90, NOW), NOW, "started in 1970");
        assert_eq!(first(90, 120), 90, "clock still unset: wait for it");
        assert_eq!(first(NOW * 2, NOW), NOW, "started in the far future");
        assert_eq!(first(NOW - 5 * 86_400, NOW), NOW - 5 * 86_400);
        assert_eq!(first(NOW + 600, NOW), NOW + 600, "small corrections");
    }

    #[test]
    fn evidence_shows_the_attacker_first() {
        let p = |pid, ppid, start| tripvex_common::ProcInfo {
            pid,
            ppid,
            start,
            name: "x".into(),
            ..Default::default()
        };
        let mut procs: Vec<_> = (1..2000u32).map(|i| p(i, 1, i as u64)).collect();
        procs.push(p(5001, 5000, 3));
        procs.push(p(5000, 4999, 2));
        procs.push(p(4999, 1, 1));
        let f = Finding::new("proc.service_shell", Severity::Critical, "s").ev("pid", 5001);
        let out = evidence_first(procs, &[f]);
        let first: BTreeSet<u32> = out.iter().take(4).map(|p| p.pid).collect();
        assert_eq!(first, BTreeSet::from([5001, 5000, 4999, 1]));
        assert_eq!(out[4].pid, 1999, "then the newest");
        assert_eq!(out.len(), 2002);
    }

    /// Killed between seeing a finding and handling it: the next start has it.
    #[test]
    fn findings_survive_being_killed() {
        let d = std::env::temp_dir().join(format!("tripvex-pending-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut st = State::load(&d);
        st.pending = vec![Finding::new("account.uid0", Severity::Critical, "x")];
        st.touch();
        st.save();
        let mut e = Engine::new(Config::default(), State::load(&d));
        let now = tripvex_common::now();
        let (act, report) = e.take_pending(now);
        assert_eq!((act.len(), report.len()), (1, 0));
        assert!(State::load(&d).pending.is_empty(), "handled at most once");
        let y = Finding::new("account.uid0", Severity::Critical, "y").key("y");
        let z = Finding::new("account.uid0", Severity::Critical, "z").key("z");
        // Powered on days later, or killed during its start-up scan: told,
        // but not cut off (or powered off) again.
        e.state.pending = vec![y.clone()];
        let (act, report) = e.take_pending(now + 86_400);
        assert_eq!((act.len(), report.len()), (0, 1));
        e.state.pending = vec![y.clone()];
        e.state.pending_startup = true;
        let (act, report) = e.take_pending(now);
        assert_eq!((act.len(), report.len()), (0, 1));
        // The response may never return: what it is for is gone before.
        e.state.pending = vec![y.clone(), z];
        e.handled_these(&[y]);
        let left = State::load(&d).pending;
        assert_eq!((left.len(), left[0].key.as_str()), (1, "account.uid0|z"));
        e.handled();
        assert!(State::load(&d).pending.is_empty());
        // Learning a new baseline forgets everything that was learned.
        e.state.globs.insert("/home/*/x".into());
        e.state.root_groups_learned = true;
        e.state.pending = vec![Finding::new("a", Severity::High, "b")];
        e.state.reset_baseline();
        assert!(e.state.globs.is_empty() && !e.state.root_groups_learned);
        assert!(e.state.pending.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A whole pass: what it finds is on disk before anyone acts on it.
    #[test]
    fn a_pass_saves_what_it_found() {
        let d = std::env::temp_dir().join(format!("tripvex-tick-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("h")).unwrap();
        let mut cfg = Config::default();
        cfg.honeytokens.dir = Some(d.join("h"));
        let mut e = Engine::new(cfg.clone(), State::load(&d));
        honeytokens::plant(&cfg, &mut e.state);
        e.tick();
        assert!(e.state.pending_startup);
        e.handled();
        // (The decoys' names differ between systems.)
        let decoy = e.state.honeytokens.keys().next().unwrap().clone();
        std::fs::write(decoy, "touched").unwrap();
        assert!(!e.first, "only the first pass is the start-up scan");
        let f = e.tick();
        assert!(!e.state.pending_startup);
        assert!(f.iter().any(|f| f.rule == "honeytoken.tripped"));
        let saved = State::load(&d).pending;
        assert!(saved.iter().any(|f| f.rule == "honeytoken.tripped"));
        e.handled();
        assert!(State::load(&d).pending.is_empty());
        let _ = std::fs::remove_dir_all(&d);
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
