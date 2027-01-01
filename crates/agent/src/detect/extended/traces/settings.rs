//! The agent's own configuration: whoever wants to be left alone turns it down
//! and starts the agent again.

use super::super::places;
use super::super::{Memory, Settings};
use super::CONFIG_RULE;
use crate::config::{AuditMode, Config, Profile, ShowChanges};
use crate::detect::rule_active;
use crate::state::State;
use crate::util::clip;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use tripvex_common::{Finding, ResponseKind, Severity};

const MAX_FILE: u64 = 1 << 20;

/// How bad what a rule reports can be, as in docs/RULES.md.
const SEVERITIES: &[(Severity, &[&str])] = &[
    (
        Severity::Critical,
        &[
            "proc.reverse_shell",
            "proc.socket_shell",
            "proc.service_shell",
            "proc.attack_tool",
            "proc.ransomware_prep",
            "account.uid0",
            "account.admin_added",
            "honeytoken.tripped",
            "canary.tripped",
            "fim.ld_preload",
            "fim.authorized_keys",
            "fim.sudoers",
            "log.cleared",
            "kernel.module_hidden",
            "response.failed",
        ],
    ),
    (
        Severity::High,
        &[
            "proc.lolbin",
            "proc.fileless",
            "proc.deleted_exe",
            "proc.suspicious_path",
            "proc.piped_shell",
            "proc.service_dropped_exe",
            "proc.hidden_exe",
            "proc.service_program",
            "proc.app_shell",
            "cred.dump",
            "malware.found",
            "proc.tunnel",
            "proc.campaign_name",
            "proc.kills_rivals",
            "proc.suid_crash",
            "proc.ptrace_attach",
            "net.backdoor_port",
            "auth.guessed_login",
            "auth.bruteforce_success",
            "auth.unknown_user",
            "auth.unknown_source",
            "account.root_group_added",
            "account.created",
            "fim.sshd_config",
            "fim.pam",
            "fim.system_binary",
            "fim.accessibility_binary",
            "fim.startup",
            "persist.run_key",
            "persist.service_installed",
            "fim.watched",
            "fim.program_changed",
            "fim.setuid_added",
            "web.script_written",
            "fs.mass_encryption",
            "cred.read",
            "cred.metadata",
            "honeytoken.touched",
            "backup.destroyed",
            "vm.mass_removed",
            "log.clear_attempt",
            "log.truncated",
            "agent.config_changed",
            "agent.alerts_dropped",
            "agent.isolation_undone",
        ],
    ),
    (
        Severity::Medium,
        &[
            "proc.new_program",
            "proc.upload",
            "net.new_listener",
            "net.firewall_off",
            "net.dns_changed",
            "net.drop_site",
            "defense.tool_off",
            "auth.login_from_banned",
            "auth.root_remote_login",
            "auth.new_network",
            "auth.unused_account",
            "auth.sudo_denied",
            "fim.run_hook",
            "fim.passwd",
            "fim.shadow",
            "fim.cron",
            "fim.systemd_unit",
            "fim.init",
            "fim.shell_profile",
            "fim.launchd",
            "fim.scheduled_task",
            "log.emptied",
            "log.history_cleared",
            "agent.stopped",
            "agent.disarmed",
        ],
    ),
    (
        Severity::Low,
        &[
            "proc.service_shell_allowed",
            "auth.bruteforce",
            "account.removed",
            "fim.hosts",
            "kernel.module_loaded",
            "agent.armed",
        ],
    ),
    (Severity::Info, &["auth.login"]),
];

/// The file the running agent was started with.
pub fn own_config() -> PathBuf {
    let args: Vec<String> = std::env::args().collect();
    let at = args.iter().position(|a| a == "--config" || a == "-c");
    let named = at.and_then(|i| args.get(i + 1).cloned()).or_else(|| {
        args.iter()
            .find_map(|a| a.strip_prefix("--config=").map(str::to_string))
    });
    let p = named.map_or_else(crate::config::default_config_path, PathBuf::from);
    match std::env::current_dir() {
        Ok(d) if p.is_relative() => d.join(p),
        _ => p,
    }
}

/// What a changed setting does to what the agent sees and does.
#[derive(Debug, PartialEq)]
enum Does {
    Less(String),
    NotLess,
    /// Nobody has thought about it, or it is a matter of degree.
    Unknown,
}

/// What is said about a rule: is it on, and how bad is what it reports?
/// `None`: not one of the agent's.
fn rated(cfg: &Config, rule: &str) -> Option<Option<Severity>> {
    let usual = SEVERITIES
        .iter()
        .find(|(_, rules)| rules.contains(&rule))
        .map(|(s, _)| *s)?;
    let set = cfg.rules.get(rule).and_then(|r| r.severity);
    Some(rule_active(cfg, rule).then(|| set.unwrap_or(usual)))
}

fn judge(name: &str, o: &Config, n: &Config) -> Does {
    use Does::*;
    let less = |cond: bool, what: String| if cond { Less(what) } else { NotLess };
    // Far more than before is less; a little more may be.
    let more = |a: u64, b: u64, what: &str| match () {
        _ if b > a.saturating_mul(4) => Less(what.into()),
        _ if b > a => Unknown,
        _ => NotLess,
    };
    fn added<T: PartialEq>(a: &[T], b: &[T]) -> bool {
        b.iter().any(|x| !a.contains(x))
    }
    let rank = |r: ResponseKind| match r {
        ResponseKind::Alert => 0,
        ResponseKind::Isolate => 1,
        ResponseKind::Shutdown => 2,
    };
    if let Some(rest) = name.strip_prefix("rules.") {
        let rule = rest.rsplit_once('.').map_or(rest, |(r, _)| r);
        return match (rated(o, rule), rated(n, rule)) {
            (Some(Some(_)), Some(None)) => Less(format!("the rule {} is off", rule)),
            (Some(Some(a)), Some(Some(b))) if b < a => Less(format!(
                "what the rule {} finds counts as {} instead of {}",
                rule, b, a
            )),
            (Some(_), Some(_)) => NotLess,
            _ => Unknown,
        };
    }
    let (r, s) = (&o.response, &n.response);
    let (oa, na) = (&o.allow, &n.allow);
    match name {
        "agent.id" => less(
            o.agent.id != n.agent.id,
            "it reports under another name".into(),
        ),
        "agent.state_dir" => less(
            o.agent.state_dir != n.agent.state_dir,
            "it keeps what it knows in another place, and forgets what it knew".into(),
        ),
        "agent.interval_secs" => more(
            o.agent.interval_secs,
            n.agent.interval_secs,
            "it looks far less often",
        ),
        "server.urls" => less(
            o.server.urls != n.server.urls,
            "it reports to another server".into(),
        ),
        "server.token" => less(
            o.server.token != n.server.token,
            "it has another token".into(),
        ),
        "server.ca_file" => less(
            o.server.ca_file != n.server.ca_file,
            "it trusts another certificate".into(),
        ),
        "server.heartbeat_secs" => more(
            o.server.heartbeat_secs,
            n.server.heartbeat_secs,
            "the server notices far later that it is silent",
        ),
        "alert.min_severity" => less(
            n.alert.min_severity > o.alert.min_severity,
            format!("it only alerts from severity \"{}\"", n.alert.min_severity),
        ),
        "alert.dedup_secs" => more(
            o.alert.dedup_secs,
            n.alert.dedup_secs,
            "it keeps quiet far longer about what it has reported once",
        ),
        "response.action" => less(
            rank(s.action) < rank(r.action),
            format!(
                "the response is \"{}\" instead of \"{}\"",
                s.action, r.action
            ),
        ),
        "response.dry_run" => less(
            s.dry_run && !r.dry_run,
            "the response is only a dry run".into(),
        ),
        "response.min_severity" => less(
            s.min_severity > r.min_severity,
            format!("it only responds from severity \"{}\"", s.min_severity),
        ),
        "response.alert_only_days" => less(
            s.alert_only_days > r.alert_only_days,
            format!("it only alerts for the first {} days", s.alert_only_days),
        ),
        "response.arming" => less(r.arming != s.arming, "how it is armed was changed".into()),
        "response.contain_server_host" => less(
            r.contain_server_host && !s.contain_server_host,
            "a machine that runs the Tripvex server is not contained".into(),
        ),
        "response.contain_hypervisor" => less(
            r.contain_hypervisor && !s.contain_hypervisor,
            "a hypervisor is not contained".into(),
        ),
        "response.lock_account" => less(
            r.lock_account && !s.lock_account,
            "accounts are not locked".into(),
        ),
        "response.fleet_lockout" => less(
            r.fleet_lockout && !s.fleet_lockout,
            "accounts that are locked elsewhere are not locked here".into(),
        ),
        "response.never_lock" => less(
            added(&r.never_lock, &s.never_lock),
            "more accounts are never locked".into(),
        ),
        "response.cooldown_secs" => more(
            r.cooldown_secs,
            s.cooldown_secs,
            "it waits far longer until it responds again",
        ),
        "response.isolate_allow" => less(
            added(&r.isolate_allow, &s.isolate_allow),
            "an isolated host may talk to more addresses".into(),
        ),
        "response.isolate_allow_ports" => less(
            added(&r.isolate_allow_ports, &s.isolate_allow_ports),
            "an isolated host may be reached on more ports".into(),
        ),
        "response.ai_review" => less(
            s.ai_review && !r.ai_review,
            "a review can hold the response back".into(),
        ),
        "response.review_unreachable" => less(
            s.review_unreachable == "hold" && r.review_unreachable != "hold",
            "it does not respond while no review can be had".into(),
        ),
        // (No list: then nobody is reported who logs in.)
        "allow.users" => less(
            !oa.users.is_empty() && (na.users.is_empty() || added(&oa.users, &na.users)),
            "more users may log in".into(),
        ),
        "allow.login_sources" => less(
            added(&oa.login_sources, &na.login_sources)
                || na.login_sources.is_empty() && !oa.login_sources.is_empty(),
            "logins may come from more places".into(),
        ),
        "allow.process_names" | "allow.process_paths" => less(
            added(&oa.process_names, &na.process_names)
                || added(&oa.process_paths, &na.process_paths),
            "more programs are allowed".into(),
        ),
        "allow.listen_ports" => less(
            added(&oa.listen_ports, &na.listen_ports),
            "more ports may be opened".into(),
        ),
        "allow.config_management" => less(
            added(&oa.config_management, &na.config_management),
            "more programs may change files".into(),
        ),
        "allow.service_shells" => less(
            added(&oa.service_shells, &na.service_shells),
            "services may start more commands".into(),
        ),
        "watch.files" => less(
            added(&n.watch.files, &o.watch.files),
            "files are no longer watched".into(),
        ),
        "watch.canaries" => less(
            added(&n.watch.canaries, &o.watch.canaries),
            "canaries are no longer watched".into(),
        ),
        "watch.disable_defaults" => less(
            n.watch.disable_defaults && !o.watch.disable_defaults,
            "the built-in list of watched files is off".into(),
        ),
        "honeytokens.enabled" => less(
            o.honeytokens.enabled && !n.honeytokens.enabled,
            "the decoy files are off".into(),
        ),
        "honeytokens.canaries" => less(
            o.honeytokens.canaries && !n.honeytokens.canaries,
            "the decoys no longer report where they are used".into(),
        ),
        "honeytokens.extra" => less(
            added(&n.honeytokens.extra, &o.honeytokens.extra),
            "there are fewer decoy files".into(),
        ),
        "honeytokens.dir" => less(
            o.honeytokens.dir != n.honeytokens.dir,
            "the decoy files are in another place".into(),
        ),
        "detect.profile" => less(
            n.detect.profile == Profile::HighCertainty
                && o.detect.profile != Profile::HighCertainty,
            "the detection profile is smaller".into(),
        ),
        "detect.fim_interval_secs" => more(
            o.detect.fim_interval_secs,
            n.detect.fim_interval_secs,
            "it looks at files far less often",
        ),
        "detect.bruteforce_threshold" => more(
            o.detect.bruteforce_threshold as u64,
            n.detect.bruteforce_threshold as u64,
            "far more failed logins are needed until they count",
        ),
        "detect.service_names" => less(
            added(&n.detect.service_names, &o.detect.service_names),
            "programs no longer count as services".into(),
        ),
        "detect.bad_process_names" => less(
            added(&n.detect.bad_process_names, &o.detect.bad_process_names),
            "program names no longer count as bad".into(),
        ),
        "detect.include_loopback" => less(
            o.detect.include_loopback && !n.detect.include_loopback,
            "ports that are only open on the host itself are not reported".into(),
        ),
        "detect.kernel_audit" => less(
            n.detect.kernel_audit == AuditMode::Off && o.detect.kernel_audit != AuditMode::Off,
            "it no longer asks the kernel who did something".into(),
        ),
        "detect.audit_connect" => less(
            o.detect.audit_connect && !n.detect.audit_connect,
            "connections are not recorded".into(),
        ),
        "detect.file_writers" => less(
            o.detect.file_writers && !n.detect.file_writers,
            "alerts no longer say who changed a file".into(),
        ),
        "watch.show_changes" => {
            let shown = |c: ShowChanges| match c {
                ShowChanges::Off => 0,
                ShowChanges::Defaults => 1,
                ShowChanges::All => 2,
            };
            less(
                shown(n.watch.show_changes) < shown(o.watch.show_changes),
                "alerts no longer say what changed in a file, or in fewer of them".into(),
            )
        }
        _ => Unknown,
    }
}

/// The names of all settings in a file, with what each is set to.
fn settings(t: &toml::Table) -> BTreeMap<String, &toml::Value> {
    let mut out = BTreeMap::new();
    for (section, v) in t {
        let Some(inner) = v.as_table() else {
            out.insert(section.clone(), v);
            continue;
        };
        for (k, v) in inner {
            match v.as_table().filter(|_| section == "rules") {
                Some(rule) => {
                    for (what, v) in rule {
                        out.insert(format!("rules.{}.{}", k, what), v);
                    }
                }
                None => {
                    out.insert(format!("{}.{}", section, k), v);
                }
            }
        }
    }
    out
}

/// Those that are not the same in both. (Names only: one of them is secret.)
fn differing(old: &str, new: &str) -> BTreeSet<String> {
    let table = |t: &str| toml::from_str::<toml::Table>(t).unwrap_or_default();
    let (old, new) = (table(old), table(new));
    let (old, new) = (settings(&old), settings(&new));
    old.keys()
        .chain(new.keys())
        .filter(|k| old.get(*k) != new.get(*k))
        .cloned()
        .collect()
}

/// The text without its secret: that changes if the token does, but is not it.
fn redacted(text: &str) -> Option<String> {
    let mut t: toml::Table = toml::from_str(text).ok()?;
    if let Some(token) = t.get_mut("server").and_then(|s| s.get_mut("token")) {
        let hash = tripvex_common::sha256_hex(token.to_string().as_bytes());
        *token = toml::Value::String(hash);
    }
    toml::to_string(&t).ok()
}

/// How bad a change is, what it does, and which settings it is about.
struct Effect {
    severity: Severity,
    what: String,
    changes: String,
}

fn effect(old: &str, new: &[u8]) -> Effect {
    let is = |severity, what: String| Effect {
        severity,
        what,
        changes: String::new(),
    };
    if new.is_empty() {
        return is(Severity::High, "The file is gone or empty.".into());
    }
    let text = String::from_utf8_lossy(new);
    let new_text = redacted(&text).unwrap_or_default();
    let new = match Config::parse(&text).and_then(|_| Config::parse(&new_text)) {
        Err(e) => {
            // (Without the line it quotes: that may be the token's.)
            let e = clip(e.lines().next().unwrap_or_default(), 200);
            return is(
                Severity::Medium,
                format!("The agent would not start with it: {}.", e),
            );
        }
        Ok(c) => c,
    };
    let Some(old_cfg) = Config::parse(old).ok().filter(|_| !old.is_empty()) else {
        return is(Severity::Medium, "What it said before is not known.".into());
    };
    let changed = differing(old, &new_text);
    let mut less = Vec::new();
    let mut unknown = Vec::new();
    for name in &changed {
        match judge(name, &old_cfg, &new) {
            Does::Less(what) if !less.contains(&what) => less.push(what),
            Does::Less(_) | Does::NotLess => {}
            Does::Unknown => unknown.push(name.as_str()),
        }
    }
    let names: Vec<String> = changed.iter().map(|n| clip(n, 100)).collect();
    let (severity, what) = if !less.is_empty() {
        (
            Severity::High,
            format!(
                "With it the agent does less: {}.",
                clip(&less.join("; "), 1000)
            ),
        )
    } else if changed.is_empty() {
        (
            Severity::Low,
            "Every setting is as before: only remarks or the layout changed.".into(),
        )
    } else if unknown.is_empty() {
        (
            Severity::Medium,
            "Nothing in it makes the agent see or do less than before.".into(),
        )
    } else {
        (
            Severity::Medium,
            format!(
                "What was changed in {} is not judged here: compare it with the file as you know it.",
                clip(&unknown.join(", "), 500)
            ),
        )
    };
    Effect {
        severity,
        what,
        changes: clip(&names.join(", "), 1000),
    }
}

pub struct OwnConfig {
    path: PathBuf,
    /// As it was when the agent started: whoever changes it for one start can
    /// put it back right after that.
    first: Option<Vec<u8>>,
    /// The start was looked at. `false`: from now on nothing is, because this
    /// run only learns the host anew and reports to nobody.
    started: Option<bool>,
    /// What the start brought, judged by the settings before it.
    report: Option<Finding>,
    /// That one is reported whatever the new settings say.
    sure: Option<String>,
}

impl OwnConfig {
    pub fn new(path: PathBuf) -> OwnConfig {
        let first = read(&path);
        OwnConfig {
            path,
            first,
            started: None,
            report: None,
            sure: None,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The first pass: was the agent started with other settings than it ran
    /// with before? Then the settings from before say whether that is
    /// reported. Otherwise turning the rule off would be all it takes.
    pub fn start(&mut self, cfg: &Config, state: &mut State) {
        if self.started.is_some() {
            return;
        }
        // (`tripvex-agent baseline`)
        let learns = state.baseline_ts == 0 && state.extended.config.is_some();
        self.started = Some(!learns);
        if learns {
            return;
        }
        let on = rule_active(cfg, CONFIG_RULE);
        let mut elsewhere = false;
        if state.extended.config.is_none() && !state.extended.config_moved {
            // Another state directory: what is known is in the usual one.
            let usual = crate::config::default_state_dir();
            if state.is_kept_in(&cfg.agent.state_dir) && cfg.agent.state_dir != usual {
                state.extended.config = kept_in(&usual);
                elsewhere = state.extended.config.is_some();
                if elsewhere {
                    state.extended.config_moved = true;
                    state.touch();
                }
            }
        }
        let Some(old) = state.extended.config.clone() else {
            return;
        };
        let bytes = self.first.take().or_else(|| read(&self.path));
        self.report = bytes.and_then(|b| self.compare(&b, &mut state.extended, true));
        if let Some(f) = &mut self.report {
            let before = Config::parse(&old.text).unwrap_or_default();
            if let Some(s) = before.rules.get(CONFIG_RULE).and_then(|r| r.severity) {
                f.severity = s;
            }
            if f.severity >= before.alert.min_severity.min(cfg.alert.min_severity) {
                self.sure = Some(f.key.clone());
            }
            if elsewhere {
                f.evidence.insert(
                    "state_dir".into(),
                    cfg.agent.state_dir.display().to_string(),
                );
            }
        }
        if !on {
            state.extended.config = None;
        }
        state.touch();
    }

    /// What `start` found.
    pub fn at_start(&mut self) -> Option<Finding> {
        self.report.take()
    }

    pub fn is_sure(&self, f: &Finding) -> bool {
        f.rule == CONFIG_RULE && self.sure.as_ref() == Some(&f.key)
    }

    /// Changed since the last look?
    pub fn scan(&self, memory: &mut Memory) -> Option<Finding> {
        if self.started == Some(false) {
            return None;
        }
        self.compare(&read(&self.path)?, memory, false)
    }

    fn compare(&self, bytes: &[u8], memory: &mut Memory, start: bool) -> Option<Finding> {
        let path = self.path.to_string_lossy().into_owned();
        let sha256 = tripvex_common::sha256_hex(bytes);
        let old = memory.config.take();
        let same = |o: &Settings| (&o.path, &o.sha256) == (&path, &sha256);
        if old.as_ref().is_some_and(same) {
            memory.config = old;
            return None;
        }
        // (Of one that cannot be read, the last that could be.)
        let text = redacted(&String::from_utf8_lossy(bytes)).filter(|_| !bytes.is_empty());
        let before = old.as_ref().map(|o| o.text.clone()).unwrap_or_default();
        memory.config = Some(Settings {
            path: path.clone(),
            sha256: sha256.clone(),
            text: text.unwrap_or_else(|| before.clone()),
        });
        memory.changed = true;
        let old = old?;
        let e = effect(&before, bytes);
        let other = old.path != path;
        let title = if other {
            format!(
                "The agent was started with another configuration file: {}",
                path
            )
        } else {
            format!("The agent's own configuration was changed: {}", path)
        };
        let when = if start {
            "The agent already runs with it: the change was made while it was stopped, or it was started again right after. An intruder who wants to be left alone does this. Put the settings back and start the agent again if nobody of yours changed them."
        } else {
            "The settings count from the next start of the agent. An intruder who wants to be left alone changes this file and restarts it."
        };
        let mut f = Finding::new(CONFIG_RULE, e.severity, title)
            .key(format!("{}|{}", path, sha256))
            .detail(format!("{} {}", e.what, when))
            .ev("path", &path)
            .ev("effect", e.what)
            .ev("changes", e.changes);
        if other {
            f = f.ev("path_before", old.path);
        }
        Some(f)
    }
}

/// Empty: there is no such file. `None`: it could not be read this time.
fn read(p: &Path) -> Option<Vec<u8>> {
    match std::fs::metadata(p) {
        Ok(m) if m.is_file() => places::read(p, MAX_FILE),
        Ok(_) => Some(Vec::new()),
        Err(e) if crate::detect::fim::gone(&e) => Some(Vec::new()),
        Err(_) => None,
    }
}

/// What an agent that kept its state here knew of its configuration.
fn kept_in(dir: &Path) -> Option<Settings> {
    let b = places::read(&dir.join("state.json"), 256 << 20)?;
    let mut v: serde_json::Value = serde_json::from_slice(&b).ok()?;
    serde_json::from_value(v.get_mut("extended")?.get_mut("config")?.take()).ok()?
}

#[cfg(all(test, unix))]
mod tests {
    use super::super::tests::dir;
    use super::*;
    use crate::detect::extended::anything;

    const OWN: &str = "[server]\nurls = [\"https://192.0.2.1:8443\"]\ntoken = \"0123456789abcdef0123456789abcdef\"\n[response]\naction = \"isolate\"\n";

    #[test]
    fn a_change_while_the_agent_runs() {
        let d = dir("config");
        let f = d.join("agent.toml");
        std::fs::write(&f, OWN).unwrap();
        let mut m = Memory::default();
        let own = OwnConfig::new(f.clone());
        assert!(own.scan(&mut m).is_none(), "learned");
        assert!(!format!("{:?}", m).contains("0123456789abcdef0123456789abcdef"));
        let mut change = |text: &str| {
            std::fs::write(&f, text).unwrap();
            let r = own.scan(&mut m).map(|f| {
                let all = format!("{:?}", f);
                assert!(!all.contains("abcdef01"), "{}", all);
                (
                    f.severity,
                    f.evidence["effect"].clone(),
                    f.evidence.get("changes").cloned().unwrap_or_default(),
                )
            });
            assert!(own.scan(&mut m).is_none(), "once");
            r.unwrap()
        };
        let (s, why, what) = change(&format!("{}dry_run = true\n", OWN));
        assert_eq!((s, &*what), (Severity::High, "response.dry_run"));
        assert!(why.contains("dry run"), "{}", why);
        assert_eq!(change(OWN).0, Severity::Medium, "put back");
        assert_eq!(change(&format!("# mine\n{}", OWN)).0, Severity::Low);
        let (s, why, what) = change(&OWN.replace("89abcdef\"", "89abcdee\""));
        assert!(s == Severity::High && why.contains("token"), "{}", why);
        assert_eq!(what, "server.token");
        assert_eq!(change("[response\n").0, Severity::Medium);
        let (s, why, what) = change(&OWN.replace("isolate", "alert"));
        assert!(
            s == Severity::High && why.contains("alert"),
            "compared with the last good one: {}",
            why
        );
        assert_eq!(what, "response.action, server.token");
        assert_eq!(change("").0, Severity::High);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// One agent stops, and another starts on the same state.
    fn restarted(old: &str, new: &str, other_file: bool) -> (Option<Finding>, bool, State) {
        let d = dir(if other_file { "config-b" } else { "config-a" });
        let f = d.join("agent.toml");
        std::fs::write(&f, old).unwrap();
        let cfg = Config::parse(old).unwrap();
        let mut state = State::default();
        state.baseline_ts = 1;
        let mut own = OwnConfig::new(f.clone());
        own.start(&cfg, &mut state);
        assert!(own.at_start().is_none(), "nothing to compare yet");
        if rule_active(&cfg, CONFIG_RULE) {
            assert!(own.scan(&mut state.extended).is_none());
        }
        let g = if other_file { d.join("b.toml") } else { f };
        std::fs::write(&g, new).unwrap();
        let cfg = Config::parse(new).unwrap();
        let mut own = OwnConfig::new(g.clone());
        // (Put back right after the start.)
        std::fs::write(&g, old).unwrap();
        own.start(&cfg, &mut state);
        let found = own.at_start();
        let sure = found.as_ref().is_some_and(|f| own.is_sure(f));
        std::fs::write(&g, new).unwrap();
        let mut again = OwnConfig::new(g);
        again.start(&cfg, &mut state);
        assert!(again.at_start().is_none(), "once");
        std::fs::remove_dir_all(&d).unwrap();
        (found, sure, state)
    }

    #[test]
    fn a_change_while_it_was_stopped() {
        let all = "[detect]\nprofile = \"extended\"\n";
        let with = |more: &str| format!("{}{}", all, more);
        for (new, what) in [
            (
                "[detect]\nprofile = \"high_certainty\"\n".to_string(),
                "detect.profile",
            ),
            ("[agent]\n".to_string(), "detect.profile"),
            (
                with("[rules.\"agent.config_changed\"]\nenabled = false\n"),
                "rules.agent.config_changed.enabled",
            ),
            (
                with("[alert]\nmin_severity = \"critical\"\n"),
                "alert.min_severity",
            ),
            (
                with("[allow]\nprocess_names = [\"x\"]\n"),
                "allow.process_names",
            ),
        ] {
            let (f, sure, state) = restarted(all, &new, false);
            let f = f.unwrap_or_else(|| panic!("{}", new));
            assert_eq!(f.severity, Severity::High, "{}", new);
            assert_eq!(f.evidence.get("changes").map(String::as_str), Some(what));
            assert!(sure, "the new settings do not silence it: {}", new);
            let on = rule_active(&Config::parse(&new).unwrap(), CONFIG_RULE);
            assert_eq!(state.extended.config.is_some(), on, "{}", new);
        }
        // Nothing changed, or nothing was known.
        assert!(restarted(all, all, false).0.is_none());
        assert!(restarted("", all, false).0.is_none());
        assert!(restarted("", "[allow]\nprocess_names = [\"x\"]\n", false)
            .0
            .is_none());
        // The settings before decide how much it counts.
        let low = with("[rules.\"agent.config_changed\"]\nseverity = \"low\"\n");
        let (f, sure, _) = restarted(&low, "", false);
        assert_eq!((f.unwrap().severity, sure), (Severity::Low, false));
    }

    #[test]
    fn started_with_another_file() {
        let all = "[detect]\nprofile = \"extended\"\n";
        let (f, _, _) = restarted(
            all,
            &format!("{}[allow]\nprocess_names = [\"x\"]\n", all),
            true,
        );
        let f = f.unwrap();
        assert_eq!(f.severity, Severity::High);
        assert!(
            f.title.contains("another configuration file"),
            "{}",
            f.title
        );
        assert!(f.evidence["path_before"].ends_with("agent.toml"));
        let (f, _, _) = restarted(all, all, true);
        assert_eq!(f.unwrap().severity, Severity::Low, "it says the same");
    }

    /// `tripvex-agent baseline` reports to nobody: the next start does.
    #[test]
    fn learning_the_host_anew_hides_no_change() {
        let d = dir("config-baseline");
        let f = d.join("agent.toml");
        let mut state = State::default();
        let mut run = |text: &str, baseline: bool| {
            std::fs::write(&f, text).unwrap();
            state.baseline_ts = u64::from(!baseline);
            let mut own = OwnConfig::new(f.clone());
            own.start(&Config::parse(text).unwrap(), &mut state);
            let found = own.at_start().or(own.scan(&mut state.extended));
            found.is_some()
        };
        let all = "[detect]\nprofile = \"extended\"\n";
        assert!(!run(all, true), "a new host");
        assert!(!run("", true));
        assert!(run("", false));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn settings_that_make_the_agent_do_less() {
        let all = "[detect]\nprofile = \"extended\"\n";
        let does = |old: &str, new: &str| {
            let e = effect(&redacted(old).unwrap(), new.as_bytes());
            (e.severity, e.what)
        };
        let line = |l: &str| match l.strip_prefix("[detect]\n") {
            Some(more) => format!("{}{}", all, more),
            None => format!("{}{}", all, l),
        };
        for more in [
            "[honeytokens]\nenabled = false",
            "[honeytokens]\ncanaries = false",
            "[honeytokens]\ndir = \"/srv/x\"",
            "[allow]\nprocess_names = [\"x\"]",
            "[allow]\nservice_shells = [{ service = \"nginx\", command = \"id\" }]",
            "[rules.\"fim.cron\"]\nenabled = false",
            "[rules.\"fim.cron\"]\nseverity = \"low\"",
            "[rules.\"proc.service_shell\"]\nseverity = \"high\"",
            "[watch]\ndisable_defaults = true",
            "[agent]\ninterval_secs = 600",
            "[agent]\nid = \"h2\"",
            "[agent]\nstate_dir = \"/srv/x\"",
            "[server]\nheartbeat_secs = 86400",
            "[alert]\ndedup_secs = 99999999",
            "[response]\ncooldown_secs = 999999",
            "[response]\nlock_account = false",
            "[response]\nfleet_lockout = false",
            "[response]\ncontain_hypervisor = false",
            "[response]\nnever_lock = [\"root\"]",
            "[response]\nreview_unreachable = \"hold\"",
            "[detect]\nkernel_audit = \"off\"",
            "[detect]\nfile_writers = false",
            "[watch]\nshow_changes = \"off\"",
            "[detect]\nbruteforce_threshold = 100000",
        ] {
            let (s, what) = does(all, &line(more));
            assert_eq!(s, Severity::High, "{}: {}", more, what);
            let (s, what) = does(&line(more), all);
            let either = ["agent", "honeytokens]\ndir"];
            if !either.iter().any(|e| more.starts_with(&format!("[{}", e))) {
                assert_eq!(s, Severity::Medium, "back from {}: {}", more, what);
                assert!(what.starts_with("Nothing"), "{}: {}", more, what);
            }
        }
        // Taken out of the file: what is the default then counts.
        for more in [
            "[response]\ncontain_server_host = true",
            "[response]\nai_review = false",
            "[rules.\"fim.cron\"]\nseverity = \"critical\"",
            "[detect]\nservice_names = [\"x\"]",
            "[detect]\nbad_process_names = [\"x\"]",
            "[detect]\ninclude_loopback = true",
            "[detect]\naudit_connect = true",
            "[watch]\nfiles = [\"/etc/x\"]",
            "[allow]\nusers = [\"x\"]",
            "[[honeytokens.extra]]\npath = \"/srv/x\"\nreadable_by = \"app\"",
        ] {
            assert_eq!(does(&line(more), all).0, Severity::High, "{}", more);
        }
        let one = "[rules.\"cred.read\"]\nenabled = true";
        assert_eq!(does(one, "").0, Severity::High, "a rule by itself");
        // No opinion: that is said, and not that nothing is weaker.
        for more in [
            "[server]\ntimeout_secs = 60",
            "[response]\nremote_release = false",
            "[response]\ncooldown_secs = 1000",
            "[detect]\nbruteforce_threshold = 6",
            "[rules.\"no.such\"]\nenabled = false",
        ] {
            let (s, what) = does(all, &line(more));
            assert_eq!(s, Severity::Medium, "{}: {}", more, what);
            assert!(what.contains("not judged"), "{}: {}", more, what);
        }
        for more in ["[agent]\ninterval_secs = 2", "[allow]\nusers = [\"x\"]"] {
            let (_, what) = does(all, &line(more));
            assert!(what.starts_with("Nothing"), "{}: {}", more, what);
        }
    }

    #[test]
    fn severities_are_those_of_the_documentation() {
        let docs = include_str!("../../../../../../docs/RULES.md");
        let table = |rule: &str| {
            let has = |r: &&(Severity, &[&str])| r.1.contains(&rule);
            SEVERITIES.iter().find(has).map(|(s, _)| *s)
        };
        let mut seen = 0;
        for l in docs.lines().filter(|l| l.starts_with("| `")) {
            let c: Vec<&str> = l.split('|').map(str::trim).collect();
            let named = c[1].split('`').skip(1).step_by(2);
            let rule = |r: &&str| {
                let p = r.split_once('.').is_some_and(|(a, b)| {
                    !a.is_empty() && !b.is_empty() && !r.contains(['/', '"', '@'])
                });
                p && r
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._".contains(&b))
            };
            let words = |s: &str| {
                c[2].split(|c: char| !c.is_ascii_alphabetic())
                    .any(|w| w == s)
            };
            let Some(want) = [
                Severity::Critical,
                Severity::High,
                Severity::Medium,
                Severity::Low,
                Severity::Info,
            ]
            .into_iter()
            .find(|s| words(s.as_str())) else {
                continue;
            };
            // (Those of the server are not set here.)
            for r in named.filter(rule).filter(|_| !l.contains("**server**")) {
                assert_eq!(table(r), Some(want), "{}", r);
                seen += 1;
            }
        }
        let all: usize = SEVERITIES.iter().map(|(_, r)| r.len()).sum();
        assert_eq!(seen, all, "each once");
    }

    /// Whatever stands there, it must not stop the agent.
    #[test]
    fn anything_can_be_read() {
        anything::texts(include_str!("settings.rs"), |_, t| {
            effect("[agent]\nid = \"x\"\n", t.as_bytes());
            redacted(t);
            differing(t, "[a]\nb = 1");
        });
    }
}
