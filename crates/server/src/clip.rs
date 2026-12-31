//! Limits on what an agent may store. The host behind a call may be in an
//! attacker's hands, so nothing in it is taken at the size it comes in. What
//! is too long is cut (and marked with "…"), what is too much is left out,
//! the least severe first: a call is never refused for its size.
//!
//! The limits are listed in docs/API.md, and are above what an agent sends.

use crate::util::trunc;
use std::cmp::Reverse;
use tripvex_common::{AgentInfo, Envelope, Finding, Heartbeat, CHANGED_LINES};

pub const MAX_FINDINGS: usize = 200;
const MAX_EVIDENCE: usize = 40;
const MAX_STEPS: usize = 20;
const MAX_SESSIONS: usize = 200;
const MAX_PROCESSES: usize = 1000;
const MAX_LISTENERS: usize = 1000;
const MAX_BLOCKED: usize = 50;
const MAX_ACCOUNTS: usize = 100;
const MAX_PARTLY: usize = 10;

const MAX_RULE: usize = 64;
/// Stands for a rule name that is none.
pub const OTHER_RULE: &str = "other";

fn cut(s: &mut String, max: usize) {
    // (Never more characters than bytes: most need no counting.)
    if s.len() > max {
        *s = trunc(s, max);
    }
}

/// A rule name as Tripvex writes them.
pub fn plain_rule(rule: &str) -> bool {
    !rule.is_empty()
        && rule.len() <= MAX_RULE
        && rule
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// The id is checked, not cut (`valid_id`): a cut one would be another's.
pub fn agent(a: &mut AgentInfo) {
    cut(&mut a.hostname, 255);
    cut(&mut a.os, 64);
    cut(&mut a.os_version, 128);
    cut(&mut a.arch, 32);
    cut(&mut a.version, 64);
}

pub fn heartbeat(hb: &mut Heartbeat) {
    agent(&mut hb.agent);
    if let Some(p) = &mut hb.partly_watched {
        let over = p.paths.len().saturating_sub(MAX_PARTLY) as u64;
        p.more = p.more.saturating_add(over);
        p.paths.truncate(MAX_PARTLY);
        p.paths.iter_mut().for_each(|s| cut(s, 205));
    }
}

fn finding(f: &mut Finding) {
    if !plain_rule(&f.rule) {
        f.rule = OTHER_RULE.into();
    }
    cut(&mut f.title, 500);
    cut(&mut f.detail, 4000);
    cut(&mut f.key, 1000);
    // (Before the limits, which hold for it as well.)
    if !f.changed_lines.is_empty() {
        let lines = std::mem::take(&mut f.changed_lines);
        f.evidence.insert(CHANGED_LINES.into(), lines);
    }
    if f.evidence.len() > MAX_EVIDENCE || f.evidence.keys().any(|k| k.len() > 64) {
        f.evidence = std::mem::take(&mut f.evidence)
            .into_iter()
            .take(MAX_EVIDENCE)
            .map(|(k, v)| (trunc(&k, 64), v))
            .collect();
    }
    for v in f.evidence.values_mut() {
        cut(v, 4000);
    }
    f.next_steps.truncate(MAX_STEPS);
    for s in f.next_steps.iter_mut() {
        cut(s, 1000);
    }
}

pub fn envelope(e: &mut Envelope) {
    agent(&mut e.agent);
    cut(&mut e.summary, 500);
    if e.findings.len() > MAX_FINDINGS {
        e.findings.sort_by_key(|f| Reverse(f.severity));
        e.findings.truncate(MAX_FINDINGS);
    }
    e.findings.iter_mut().for_each(finding);
    if let Some(c) = &mut e.context {
        c.sessions.truncate(MAX_SESSIONS);
        for s in c.sessions.iter_mut() {
            cut(&mut s.user, 255);
            cut(&mut s.line, 255);
            cut(&mut s.host, 255);
        }
        c.processes.truncate(MAX_PROCESSES);
        for p in c.processes.iter_mut() {
            cut(&mut p.name, 255);
            cut(&mut p.exe, 1000);
            cut(&mut p.cmdline, 1000);
            cut(&mut p.user, 255);
        }
        c.listeners.truncate(MAX_LISTENERS);
        for l in c.listeners.iter_mut() {
            cut(&mut l.proto, 32);
            cut(&mut l.addr, 255);
            cut(&mut l.process, 255);
        }
    }
    if let Some(a) = &mut e.action {
        cut(&mut a.mode, 64);
        cut(&mut a.reason, 2000);
        a.blocked.truncate(MAX_BLOCKED);
        for b in a.blocked.iter_mut() {
            cut(b, 1000);
        }
        // The server locks these: a cut name would be someone else's.
        a.accounts.retain(|u| u.len() <= 255);
        a.accounts.truncate(MAX_ACCOUNTS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notify::tests::sample;
    use tripvex_common::{Action, Context, Phase, ProcInfo, Severity};

    /// An agent sends them apart, so that a server that does not know them
    /// ignores them.
    #[test]
    fn changed_lines_are_filed_with_the_evidence() {
        let mut e = sample(Phase::Evidence);
        e.findings[0].changed_lines = "+ x".repeat(3000);
        envelope(&mut e);
        assert_eq!(e.findings[0].changed_lines, "");
        let filed = &e.findings[0].evidence[CHANGED_LINES];
        assert!(
            filed.starts_with("+ x+ x") && filed.len() < 4100,
            "{}",
            filed.len()
        );
    }

    #[test]
    fn an_ordinary_call_is_left_alone() {
        for phase in [Phase::Detected, Phase::Evidence, Phase::Action] {
            let e = sample(phase);
            let mut c = e.clone();
            envelope(&mut c);
            assert_eq!(
                serde_json::to_string(&c).unwrap(),
                serde_json::to_string(&e).unwrap()
            );
        }
    }

    #[test]
    fn everything_an_agent_sends_has_a_limit() {
        let long = "é".repeat(20_000);
        let mut e = sample(Phase::Evidence);
        e.agent.hostname = long.clone();
        e.agent.os = long.clone();
        e.agent.os_version = long.clone();
        e.agent.arch = long.clone();
        e.agent.version = long.clone();
        e.summary = long.clone();
        let mut f = e.findings[0].clone();
        (f.title, f.detail, f.key) = (long.clone(), long.clone(), long.clone());
        for i in 0..500 {
            f.evidence.insert(format!("{}{}", i, long), long.clone());
        }
        f.next_steps = vec![long.clone(); 100];
        e.findings = vec![f];
        e.context = Some(Context {
            processes: vec![
                ProcInfo {
                    name: long.clone(),
                    exe: long.clone(),
                    cmdline: long.clone(),
                    user: long.clone(),
                    ..Default::default()
                };
                5000
            ],
            ..Default::default()
        });
        e.action = Some(Action {
            mode: long.clone(),
            reason: long.clone(),
            blocked: vec![long.clone(); 100],
            accounts: vec![long.clone(), "mallory".into()],
            ..Default::default()
        });
        envelope(&mut e);
        assert_eq!(e.agent.hostname.chars().count(), 255);
        assert_eq!(e.summary.chars().count(), 500);
        let f = &e.findings[0];
        assert!(f.evidence.len() <= MAX_EVIDENCE && f.next_steps.len() == MAX_STEPS);
        assert!(f
            .evidence
            .iter()
            .all(|(k, v)| k.chars().count() <= 64 && v.chars().count() <= 4000));
        assert_eq!(e.context.as_ref().unwrap().processes.len(), MAX_PROCESSES);
        // A cut account name could be another account: left out instead.
        assert_eq!(e.action.as_ref().unwrap().accounts, ["mallory"]);
        e.context = None;
        assert!(serde_json::to_string(&e).unwrap().len() < 700_000);
    }

    #[test]
    fn the_worst_findings_are_kept() {
        let mut e = sample(Phase::Detected);
        let bad = e.findings[0].clone();
        let mut noise = bad.clone();
        noise.severity = Severity::Low;
        e.findings = vec![noise; 5000];
        e.findings.push(bad);
        envelope(&mut e);
        assert_eq!(e.findings.len(), MAX_FINDINGS);
        assert_eq!(e.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn rule_names_are_plain() {
        for ok in ["proc.reverse_shell", "fim.ld_preload", "x-1"] {
            assert!(plain_rule(ok), "{}", ok);
        }
        for bad in ["", "a b", "a\u{1f}b", "<b>", &"r".repeat(65)] {
            let mut e = sample(Phase::Detected);
            e.findings[0].rule = bad.into();
            envelope(&mut e);
            assert_eq!(e.findings[0].rule, OTHER_RULE);
        }
    }
}
