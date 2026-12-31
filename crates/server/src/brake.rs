//! Fleet brake: a routine change rolled out to every host must not cut every
//! host off.
//!
//! An agent asks the server before it isolates or shuts down its host. When
//! everything that calls for containment is a routine administrative change
//! (`fleet_brake.rules`: a new administrator, sudoers, authorized keys) and
//! `max_hosts` other hosts were already let through for such a change within
//! the window, the answer is no: the host alerts and stays connected, and one
//! critical incident per window, `fleet.containment_held`, lists the hosts
//! that were held and says how to judge it.
//!
//! What it must not become is a way to keep a host from being isolated:
//!
//! * the rules are those of the incident as stored, not of the question, and
//!   any other critical finding in it lets containment go ahead;
//! * a host counts towards the limit once, and only with a key of its own
//!   for at least a day, so hosts made up on the spot cannot use the limit up
//!   (with open enrollment, ones made up a day before can: docs/API.md);
//! * rules that show an attack (decoys, shells, cleared logs, ...) cannot be
//!   put on the list (`NEVER_HELD`).
//!
//! Decisions are made one at a time (an advisory lock), on all servers.

use crate::audit::{self, Entry};
use crate::config::Config;
use crate::intake::NEW_AGENT_SECS;
use crate::p;
use crate::pipeline;
use crate::routing::About;
use crate::store::Tx;
use crate::util::{rfc3339, trunc};
use serde_json::json;
use std::collections::BTreeSet;
use tripvex_common::{AgentInfo, Envelope, Phase, Severity};

/// For [`Tx::lock`], next to those in `store::locks`.
const LOCK: i64 = 0x7472_6970_0010;

/// Rules (or their beginnings) that `fleet_brake.rules` may not name.
pub const NEVER_HELD: &[&str] = &["honeytoken.", "canary.", "proc.", "log.", "account.uid0"];

/// Numbers of held hosts at which the report is sent again.
const REPORT_AT: &[i64] = &[2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10_000];
const LISTED: i64 = 50;

pub struct Held {
    pub reason: String,
    /// The report, when this began one.
    pub report: Option<Envelope>,
}

/// The rules that call for containment, if every one of them is routine.
/// Findings of all the calls count, except those the agent expected (they
/// never contain) and those below the severity that contains: critical, or
/// for an agent that contains on less, anything.
fn routine(rules: &[String], events: &[Envelope]) -> Option<BTreeSet<String>> {
    let found = || {
        events
            .iter()
            .flat_map(|e| &e.findings)
            .filter(|f| !f.expected)
    };
    let critical = found().any(|f| f.severity == Severity::Critical);
    let driving: BTreeSet<String> = found()
        .filter(|f| !critical || f.severity == Severity::Critical)
        .map(|f| f.rule.clone())
        .collect();
    (!driving.is_empty() && driving.iter().all(|r| rules.contains(r))).then_some(driving)
}

/// The routine rules behind this incident of `agent`, if there is nothing
/// else to it. `None`: not a matter for the brake.
pub fn concerned(
    tx: &mut dyn Tx,
    cfg: &Config,
    agent: &AgentInfo,
    incident: &str,
) -> Result<Option<BTreeSet<String>>, String> {
    let events = crate::ai::load_events(tx, incident)?;
    if events.iter().any(|e| e.agent.id != agent.id) {
        return Ok(None); // not its own
    }
    Ok(routine(&cfg.fleet_brake.rules, &events))
}

/// Decide on the containment `agent` asks about. `None`: the brake does not
/// hold it.
pub fn check(
    tx: &mut dyn Tx,
    cfg: &Config,
    audit_key: Option<&[u8]>,
    agent: &AgentInfo,
    incident: &str,
    now: u64,
) -> Result<Option<Held>, String> {
    let b = &cfg.fleet_brake;
    if !b.enabled {
        return Ok(None);
    }
    let Some(rules) = concerned(tx, cfg, agent, incident)? else {
        return Ok(None);
    };
    let rules = rules.into_iter().collect::<Vec<_>>().join(", ");
    let host = match agent.hostname.is_empty() {
        true => trunc(&agent.id, 255),
        false => trunc(&agent.hostname, 255),
    };

    tx.lock(LOCK)?;
    let from = now.saturating_sub(b.window_minutes * 60);
    tx.exec("DELETE FROM fleet_brake WHERE ts <= $1", p![from])?;
    let let_through: Vec<String> = tx
        .query(
            "SELECT b.hostname FROM fleet_brake b JOIN agent_keys k ON k.agent_id = b.agent_id
             WHERE b.held = FALSE AND b.agent_id <> $1 AND k.enroll_open = FALSE
               AND k.enrolled_ts > 0 AND k.enrolled_ts <= $2
             ORDER BY b.ts, b.agent_id LIMIT $3",
            p![&agent.id, now.saturating_sub(NEW_AGENT_SECS), b.max_hosts],
        )?
        .iter()
        .map(|r| r.text(0))
        .collect();
    let held = let_through.len() >= b.max_hosts as usize;
    // The report of this window, if one has begun.
    let began = tx
        .one(
            "SELECT COALESCE(MAX(report_ts), 0) FROM fleet_brake WHERE held = TRUE",
            p![],
        )?
        .map_or(0, |r| r.uint(0));
    let report_ts = match (held, began > from) {
        (false, _) => 0,
        (true, true) => began,
        (true, false) => now,
    };
    let listed = |tx: &mut dyn Tx| -> Result<i64, String> {
        Ok(tx
            .one(
                "SELECT COUNT(*) FROM fleet_brake WHERE held = TRUE AND report_ts = $1",
                p![report_ts],
            )?
            .map_or(0, |r| r.int(0)))
    };
    let before = if held { listed(tx)? } else { 0 };
    tx.exec(
        "INSERT INTO fleet_brake(agent_id, held, incident_id, hostname, rules, ts, report_ts) VALUES($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT(agent_id, held) DO UPDATE SET incident_id = excluded.incident_id, hostname = excluded.hostname,
           rules = excluded.rules, ts = excluded.ts, report_ts = excluded.report_ts",
        p![&agent.id, held, incident, &host, &rules, now, report_ts],
    )?;
    if !held {
        return Ok(None);
    }

    let count = listed(tx)?;
    let report = report(tx, cfg, report_ts, count, &let_through, now)?;
    let raw = serde_json::to_string(&report).map_err(|e| e.to_string())?;
    let first = began != report_ts;
    if first {
        pipeline::ingest_in_lane(tx, cfg, &report, &raw, now, 0, None, false)?;
    } else {
        // The incident always shows the whole list; it is sent again now and
        // then, not for every host.
        tx.exec(
            "UPDATE events SET body = $2 WHERE incident_id = $1 AND seq = 1",
            p![&report.incident_id, &raw],
        )?;
        tx.exec(
            "UPDATE incidents SET summary = $2, last_ts = $3 WHERE incident_id = $1",
            p![&report.incident_id, &report.summary, now],
        )?;
        if count > before && REPORT_AT.contains(&count) {
            pipeline::notify(tx, cfg, &report, About::Everyone, &raw, None, now)?;
        }
    }
    let reason = format!(
        "fleet brake: {} other hosts were already contained in the last {} minutes for the same kind of routine change ({}), which looks like a rollout, so this host stays connected; see incident {}",
        let_through.len(),
        b.window_minutes,
        rules,
        report.incident_id
    );
    audit::append(
        tx,
        audit_key,
        &Entry::system("fleet.brake", incident)
            .outcome("held")
            .details(json!({
                "agent": agent.id, "rules": rules, "let_through": let_through.len(),
                "window_minutes": b.window_minutes, "report": report.incident_id,
            })),
        now,
    )?;
    Ok(Some(Held {
        reason,
        report: first.then_some(report),
    }))
}

/// This host was not contained after all (the AI review held it), so it does
/// not count towards the limit.
pub fn not_contained(tx: &mut dyn Tx, incident: &str) -> Result<(), String> {
    tx.exec(
        "DELETE FROM fleet_brake WHERE incident_id = $1 AND held = FALSE",
        p![incident],
    )?;
    Ok(())
}

fn report(
    tx: &mut dyn Tx,
    cfg: &Config,
    report_ts: u64,
    count: i64,
    let_through: &[String],
    now: u64,
) -> Result<Envelope, String> {
    let b = &cfg.fleet_brake;
    let rows = tx.query(
        "SELECT hostname, rules FROM fleet_brake WHERE held = TRUE AND report_ts = $1 ORDER BY ts, agent_id LIMIT $2",
        p![report_ts, LISTED],
    )?;
    let mut hosts = rows
        .iter()
        .map(|r| r.text(0))
        .collect::<Vec<_>>()
        .join(", ");
    if count > LISTED {
        hosts.push_str(&format!(" and {} more", count - LISTED));
    }
    let rules: BTreeSet<String> = rows
        .iter()
        .flat_map(|r| {
            let t = r.text(1);
            t.split(", ").map(String::from).collect::<Vec<_>>()
        })
        .collect();
    let mut f = crate::clock::finding(
        "fleet.containment_held",
        Severity::Critical,
        format!(
            "Containment held on {} host{}: the same kind of admin change is reaching many hosts",
            count,
            if count == 1 { "" } else { "s" }
        ),
    )
    .detail(format!(
        "{} hosts were cut off within {} minutes for a routine kind of change, and then more hosts reported one. That is usually a rollout (configuration management, a new team member), so Tripvex stopped cutting hosts off for it. The hosts listed as held are NOT contained. If nobody made this change on purpose, it is an attack spreading over the fleet.",
        let_through.len(), b.window_minutes
    ))
    .key(report_ts.to_string())
    .ev("held_hosts", hosts)
    .ev("held_count", count)
    .ev("contained_before", let_through.join(", "))
    .ev("rules", rules.into_iter().collect::<Vec<_>>().join(", "))
    .ev("since", rfc3339(report_ts))
    .ev("held_until", format!("fewer than {} hosts were contained in the last {} minutes", b.max_hosts, b.window_minutes));
    f.next_steps = vec![
        "Ask whoever manages these hosts, now: did you change administrators, sudoers or authorized keys on all of them? Do not take the change itself as proof.".into(),
        "Open the incident of one held host and look at the exact account, file or key. A name or key nobody knows is an attack.".into(),
        "If it is an attack: cut the held hosts off yourself (switch, firewall, hypervisor), remove the account or key everywhere, and find the machine it was pushed from.".into(),
        "If it was planned: release the hosts listed under contained_before (Agents tab), mark the incidents benign, and list the tool in allow.config_management on the agents, so its changes no longer contain.".into(),
        "The limit and the rules it applies to are in [fleet_brake] of the server configuration.".into(),
    ];
    Ok(Envelope {
        incident_id: format!(
            "held-{}",
            &tripvex_common::sha256_hex(report_ts.to_string().as_bytes())[..20]
        ),
        phase: Phase::Detected,
        seq: 1,
        ts: now,
        agent: AgentInfo {
            id: "fleet".into(),
            hostname: "fleet".into(),
            ..Default::default()
        },
        severity: Severity::Critical,
        summary: f.title.clone(),
        findings: vec![f],
        context: None,
        action: None,
        test: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intake::tests::enrolled;
    use crate::notify::tests::sample;
    use crate::store::Store;

    const NOW: u64 = 1_700_000_000;

    fn cfg(extra: &str) -> Config {
        Config::parse(&format!(
            "{}[fleet_brake]\nmax_hosts = 3\n{}\n[[notifier]]\ntype = \"webhook\"\nurl = \"http://127.0.0.1:1/x\"\n",
            crate::config::tests::base(),
            extra
        ))
        .unwrap()
    }

    /// (rule, severity, expected)
    type Found<'a> = (&'a str, Severity, bool);
    const SUDOERS: Found = ("fim.sudoers", Severity::Critical, false);

    /// Report an incident on `host` and ask to contain it.
    fn ask(s: &Store, c: &Config, host: &str, found: &[Found], now: u64) -> Option<Held> {
        let mut e = sample(Phase::Detected);
        e.agent.id = host.into();
        e.agent.hostname = host.into();
        e.incident_id = format!("inc-{}-{}", host, now);
        let f = e.findings[0].clone();
        e.findings = found
            .iter()
            .map(|(rule, severity, expected)| tripvex_common::Finding {
                rule: rule.to_string(),
                severity: *severity,
                expected: *expected,
                ..f.clone()
            })
            .collect();
        let raw = serde_json::to_string(&e).unwrap();
        s.tx(|tx| {
            pipeline::ingest(tx, c, &e, &raw, now, true)?;
            check(tx, c, None, &e.agent, &e.incident_id, now)
        })
        .unwrap()
    }

    fn fleet(n: usize) -> Store {
        let s = Store::memory();
        s.tx(|tx| {
            for i in 0..n {
                enrolled(tx, &format!("h{}", i), 1000);
            }
            Ok(())
        })
        .unwrap();
        s
    }

    fn count(s: &Store, sql: &str) -> i64 {
        s.tx(|tx| Ok(tx.one(sql, p![])?.unwrap().int(0))).unwrap()
    }

    #[test]
    fn a_rollout_stops_isolating_after_a_few_hosts() {
        let (s, c) = (fleet(20), cfg(""));
        for i in 0..3 {
            assert!(ask(&s, &c, &format!("h{}", i), &[SUDOERS], NOW).is_none());
        }
        let first = ask(&s, &c, "h3", &[SUDOERS], NOW + 60).unwrap();
        assert!(first.reason.contains("fim.sudoers"), "{}", first.reason);
        let report = first.report.unwrap();
        assert_eq!(report.findings[0].evidence["held_hosts"], "h3");
        assert_eq!(
            report.findings[0].evidence["contained_before"],
            "h0, h1, h2"
        );
        for i in 4..12 {
            let h = ask(&s, &c, &format!("h{}", i), &[SUDOERS], NOW + 60).unwrap();
            assert!(h.report.is_none(), "one report for the window");
        }
        // The same host again is not another one.
        ask(&s, &c, "h4", &[SUDOERS], NOW + 61).unwrap();
        let body = s
            .tx(|tx| Ok(crate::ai::load_events(tx, &report.incident_id)?.remove(0)))
            .unwrap();
        assert_eq!(body.findings[0].evidence["held_count"], "9");
        let hosts = &body.findings[0].evidence["held_hosts"];
        assert_eq!(hosts.split(", ").count(), 9, "{}", hosts);
        assert!(hosts.contains("h11"));
        // Sent for the first, then at 2 and 5 hosts. Each host's own incident
        // notifies as ever.
        assert_eq!(
            count(
                &s,
                "SELECT COUNT(*) FROM outbox WHERE incident_id LIKE 'held-%'"
            ),
            3
        );
        assert_eq!(
            count(
                &s,
                "SELECT COUNT(*) FROM outbox WHERE phase = 'detected' AND incident_id LIKE 'inc-%'"
            ),
            13
        );
        assert_eq!(
            count(
                &s,
                "SELECT COUNT(*) FROM audit_log WHERE action = 'fleet.brake'"
            ),
            10
        );
        // An hour later the first ones no longer count.
        assert!(ask(&s, &c, "h15", &[SUDOERS], NOW + 3601).is_none());
    }

    #[test]
    fn an_attack_is_never_held() {
        let (s, c) = (fleet(20), cfg(""));
        for i in 0..3 {
            ask(&s, &c, &format!("h{}", i), &[SUDOERS], NOW);
        }
        for rule in [
            "honeytoken.tripped",
            "canary.tripped",
            "proc.reverse_shell",
            "proc.service_shell",
            "account.uid0",
            "log.cleared",
            crate::clip::OTHER_RULE,
        ] {
            let bad = (rule, Severity::Critical, false);
            assert!(ask(&s, &c, "h5", &[bad], NOW).is_none(), "{}", rule);
            assert!(
                ask(&s, &c, "h6", &[SUDOERS, bad], NOW + 1).is_none(),
                "{}",
                rule
            );
        }
        // What does not contain does not count, either way.
        let login = ("auth.login", Severity::Medium, false);
        let puppet = ("account.uid0", Severity::Critical, true);
        assert!(ask(&s, &c, "h7", &[SUDOERS, login, puppet], NOW).is_some());
        // An agent that contains on less than critical: anything may be why.
        let key = ("fim.authorized_keys", Severity::High, false);
        assert!(ask(&s, &c, "h8", &[key], NOW).is_some());
        assert!(ask(&s, &c, "h9", &[key, login], NOW).is_none());
        // Nor may the configuration say otherwise.
        for rule in ["honeytoken.tripped", "proc.service_shell", "account.uid0"] {
            let e = Config::parse(&format!(
                "{}[fleet_brake]\nrules = [\"fim.sudoers\", \"{}\"]\n",
                crate::config::tests::base(),
                rule
            ));
            assert!(e.unwrap_err().contains(rule));
        }
    }

    #[test]
    fn made_up_and_repeated_hosts_do_not_use_up_the_limit() {
        let (s, c) = (fleet(3), cfg(""));
        // No key, a key since this morning, or one host over and over.
        s.tx(|tx| {
            for i in 0..10 {
                enrolled(tx, &format!("fresh{}", i), NOW - 3600);
            }
            Ok(())
        })
        .unwrap();
        for i in 0..10 {
            assert!(ask(&s, &c, &format!("fake{}", i), &[SUDOERS], NOW).is_none());
            assert!(ask(&s, &c, &format!("fresh{}", i), &[SUDOERS], NOW).is_none());
            assert!(ask(&s, &c, "h0", &[SUDOERS], NOW + i).is_none());
        }
        assert!(ask(&s, &c, "h1", &[SUDOERS], NOW + 20).is_none());
        // Nor does one that the AI review kept connected.
        s.tx(|tx| not_contained(tx, &format!("inc-h1-{}", NOW + 20)))
            .unwrap();
        assert!(ask(&s, &c, "h2", &[SUDOERS], NOW + 21).is_none());
        assert_eq!(
            count(
                &s,
                "SELECT COUNT(*) FROM incidents WHERE incident_id LIKE 'held-%'"
            ),
            0
        );
    }

    #[test]
    fn it_can_be_switched_off() {
        let (s, c) = (fleet(10), cfg("enabled = false"));
        for i in 0..10 {
            assert!(ask(&s, &c, &format!("h{}", i), &[SUDOERS], NOW).is_none());
        }
        // An incident the server does not know, or another agent's.
        let c = cfg("");
        let a = AgentInfo {
            id: "h1".into(),
            ..Default::default()
        };
        for id in ["inc-unknown".to_string(), format!("inc-h2-{}", NOW)] {
            let r = s.tx(|tx| check(tx, &c, None, &a, &id, NOW)).unwrap();
            assert!(r.is_none());
        }
    }

    /// Everyone asks at the same moment: exactly `max_hosts` go through, and
    /// there is one report. (On PostgreSQL these are separate connections, as
    /// they would be on several servers.)
    #[test]
    fn hosts_that_ask_at_once_are_counted_once() {
        let (s, c) = (fleet(12), cfg(""));
        let through: usize = std::thread::scope(|t| {
            let all: Vec<_> = (0..12)
                .map(|i| {
                    let (s, c) = (&s, &c);
                    t.spawn(move || ask(s, c, &format!("h{}", i), &[SUDOERS], NOW).is_none())
                })
                .collect();
            all.into_iter().map(|h| h.join().unwrap() as usize).sum()
        });
        assert_eq!(through, 3);
        assert_eq!(
            count(
                &s,
                "SELECT COUNT(*) FROM incidents WHERE incident_id LIKE 'held-%'"
            ),
            1
        );
        assert_eq!(
            count(&s, "SELECT COUNT(*) FROM fleet_brake WHERE held = TRUE"),
            9
        );
    }
}
