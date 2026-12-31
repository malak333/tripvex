//! Cross-host incident grouping.
//!
//! An attacker who gets into one machine usually tries the same thing on the
//! next: the same stolen account, the same tool, the same source address, the
//! same decoy file. Each incident gets a grouping key from its main finding:
//! the rule plus the strongest shared indicator in its evidence. Incidents
//! with the same key that arrive within `correlation.window_secs` of the
//! group's latest one join that group.
//!
//! Grouping never silences an incident: the rule and the evidence that make
//! the key come from the agents, so one compromised host could otherwise open
//! a group ahead of an attack and keep every other host's alarm quiet. Each
//! incident notifies as usual. On top of that, a single summary listing the
//! hosts goes out when their number reaches one of
//! `correlation.notify_at_hosts` (2, 5, 10, ...). The group id is the first
//! incident's id, so PagerDuty and Opsgenie fold the summaries into the
//! alert they already have.
//!
//! Every step is a single atomic statement, so any number of servers can
//! group concurrently without creating duplicate groups or summaries.

use crate::config::CorrelationCfg;
use crate::db::{set_group, sev_rank, severity_from_rank};
use crate::p;
use crate::store::Tx;
use serde_json::{json, Value};
use tripvex_common::{AgentInfo, Envelope, Finding, Phase};

/// Evidence keys most likely shared by one attacker across hosts, strongest
/// first.
const INDICATORS: &[&str] = &["source", "address", "exe", "user", "path"];

pub fn primary(env: &Envelope) -> Option<&Finding> {
    // Highest severity; the first such finding on ties.
    let top = env.findings.iter().map(|f| f.severity).max()?;
    env.findings.iter().find(|f| f.severity == top)
}

pub fn indicator(f: &Finding) -> String {
    for k in INDICATORS {
        if let Some(v) = f.evidence.get(*k).filter(|v| !v.trim().is_empty()) {
            return format!("{}={}", k, crate::util::trunc(v.trim(), 200));
        }
    }
    String::new()
}

/// What grouping decided for a new incident.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    pub group_id: String,
    /// This incident opened the group.
    pub first: bool,
    pub host_count: i64,
    /// The group just reached a `notify_at_hosts` threshold: send a summary.
    pub notify_summary: bool,
}

pub fn assign(
    tx: &mut dyn Tx,
    cfg: &CorrelationCfg,
    env: &Envelope,
    now: u64,
) -> Result<Option<Assignment>, String> {
    if !cfg.enabled || env.test {
        return Ok(None);
    }
    let Some(f) = primary(env) else {
        return Ok(None);
    };
    // Each of these is about one particular host (or already about all of
    // them): a killed agent or a used decoy must never be folded into someone
    // else's alarm.
    if f.rule.starts_with("agent.")
        || f.rule.starts_with("fleet.")
        || f.rule.starts_with("honeytoken.")
        || f.rule.starts_with("directory.")
        || f.rule.starts_with("crowdsec.")
        || f.rule.starts_with("response.")
    {
        return Ok(None);
    }
    let ind = indicator(f);
    let gkey = format!("{}|{}", f.rule, ind);
    let cutoff = now.saturating_sub(cfg.window_secs);
    // Claim the key for a new group, or join the live one. Atomic: two
    // servers seeing the same attack at once still agree on one group.
    let gid = tx
        .one(
            "INSERT INTO group_keys(gkey, group_id, last_ts) VALUES($1, $2, $3)
             ON CONFLICT(gkey) DO UPDATE SET
               group_id = CASE WHEN group_keys.last_ts < $4 THEN excluded.group_id ELSE group_keys.group_id END,
               last_ts = excluded.last_ts
             RETURNING group_id",
            p![&gkey, &env.incident_id, now, cutoff],
        )?
        .map(|r| r.text(0))
        .ok_or("grouping: no group returned")?;
    set_group(tx, &env.incident_id, &gid)?;
    if gid == env.incident_id {
        tx.exec(
            "INSERT INTO incident_groups(group_id, gkey, rule, indicator, title, first_ts, last_ts, severity, sev_rank)
             VALUES($1, $2, $3, $4, $5, $6, $6, $7, $8) ON CONFLICT(group_id) DO NOTHING",
            p![&gid, &gkey, &f.rule, &ind, &f.title, now, env.severity.as_str(), sev_rank(env.severity)],
        )?;
        tx.exec(
            "INSERT INTO group_hosts(group_id, agent_id, hostname, first_ts) VALUES($1, $2, $3, $4)
             ON CONFLICT(group_id, agent_id) DO NOTHING",
            p![&gid, &env.agent.id, &env.agent.hostname, now],
        )?;
        return Ok(Some(Assignment {
            group_id: gid,
            first: true,
            host_count: 1,
            notify_summary: false,
        }));
    }
    let new_host = !tx
        .query(
            "INSERT INTO group_hosts(group_id, agent_id, hostname, first_ts) VALUES($1, $2, $3, $4)
             ON CONFLICT(group_id, agent_id) DO NOTHING RETURNING agent_id",
            p![&gid, &env.agent.id, &env.agent.hostname, now],
        )?
        .is_empty();
    let rank = sev_rank(env.severity);
    let row = tx
        .one(
            "UPDATE incident_groups SET last_ts = $2, incident_count = incident_count + 1,
               host_count = host_count + $3,
               severity = CASE WHEN sev_rank < $4 THEN $5 ELSE severity END,
               sev_rank = CASE WHEN sev_rank < $4 THEN $4 ELSE sev_rank END
             WHERE group_id = $1 RETURNING host_count, notified_hosts",
            p![&gid, now, new_host as i64, rank, env.severity.as_str()],
        )?
        .ok_or("grouping: group row missing")?;
    let (hosts, notified) = (row.int(0), row.int(1));
    let mut notify_summary = false;
    if new_host {
        // The highest threshold reached that has not been announced yet.
        if let Some(t) = cfg
            .notify_at_hosts
            .iter()
            .rev()
            .map(|t| *t as i64)
            .find(|t| hosts >= *t && notified < *t)
        {
            notify_summary = !tx
                .query(
                    "UPDATE incident_groups SET notified_hosts = $2 WHERE group_id = $1 AND notified_hosts < $3 RETURNING group_id",
                    p![&gid, hosts, t],
                )?
                .is_empty();
        }
    }
    Ok(Some(Assignment {
        group_id: gid,
        first: false,
        host_count: hosts,
        notify_summary,
    }))
}

/// The summary sent when a group reaches a threshold. Its incident id is
/// the group id, so tools that de-duplicate fold it into the first alert.
pub fn summary_envelope(
    tx: &mut dyn Tx,
    group_id: &str,
    now: u64,
) -> Result<Option<Envelope>, String> {
    let Some(g) = tx.one(
        "SELECT rule, indicator, title, first_ts, severity, host_count, incident_count, sev_rank FROM incident_groups WHERE group_id = $1",
        p![group_id],
    )?
    else {
        return Ok(None);
    };
    let hosts: Vec<String> = tx
        .query(
            "SELECT hostname, agent_id FROM group_hosts WHERE group_id = $1 ORDER BY first_ts, agent_id LIMIT 50",
            p![group_id],
        )?
        .iter()
        .map(|r| if r.text(0).is_empty() { r.text(1) } else { r.text(0) })
        .collect();
    let contained = tx
        .one(
            "SELECT COUNT(DISTINCT agent_id) FROM incidents WHERE group_id = $1 AND response IN ('isolate', 'shutdown') AND dry_run = FALSE",
            p![group_id],
        )?
        .map_or(0, |r| r.int(0));
    let host_count = g.int(5);
    let severity = severity_from_rank(g.int(7));
    let title = format!(
        "Same activity on {} hosts: {}",
        host_count,
        crate::util::trunc(&g.text(2), 160)
    );
    let mut finding = crate::clock::finding(SUMMARY_RULE, severity, title.clone())
        .detail(format!(
            "Rule {} fired on {} different hosts{}. Treat this as one attack spreading across the fleet, not as unrelated alerts.",
            g.text(0),
            host_count,
            if g.text(1).is_empty() {
                String::new()
            } else {
                format!(" with the same indicator ({})", g.text(1))
            }
        ))
        .key(group_id)
        .ev("rule", g.text(0))
        .ev("indicator", g.text(1))
        .ev("hosts", {
            let mut s = hosts.join(", ");
            if host_count as usize > hosts.len() {
                s.push_str(&format!(" and {} more", host_count as usize - hosts.len()));
            }
            s
        })
        .ev("host_count", host_count)
        .ev("incidents", g.int(6))
        .ev("contained_hosts", contained)
        .ev("first_seen", crate::util::rfc3339(g.uint(3)));
    finding.next_steps = vec![
        "Open the group in the Tripvex dashboard: every host and incident in it is listed.".into(),
        "Find what the hosts share (an account, a deployment, an exposed service) and close that path first.".into(),
        "Hosts that are not contained are still exposed: check them before the ones already cut off.".into(),
    ];
    Ok(Some(Envelope {
        incident_id: group_id.to_string(),
        phase: Phase::Detected,
        seq: 1,
        ts: now,
        agent: AgentInfo {
            id: "fleet".into(),
            hostname: format!("{} hosts", host_count),
            os: String::new(),
            ..Default::default()
        },
        severity,
        summary: format!(
            "same activity across the fleet: {}",
            crate::util::trunc(&g.text(2), 160)
        ),
        findings: vec![finding],
        context: None,
        action: None,
        test: false,
    }))
}

/// The rule of a summary; the one it is about is in its evidence, as `rule`.
pub const SUMMARY_RULE: &str = "correlation.multi_host";

/// Id and name of each host in the group.
pub fn hosts_of(tx: &mut dyn Tx, group_id: &str) -> Result<Vec<(String, String)>, String> {
    let rows = tx.query(
        "SELECT agent_id, hostname FROM group_hosts WHERE group_id = $1",
        p![group_id],
    )?;
    Ok(rows.iter().map(|r| (r.text(0), r.text(1))).collect())
}

pub fn get_group(tx: &mut dyn Tx, group_id: &str) -> Result<Option<Value>, String> {
    let Some(g) = tx.one(
        "SELECT group_id, rule, indicator, title, first_ts, last_ts, severity, host_count, incident_count FROM incident_groups WHERE group_id = $1",
        p![group_id],
    )?
    else {
        return Ok(None);
    };
    let hosts: Vec<Value> = tx
        .query(
            "SELECT agent_id, hostname, first_ts FROM group_hosts WHERE group_id = $1 ORDER BY first_ts, agent_id LIMIT 500",
            p![group_id],
        )?
        .iter()
        .map(|r| json!({"agent_id": r.text(0), "hostname": r.text(1), "first_ts": r.int(2)}))
        .collect();
    let incidents: Vec<Value> = tx
        .query(
            "SELECT incident_id, agent_id, hostname, first_ts, severity, response, dry_run, verdict FROM incidents
             WHERE group_id = $1 ORDER BY first_ts, incident_id LIMIT 500",
            p![group_id],
        )?
        .iter()
        .map(|r| {
            json!({
                "incident_id": r.text(0), "agent_id": r.text(1), "hostname": r.text(2), "first_ts": r.int(3),
                "severity": r.text(4), "response": r.text(5), "dry_run": r.boolean(6), "verdict": r.text(7),
            })
        })
        .collect();
    Ok(Some(json!({
        "group_id": g.text(0), "rule": g.text(1), "indicator": g.text(2), "title": g.text(3),
        "first_ts": g.int(4), "last_ts": g.int(5), "severity": g.text(6),
        "host_count": g.int(7), "incident_count": g.int(8),
        "hosts": hosts, "incidents": incidents,
    })))
}

/// Groups spanning at least `min_hosts` hosts, newest activity first.
pub fn list_groups(tx: &mut dyn Tx, min_hosts: i64, limit: u32) -> Result<Vec<Value>, String> {
    Ok(tx
        .query(
            "SELECT group_id, rule, indicator, title, first_ts, last_ts, severity, host_count, incident_count FROM incident_groups
             WHERE host_count >= $1 ORDER BY last_ts DESC, group_id LIMIT $2",
            p![min_hosts, limit.clamp(1, 1000)],
        )?
        .iter()
        .map(|g| {
            json!({
                "group_id": g.text(0), "rule": g.text(1), "indicator": g.text(2), "title": g.text(3),
                "first_ts": g.int(4), "last_ts": g.int(5), "severity": g.text(6),
                "host_count": g.int(7), "incident_count": g.int(8),
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::store_event;
    use crate::notify::tests::sample;
    use crate::store::Store;
    use tripvex_common::Severity;

    fn incident(id: &str, host: &str, source: &str) -> Envelope {
        let mut e = sample(Phase::Detected);
        e.incident_id = id.into();
        e.agent.id = host.into();
        e.agent.hostname = format!("{}.example.com", host);
        e.findings[0].rule = "auth.bruteforce_success".into();
        e.findings[0]
            .evidence
            .insert("source".into(), source.into());
        e
    }

    fn run(s: &Store, cfg: &CorrelationCfg, e: &Envelope, now: u64) -> Assignment {
        s.tx(|tx| {
            store_event(tx, e, "{}", now, 0, true)?;
            assign(tx, cfg, e, now)
        })
        .unwrap()
        .unwrap()
    }

    #[test]
    fn groups_across_hosts_and_pages_at_thresholds() {
        let s = Store::memory();
        let cfg = CorrelationCfg {
            notify_at_hosts: vec![2, 3],
            ..Default::default()
        };
        let a = run(&s, &cfg, &incident("i1", "web-01", "203.0.113.9"), 1000);
        assert!(a.first);
        assert_eq!(a.group_id, "i1");
        let b = run(&s, &cfg, &incident("i2", "web-02", "203.0.113.9"), 1100);
        assert_eq!((b.first, b.host_count, b.notify_summary), (false, 2, true));
        // Same host again: grouped, no summary.
        let c = run(&s, &cfg, &incident("i3", "web-02", "203.0.113.9"), 1200);
        assert_eq!((c.host_count, c.notify_summary), (2, false));
        let d = run(&s, &cfg, &incident("i4", "web-03", "203.0.113.9"), 1300);
        assert_eq!(
            (d.group_id.as_str(), d.host_count, d.notify_summary),
            ("i1", 3, true)
        );
        // A different source address is a different group.
        let e = run(&s, &cfg, &incident("i5", "web-04", "198.51.100.1"), 1300);
        assert!(e.first);
        // After the window the same key opens a new group.
        let f = run(
            &s,
            &cfg,
            &incident("i6", "web-05", "203.0.113.9"),
            1300 + 1801,
        );
        assert!(f.first);
        assert_eq!(f.group_id, "i6");

        s.tx(|tx| {
            let g = get_group(tx, "i1")?.unwrap();
            assert_eq!(g["host_count"], 3);
            assert_eq!(g["incident_count"], 4);
            assert_eq!(g["hosts"].as_array().unwrap().len(), 3);
            assert_eq!(g["indicator"], "source=203.0.113.9");
            let env = summary_envelope(tx, "i1", 1400)?.unwrap();
            assert_eq!(env.incident_id, "i1");
            assert_eq!(env.findings[0].rule, "correlation.multi_host");
            assert!(env.findings[0].evidence["hosts"].contains("web-03.example.com"));
            assert_eq!(list_groups(tx, 2, 10)?.len(), 1);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn tests_and_disabled_grouping_are_skipped() {
        let s = Store::memory();
        let mut t = incident("t1", "web-01", "x");
        t.test = true;
        assert!(s
            .tx(|tx| assign(tx, &CorrelationCfg::default(), &t, 1))
            .unwrap()
            .is_none());
        let off = CorrelationCfg {
            enabled: false,
            ..Default::default()
        };
        assert!(s
            .tx(|tx| assign(tx, &off, &incident("x", "h", "y"), 1))
            .unwrap()
            .is_none());
        // About one host each: two at once are no attack that spreads.
        for rule in ["agent.isolation_undone", "response.failed"] {
            let mut e = incident("r", "web-01", "x");
            e.findings[0].rule = rule.into();
            assert!(s
                .tx(|tx| assign(tx, &CorrelationCfg::default(), &e, 1))
                .unwrap()
                .is_none());
        }
    }

    #[test]
    fn indicator_choice() {
        let mut f = crate::clock::finding("r", Severity::High, "t")
            .ev("user", "deploy")
            .ev("exe", "/tmp/x");
        assert_eq!(indicator(&f), "exe=/tmp/x");
        f.evidence.clear();
        assert_eq!(indicator(&f), "");
    }
}
