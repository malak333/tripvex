//! Repository functions for agents, incidents, events, counters and
//! deliveries. Each takes an open transaction (see `store::Store::tx`), so a
//! caller can combine several of them atomically.

use crate::p;
use crate::store::{Row, Tx, Val};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use tripvex_common::{AgentInfo, Envelope, Heartbeat, Phase, ResponseKind, Severity};

const SEP: char = '\u{1f}';
/// Counter rows per key; writers spread over them to avoid one hot row.
const COUNTER_SHARDS: u64 = 16;

pub fn sev_rank(s: Severity) -> i64 {
    s as i64
}

pub fn severity_from_rank(r: i64) -> Severity {
    match r {
        4 => Severity::Critical,
        3 => Severity::High,
        2 => Severity::Medium,
        1 => Severity::Low,
        _ => Severity::Info,
    }
}

/// Row of the `agents` table needed to build an offline alert.
#[derive(Debug, Clone)]
pub struct OfflineAgent {
    pub info: AgentInfo,
    pub last_seen: u64,
}

pub struct MetricsSnapshot {
    pub counters: Vec<(Vec<String>, i64)>,
    /// (status, count)
    pub agents_by_status: Vec<(String, i64)>,
    /// (agent id, status, last_seen); empty when there are too many agents.
    pub agents: Vec<(String, String, i64)>,
    pub outbox_pending: i64,
    pub directory_pending: i64,
}

pub fn bump(tx: &mut dyn Tx, parts: &[&str]) -> Result<(), String> {
    bump_by(tx, parts, 1)
}

pub fn bump_by(tx: &mut dyn Tx, parts: &[&str], by: i64) -> Result<(), String> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let key = parts.join(&SEP.to_string());
    let shard = NEXT.fetch_add(1, Ordering::Relaxed) % COUNTER_SHARDS;
    tx.exec(
        "INSERT INTO counters(key, shard, value) VALUES($1, $2, $3)
         ON CONFLICT(key, shard) DO UPDATE SET value = counters.value + excluded.value",
        p![key, shard, by],
    )?;
    Ok(())
}

/// A report that is older than what is already stored (a coalesced heartbeat
/// written late, or by another server) must not undo it: a clean stop or a
/// containment would turn back into "online", and then into a false alarm.
/// More than ten minutes "older" is something else: the stored time came from
/// a clock that was ahead, and must not hide a silent agent until it is true.
/// Only a key reset ends "blocked".
const ON_AGENT_CONFLICT: &str =
    "ON CONFLICT(id) DO UPDATE SET hostname = excluded.hostname, os = excluded.os,
       os_version = excluded.os_version, arch = excluded.arch, version = excluded.version,
       last_seen = CASE WHEN excluded.last_seen >= agents.last_seen OR agents.last_seen > excluded.last_seen + 600
                        THEN excluded.last_seen ELSE agents.last_seen END,
       response = CASE WHEN excluded.response = '' THEN agents.response ELSE excluded.response END,
       status = CASE WHEN agents.status = 'blocked' THEN 'blocked'
                     WHEN agents.last_seen > excluded.last_seen + 600 THEN excluded.status
                     WHEN excluded.last_seen < agents.last_seen THEN agents.status
                     WHEN excluded.last_seen = agents.last_seen AND excluded.status = 'online'
                          AND agents.status IN ('stopped', 'contained') THEN agents.status
                     ELSE excluded.status END";

/// Columns of one agent row, as bound below.
const AGENT_COLUMNS: usize = 9;

fn agent_row(a: &AgentInfo, now: u64, status: &str, response: &str) -> Vec<Val> {
    vec![
        a.id.as_str().into(),
        a.hostname.as_str().into(),
        a.os.as_str().into(),
        a.os_version.as_str().into(),
        a.arch.as_str().into(),
        a.version.as_str().into(),
        now.into(),
        response.into(),
        status.into(),
    ]
}

/// Insert or update agents in one statement (each id at most once).
fn upsert_agents(tx: &mut dyn Tx, rows: Vec<Vec<Val>>) -> Result<(), String> {
    if rows.is_empty() {
        return Ok(());
    }
    let values: Vec<String> = (0..rows.len())
        .map(|i| {
            let c = |n: usize| i * AGENT_COLUMNS + n;
            format!(
                "(${}, ${}, ${}, ${}, ${}, ${}, ${}, ${}, ${}, ${})",
                c(1),
                c(2),
                c(3),
                c(4),
                c(5),
                c(6),
                c(7),
                c(7),
                c(8),
                c(9)
            )
        })
        .collect();
    let sql = format!(
        "INSERT INTO agents(id, hostname, os, os_version, arch, version, first_seen, last_seen, response, status)
         VALUES {} {}",
        values.join(", "),
        ON_AGENT_CONFLICT
    );
    tx.exec(&sql, &rows.concat())?;
    Ok(())
}

pub fn upsert_agent(
    tx: &mut dyn Tx,
    a: &AgentInfo,
    now: u64,
    status: &str,
    response: Option<&str>,
) -> Result<(), String> {
    upsert_agents(tx, vec![agent_row(a, now, status, response.unwrap_or(""))])
}

/// Store a batch of heartbeats (coalesced by the server, newest per agent).
pub fn heartbeats(tx: &mut dyn Tx, batch: &[(Heartbeat, u64)]) -> Result<(), String> {
    let rows = batch
        .iter()
        .map(|(hb, now)| {
            let status = if hb.stopping { "stopped" } else { "online" };
            agent_row(&hb.agent, *now, status, hb.response.as_str())
        })
        .collect();
    upsert_agents(tx, rows)
}

/// Flip every online agent that has been silent since `cutoff` to offline
/// and return them. The update is atomic, so when several servers run this
/// at once each agent is still returned exactly once.
pub fn mark_offline(tx: &mut dyn Tx, cutoff: u64, limit: u32) -> Result<Vec<OfflineAgent>, String> {
    let rows = tx.query(
        "UPDATE agents SET status = 'offline' WHERE status = 'online' AND last_seen < $1
           AND id IN (SELECT id FROM agents WHERE status = 'online' AND last_seen < $1 ORDER BY id LIMIT $2)
         RETURNING id, hostname, os, os_version, arch, version, last_seen",
        p![cutoff, limit],
    )?;
    Ok(rows
        .iter()
        .map(|r| OfflineAgent {
            info: AgentInfo {
                id: r.text(0),
                hostname: r.text(1),
                os: r.text(2),
                os_version: r.text(3),
                arch: r.text(4),
                version: r.text(5),
            },
            last_seen: r.uint(6),
        })
        .collect())
}

/// Incident ids only the server itself uses.
pub const SERVER_ID_PREFIXES: &[&str] = &["decoy-", "offline-", "lockout-"];
/// Error for a call about an incident that is not the agent's own.
pub const FOREIGN_INCIDENT: &str = "this incident belongs to another agent";
/// Findings of one call that are counted and indexed.
const MAX_FINDINGS: usize = 200;

/// Outcome of storing one envelope.
#[derive(Debug, Clone, Default)]
pub struct Stored {
    /// False when this (incident, seq) was already received (a retry).
    pub fresh: bool,
    /// True when this envelope created the incident.
    pub new_incident: bool,
    /// The incident's group ('' until grouped).
    pub group_id: String,
    /// Whether this incident is notified on its own (see correlate).
    pub notify_self: bool,
}

/// Store one envelope and update its incident. `from_agent` is false for
/// incidents the server raises itself (dead-man switch, decoy use).
pub fn store_event(
    tx: &mut dyn Tx,
    env: &Envelope,
    raw: &str,
    now: u64,
    from_agent: bool,
) -> Result<Stored, String> {
    if from_agent {
        // An incident belongs to the agent that opened it, and the ids the
        // server uses for its own alarms are off limits: otherwise one host
        // could pre-empt (and so silence) another's alarm.
        let reserved = SERVER_ID_PREFIXES
            .iter()
            .any(|p| env.incident_id.starts_with(p));
        let owner = tx.one(
            "SELECT agent_id, source FROM incidents WHERE incident_id = $1",
            p![&env.incident_id],
        )?;
        if reserved || owner.is_some_and(|r| r.text(0) != env.agent.id || r.text(1) != "agent") {
            return Err(FOREIGN_INCIDENT.into());
        }
    }
    let inserted = tx
        .query(
            "INSERT INTO events(incident_id, seq, phase, ts, received_ts, body) VALUES($1, $2, $3, $4, $5, $6)
             ON CONFLICT(incident_id, seq) DO NOTHING RETURNING id",
            p![&env.incident_id, env.seq as i64, env.phase.as_str(), env.ts, now, raw],
        )?
        .len();
    if inserted == 0 {
        return Ok(Stored::default());
    }
    let contained = env.action.as_ref().is_some_and(|a| {
        env.phase == Phase::Action && a.response != ResponseKind::Alert && !a.dry_run && !env.test
    });
    if from_agent {
        upsert_agent(
            tx,
            &env.agent,
            now,
            if contained { "contained" } else { "online" },
            None,
        )?;
    }

    let existing = tx.one(
        "SELECT sev_rank, phases, group_id, notify_self FROM incidents WHERE incident_id = $1",
        p![&env.incident_id],
    )?;
    let rank = sev_rank(env.severity);
    let mut out = Stored {
        fresh: true,
        notify_self: true,
        ..Stored::default()
    };
    match existing {
        None => {
            tx.exec(
                "INSERT INTO incidents(incident_id, agent_id, hostname, first_ts, last_ts, severity, sev_rank, summary, test, phases, source)
                 VALUES($1, $2, $3, $4, $4, $5, $6, $7, $8, $9, $10)",
                p![
                    &env.incident_id,
                    &env.agent.id,
                    &env.agent.hostname,
                    now,
                    env.severity.as_str(),
                    rank,
                    &env.summary,
                    env.test,
                    env.phase.as_str(),
                    if from_agent { "agent" } else { "server" }
                ],
            )?;
            out.new_incident = true;
            if !env.test {
                bump(tx, &["incidents", env.severity.as_str()])?;
            }
        }
        Some(row) => {
            out.group_id = row.text(2);
            out.notify_self = row.boolean(3);
            let phases = format!("{},{}", row.text(1), env.phase.as_str());
            tx.exec(
                "UPDATE incidents SET last_ts = $2, phases = $3 WHERE incident_id = $1",
                p![&env.incident_id, now, phases],
            )?;
            if rank > row.int(0) {
                tx.exec(
                    "UPDATE incidents SET severity = $2, sev_rank = $3 WHERE incident_id = $1",
                    p![&env.incident_id, env.severity.as_str(), rank],
                )?;
            }
            if env.phase == Phase::Detected && !env.summary.is_empty() {
                tx.exec(
                    "UPDATE incidents SET summary = $2 WHERE incident_id = $1",
                    p![&env.incident_id, &env.summary],
                )?;
            }
        }
    }
    if let (Phase::Action, Some(a)) = (env.phase, &env.action) {
        tx.exec(
            "UPDATE incidents SET response = $2, dry_run = $3 WHERE incident_id = $1",
            p![&env.incident_id, a.response.as_str(), a.dry_run],
        )?;
    }
    bump(tx, &["events"])?;
    // Each incident's rules: every call repeats the findings, so the first
    // call to arrive (whichever phase) records them.
    for f in env.findings.iter().take(MAX_FINDINGS) {
        tx.exec(
            "INSERT INTO incident_rules(incident_id, rule, severity, ts) VALUES($1, $2, $3, $4)
             ON CONFLICT(incident_id, rule) DO NOTHING",
            p![&env.incident_id, &f.rule, f.severity.as_str(), now],
        )?;
    }
    if env.phase == Phase::Detected && !env.test {
        for f in env.findings.iter().take(MAX_FINDINGS) {
            // A rule name is a permanent counter key: keep junk out.
            let sane = f.rule.len() <= 64
                && f.rule
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
            let rule = if sane { f.rule.as_str() } else { "other" };
            bump(tx, &["findings", rule, f.severity.as_str()])?;
        }
    }
    Ok(out)
}

pub fn set_notify_self(tx: &mut dyn Tx, incident_id: &str, on: bool) -> Result<(), String> {
    tx.exec(
        "UPDATE incidents SET notify_self = $2 WHERE incident_id = $1",
        p![incident_id, on],
    )?;
    Ok(())
}

pub fn set_group(tx: &mut dyn Tx, incident_id: &str, group_id: &str) -> Result<(), String> {
    tx.exec(
        "UPDATE incidents SET group_id = $2 WHERE incident_id = $1",
        p![incident_id, group_id],
    )?;
    Ok(())
}

pub fn record_delivery(
    tx: &mut dyn Tx,
    notifier: &str,
    incident: &str,
    phase: &str,
    ok: bool,
    attempts: u32,
    last_error: &str,
) -> Result<(), String> {
    let status = if ok { "ok" } else { "failed" };
    tx.exec(
        "INSERT INTO deliveries(notifier, incident_id, phase, status, attempts, last_error, ts) VALUES($1, $2, $3, $4, $5, $6, $7)",
        p![notifier, incident, phase, status, attempts, last_error, tripvex_common::now()],
    )?;
    bump(tx, &["notifications", notifier, status])
}

pub const INCIDENT_COLS: &str = "incident_id, agent_id, hostname, first_ts, last_ts, severity, summary, response, dry_run, test, phases, group_id, source, verdict, verdict_note, verdict_by, verdict_ts";

pub fn incident_json(r: &Row) -> Value {
    json!({
        "incident_id": r.text(0),
        "agent_id": r.text(1),
        "hostname": r.text(2),
        "first_ts": r.int(3),
        "last_ts": r.int(4),
        "severity": r.text(5),
        "summary": r.text(6),
        "response": r.text(7),
        "dry_run": r.boolean(8),
        "test": r.boolean(9),
        "phases": r.text(10).split(',').filter(|s| !s.is_empty()).collect::<Vec<_>>(),
        "group_id": r.text(11),
        "source": r.text(12),
        "verdict": r.text(13),
        "verdict_note": r.text(14),
        "verdict_by": r.text(15),
        "verdict_ts": r.int(16),
    })
}

#[derive(Default, Clone, Debug)]
pub struct IncidentFilter {
    pub limit: u32,
    pub agent: Option<String>,
    pub min: Option<Severity>,
    pub group: Option<String>,
    /// `Some("")` selects incidents nobody has reviewed yet.
    pub verdict: Option<String>,
    /// Keyset cursor: only incidents older than (first_ts, incident_id).
    pub before: Option<(u64, String)>,
}

/// Newest first. Returns the page and the cursor for the next one.
pub fn list_incidents(
    tx: &mut dyn Tx,
    f: &IncidentFilter,
) -> Result<(Vec<Value>, Option<String>), String> {
    let (bts, bid) = match &f.before {
        Some((ts, id)) => (Val::from(*ts), Val::from(id.as_str())),
        None => (Val::Int(i64::MAX), Val::Text(String::new())),
    };
    let sql = format!(
        "SELECT {} FROM incidents
         WHERE ($1 IS NULL OR agent_id = $1) AND sev_rank >= $2 AND ($3 IS NULL OR group_id = $3)
           AND ($4 IS NULL OR verdict = $4)
           AND (first_ts < $5 OR (first_ts = $5 AND $6 <> '' AND incident_id < $6))
         ORDER BY first_ts DESC, incident_id DESC LIMIT $7",
        INCIDENT_COLS
    );
    let limit = f.limit.clamp(1, 1000);
    let rows = tx.query(
        &sql,
        &[
            Val::from(f.agent.clone()),
            Val::from(f.min.map_or(0, sev_rank)),
            Val::from(f.group.clone()),
            Val::from(f.verdict.clone()),
            bts,
            bid,
            Val::from(limit),
        ],
    )?;
    let next = if rows.len() as u32 == limit {
        rows.last().map(|r| format!("{}:{}", r.int(3), r.text(0)))
    } else {
        None
    };
    Ok((rows.iter().map(incident_json).collect(), next))
}

pub fn parse_cursor(c: &str) -> Option<(u64, String)> {
    let (ts, id) = c.split_once(':')?;
    Some((ts.parse().ok()?, id.to_string()))
}

pub fn get_incident(tx: &mut dyn Tx, id: &str) -> Result<Option<Value>, String> {
    let Some(inc) = tx.one(
        &format!(
            "SELECT {} FROM incidents WHERE incident_id = $1",
            INCIDENT_COLS
        ),
        p![id],
    )?
    else {
        return Ok(None);
    };
    let inc = incident_json(&inc);
    let events: Vec<Value> = tx
        .query(
            "SELECT seq, phase, ts, received_ts, body FROM events WHERE incident_id = $1 ORDER BY seq",
            p![id],
        )?
        .iter()
        .map(|r| {
            json!({
                "seq": r.int(0),
                "phase": r.text(1),
                "ts": r.int(2),
                "received_ts": r.int(3),
                "envelope": serde_json::from_str::<Value>(&r.text(4)).unwrap_or(Value::Null),
            })
        })
        .collect();
    let deliveries: Vec<Value> = tx
        .query(
            "SELECT notifier, phase, status, attempts, last_error, ts FROM deliveries WHERE incident_id = $1 ORDER BY id",
            p![id],
        )?
        .iter()
        .map(|r| {
            json!({
                "notifier": r.text(0),
                "phase": r.text(1),
                "status": r.text(2),
                "attempts": r.int(3),
                "last_error": r.text(4),
                "ts": r.int(5),
            })
        })
        .collect();
    let directory = crate::directory::actions_for(tx, id)?;
    let ai = crate::ai::reviews_for(tx, id)?;
    let fleet = crate::commands::summary_for(tx, id)?;
    let group = match inc["group_id"].as_str().filter(|g| !g.is_empty()) {
        Some(g) => crate::correlate::get_group(tx, g)?,
        None => None,
    };
    Ok(Some(json!({
        "incident": inc,
        "events": events,
        "deliveries": deliveries,
        "directory_actions": directory,
        "ai_reviews": ai,
        "fleet_commands": fleet,
        "group": group,
    })))
}

/// Record a responder's verdict. Returns false when the incident is unknown.
pub fn set_verdict(
    tx: &mut dyn Tx,
    id: &str,
    verdict: &str,
    note: &str,
    by: &str,
    now: u64,
) -> Result<bool, String> {
    let n = tx.exec(
        "UPDATE incidents SET verdict = $2, verdict_note = $3, verdict_by = $4, verdict_ts = $5 WHERE incident_id = $1",
        p![id, verdict, note, by, now],
    )?;
    Ok(n > 0)
}

#[derive(Default, Clone, Debug)]
pub struct AgentFilter {
    pub limit: u32,
    pub status: Option<String>,
    /// Keyset cursor: agents whose id sorts after this.
    pub after: Option<String>,
}

pub fn list_agents(
    tx: &mut dyn Tx,
    f: &AgentFilter,
) -> Result<(Vec<Value>, Option<String>), String> {
    let limit = f.limit.clamp(1, 5000);
    let rows = tx.query(
        "SELECT id, hostname, os, os_version, arch, version, first_seen, last_seen, response, status FROM agents
         WHERE ($1 IS NULL OR status = $1) AND id > $2 ORDER BY id LIMIT $3",
        p![f.status.clone(), f.after.clone().unwrap_or_default(), limit],
    )?;
    let next = if rows.len() as u32 == limit {
        rows.last().map(|r| r.text(0))
    } else {
        None
    };
    let list = rows
        .iter()
        .map(|r| {
            json!({
                "id": r.text(0),
                "hostname": r.text(1),
                "os": r.text(2),
                "os_version": r.text(3),
                "arch": r.text(4),
                "version": r.text(5),
                "first_seen": r.int(6),
                "last_seen": r.int(7),
                "response": r.text(8),
                "status": r.text(9),
            })
        })
        .collect();
    Ok((list, next))
}

pub fn agent_counts(tx: &mut dyn Tx) -> Result<Vec<(String, i64)>, String> {
    Ok(tx
        .query(
            "SELECT status, COUNT(*) FROM agents GROUP BY status ORDER BY status",
            p![],
        )?
        .iter()
        .map(|r| (r.text(0), r.int(1)))
        .collect())
}

/// Snapshot for `/metrics`. Per-agent series are only included up to
/// `per_agent_limit` agents, to keep the scrape small on large fleets.
pub fn metrics(tx: &mut dyn Tx, per_agent_limit: u32) -> Result<MetricsSnapshot, String> {
    let counters = tx
        .query(
            "SELECT key, CAST(SUM(value) AS BIGINT) FROM counters GROUP BY key ORDER BY key",
            p![],
        )?
        .iter()
        .map(|r| (r.text(0).split(SEP).map(String::from).collect(), r.int(1)))
        .collect();
    let agents_by_status = agent_counts(tx)?;
    let total: i64 = agents_by_status.iter().map(|(_, n)| n).sum();
    let agents = if per_agent_limit > 0 && total <= per_agent_limit as i64 {
        tx.query("SELECT id, status, last_seen FROM agents ORDER BY id", p![])?
            .iter()
            .map(|r| (r.text(0), r.text(1), r.int(2)))
            .collect()
    } else {
        Vec::new()
    };
    let outbox_pending = tx
        .one("SELECT COUNT(*) FROM outbox", p![])?
        .map_or(0, |r| r.int(0));
    let directory_pending = tx
        .one(
            "SELECT COUNT(*) FROM directory_actions WHERE status = 'pending'",
            p![],
        )?
        .map_or(0, |r| r.int(0));
    Ok(MetricsSnapshot {
        counters,
        agents_by_status,
        agents,
        outbox_pending,
        directory_pending,
    })
}

/// Delete incidents (and everything hanging off them) older than `cutoff`.
pub fn prune(tx: &mut dyn Tx, cutoff: u64) -> Result<usize, String> {
    let old = "SELECT incident_id FROM incidents WHERE last_ts < $1";
    for table in [
        "events",
        "deliveries",
        "incident_rules",
        "directory_actions",
        "outbox",
        "ai_reviews",
        "agent_commands",
    ] {
        tx.exec(
            &format!("DELETE FROM {} WHERE incident_id IN ({})", table, old),
            p![cutoff],
        )?;
    }
    let n = tx.exec("DELETE FROM incidents WHERE last_ts < $1", p![cutoff])?;
    tx.exec(
        "DELETE FROM group_hosts WHERE group_id IN (SELECT group_id FROM incident_groups WHERE last_ts < $1)",
        p![cutoff],
    )?;
    tx.exec("DELETE FROM incident_groups WHERE last_ts < $1", p![cutoff])?;
    tx.exec("DELETE FROM group_keys WHERE last_ts < $1", p![cutoff])?;
    Ok(n as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notify::tests::sample;
    use crate::store::Store;
    use tripvex_common::Action;

    fn ingest(s: &Store, env: &Envelope, now: u64) -> bool {
        s.tx(|tx| store_event(tx, env, "{}", now, true))
            .unwrap()
            .fresh
    }

    #[test]
    fn ingest_is_idempotent_and_tracks_state() {
        let s = Store::memory();
        let env = sample(Phase::Detected);
        assert!(ingest(&s, &env, 100));
        assert!(!ingest(&s, &env, 101));
        let mut act = sample(Phase::Action);
        act.action = Some(Action {
            response: ResponseKind::Shutdown,
            mode: "poweroff".into(),
            ..Action::default()
        });
        assert!(ingest(&s, &act, 102));

        s.tx(|tx| {
            let f = IncidentFilter {
                limit: 10,
                min: Some(Severity::High),
                ..Default::default()
            };
            let (list, next) = list_incidents(tx, &f)?;
            assert_eq!(list.len(), 1);
            assert!(next.is_none());
            assert_eq!(list[0]["response"], "shutdown");
            assert_eq!(list[0]["phases"], json!(["detected", "action"]));
            assert_eq!(list[0]["verdict"], "");
            let none = IncidentFilter {
                limit: 10,
                agent: Some("nobody".into()),
                ..Default::default()
            };
            assert!(list_incidents(tx, &none)?.0.is_empty());
            let (agents, _) = list_agents(
                tx,
                &AgentFilter {
                    limit: 10,
                    ..Default::default()
                },
            )?;
            assert_eq!(agents[0]["status"], "contained");
            // A contained agent is expected to go quiet: no offline alert.
            assert!(mark_offline(tx, 10_000, 1000)?.is_empty());

            let detail = get_incident(tx, &env.incident_id)?.unwrap();
            assert_eq!(detail["events"].as_array().unwrap().len(), 2);
            assert!(get_incident(tx, "missing")?.is_none());

            let m = metrics(tx, 100)?;
            assert!(m.counters.contains(&(vec!["events".to_string()], 2)));
            assert!(m
                .counters
                .contains(&(vec!["incidents".to_string(), "critical".to_string()], 1)));
            assert_eq!(m.agents.len(), 1);
            assert!(metrics(tx, 0)?.agents.is_empty());
            let rules = tx.query("SELECT rule FROM incident_rules", p![])?;
            assert_eq!(rules.len(), 1);
            assert_eq!(rules[0].text(0), "proc.reverse_shell");
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn pagination_is_stable() {
        let s = Store::memory();
        for i in 0..5 {
            let mut e = sample(Phase::Detected);
            e.incident_id = format!("inc-{}", i);
            ingest(&s, &e, 100 + (i / 2) as u64);
        }
        s.tx(|tx| {
            let mut seen = Vec::new();
            let mut cursor = None;
            loop {
                let f = IncidentFilter {
                    limit: 2,
                    before: cursor.as_deref().and_then(parse_cursor),
                    ..Default::default()
                };
                let (page, next) = list_incidents(tx, &f)?;
                seen.extend(
                    page.iter()
                        .map(|v| v["incident_id"].as_str().unwrap().to_string()),
                );
                match next {
                    Some(n) => cursor = Some(n),
                    None => break,
                }
            }
            assert_eq!(seen, ["inc-4", "inc-3", "inc-2", "inc-1", "inc-0"]);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn deadman_fires_once_and_respects_clean_stop() {
        let s = Store::memory();
        let mut hb = Heartbeat {
            agent: sample(Phase::Detected).agent,
            ts: 100,
            uptime_secs: 1,
            response: ResponseKind::Shutdown,
            findings_total: 0,
            alert_only_until: 0,
            stopping: false,
        };
        s.tx(|tx| {
            heartbeats(tx, &[(hb.clone(), 100)])?;
            assert!(mark_offline(tx, 50, 1000)?.is_empty());
            assert_eq!(mark_offline(tx, 200, 1000)?.len(), 1);
            assert!(mark_offline(tx, 200, 1000)?.is_empty());
            heartbeats(tx, &[(hb.clone(), 300)])?;
            hb.stopping = true;
            heartbeats(tx, &[(hb.clone(), 301)])?;
            assert!(mark_offline(tx, 1000, 1000)?.is_empty());
            // A heartbeat from before the stop, written late, changes nothing.
            hb.stopping = false;
            for late in [299, 301] {
                heartbeats(tx, &[(hb.clone(), late)])?;
                assert!(
                    mark_offline(tx, 1000, 1000)?.is_empty(),
                    "stop undone by {}",
                    late
                );
            }
            // Several at once, new and known; a later one counts.
            let mut other = hb.clone();
            other.agent.id = "another".into();
            heartbeats(tx, &[(hb.clone(), 400), (other.clone(), 400)])?;
            assert_eq!(mark_offline(tx, 401, 1)?.len(), 1, "in portions");
            assert_eq!(mark_offline(tx, 401, 1000)?.len(), 1);
            // Seen by a server whose clock was a year ahead: the next
            // heartbeat corrects it, and silence is noticed again.
            heartbeats(tx, &[(other.clone(), 400 + 31_000_000)])?;
            heartbeats(tx, &[(other.clone(), 500)])?;
            assert_eq!(mark_offline(tx, 900, 1000)?.len(), 1);
            // Its status is corrected too, not frozen until the year is over.
            tx.exec(
                "UPDATE agents SET last_seen = 40000000, status = 'offline' WHERE id = 'another'",
                p![],
            )?;
            heartbeats(tx, &[(other.clone(), 950)])?;
            let r = tx.one("SELECT status FROM agents WHERE id = 'another'", p![])?;
            assert_eq!(r.unwrap().text(0), "online");
            hb.stopping = true;
            heartbeats(tx, &[(hb.clone(), 402)])?;
            tx.exec("DELETE FROM agents WHERE id = 'another'", p![])?;
            let (a, _) = list_agents(
                tx,
                &AgentFilter {
                    limit: 5,
                    ..Default::default()
                },
            )?;
            assert_eq!(a[0]["status"], "stopped");
            assert_eq!(a[0]["response"], "shutdown");
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn prune_removes_old_incidents() {
        let s = Store::memory();
        ingest(&s, &sample(Phase::Detected), 100);
        s.tx(|tx| {
            assert_eq!(prune(tx, 50)?, 0);
            assert_eq!(prune(tx, 500)?, 1);
            assert!(list_incidents(
                tx,
                &IncidentFilter {
                    limit: 10,
                    ..Default::default()
                }
            )?
            .0
            .is_empty());
            Ok(())
        })
        .unwrap();
    }
}
