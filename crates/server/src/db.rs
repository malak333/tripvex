//! Repository functions for agents, incidents, events, counters and
//! deliveries. Each takes an open transaction (see `store::Store::tx`), so a
//! caller can combine several of them atomically.

use crate::p;
use crate::store::{Dialect, Row, Tx, Val};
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

/// A host that has gone quiet, whatever the reason.
#[derive(Debug, Clone)]
pub struct QuietAgent {
    pub info: AgentInfo,
    pub last_seen: u64,
    /// "stopped", "offline" or "contained".
    pub status: String,
    /// When the planned work on it ends, if it spoke of any.
    pub work_until: u64,
}

pub struct MetricsSnapshot {
    pub counters: Vec<(Vec<String>, i64)>,
    /// (status, count)
    pub agents_by_status: Vec<(String, i64)>,
    /// (agent id, status, last_seen); empty when there are too many agents.
    pub agents: Vec<(String, String, i64)>,
    pub outbox_pending: i64,
    pub directory_pending: i64,
    pub crowdsec_pending: i64,
    pub enrollments_pending: i64,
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
///
/// A host that was cut off is back when its agent was started since, or goes on
/// reporting for longer than a shutdown takes, and what comes before it.
const ON_AGENT_CONFLICT: &str =
    "ON CONFLICT(id) DO UPDATE SET hostname = excluded.hostname, os = excluded.os,
       os_version = excluded.os_version, arch = excluded.arch, version = excluded.version,
       last_seen = CASE WHEN excluded.last_seen >= agents.last_seen OR agents.last_seen > excluded.last_seen + 600
                        THEN excluded.last_seen ELSE agents.last_seen END,
       response = CASE WHEN excluded.response = '' THEN agents.response ELSE excluded.response END,
       armed = CASE WHEN excluded.armed = '?' THEN agents.armed ELSE excluded.armed END,
       partly_watched = CASE WHEN excluded.partly_watched = '?' THEN agents.partly_watched ELSE excluded.partly_watched END,
       work_until = CASE WHEN excluded.work_until < 0 THEN agents.work_until ELSE excluded.work_until END,
       started_ts = CASE WHEN excluded.started_ts = 0 THEN agents.started_ts ELSE excluded.started_ts END,
       cut_ts = CASE WHEN excluded.started_ts > agents.cut_ts
                       OR (excluded.status <> 'stopped' AND excluded.last_seen > agents.cut_ts + agents.cut_takes + 60)
                     THEN 0 ELSE agents.cut_ts END,
       status = CASE WHEN agents.status = 'blocked' THEN 'blocked'
                     WHEN agents.last_seen > excluded.last_seen + 600 THEN excluded.status
                     WHEN excluded.last_seen < agents.last_seen THEN agents.status
                     WHEN excluded.last_seen = agents.last_seen AND excluded.status = 'online'
                          AND agents.status IN ('stopped', 'contained') THEN agents.status
                     ELSE excluded.status END";

/// Columns of one agent row, as bound below.
const AGENT_COLUMNS: usize = 13;

/// `armed`: "yes", "no", "" (the agent does not say) or "?" (this call says
/// nothing about it). `partly`: JSON, "" or "?" likewise. `work_until`: 0 for
/// none, or `NOT_SAID`. `started`: 0 when this call does not say.
#[allow(clippy::too_many_arguments)]
fn agent_row(
    a: &AgentInfo,
    now: u64,
    status: &str,
    response: &str,
    armed: &str,
    partly: &str,
    work_until: i64,
    started: u64,
) -> Vec<Val> {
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
        armed.into(),
        partly.into(),
        work_until.into(),
        started.into(),
    ]
}

const NOT_SAID: i64 = -1;

/// Insert or update agents in one statement (each id at most once).
fn upsert_agents(tx: &mut dyn Tx, rows: Vec<Vec<Val>>) -> Result<(), String> {
    if rows.is_empty() {
        return Ok(());
    }
    let values: Vec<String> = (0..rows.len())
        .map(|i| {
            let c = |n: usize| i * AGENT_COLUMNS + n;
            format!(
                "(${}, ${}, ${}, ${}, ${}, ${}, ${}, ${}, ${}, ${}, ${}, ${}, ${}, ${})",
                c(1),
                c(2),
                c(3),
                c(4),
                c(5),
                c(6),
                c(7),
                c(7),
                c(8),
                c(9),
                c(10),
                c(11),
                c(12),
                c(13)
            )
        })
        .collect();
    let sql = format!(
        "INSERT INTO agents(id, hostname, os, os_version, arch, version, first_seen, last_seen, response, status, armed, partly_watched, work_until, started_ts)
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
    upsert_agents(
        tx,
        vec![agent_row(
            a,
            now,
            status,
            response.unwrap_or(""),
            "?",
            "?",
            NOT_SAID,
            0,
        )],
    )
}

/// Store a batch of heartbeats (coalesced by the server, newest per agent).
/// An isolated host keeps reporting (its server stays reachable), so a
/// heartbeat says whether it is still contained. Agents before 0.3.2 do not
/// say: one stays "contained" until a release from the dashboard is done.
pub fn heartbeats(tx: &mut dyn Tx, batch: &[(Heartbeat, u64)]) -> Result<(), String> {
    let silent: Vec<Val> = batch
        .iter()
        .filter(|(hb, _)| hb.isolated.is_none())
        .map(|(hb, _)| hb.agent.id.as_str().into())
        .collect();
    let held: std::collections::HashSet<String> = if silent.is_empty() {
        Default::default()
    } else {
        let marks: Vec<String> = (1..=silent.len()).map(|i| format!("${}", i)).collect();
        tx.query(
            &format!(
                "SELECT id FROM agents WHERE status = 'contained' AND id IN ({})",
                marks.join(", ")
            ),
            &silent,
        )?
        .iter()
        .map(|r| r.text(0))
        .collect()
    };
    // A heartbeat is written up to `heartbeat_flush_ms` after it came in. The
    // host may have been released by it, and have said so, in the meantime.
    let isolated: Vec<Val> = batch
        .iter()
        .filter(|(hb, _)| hb.isolated == Some(true))
        .map(|(hb, _)| hb.agent.id.as_str().into())
        .collect();
    let released: std::collections::HashMap<String, u64> = if isolated.is_empty() {
        Default::default()
    } else {
        let marks: Vec<String> = (1..=isolated.len()).map(|i| format!("${}", i)).collect();
        tx.query(
            &format!(
                "SELECT agent_id, MAX(done_ts) FROM agent_commands
                 WHERE status = 'done' AND kind = 'release_host' AND agent_id IN ({}) GROUP BY agent_id",
                marks.join(", ")
            ),
            &isolated,
        )?
        .iter()
        .map(|r| (r.text(0), r.uint(1)))
        .collect()
    };
    let since = |id: &str, came: u64| {
        released
            .get(id)
            .is_some_and(|t| (came..came + 60).contains(t))
    };
    let rows = batch
        .iter()
        .map(|(hb, now)| {
            let contained = hb.isolated.unwrap_or_else(|| held.contains(&hb.agent.id))
                && !since(&hb.agent.id, *now);
            let status = if hb.stopping {
                "stopped"
            } else if contained {
                "contained"
            } else {
                "online"
            };
            let armed = match hb.armed {
                Some(true) => "yes",
                Some(false) => "no",
                None => "",
            };
            let partly = hb
                .partly_watched
                .as_ref()
                .and_then(|p| serde_json::to_string(p).ok())
                .unwrap_or_default();
            agent_row(
                &hb.agent,
                *now,
                status,
                hb.response.as_str(),
                armed,
                &partly,
                hb.work_until.unwrap_or(0).min(i64::MAX as u64) as i64,
                match hb.uptime_secs {
                    0 => 0,
                    up => now.saturating_sub(up),
                },
            )
        })
        .collect();
    upsert_agents(tx, rows)?;
    // An isolated host that still reports can reach this server: if it goes
    // silent later, isolation is not why.
    for (hb, now) in batch.iter().filter(|(hb, _)| hb.isolated == Some(true)) {
        tx.exec(
            "UPDATE agents SET cut_ts = 0 WHERE id = $1 AND cut_by = 'isolate' AND cut_ts > 0 AND cut_ts < $2",
            p![&hb.agent.id, *now],
        )?;
    }
    Ok(())
}

/// An agent cannot have been seen after `now`: such a time is from before the
/// clock was set back, or from another database server whose clock was ahead of
/// this one's. Until it is reached, it would hide that the agent went silent,
/// and what the agent reports would count as older than what is stored.
///
/// A time that is further ahead no longer stands in the way of a report (see
/// `ON_AGENT_CONFLICT`), and `now` may be the wrong one: a machine that starts
/// with a clock in the last century. Such a time is only put right for an agent
/// that is to be looked for, and only when `now` has proved `steady`. A host
/// that was told of as quiet stays one that was told of.
pub fn not_seen_yet(tx: &mut dyn Tx, now: u64, steady: bool) -> Result<u64, String> {
    let (not_yet, far) = (now.saturating_add(NOT_YET), now.saturating_add(600));
    // (Every status there is, for the index.)
    let mut n = tx.exec(
        "UPDATE agents SET quiet_seen = CASE WHEN quiet_seen = last_seen THEN $1 ELSE quiet_seen END, last_seen = $1
         WHERE status IN ('online', 'contained', 'stopped', 'offline', 'blocked') AND last_seen > $2 AND last_seen <= $3",
        p![now, not_yet, far],
    )?;
    if steady {
        n += tx.exec(
            "UPDATE agents SET quiet_seen = CASE WHEN quiet_seen = last_seen THEN $1 ELSE quiet_seen END, last_seen = $1
             WHERE status IN ('online', 'contained', 'stopped', 'offline') AND last_seen > $2",
            p![now, far],
        )?;
    }
    Ok(n)
}

/// Two servers' heartbeats may be this much apart without either being wrong.
const NOT_YET: u64 = 5;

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

/// How close to its own containment the last word of a host may have come for
/// its silence to be Tripvex's own doing: one that isolated itself by taking
/// its interfaces down is not heard again, and one that shuts itself down
/// still says that its agent stops.
const CUT_OFF_QUIET: u64 = 30;
const SHUT_DOWN_QUIET: u64 = 300;

/// Hosts whose agent has not been heard of since `cutoff`, whether it was
/// stopped, went silent or was isolated: each is returned once, until it
/// reports again. Not a host that may be quiet (`quiet_ok_until`), nor one
/// that Tripvex itself silenced. When there are any, those that will be due
/// before `soon` come with them, so that a power cut is one alarm and not
/// many.
pub fn mark_quiet(
    tx: &mut dyn Tx,
    now: u64,
    cutoff: u64,
    soon: u64,
    limit: u32,
) -> Result<Vec<QuietAgent>, String> {
    // (Statuses as in the index. One that is online is `mark_offline`'s first.)
    const DUE: &str = "status IN ('stopped', 'offline', 'contained') AND last_seen <> quiet_seen
           AND quiet_ok_until <= $1 AND last_seen < $2";
    // Everybody was told of these when they were cut off.
    tx.exec(
        &format!(
            "UPDATE agents SET quiet_seen = last_seen WHERE {} AND cut_ts > 0
               AND last_seen <= cut_ts + cut_takes + CASE WHEN cut_by = 'shutdown' THEN $3 ELSE $4 END",
            DUE
        ),
        p![now, soon, SHUT_DOWN_QUIET, CUT_OFF_QUIET],
    )?;
    let due = format!("SELECT 1 FROM agents WHERE {} LIMIT 1", DUE);
    if tx.one(&due, p![now, cutoff])?.is_none() {
        return Ok(Vec::new());
    }
    let rows = tx.query(
        &format!(
            "UPDATE agents SET quiet_seen = last_seen WHERE {} AND id IN (SELECT id FROM agents WHERE {} ORDER BY id LIMIT $3)
             RETURNING id, hostname, os, os_version, arch, version, last_seen, status, work_until",
            DUE, DUE
        ),
        p![now, soon, limit],
    )?;
    let mut found: Vec<QuietAgent> = rows
        .iter()
        .map(|r| QuietAgent {
            info: AgentInfo {
                id: r.text(0),
                hostname: r.text(1),
                os: r.text(2),
                os_version: r.text(3),
                arch: r.text(4),
                version: r.text(5),
            },
            last_seen: r.uint(6),
            status: r.text(7),
            work_until: r.uint(8),
        })
        .collect();
    found.sort_by(|a, b| (a.last_seen, &a.info.id).cmp(&(b.last_seen, &b.info.id)));
    Ok(found)
}

/// For ever, as `quiet_ok_until`.
const ALWAYS: i64 = i64::MAX;

/// Let a host be quiet without an alarm: `allow` is "no", "always" or for how
/// long from now ("2h"). Returns what that means, or None when there is no
/// such host. If it is quiet already, it is told of (again) after that time.
pub fn allow_quiet(
    tx: &mut dyn Tx,
    id: &str,
    allow: &str,
    now: u64,
) -> Result<Option<String>, String> {
    let (until, says) = quiet_allowance(allow, now)?;
    let n = tx.exec(
        // (Told of again if it is still silent, but not for saying the same
        // once more.)
        "UPDATE agents SET quiet_ok_until = $2,
           quiet_seen = CASE WHEN $2 = 0 AND quiet_ok_until = 0 THEN quiet_seen ELSE 0 END
         WHERE id = $1",
        p![id, until],
    )?;
    Ok((n > 0).then_some(says))
}

/// Until when that is, and in words.
pub fn quiet_allowance(allow: &str, now: u64) -> Result<(i64, String), String> {
    match allow.trim() {
        "no" => Ok((0, "an alarm is raised when it goes quiet".into())),
        "always" => Ok((ALWAYS, "no alarm is raised when it goes quiet".into())),
        t => match tripvex_common::span::parse(t).filter(|s| (1..=MAX_ALLOWED).contains(s)) {
            Some(secs) => Ok((
                (now + secs) as i64,
                format!(
                    "no alarm is raised when it goes quiet, until {}",
                    crate::util::rfc3339(now + secs)
                ),
            )),
            None => Err(format!(
                "'{}' is not \"no\", \"always\" or a length of time up to 366 days, such as 2h or 3d",
                crate::util::printable(t)
            )),
        },
    }
}
const MAX_ALLOWED: u64 = 366 * 86_400;

/// Incident ids only the server itself uses.
pub const SERVER_ID_PREFIXES: &[&str] = &[
    "decoy-", "offline-", "quiet-", "lockout-", "flood-", "held-", "ban-",
];
/// Error for a call about an incident that is not the agent's own.
pub const FOREIGN_INCIDENT: &str = "this incident belongs to another agent";
/// Findings of one call that are counted and indexed.
const MAX_FINDINGS: usize = crate::clip::MAX_FINDINGS;
/// Different rule names counted in /metrics; the rest count as "other".
const MAX_COUNTED_RULES: i64 = 500;

/// Outcome of storing one envelope.
#[derive(Debug, Clone, Default)]
pub struct Stored {
    /// False when this (incident, seq) was already received (a retry).
    pub fresh: bool,
    /// True when this envelope created the incident.
    pub new_incident: bool,
    /// The incident's group ('' until grouped).
    pub group_id: String,
}

/// Store one envelope and update its incident. `from_agent` is false for
/// incidents the server raises itself (dead-man switch, decoy use). `late`: so
/// many seconds after it was written it was sent, when the agent could not reach
/// the server before.
pub fn store_event(
    tx: &mut dyn Tx,
    env: &Envelope,
    raw: &str,
    now: u64,
    late: u64,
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
        let cut_ts = now.saturating_sub(late);
        // Its agent was started since then: it is not shut down any more.
        let over = contained
            && late > 0
            && env.action.as_ref().map(|a| a.response) == Some(ResponseKind::Shutdown)
            && tx
                .one(
                    "SELECT 1 FROM agents WHERE id = $1 AND started_ts > $2",
                    p![&env.agent.id, cut_ts],
                )?
                .is_some();
        let status = match contained && !over {
            true => "contained",
            false => "online",
        };
        upsert_agent(tx, &env.agent, now, status, None)?;
        // It was on the network after it had been cut off.
        let undone = !env.test
            && env
                .findings
                .iter()
                .any(|f| f.rule == "agent.isolation_undone");
        if let Some(a) = env.action.as_ref().filter(|_| contained) {
            // It locks these accounts before it goes down, and each can take
            // a minute.
            let locks = match a.response {
                ResponseKind::Shutdown => a.accounts.len(),
                _ => 0,
            };
            tx.exec(
                "UPDATE agents SET cut_ts = CASE WHEN started_ts > $2 THEN 0 ELSE $2 END, cut_takes = $3, cut_by = $4 WHERE id = $1",
                p![
                    &env.agent.id,
                    cut_ts,
                    60 * locks.min(10) as u64,
                    a.response.as_str()
                ],
            )?;
        } else if undone || crate::routing::not_contained(env) {
            // (Of a host that shuts down, a failure says that an account
            // could not be locked. One that stays up goes on reporting.)
            tx.exec(
                "UPDATE agents SET cut_ts = 0, cut_by = '' WHERE id = $1 AND cut_by = 'isolate'",
                p![&env.agent.id],
            )?;
        }
    }

    let existing = tx.one(
        "SELECT sev_rank, phases, group_id FROM incidents WHERE incident_id = $1",
        p![&env.incident_id],
    )?;
    let rank = sev_rank(env.severity);
    let mut out = Stored {
        fresh: true,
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
        // A rule name is a permanent counter key: keep junk out.
        let mut full = None;
        for f in env.findings.iter().take(MAX_FINDINGS) {
            let rule = match crate::clip::plain_rule(&f.rule) {
                true if counted(tx, &f.rule, f.severity, &mut full)? => f.rule.as_str(),
                _ => crate::clip::OTHER_RULE,
            };
            bump(tx, &["findings", rule, f.severity.as_str()])?;
        }
    }
    Ok(out)
}

/// Whether this rule has a counter, or may still get one. `full`: whether the
/// limit is reached, once it has been looked up.
fn counted(
    tx: &mut dyn Tx,
    rule: &str,
    severity: Severity,
    full: &mut Option<bool>,
) -> Result<bool, String> {
    let sep = SEP.to_string();
    let key = ["findings", rule, severity.as_str()].join(&sep);
    if tx
        .one("SELECT 1 FROM counters WHERE key = $1 LIMIT 1", p![key])?
        .is_some()
    {
        return Ok(true);
    }
    if full.is_none() {
        let head = format!("findings{}", sep);
        let n = tx
            .one(
                "SELECT COUNT(DISTINCT key) FROM counters WHERE substr(key, 1, 9) = $1",
                p![head],
            )?
            .map_or(0, |r| r.int(0));
        *full = Some(n >= MAX_COUNTED_RULES);
    }
    Ok(*full == Some(false))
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
        p![notifier, incident, phase, status, attempts, last_error, crate::clock::now()],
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

/// Column the incident list is ordered by. Ties are broken by time, newest
/// first, then by id, so every order is total and pages never overlap.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncidentSort {
    /// `first_ts`.
    #[default]
    Time,
    /// Rank: info < low < medium < high < critical.
    Severity,
    /// Host name (the agent id when there is none), case ignored.
    Host,
    /// Summary, case ignored.
    Summary,
    /// Strength of the response: pending < alert < isolate < shutdown, a
    /// dry run just below the real one.
    Response,
    /// Not reviewed < true positive < undetermined < benign < false positive.
    Verdict,
}

impl IncidentSort {
    pub const NAMES: [&'static str; 6] =
        ["time", "severity", "host", "summary", "response", "verdict"];

    pub fn parse(s: &str) -> Option<IncidentSort> {
        Some(match s {
            "time" => IncidentSort::Time,
            "severity" => IncidentSort::Severity,
            "host" => IncidentSort::Host,
            "summary" => IncidentSort::Summary,
            "response" => IncidentSort::Response,
            "verdict" => IncidentSort::Verdict,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        Self::NAMES[self as usize]
    }

    /// The sort key, `None` for time (which needs no column of its own).
    fn key_sql(self) -> Option<&'static str> {
        Some(match self {
            IncidentSort::Time => return None,
            IncidentSort::Severity => "sev_rank",
            IncidentSort::Host => "LOWER(CASE WHEN hostname = '' THEN agent_id ELSE hostname END)",
            IncidentSort::Summary => "LOWER(summary)",
            IncidentSort::Response => {
                "(CASE response WHEN 'alert' THEN 1 WHEN 'isolate' THEN 3 WHEN 'shutdown' THEN 5 ELSE 0 END
                  + CASE WHEN response <> '' AND NOT dry_run THEN 1 ELSE 0 END)"
            }
            IncidentSort::Verdict => {
                "(CASE verdict WHEN '' THEN 0 WHEN 'true_positive' THEN 1 WHEN 'undetermined' THEN 2
                  WHEN 'benign' THEN 3 WHEN 'false_positive' THEN 4 ELSE 5 END)"
            }
        })
    }

    fn text_key(self) -> bool {
        matches!(self, IncidentSort::Host | IncidentSort::Summary)
    }
}

/// Where the previous page ended: the last row's time, id and sort key.
#[derive(Clone, Debug, PartialEq)]
pub struct Cursor {
    pub ts: u64,
    pub id: String,
    /// `None` when sorting by time.
    pub key: Option<Val>,
}

/// A value of the Response column, as `IncidentFilter::responses` takes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResponseMatch {
    /// No action reported yet (or a server-made incident).
    Pending,
    /// This response, carried out (`dry_run` false) or only logged.
    Kind { kind: String, dry_run: bool },
}

impl ResponseMatch {
    /// `pending`, `alert`, `isolate`, `shutdown`, or one of the last three
    /// with `_dry_run` appended.
    pub fn parse(s: &str) -> Option<ResponseMatch> {
        if s == "pending" {
            return Some(ResponseMatch::Pending);
        }
        let (kind, dry_run) = match s.strip_suffix("_dry_run") {
            Some(k) => (k, true),
            None => (s, false),
        };
        matches!(kind, "alert" | "isolate" | "shutdown").then(|| ResponseMatch::Kind {
            kind: kind.to_string(),
            dry_run,
        })
    }
}

#[derive(Default, Clone, Debug)]
pub struct IncidentFilter {
    pub limit: u32,
    pub agent: Option<String>,
    pub min: Option<Severity>,
    /// Any of these severities (empty: any).
    pub severities: Vec<Severity>,
    pub group: Option<String>,
    /// Any of these verdicts; `""` selects incidents nobody has reviewed yet
    /// (empty: any).
    pub verdicts: Vec<String>,
    /// Any of these responses (empty: any).
    pub responses: Vec<ResponseMatch>,
    /// Host name or agent id contains this, case ignored.
    pub host: Option<String>,
    /// Summary contains this, case ignored.
    pub summary: Option<String>,
    /// First seen at or after this time.
    pub since: Option<u64>,
    /// First seen at or before this time.
    pub until: Option<u64>,
    pub sort: IncidentSort,
    pub ascending: bool,
    /// Keyset cursor: only incidents after this one in the chosen order.
    pub before: Option<Cursor>,
    /// Also count every incident that matches (ignoring `limit` and `before`).
    pub count: bool,
}

/// One page of `list_incidents`.
pub struct IncidentPage {
    pub rows: Vec<Value>,
    /// Cursor for the next page, if there may be one.
    pub next: Option<String>,
    /// Number of matches, when `IncidentFilter::count` asked for it.
    pub total: Option<i64>,
}

/// Query parameters, numbered as they are added.
#[derive(Default)]
struct Params(Vec<Val>);

impl Params {
    /// Adds a parameter and returns its placeholder.
    fn add(&mut self, v: Val) -> String {
        self.0.push(v);
        format!("${}", self.0.len())
    }
}

/// A `LIKE` pattern that matches `s` anywhere, with `\` as the escape.
fn contains_pattern(s: &str) -> String {
    let mut p = String::with_capacity(s.len() + 2);
    p.push('%');
    for c in s.chars() {
        if matches!(c, '%' | '_' | '\\') {
            p.push('\\');
        }
        p.push(c);
    }
    p.push('%');
    p
}

/// Newest first unless the filter says otherwise.
pub fn list_incidents(tx: &mut dyn Tx, f: &IncidentFilter) -> Result<IncidentPage, String> {
    let mut params = Params::default();
    let mut clauses: Vec<String> = Vec::new();
    if let Some(a) = &f.agent {
        clauses.push(format!("agent_id = {}", params.add(a.into())));
    }
    if let Some(m) = f.min {
        clauses.push(format!("sev_rank >= {}", params.add(sev_rank(m).into())));
    }
    if !f.severities.is_empty() {
        let list: Vec<String> = f
            .severities
            .iter()
            .map(|s| params.add(sev_rank(*s).into()))
            .collect();
        clauses.push(format!("sev_rank IN ({})", list.join(", ")));
    }
    if let Some(g) = &f.group {
        clauses.push(format!("group_id = {}", params.add(g.into())));
    }
    if !f.verdicts.is_empty() {
        let list: Vec<String> = f.verdicts.iter().map(|v| params.add(v.into())).collect();
        clauses.push(format!("verdict IN ({})", list.join(", ")));
    }
    if !f.responses.is_empty() {
        let any: Vec<String> = f
            .responses
            .iter()
            .map(|r| match r {
                ResponseMatch::Pending => "response = ''".to_string(),
                ResponseMatch::Kind { kind, dry_run } => format!(
                    "(response = {} AND dry_run = {})",
                    params.add(kind.into()),
                    params.add((*dry_run).into())
                ),
            })
            .collect();
        clauses.push(format!("({})", any.join(" OR ")));
    }
    if let Some(h) = &f.host {
        let p = params.add(contains_pattern(h).into());
        clauses.push(format!(
            "(LOWER(hostname) LIKE LOWER({p}) ESCAPE '\\' OR LOWER(agent_id) LIKE LOWER({p}) ESCAPE '\\')"
        ));
    }
    if let Some(s) = &f.summary {
        clauses.push(format!(
            "LOWER(summary) LIKE LOWER({}) ESCAPE '\\'",
            params.add(contains_pattern(s).into())
        ));
    }
    if let Some(t) = f.since {
        clauses.push(format!("first_ts >= {}", params.add(t.into())));
    }
    if let Some(t) = f.until {
        clauses.push(format!("first_ts <= {}", params.add(t.into())));
    }
    let matching = clauses.len();
    let matching_params = params.0.len();

    // Text keys sort by bytes (after LOWER), as SQLite does, on PostgreSQL
    // too: a locale's collation would make the two disagree.
    let key = f.sort.key_sql().map(|k| match tx.dialect() {
        Dialect::Postgres if f.sort.text_key() => format!("({} COLLATE \"C\")", k),
        _ => k.to_string(),
    });
    let key = key.as_deref();
    let (dir, cmp) = if f.ascending {
        ("ASC", ">")
    } else {
        ("DESC", "<")
    };
    if let Some(c) = &f.before {
        let (t, i) = (params.add(c.ts.into()), params.add(c.id.as_str().into()));
        clauses.push(match (key, &c.key) {
            (None, _) => format!("(first_ts {cmp} {t} OR (first_ts = {t} AND incident_id {cmp} {i}))"),
            (Some(k), Some(v)) => {
                let kv = params.add(v.clone());
                format!(
                    "({k} {cmp} {kv} OR ({k} = {kv} AND (first_ts < {t} OR (first_ts = {t} AND incident_id < {i}))))"
                )
            }
            (Some(_), None) => return Err("cursor without a sort key".into()),
        });
    }
    let order = match key {
        None => format!("first_ts {dir}, incident_id {dir}"),
        Some(k) => format!("{k} {dir}, first_ts DESC, incident_id DESC"),
    };
    let where_all = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };
    let limit = f.limit.clamp(1, 1000);
    let lim = params.add(limit.into());
    let sql = format!(
        "SELECT {}{} FROM incidents {} ORDER BY {} LIMIT {}",
        INCIDENT_COLS,
        key.map(|k| format!(", {k}")).unwrap_or_default(),
        where_all,
        order,
        lim
    );
    let rows = tx.query(&sql, &params.0)?;
    let next = if rows.len() as u32 == limit {
        rows.last().map(|r| {
            let (ts, id) = (r.int(3), r.text(0));
            match key {
                None => format!("{}:{}", ts, id),
                Some(_) => {
                    // The key column follows INCIDENT_COLS.
                    let k = if f.sort.text_key() {
                        tripvex_common::hex(r.text(17).as_bytes())
                    } else {
                        r.int(17).to_string()
                    };
                    format!("{}:{}:{}:{}", f.sort.name(), ts, k, id)
                }
            }
        })
    } else {
        None
    };
    let total = if f.count {
        // The filter's own clauses and parameters come first, the cursor's
        // and the limit's after them.
        let sql = format!(
            "SELECT COUNT(*) FROM incidents {}",
            if matching == 0 {
                String::new()
            } else {
                format!("WHERE {}", clauses[..matching].join(" AND "))
            }
        );
        tx.one(&sql, &params.0[..matching_params])?
            .map(|r| r.int(0))
    } else {
        None
    };
    Ok(IncidentPage {
        rows: rows.iter().map(incident_json).collect(),
        next,
        total,
    })
}

/// Reads the `next` cursor of a page listed in `sort` order.
pub fn parse_cursor(c: &str, sort: IncidentSort) -> Option<Cursor> {
    if sort == IncidentSort::Time {
        let (ts, id) = c.split_once(':')?;
        return Some(Cursor {
            ts: ts.parse().ok()?,
            id: id.to_string(),
            key: None,
        });
    }
    let mut it = c.splitn(4, ':');
    if it.next()? != sort.name() {
        return None;
    }
    let ts = it.next()?.parse().ok()?;
    let k = it.next()?;
    let key = if sort.text_key() {
        Val::Text(String::from_utf8(unhex(k)?).ok()?)
    } else {
        Val::Int(k.parse().ok()?)
    };
    Some(Cursor {
        ts,
        key: Some(key),
        id: it.next()?.to_string(),
    })
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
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
    let bans = crate::crowdsec::actions_for(tx, id, crate::clock::now())?;
    let ai = crate::ai::reviews_for(tx, id)?;
    let fleet = crate::commands::summary_for(tx, id)?;
    let releases = crate::commands::releases_for(tx, id, crate::clock::now())?;
    let group = match inc["group_id"].as_str().filter(|g| !g.is_empty()) {
        Some(g) => crate::correlate::get_group(tx, g)?,
        None => None,
    };
    Ok(Some(json!({
        "incident": inc,
        "events": events,
        "deliveries": deliveries,
        "directory_actions": directory,
        "address_bans": bans,
        "ai_reviews": ai,
        "fleet_commands": fleet,
        "host_releases": releases,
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
    let now = crate::clock::now();
    // Each agent's newest real (not test) incident, and its newest release.
    let rows = tx.query(
        "SELECT a.id, a.hostname, a.os, a.os_version, a.arch, a.version, a.first_seen, a.last_seen, a.response, a.status,
                i.incident_id, i.severity, i.summary, i.first_ts, i.last_ts, i.response, i.dry_run, i.verdict,
                (SELECT c.status FROM agent_commands c WHERE c.agent_id = a.id AND c.kind = $4 ORDER BY c.id DESC LIMIT 1),
                (SELECT c.done_ts FROM agent_commands c WHERE c.agent_id = a.id AND c.kind = $4 ORDER BY c.id DESC LIMIT 1),
                a.armed,
                (SELECT c.sent_ts FROM agent_commands c WHERE c.agent_id = a.id AND c.kind = $4 ORDER BY c.id DESC LIMIT 1),
                (SELECT c.created_ts FROM agent_commands c WHERE c.agent_id = a.id AND c.kind = $4 ORDER BY c.id DESC LIMIT 1),
                (SELECT MAX(x.first_ts) FROM incidents x WHERE x.agent_id = a.id AND x.test = FALSE
                    AND x.dry_run = FALSE AND x.response IN ('isolate', 'shutdown')),
                (SELECT c.result FROM agent_commands c WHERE c.agent_id = a.id AND c.kind = $4 ORDER BY c.id DESC LIMIT 1),
                (SELECT x.incident_id FROM incidents x WHERE x.agent_id = a.id AND x.test = FALSE
                    AND x.dry_run = FALSE AND x.response IN ('isolate', 'shutdown') ORDER BY x.first_ts DESC, x.incident_id LIMIT 1),
                a.partly_watched, a.work_until, a.quiet_ok_until
         FROM agents a
         LEFT JOIN incidents i ON i.incident_id = (SELECT x.incident_id FROM incidents x
                                                   WHERE x.agent_id = a.id AND x.test = FALSE ORDER BY x.last_ts DESC LIMIT 1)
         WHERE ($1 IS NULL OR a.status = $1) AND a.id > $2 ORDER BY a.id LIMIT $3",
        p![f.status.clone(), f.after.clone().unwrap_or_default(), limit, crate::commands::RELEASE],
    )?;
    let next = if rows.len() as u32 == limit {
        rows.last().map(|r| r.text(0))
    } else {
        None
    };
    // The rules that fired in those incidents.
    let ids: Vec<Val> = rows
        .iter()
        .map(|r| r.text(10))
        .filter(|i| !i.is_empty())
        .map(Val::from)
        .collect();
    let mut rules: std::collections::HashMap<String, Vec<String>> = Default::default();
    for chunk in ids.chunks(500) {
        let marks: Vec<String> = (1..=chunk.len()).map(|i| format!("${}", i)).collect();
        for r in tx.query(
            &format!(
                "SELECT incident_id, rule FROM incident_rules WHERE incident_id IN ({}) ORDER BY incident_id, ts, rule",
                marks.join(", ")
            ),
            chunk,
        )? {
            rules.entry(r.text(0)).or_default().push(r.text(1));
        }
    }
    let list = rows
        .iter()
        .map(|r| {
            let incident = r.text(10);
            let breach = (!incident.is_empty()).then(|| {
                json!({
                    "incident_id": incident,
                    "severity": r.text(11),
                    "summary": r.text(12),
                    "first_ts": r.int(13),
                    "last_ts": r.int(14),
                    "response": r.text(15),
                    "dry_run": r.boolean(16),
                    "verdict": r.text(17),
                    "rules": rules.get(&incident).cloned().unwrap_or_default(),
                })
            });
            let mut release = crate::commands::release_status(r.text(18), r.int(21) as u64, now);
            // What came of a release from before the newest isolation says
            // nothing about this one, except that it was not carried out
            // because of it. (The host may say so before its call about that
            // incident comes in.)
            let refused = release == "skipped"
                && (r.int(19) >= r.int(23)
                    || r.text(24).contains(&format!("(incident {}", r.text(25))));
            if r.int(22) < r.int(23) && !refused && release != "pending" {
                release.clear();
            }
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
                "armed": match r.text(20).as_str() {
                    "yes" => json!(true),
                    "no" => json!(false),
                    _ => Value::Null,
                },
                // Null when the agent does not say.
                "partly_watched": serde_json::from_str(&r.text(26)).unwrap_or(Value::Null),
                "status": r.text(9),
                // Planned work: only alerts until then, and arms itself.
                "work_until": (r.int(27) > now as i64).then(|| r.int(27)),
                // Whether an alarm is raised when it goes quiet: "no" for a
                // host that is always on, else "always" or until when not.
                "quiet_allowed": match r.int(28) {
                    ALWAYS => json!("always"),
                    t if t > now as i64 => json!(t),
                    _ => json!("no"),
                },
                "last_incident": breach,
                "release": (!release.is_empty()).then(|| json!({
                    "status": release,
                    "done_ts": r.int(19),
                    "result": r.text(24),
                    "expires_ts": crate::commands::release_expires(&release, r.int(22)),
                })),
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
    let crowdsec_pending = tx
        .one(
            "SELECT COUNT(*) FROM ip_bans WHERE status = 'pending'",
            p![],
        )?
        .map_or(0, |r| r.int(0));
    let enrollments_pending = crate::agentkeys::pending_count(tx)?;
    Ok(MetricsSnapshot {
        counters,
        agents_by_status,
        agents,
        outbox_pending,
        directory_pending,
        crowdsec_pending,
        enrollments_pending,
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
        "ip_bans",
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
    use tripvex_common::{Action, PartlyWatched};

    fn ingest(s: &Store, env: &Envelope, now: u64) -> bool {
        s.tx(|tx| store_event(tx, env, "{}", now, 0, true))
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
            let IncidentPage {
                rows: list, next, ..
            } = list_incidents(tx, &f)?;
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
            assert!(list_incidents(tx, &none)?.rows.is_empty());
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

    /// Rule names are permanent counter keys, and agents choose them.
    #[test]
    fn made_up_rules_share_one_counter() {
        let s = Store::memory();
        for i in 0..3 {
            let mut e = sample(Phase::Detected);
            e.incident_id = format!("i{}", i);
            let f = e.findings[0].clone();
            e.findings = (0..MAX_FINDINGS)
                .map(|n| tripvex_common::Finding {
                    rule: format!("r{}.{}", i, n),
                    ..f.clone()
                })
                .collect();
            ingest(&s, &e, 100);
        }
        // One that had a counter before keeps it.
        let mut e = sample(Phase::Detected);
        e.incident_id = "again".into();
        e.findings[0].rule = "r0.0".into();
        ingest(&s, &e, 100);
        let m = s.tx(|tx| metrics(tx, 0)).unwrap();
        let get = |rule: &str| {
            let key = ["findings", rule, "critical"].map(String::from).to_vec();
            m.counters.iter().find(|(k, _)| *k == key).map(|(_, n)| *n)
        };
        let rules = m.counters.iter().filter(|(k, _)| k[0] == "findings");
        assert!(rules.count() as i64 <= MAX_COUNTED_RULES + MAX_FINDINGS as i64 + 1);
        assert_eq!(get("r0.0"), Some(2));
        let mut e = sample(Phase::Detected);
        e.incident_id = "new".into();
        e.findings[0].rule = "one.more".into();
        ingest(&s, &e, 100);
        let m = s.tx(|tx| metrics(tx, 0)).unwrap();
        assert!(m.counters.contains(&(
            ["findings", "other", "critical"].map(String::from).to_vec(),
            1
        )));
    }

    #[test]
    fn an_agent_says_whether_it_is_armed() {
        let s = Store::memory();
        let env = sample(Phase::Detected);
        let beat = |armed, now| {
            let hb = Heartbeat {
                agent: env.agent.clone(),
                ts: now,
                uptime_secs: 1,
                response: ResponseKind::Isolate,
                alert_only_until: 0,
                findings_total: 0,
                stopping: false,
                isolated: Some(false),
                armed,
                partly_watched: armed.map(|a| PartlyWatched {
                    limit: 2000,
                    paths: if a { vec!["/home/*".into()] } else { vec![] },
                    more: 0,
                }),
                work_until: None,
            };
            s.tx(|tx| heartbeats(tx, &[(hb.clone(), now)])).unwrap();
        };
        let row = |field: &str| {
            s.tx(|tx| {
                Ok(list_agents(
                    tx,
                    &AgentFilter {
                        limit: 1,
                        ..Default::default()
                    },
                )?
                .0)
            })
            .unwrap()[0][field]
                .clone()
        };
        let armed = || row("armed");
        // The paths it watches only in part are stored the same way.
        let partly = || row("partly_watched");
        ingest(&s, &env, 100);
        assert_eq!(armed(), Value::Null, "not heard yet");
        assert_eq!(partly(), Value::Null, "not heard yet");
        beat(Some(false), 101);
        assert_eq!(armed(), json!(false));
        assert_eq!(partly(), json!({"limit": 2000, "paths": [], "more": 0}));
        beat(Some(true), 102);
        assert_eq!(armed(), json!(true));
        assert_eq!(partly()["paths"], json!(["/home/*"]));
        // An incident says nothing about it; an older agent does not say.
        let mut e = env.clone();
        e.incident_id = "two".into();
        ingest(&s, &e, 103);
        assert_eq!(armed(), json!(true));
        assert_eq!(partly()["paths"], json!(["/home/*"]));
        beat(None, 104);
        assert_eq!(armed(), Value::Null);
        assert_eq!(partly(), Value::Null);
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
                    before: cursor
                        .as_deref()
                        .and_then(|c| parse_cursor(c, IncidentSort::Time)),
                    ..Default::default()
                };
                let IncidentPage {
                    rows: page, next, ..
                } = list_incidents(tx, &f)?;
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

    /// Nine incidents with every column varied, ties included.
    struct Spec {
        host: &'static str,
        sev: Severity,
        summary: &'static str,
        response: &'static str,
        dry_run: bool,
        verdict: &'static str,
    }

    const SPECS: [Spec; 9] = [
        Spec {
            host: "Web1",
            sev: Severity::High,
            summary: "Login as root",
            response: "",
            dry_run: false,
            verdict: "",
        },
        Spec {
            host: "app1",
            sev: Severity::Critical,
            summary: "reverse shell bash",
            response: "alert",
            dry_run: false,
            verdict: "benign",
        },
        Spec {
            host: "web1",
            sev: Severity::Medium,
            summary: "100% CPU_spike",
            response: "isolate",
            dry_run: true,
            verdict: "true_positive",
        },
        Spec {
            host: "",
            sev: Severity::Critical,
            summary: "Agent stopped",
            response: "isolate",
            dry_run: false,
            verdict: "",
        },
        Spec {
            host: "db",
            sev: Severity::Low,
            summary: "canary modified",
            response: "shutdown",
            dry_run: true,
            verdict: "false_positive",
        },
        Spec {
            host: "APP1",
            sev: Severity::Info,
            summary: "Login as appsvc",
            response: "shutdown",
            dry_run: false,
            verdict: "undetermined",
        },
        Spec {
            host: "zeta",
            sev: Severity::High,
            summary: "100 percent",
            response: "alert",
            dry_run: false,
            verdict: "",
        },
        Spec {
            host: "app1",
            sev: Severity::Critical,
            summary: "Reverse shell setsid",
            response: "",
            dry_run: false,
            verdict: "benign",
        },
        Spec {
            host: "web1",
            sev: Severity::Medium,
            summary: "login as root",
            response: "isolate",
            dry_run: false,
            verdict: "",
        },
    ];

    fn varied() -> Store {
        let s = Store::memory();
        for (i, sp) in SPECS.iter().enumerate() {
            let mut e = sample(Phase::Detected);
            e.incident_id = format!("inc-{}", i);
            ingest(&s, &e, 100 + (i / 2) as u64);
            s.tx(|tx| {
                tx.exec(
                    "UPDATE incidents SET agent_id = $2, hostname = $3, severity = $4, sev_rank = $5,
                       summary = $6, response = $7, dry_run = $8, verdict = $9, first_ts = $10
                     WHERE incident_id = $1",
                    p![
                        &e.incident_id,
                        format!("agent-{}", i),
                        sp.host,
                        sp.sev.as_str(),
                        sev_rank(sp.sev),
                        sp.summary,
                        sp.response,
                        sp.dry_run,
                        sp.verdict,
                        100 + (i / 2) as u64
                    ],
                )
            })
            .unwrap();
        }
        s
    }

    /// Every page of a listing, followed through its cursors.
    fn all_pages(s: &Store, f: &IncidentFilter, limit: u32) -> Vec<String> {
        let mut seen = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut f = f.clone();
            f.limit = limit;
            f.before = cursor.as_deref().map(|c| parse_cursor(c, f.sort).unwrap());
            let page = s.tx(|tx| list_incidents(tx, &f)).unwrap();
            seen.extend(
                page.rows
                    .iter()
                    .map(|v| v["incident_id"].as_str().unwrap().to_string()),
            );
            assert!(seen.len() <= SPECS.len(), "pages overlap: {:?}", seen);
            match page.next {
                Some(n) => cursor = Some(n),
                None => return seen,
            }
        }
    }

    #[test]
    fn every_column_sorts_across_pages() {
        let s = varied();
        let response_rank = |sp: &Spec| -> i64 {
            let base = match sp.response {
                "alert" => 1,
                "isolate" => 3,
                "shutdown" => 5,
                _ => 0,
            };
            base + i64::from(!sp.response.is_empty() && !sp.dry_run)
        };
        let verdict_rank = |v: &str| -> i64 {
            [
                "",
                "true_positive",
                "undetermined",
                "benign",
                "false_positive",
            ]
            .iter()
            .position(|x| *x == v)
            .unwrap() as i64
        };
        for name in IncidentSort::NAMES {
            let sort = IncidentSort::parse(name).unwrap();
            assert_eq!(sort.name(), name);
            for ascending in [false, true] {
                // The reference order, computed here.
                let mut want: Vec<usize> = (0..SPECS.len()).collect();
                let ts = |i: usize| 100 + i / 2;
                want.sort_by(|&a, &b| {
                    let (x, y) = (&SPECS[a], &SPECS[b]);
                    let host = |i: usize, sp: &Spec| {
                        if sp.host.is_empty() {
                            format!("agent-{}", i)
                        } else {
                            sp.host.to_lowercase()
                        }
                    };
                    let key = match sort {
                        IncidentSort::Time => ts(a).cmp(&ts(b)).then(a.cmp(&b)),
                        IncidentSort::Severity => sev_rank(x.sev).cmp(&sev_rank(y.sev)),
                        IncidentSort::Host => host(a, x).cmp(&host(b, y)),
                        IncidentSort::Summary => {
                            x.summary.to_lowercase().cmp(&y.summary.to_lowercase())
                        }
                        IncidentSort::Response => response_rank(x).cmp(&response_rank(y)),
                        IncidentSort::Verdict => {
                            verdict_rank(x.verdict).cmp(&verdict_rank(y.verdict))
                        }
                    };
                    let key = if ascending { key } else { key.reverse() };
                    // Ties: newest first, then the larger id.
                    key.then(ts(b).cmp(&ts(a))).then(b.cmp(&a))
                });
                let want: Vec<String> = want.iter().map(|i| format!("inc-{}", i)).collect();
                let f = IncidentFilter {
                    sort,
                    ascending,
                    ..Default::default()
                };
                for limit in [1, 2, 4, 1000] {
                    assert_eq!(
                        all_pages(&s, &f, limit),
                        want,
                        "sort {} ascending {} limit {}",
                        name,
                        ascending,
                        limit
                    );
                }
            }
        }
    }

    #[test]
    fn every_column_filters() {
        let s = varied();
        let ids = |f: IncidentFilter| -> Vec<usize> {
            let mut v: Vec<usize> = all_pages(&s, &f, 2)
                .iter()
                .map(|id| id["inc-".len()..].parse().unwrap())
                .collect();
            v.sort();
            v
        };
        let of = |f: IncidentFilter| f;
        assert_eq!(
            ids(of(IncidentFilter {
                severities: vec![Severity::Critical, Severity::Info],
                ..Default::default()
            })),
            [1, 3, 5, 7]
        );
        assert_eq!(
            ids(of(IncidentFilter {
                verdicts: vec![String::new(), "benign".into()],
                ..Default::default()
            })),
            [0, 1, 3, 6, 7, 8]
        );
        let r = |s: &str| ResponseMatch::parse(s).unwrap();
        assert_eq!(
            ids(of(IncidentFilter {
                responses: vec![r("pending"), r("isolate_dry_run"), r("shutdown")],
                ..Default::default()
            })),
            [0, 2, 5, 7]
        );
        assert_eq!(
            ids(of(IncidentFilter {
                responses: vec![r("isolate")],
                ..Default::default()
            })),
            [3, 8]
        );
        for bad in ["reboot", "pending_dry_run", "", "isolate_dry_run_dry_run"] {
            assert!(ResponseMatch::parse(bad).is_none(), "{}", bad);
        }
        // Host: case ignored, and the agent id counts when there is no name.
        assert_eq!(
            ids(of(IncidentFilter {
                host: Some("APP".into()),
                ..Default::default()
            })),
            [1, 5, 7]
        );
        assert_eq!(
            ids(of(IncidentFilter {
                host: Some("agent-3".into()),
                ..Default::default()
            })),
            [3]
        );
        // Summary: `%` and `_` are plain characters, not wildcards.
        assert_eq!(
            ids(of(IncidentFilter {
                summary: Some("LOGIN AS".into()),
                ..Default::default()
            })),
            [0, 5, 8]
        );
        assert_eq!(
            ids(of(IncidentFilter {
                summary: Some("100%".into()),
                ..Default::default()
            })),
            [2]
        );
        assert_eq!(
            ids(of(IncidentFilter {
                summary: Some("u_s".into()),
                ..Default::default()
            })),
            [2]
        );
        assert!(ids(of(IncidentFilter {
            summary: Some("cpu%spike".into()),
            ..Default::default()
        }))
        .is_empty());
        // Time: both ends inclusive (incidents 2 and 3 at 101, 4 and 5 at 102).
        assert_eq!(
            ids(of(IncidentFilter {
                since: Some(101),
                until: Some(102),
                ..Default::default()
            })),
            [2, 3, 4, 5]
        );
        // Everything at once, sorted, paged and counted.
        let f = IncidentFilter {
            min: Some(Severity::Medium),
            severities: vec![Severity::Critical, Severity::High, Severity::Medium],
            verdicts: vec![String::new()],
            host: Some("w".into()),
            since: Some(100),
            sort: IncidentSort::Severity,
            ascending: true,
            count: true,
            ..Default::default()
        };
        assert_eq!(all_pages(&s, &f, 1), ["inc-8", "inc-0"]);
        for before in [
            None,
            parse_cursor("severity:100:2:inc-8", IncidentSort::Severity),
        ] {
            let page = s
                .tx(|tx| {
                    list_incidents(
                        tx,
                        &IncidentFilter {
                            limit: 1,
                            before: before.clone(),
                            ..f.clone()
                        },
                    )
                })
                .unwrap();
            assert_eq!(page.total, Some(2), "the cursor does not change the count");
        }
        let page = s
            .tx(|tx| {
                list_incidents(
                    tx,
                    &IncidentFilter {
                        limit: 10,
                        ..Default::default()
                    },
                )
            })
            .unwrap();
        assert_eq!(page.total, None, "counted only when asked");
    }

    #[test]
    fn cursors_belong_to_their_sort() {
        let t = parse_cursor("100:inc:with:colons", IncidentSort::Time).unwrap();
        assert_eq!((t.ts, t.id.as_str(), t.key), (100, "inc:with:colons", None));
        let h = parse_cursor("host:100:776562:inc:1", IncidentSort::Host).unwrap();
        assert_eq!(h.key, Some(Val::Text("web".into())));
        assert_eq!(h.id, "inc:1");
        let v = parse_cursor("verdict:100:3:inc-1", IncidentSort::Verdict).unwrap();
        assert_eq!(v.key, Some(Val::Int(3)));
        for (c, sort) in [
            ("host:100:776562:inc-1", IncidentSort::Summary),
            ("100:inc-1", IncidentSort::Host),
            ("host:100:776:inc-1", IncidentSort::Host),
            ("host:100:zz:inc-1", IncidentSort::Host),
            ("verdict:100:x:inc-1", IncidentSort::Verdict),
            ("verdict:100:3", IncidentSort::Verdict),
            ("x:inc-1", IncidentSort::Time),
        ] {
            assert!(parse_cursor(c, sort).is_none(), "{} for {:?}", c, sort);
        }
    }

    #[test]
    fn an_isolated_host_stays_contained_while_it_reports() {
        let s = Store::memory();
        let status = |tx: &mut dyn Tx, id: &str| -> Result<String, String> {
            Ok(tx
                .one("SELECT status FROM agents WHERE id = $1", p![id])?
                .map(|r| r.text(0))
                .unwrap_or_default())
        };
        let mut act = sample(Phase::Action);
        act.action = Some(Action {
            response: ResponseKind::Isolate,
            ..Action::default()
        });
        assert!(ingest(&s, &act, 100));
        let mut hb = Heartbeat {
            agent: act.agent.clone(),
            ts: 100,
            uptime_secs: 1,
            response: ResponseKind::Isolate,
            findings_total: 0,
            alert_only_until: 0,
            stopping: false,
            isolated: None,
            armed: None,
            partly_watched: None,
            work_until: None,
        };
        let id = hb.agent.id.clone();
        s.tx(|tx| {
            // An agent that does not say keeps the containment it was given.
            heartbeats(tx, &[(hb.clone(), 110)])?;
            assert_eq!(status(tx, &id)?, "contained");
            // One that says it was released is online again, and isolated again later.
            hb.isolated = Some(false);
            heartbeats(tx, &[(hb.clone(), 120)])?;
            assert_eq!(status(tx, &id)?, "online");
            hb.isolated = Some(true);
            heartbeats(tx, &[(hb.clone(), 130)])?;
            assert_eq!(status(tx, &id)?, "contained");
            // Not mistaken for a silent host.
            assert!(mark_offline(tx, 1000, 1000)?.is_empty());
            // An agent that does not say is online after a done release.
            hb.isolated = None;
            heartbeats(tx, &[(hb.clone(), 140)])?;
            assert_eq!(status(tx, &id)?, "contained");
            tx.exec(
                "INSERT INTO agent_commands(agent_id, kind, arg, incident_id, status, created_ts) VALUES($1, $2, '', '', 'sent', 1)",
                p![&id, crate::commands::RELEASE],
            )?;
            let cid = tx.one("SELECT MAX(id) FROM agent_commands", p![])?.unwrap().int(0);
            crate::commands::finish(tx, &id, cid, "done", "ok", 150)?;
            heartbeats(tx, &[(hb.clone(), 160)])?;
            assert_eq!(status(tx, &id)?, "online");

            // The heartbeat that fetched the release is written after the
            // host has reported that it is done.
            hb.isolated = Some(true);
            heartbeats(tx, &[(hb.clone(), 170)])?;
            assert_eq!(status(tx, &id)?, "contained");
            tx.exec("UPDATE agent_commands SET status = 'recalled'", p![])?;
            crate::commands::finish(tx, &id, cid, "done", "ok", 181)?;
            assert_eq!(status(tx, &id)?, "online");
            heartbeats(tx, &[(hb.clone(), 181)])?;
            assert_eq!(status(tx, &id)?, "online");
            // One from after it counts: isolated again.
            heartbeats(tx, &[(hb.clone(), 182)])?;
            assert_eq!(status(tx, &id)?, "contained");
            // A release that did not work, or another command, says nothing.
            for (kind, what, at) in [
                (crate::commands::RELEASE, "skipped", 190),
                (crate::commands::LOCK, "done", 191),
            ] {
                tx.exec(
                    "UPDATE agent_commands SET kind = $1, status = $2, done_ts = $3",
                    p![kind, what, at],
                )?;
                heartbeats(tx, &[(hb.clone(), at)])?;
                assert_eq!(status(tx, &id)?, "contained", "{kind} {what}");
            }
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
            isolated: None,
            armed: None,
            partly_watched: None,
            work_until: None,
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

    /// Another database server took over, and its clock is behind the old
    /// one's; or the clock was set back.
    #[test]
    fn an_agent_seen_in_the_future_is_put_right() {
        let beat = |id: &str| Heartbeat {
            agent: AgentInfo {
                id: id.into(),
                ..Default::default()
            },
            ts: 1,
            uptime_secs: 1,
            response: ResponseKind::Isolate,
            findings_total: 0,
            alert_only_until: 0,
            stopping: false,
            isolated: Some(false),
            armed: None,
            partly_watched: None,
            work_until: None,
        };
        let s = Store::memory();
        s.tx(|tx| {
            for (id, at) in [
                ("a", 1240),
                ("b", 1004),
                ("c", 900),
                ("d", 9000),
                ("e", 9000),
            ] {
                heartbeats(tx, &[(beat(id), at)])?;
            }
            tx.exec(
                "UPDATE agents SET status = 'contained' WHERE id IN ('a', 'd')",
                p![],
            )?;
            assert_eq!(not_seen_yet(tx, 1000, false)?, 1);
            assert_eq!(not_seen_yet(tx, 1000, false)?, 0);
            // So far ahead: only once the clock is steady. (A host that is
            // cut off is looked for as well.)
            assert_eq!(not_seen_yet(tx, 1000, true)?, 2);
            // What it reports now counts again.
            heartbeats(tx, &[(beat("a"), 1010)])?;
            let r = tx.query("SELECT status, last_seen FROM agents ORDER BY id", p![])?;
            let r: Vec<_> = r.iter().map(|r| (r.text(0), r.int(1))).collect();
            let online = |t| ("online".to_string(), t);
            let contained = ("contained".to_string(), 1000);
            assert_eq!(
                r,
                [
                    online(1010),
                    online(1004),
                    online(900),
                    contained,
                    online(1000)
                ]
            );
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
            .rows
            .is_empty());
            Ok(())
        })
        .unwrap();
    }
}
