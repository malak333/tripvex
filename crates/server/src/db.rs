//! SQLite storage. All methods are blocking; call them through
//! `AppState::db` which moves the work onto the blocking thread pool.

use excubitor_common::{AgentInfo, Envelope, Heartbeat, Phase, ResponseKind, Severity};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, MutexGuard};

const SEP: char = '\u{1f}';

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  hostname TEXT NOT NULL DEFAULT '',
  os TEXT NOT NULL DEFAULT '',
  os_version TEXT NOT NULL DEFAULT '',
  arch TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '',
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  response TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'online'
);
CREATE TABLE IF NOT EXISTS incidents (
  incident_id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  hostname TEXT NOT NULL DEFAULT '',
  first_ts INTEGER NOT NULL,
  last_ts INTEGER NOT NULL,
  severity TEXT NOT NULL,
  sev_rank INTEGER NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  response TEXT NOT NULL DEFAULT '',
  dry_run INTEGER NOT NULL DEFAULT 0,
  test INTEGER NOT NULL DEFAULT 0,
  phases TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS incidents_ts ON incidents(first_ts);
CREATE INDEX IF NOT EXISTS incidents_agent ON incidents(agent_id);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  phase TEXT NOT NULL,
  ts INTEGER NOT NULL,
  received_ts INTEGER NOT NULL,
  body TEXT NOT NULL,
  UNIQUE(incident_id, seq)
);
CREATE TABLE IF NOT EXISTS deliveries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  notifier TEXT NOT NULL,
  incident_id TEXT NOT NULL,
  phase TEXT NOT NULL,
  status TEXT NOT NULL,
  attempts INTEGER NOT NULL,
  last_error TEXT NOT NULL DEFAULT '',
  ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS deliveries_incident ON deliveries(incident_id);
CREATE TABLE IF NOT EXISTS counters (
  key TEXT PRIMARY KEY,
  value INTEGER NOT NULL
);
";

pub fn sev_rank(s: Severity) -> i64 {
    s as i64
}

fn err(e: rusqlite::Error) -> String {
    format!("database: {}", e)
}

#[derive(Clone)]
pub struct Db(Arc<Mutex<Connection>>);

/// Row of the `agents` table needed to build an offline alert.
#[derive(Debug, Clone)]
pub struct OfflineAgent {
    pub info: AgentInfo,
    pub last_seen: u64,
}

pub struct MetricsSnapshot {
    pub counters: Vec<(Vec<String>, i64)>,
    /// (agent id, status, last_seen)
    pub agents: Vec<(String, String, i64)>,
}

impl Db {
    pub fn open(path: &str) -> Result<Db, String> {
        let conn = if path == ":memory:" {
            Connection::open_in_memory().map_err(err)?
        } else {
            if let Some(dir) = std::path::Path::new(path).parent() {
                if !dir.as_os_str().is_empty() {
                    std::fs::create_dir_all(dir)
                        .map_err(|e| format!("create {}: {}", dir.display(), e))?;
                }
            }
            Connection::open(path).map_err(|e| format!("open {}: {}", path, e))?
        };
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(err)?;
        // journal_mode returns a row, so it cannot go through execute_batch.
        let _mode: String = conn
            .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
            .map_err(err)?;
        conn.execute_batch("PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;")
            .map_err(err)?;
        conn.execute_batch(SCHEMA).map_err(err)?;
        Ok(Db(Arc::new(Mutex::new(conn))))
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        // A poisoned lock only means another thread panicked mid-query;
        // SQLite itself is still consistent, so keep serving.
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn bump_tx(tx: &Connection, parts: &[&str]) -> Result<(), String> {
        let key = parts.join(&SEP.to_string());
        tx.execute(
            "INSERT INTO counters(key, value) VALUES(?1, 1) ON CONFLICT(key) DO UPDATE SET value = value + 1",
            params![key],
        )
        .map_err(err)?;
        Ok(())
    }

    fn upsert_agent(
        tx: &Connection,
        a: &AgentInfo,
        now: u64,
        status: &str,
        response: Option<&str>,
    ) -> Result<(), String> {
        tx.execute(
            "INSERT INTO agents(id, hostname, os, os_version, arch, version, first_seen, last_seen, response, status)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, COALESCE(?8, ''), ?9)
             ON CONFLICT(id) DO UPDATE SET hostname=excluded.hostname, os=excluded.os, os_version=excluded.os_version,
               arch=excluded.arch, version=excluded.version, last_seen=excluded.last_seen,
               response=COALESCE(?8, response), status=excluded.status",
            params![a.id, a.hostname, a.os, a.os_version, a.arch, a.version, now as i64, response, status],
        )
        .map_err(err)?;
        Ok(())
    }

    /// Store one envelope. Returns `false` when this (incident, seq) was
    /// already received (a retry), in which case nothing changes.
    /// `from_agent` is false for incidents the server synthesises itself.
    pub fn ingest_event(
        &self,
        env: &Envelope,
        raw: &str,
        now: u64,
        from_agent: bool,
    ) -> Result<bool, String> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(err)?;
        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO events(incident_id, seq, phase, ts, received_ts, body) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                params![env.incident_id, env.seq as i64, env.phase.as_str(), env.ts as i64, now as i64, raw],
            )
            .map_err(err)?;
        if inserted == 0 {
            return Ok(false);
        }
        let contained = env.action.as_ref().is_some_and(|a| {
            env.phase == Phase::Action
                && a.response != ResponseKind::Alert
                && !a.dry_run
                && !env.test
        });
        if from_agent {
            Db::upsert_agent(
                &tx,
                &env.agent,
                now,
                if contained { "contained" } else { "online" },
                None,
            )?;
        }

        let existing: Option<(i64, String)> = tx
            .query_row(
                "SELECT sev_rank, phases FROM incidents WHERE incident_id = ?1",
                params![env.incident_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(err)?;
        let rank = sev_rank(env.severity);
        match existing {
            None => {
                tx.execute(
                    "INSERT INTO incidents(incident_id, agent_id, hostname, first_ts, last_ts, severity, sev_rank, summary, test, phases)
                     VALUES(?1, ?2, ?3, ?4, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        env.incident_id,
                        env.agent.id,
                        env.agent.hostname,
                        now as i64,
                        env.severity.as_str(),
                        rank,
                        env.summary,
                        env.test,
                        env.phase.as_str()
                    ],
                )
                .map_err(err)?;
                if !env.test {
                    Db::bump_tx(&tx, &["incidents", env.severity.as_str()])?;
                }
            }
            Some((old_rank, phases)) => {
                let phases = format!("{},{}", phases, env.phase.as_str());
                tx.execute(
                    "UPDATE incidents SET last_ts = ?2, phases = ?3 WHERE incident_id = ?1",
                    params![env.incident_id, now as i64, phases],
                )
                .map_err(err)?;
                if rank > old_rank {
                    tx.execute(
                        "UPDATE incidents SET severity = ?2, sev_rank = ?3 WHERE incident_id = ?1",
                        params![env.incident_id, env.severity.as_str(), rank],
                    )
                    .map_err(err)?;
                }
                if env.phase == Phase::Detected && !env.summary.is_empty() {
                    tx.execute(
                        "UPDATE incidents SET summary = ?2 WHERE incident_id = ?1",
                        params![env.incident_id, env.summary],
                    )
                    .map_err(err)?;
                }
            }
        }
        if let (Phase::Action, Some(a)) = (env.phase, &env.action) {
            tx.execute(
                "UPDATE incidents SET response = ?2, dry_run = ?3 WHERE incident_id = ?1",
                params![env.incident_id, a.response.as_str(), a.dry_run],
            )
            .map_err(err)?;
        }
        Db::bump_tx(&tx, &["events"])?;
        if env.phase == Phase::Detected && !env.test {
            for f in &env.findings {
                Db::bump_tx(&tx, &["findings", &f.rule, f.severity.as_str()])?;
            }
        }
        tx.commit().map_err(err)?;
        Ok(true)
    }

    pub fn heartbeat(&self, hb: &Heartbeat, now: u64) -> Result<(), String> {
        let status = if hb.stopping { "stopped" } else { "online" };
        Db::upsert_agent(
            &self.lock(),
            &hb.agent,
            now,
            status,
            Some(hb.response.as_str()),
        )
    }

    /// Flip every online agent that has been silent since `cutoff` to
    /// offline and return them (each agent is returned once per transition).
    pub fn mark_offline(&self, cutoff: u64) -> Result<Vec<OfflineAgent>, String> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(err)?;
        let mut out = Vec::new();
        {
            let mut st = tx
                .prepare("SELECT id, hostname, os, os_version, arch, version, last_seen FROM agents WHERE status = 'online' AND last_seen < ?1")
                .map_err(err)?;
            let rows = st
                .query_map(params![cutoff as i64], |r| {
                    Ok(OfflineAgent {
                        info: AgentInfo {
                            id: r.get(0)?,
                            hostname: r.get(1)?,
                            os: r.get(2)?,
                            os_version: r.get(3)?,
                            arch: r.get(4)?,
                            version: r.get(5)?,
                        },
                        last_seen: r.get::<_, i64>(6)?.max(0) as u64,
                    })
                })
                .map_err(err)?;
            for r in rows {
                out.push(r.map_err(err)?);
            }
        }
        tx.execute(
            "UPDATE agents SET status = 'offline' WHERE status = 'online' AND last_seen < ?1",
            params![cutoff as i64],
        )
        .map_err(err)?;
        tx.commit().map_err(err)?;
        Ok(out)
    }

    pub fn record_delivery(
        &self,
        notifier: &str,
        incident: &str,
        phase: &str,
        ok: bool,
        attempts: u32,
        last_error: &str,
    ) -> Result<(), String> {
        let conn = self.lock();
        let status = if ok { "ok" } else { "failed" };
        conn.execute(
            "INSERT INTO deliveries(notifier, incident_id, phase, status, attempts, last_error, ts) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![notifier, incident, phase, status, attempts, last_error, excubitor_common::now() as i64],
        )
        .map_err(err)?;
        Db::bump_tx(&conn, &["notifications", notifier, status])
    }

    pub fn list_incidents(
        &self,
        limit: u32,
        agent: Option<&str>,
        min: Option<Severity>,
    ) -> Result<Vec<Value>, String> {
        let conn = self.lock();
        let mut st = conn
            .prepare(
                "SELECT incident_id, agent_id, hostname, first_ts, last_ts, severity, summary, response, dry_run, test, phases
                 FROM incidents WHERE (?1 IS NULL OR agent_id = ?1) AND sev_rank >= ?2 ORDER BY first_ts DESC, rowid DESC LIMIT ?3",
            )
            .map_err(err)?;
        let rows = st
            .query_map(params![agent, min.map_or(0, sev_rank), limit], incident_row)
            .map_err(err)?;
        rows.map(|r| r.map_err(err)).collect()
    }

    pub fn get_incident(&self, id: &str) -> Result<Option<Value>, String> {
        let conn = self.lock();
        let inc = conn
            .query_row(
                "SELECT incident_id, agent_id, hostname, first_ts, last_ts, severity, summary, response, dry_run, test, phases
                 FROM incidents WHERE incident_id = ?1",
                params![id],
                incident_row,
            )
            .optional()
            .map_err(err)?;
        let Some(inc) = inc else { return Ok(None) };
        let mut st = conn
            .prepare("SELECT seq, phase, ts, received_ts, body FROM events WHERE incident_id = ?1 ORDER BY seq")
            .map_err(err)?;
        let events: Vec<Value> = st
            .query_map(params![id], |r| {
                let body: String = r.get(4)?;
                Ok(json!({
                    "seq": r.get::<_, i64>(0)?,
                    "phase": r.get::<_, String>(1)?,
                    "ts": r.get::<_, i64>(2)?,
                    "received_ts": r.get::<_, i64>(3)?,
                    "envelope": serde_json::from_str::<Value>(&body).unwrap_or(Value::Null),
                }))
            })
            .map_err(err)?
            .collect::<Result<_, _>>()
            .map_err(err)?;
        let mut st = conn
            .prepare("SELECT notifier, phase, status, attempts, last_error, ts FROM deliveries WHERE incident_id = ?1 ORDER BY id")
            .map_err(err)?;
        let deliveries: Vec<Value> = st
            .query_map(params![id], |r| {
                Ok(json!({
                    "notifier": r.get::<_, String>(0)?,
                    "phase": r.get::<_, String>(1)?,
                    "status": r.get::<_, String>(2)?,
                    "attempts": r.get::<_, i64>(3)?,
                    "last_error": r.get::<_, String>(4)?,
                    "ts": r.get::<_, i64>(5)?,
                }))
            })
            .map_err(err)?
            .collect::<Result<_, _>>()
            .map_err(err)?;
        Ok(Some(
            json!({ "incident": inc, "events": events, "deliveries": deliveries }),
        ))
    }

    pub fn list_agents(&self) -> Result<Vec<Value>, String> {
        let conn = self.lock();
        let mut st = conn
            .prepare("SELECT id, hostname, os, os_version, arch, version, first_seen, last_seen, response, status FROM agents ORDER BY hostname, id")
            .map_err(err)?;
        let rows = st
            .query_map([], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "hostname": r.get::<_, String>(1)?,
                    "os": r.get::<_, String>(2)?,
                    "os_version": r.get::<_, String>(3)?,
                    "arch": r.get::<_, String>(4)?,
                    "version": r.get::<_, String>(5)?,
                    "first_seen": r.get::<_, i64>(6)?,
                    "last_seen": r.get::<_, i64>(7)?,
                    "response": r.get::<_, String>(8)?,
                    "status": r.get::<_, String>(9)?,
                }))
            })
            .map_err(err)?;
        rows.map(|r| r.map_err(err)).collect()
    }

    pub fn metrics(&self) -> Result<MetricsSnapshot, String> {
        let conn = self.lock();
        let mut st = conn
            .prepare("SELECT key, value FROM counters ORDER BY key")
            .map_err(err)?;
        let counters = st
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .map_err(err)?
            .map(|r| {
                r.map(|(k, v)| (k.split(SEP).map(String::from).collect(), v))
                    .map_err(err)
            })
            .collect::<Result<_, _>>()?;
        let mut st = conn
            .prepare("SELECT id, status, last_seen FROM agents ORDER BY id")
            .map_err(err)?;
        let agents = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(err)?
            .collect::<Result<_, _>>()
            .map_err(err)?;
        Ok(MetricsSnapshot { counters, agents })
    }

    /// Delete incidents (and their events/deliveries) older than `cutoff`.
    pub fn prune(&self, cutoff: u64) -> Result<usize, String> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(err)?;
        let c = cutoff as i64;
        tx.execute("DELETE FROM events WHERE incident_id IN (SELECT incident_id FROM incidents WHERE last_ts < ?1)", params![c])
            .map_err(err)?;
        tx.execute("DELETE FROM deliveries WHERE incident_id IN (SELECT incident_id FROM incidents WHERE last_ts < ?1)", params![c])
            .map_err(err)?;
        let n = tx
            .execute("DELETE FROM incidents WHERE last_ts < ?1", params![c])
            .map_err(err)?;
        tx.commit().map_err(err)?;
        Ok(n)
    }
}

fn incident_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "incident_id": r.get::<_, String>(0)?,
        "agent_id": r.get::<_, String>(1)?,
        "hostname": r.get::<_, String>(2)?,
        "first_ts": r.get::<_, i64>(3)?,
        "last_ts": r.get::<_, i64>(4)?,
        "severity": r.get::<_, String>(5)?,
        "summary": r.get::<_, String>(6)?,
        "response": r.get::<_, String>(7)?,
        "dry_run": r.get::<_, bool>(8)?,
        "test": r.get::<_, bool>(9)?,
        "phases": r.get::<_, String>(10)?.split(',').filter(|s| !s.is_empty()).collect::<Vec<_>>(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notify::tests::sample;
    use excubitor_common::Action;

    #[test]
    fn ingest_is_idempotent_and_tracks_state() {
        let db = Db::open(":memory:").unwrap();
        let env = sample(Phase::Detected);
        assert!(db.ingest_event(&env, "{}", 100, true).unwrap());
        assert!(!db.ingest_event(&env, "{}", 101, true).unwrap());
        let mut act = sample(Phase::Action);
        act.action = Some(Action {
            response: ResponseKind::Shutdown,
            mode: "poweroff".into(),
            dry_run: false,
            reason: "r".into(),
            blocked: Vec::new(),
        });
        assert!(db.ingest_event(&act, "{}", 102, true).unwrap());

        let list = db.list_incidents(10, None, Some(Severity::High)).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["response"], "shutdown");
        assert_eq!(list[0]["phases"], json!(["detected", "action"]));
        assert!(db
            .list_incidents(10, Some("nobody"), None)
            .unwrap()
            .is_empty());
        let agents = db.list_agents().unwrap();
        assert_eq!(agents[0]["status"], "contained");
        // A contained agent is expected to go quiet: no offline alert.
        assert!(db.mark_offline(10_000).unwrap().is_empty());

        let detail = db.get_incident(&env.incident_id).unwrap().unwrap();
        assert_eq!(detail["events"].as_array().unwrap().len(), 2);
        assert!(db.get_incident("missing").unwrap().is_none());

        let m = db.metrics().unwrap();
        assert!(m.counters.contains(&(vec!["events".to_string()], 2)));
        assert!(m
            .counters
            .contains(&(vec!["incidents".to_string(), "critical".to_string()], 1)));
    }

    #[test]
    fn deadman_fires_once_and_respects_clean_stop() {
        let db = Db::open(":memory:").unwrap();
        let mut hb = Heartbeat {
            agent: sample(Phase::Detected).agent,
            ts: 100,
            uptime_secs: 1,
            response: ResponseKind::Shutdown,
            findings_total: 0,
            alert_only_until: 0,
            stopping: false,
        };
        db.heartbeat(&hb, 100).unwrap();
        assert!(db.mark_offline(50).unwrap().is_empty());
        assert_eq!(db.mark_offline(200).unwrap().len(), 1);
        assert!(db.mark_offline(200).unwrap().is_empty());
        db.heartbeat(&hb, 300).unwrap();
        hb.stopping = true;
        db.heartbeat(&hb, 301).unwrap();
        assert!(db.mark_offline(1000).unwrap().is_empty());
        assert_eq!(db.list_agents().unwrap()[0]["status"], "stopped");
        assert_eq!(db.list_agents().unwrap()[0]["response"], "shutdown");
    }

    #[test]
    fn prune_removes_old_incidents() {
        let db = Db::open(":memory:").unwrap();
        db.ingest_event(&sample(Phase::Detected), "{}", 100, true)
            .unwrap();
        assert_eq!(db.prune(50).unwrap(), 0);
        assert_eq!(db.prune(500).unwrap(), 1);
        assert!(db.list_incidents(10, None, None).unwrap().is_empty());
    }
}
