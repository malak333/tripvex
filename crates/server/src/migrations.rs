//! Versioned schema migrations, applied in order at start-up.
//!
//! Migration 1 is the original schema written with `IF NOT EXISTS`, so a
//! database created by an earlier release is adopted as it is. Each migration
//! runs in its own transaction; on PostgreSQL an advisory lock makes servers
//! that start at the same moment apply it exactly once. A database whose
//! schema is newer than this binary is refused rather than misread.

use crate::p;
use crate::store::{locks, Dialect, Store};

/// Schema text with dialect tokens: {int} {serial} {bool} {false}.
const V1: &str = "
CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  hostname TEXT NOT NULL DEFAULT '',
  os TEXT NOT NULL DEFAULT '',
  os_version TEXT NOT NULL DEFAULT '',
  arch TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '',
  first_seen {int} NOT NULL,
  last_seen {int} NOT NULL,
  response TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'online'
);
CREATE TABLE IF NOT EXISTS incidents (
  incident_id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  hostname TEXT NOT NULL DEFAULT '',
  first_ts {int} NOT NULL,
  last_ts {int} NOT NULL,
  severity TEXT NOT NULL,
  sev_rank {int} NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  response TEXT NOT NULL DEFAULT '',
  dry_run {bool} NOT NULL DEFAULT {false},
  test {bool} NOT NULL DEFAULT {false},
  phases TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS incidents_ts ON incidents(first_ts);
CREATE INDEX IF NOT EXISTS incidents_agent ON incidents(agent_id);
CREATE TABLE IF NOT EXISTS events (
  id {serial},
  incident_id TEXT NOT NULL,
  seq {int} NOT NULL,
  phase TEXT NOT NULL,
  ts {int} NOT NULL,
  received_ts {int} NOT NULL,
  body TEXT NOT NULL,
  UNIQUE(incident_id, seq)
);
CREATE TABLE IF NOT EXISTS deliveries (
  id {serial},
  notifier TEXT NOT NULL,
  incident_id TEXT NOT NULL,
  phase TEXT NOT NULL,
  status TEXT NOT NULL,
  attempts {int} NOT NULL,
  last_error TEXT NOT NULL DEFAULT '',
  ts {int} NOT NULL
);
CREATE INDEX IF NOT EXISTS deliveries_incident ON deliveries(incident_id);
CREATE TABLE IF NOT EXISTS counters (
  key TEXT PRIMARY KEY,
  value {int} NOT NULL
);
";

const V2: &str = "
ALTER TABLE incidents ADD COLUMN group_id TEXT NOT NULL DEFAULT '';
ALTER TABLE incidents ADD COLUMN source TEXT NOT NULL DEFAULT 'agent';
ALTER TABLE incidents ADD COLUMN verdict TEXT NOT NULL DEFAULT '';
ALTER TABLE incidents ADD COLUMN verdict_note TEXT NOT NULL DEFAULT '';
ALTER TABLE incidents ADD COLUMN verdict_by TEXT NOT NULL DEFAULT '';
ALTER TABLE incidents ADD COLUMN verdict_ts {int} NOT NULL DEFAULT 0;
CREATE INDEX incidents_group ON incidents(group_id);
CREATE INDEX incidents_last ON incidents(last_ts);
CREATE INDEX events_incident ON events(incident_id);
CREATE INDEX agents_status ON agents(status, last_seen);

-- Rules that fired in each incident: the basis of per-rule false-alarm rates.
CREATE TABLE incident_rules (
  incident_id TEXT NOT NULL,
  rule TEXT NOT NULL,
  severity TEXT NOT NULL,
  ts {int} NOT NULL,
  PRIMARY KEY (incident_id, rule)
);
CREATE INDEX incident_rules_rule ON incident_rules(rule, ts);

-- Counters are sharded so concurrent writers do not queue on one hot row.
CREATE TABLE counters_v2 (
  key TEXT NOT NULL,
  shard {int} NOT NULL,
  value {int} NOT NULL,
  PRIMARY KEY (key, shard)
);
INSERT INTO counters_v2(key, shard, value) SELECT key, 0, value FROM counters;
DROP TABLE counters;
ALTER TABLE counters_v2 RENAME TO counters;

-- Durable notification queue (transactional outbox).
CREATE TABLE outbox (
  id {serial},
  notifier TEXT NOT NULL,
  incident_id TEXT NOT NULL,
  phase TEXT NOT NULL,
  payload TEXT NOT NULL,
  attempts {int} NOT NULL DEFAULT 0,
  next_ms {int} NOT NULL,
  lease_ms {int} NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  created_ts {int} NOT NULL
);
CREATE INDEX outbox_due ON outbox(next_ms);

-- Cross-host incident grouping.
CREATE TABLE incident_groups (
  group_id TEXT PRIMARY KEY,
  gkey TEXT NOT NULL,
  rule TEXT NOT NULL,
  indicator TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  first_ts {int} NOT NULL,
  last_ts {int} NOT NULL,
  severity TEXT NOT NULL,
  sev_rank {int} NOT NULL,
  host_count {int} NOT NULL DEFAULT 1,
  incident_count {int} NOT NULL DEFAULT 1,
  notified_hosts {int} NOT NULL DEFAULT 1
);
CREATE INDEX incident_groups_ts ON incident_groups(last_ts);
CREATE TABLE group_keys (
  gkey TEXT PRIMARY KEY,
  group_id TEXT NOT NULL,
  last_ts {int} NOT NULL
);
CREATE TABLE group_hosts (
  group_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  hostname TEXT NOT NULL DEFAULT '',
  first_ts {int} NOT NULL,
  PRIMARY KEY (group_id, agent_id)
);

-- Access control.
CREATE TABLE api_keys (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  role TEXT NOT NULL,
  secret_hash TEXT NOT NULL,
  created_ts {int} NOT NULL,
  created_by TEXT NOT NULL DEFAULT '',
  expires_ts {int} NOT NULL DEFAULT 0,
  revoked_ts {int} NOT NULL DEFAULT 0,
  last_used_ts {int} NOT NULL DEFAULT 0
);

-- Tamper-evident audit trail: each entry hashes the one before it.
CREATE TABLE audit_log (
  seq {int} PRIMARY KEY,
  ts {int} NOT NULL,
  actor TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  source_ip TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL DEFAULT 'ok',
  details TEXT NOT NULL DEFAULT '{}',
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);
CREATE INDEX audit_log_ts ON audit_log(ts);

-- Decoy credentials whose use is reported from outside the host.
CREATE TABLE decoys (
  token TEXT NOT NULL,
  kind TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  hostname TEXT NOT NULL DEFAULT '',
  path TEXT NOT NULL DEFAULT '',
  created_ts {int} NOT NULL,
  hits {int} NOT NULL DEFAULT 0,
  last_hit_ts {int} NOT NULL DEFAULT 0,
  PRIMARY KEY (token, agent_id)
);
CREATE INDEX decoys_agent ON decoys(agent_id);

-- Account lockouts in identity providers.
CREATE TABLE directory_actions (
  id {serial},
  incident_id TEXT NOT NULL,
  directory TEXT NOT NULL,
  account TEXT NOT NULL,
  login TEXT NOT NULL,
  action TEXT NOT NULL,
  status TEXT NOT NULL,
  attempts {int} NOT NULL DEFAULT 0,
  next_ms {int} NOT NULL DEFAULT 0,
  lease_ms {int} NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system',
  created_ts {int} NOT NULL,
  updated_ts {int} NOT NULL
);
CREATE INDEX directory_actions_incident ON directory_actions(incident_id);
CREATE INDEX directory_actions_due ON directory_actions(status, next_ms);
";

/// Extra statements that only one engine needs.
const V2_SQLITE: &str = "
-- Backfill the rules of incidents stored before this migration.
INSERT OR IGNORE INTO incident_rules(incident_id, rule, severity, ts)
  SELECT e.incident_id, json_extract(f.value, '$.rule'), json_extract(f.value, '$.severity'), e.received_ts
  FROM events e, json_each(e.body, '$.findings') f
  WHERE e.phase = 'detected' AND json_valid(e.body) AND json_extract(f.value, '$.rule') IS NOT NULL;
";

const V3: &str = "
-- Per-agent credentials. The key itself is derived from a server secret and
-- never stored; `generation` changes when an admin resets it.
CREATE TABLE agent_keys (
  agent_id TEXT PRIMARY KEY,
  generation {int} NOT NULL DEFAULT 1,
  enroll_open {bool} NOT NULL DEFAULT {false},
  enrolled_ts {int} NOT NULL DEFAULT 0,
  enrolled_ip TEXT NOT NULL DEFAULT '',
  reset_ts {int} NOT NULL DEFAULT 0
);
CREATE TABLE settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

-- AI review of incidents (advisory, and the containment double-check).
CREATE TABLE ai_reviews (
  incident_id TEXT NOT NULL,
  purpose TEXT NOT NULL,
  status TEXT NOT NULL,
  model TEXT NOT NULL DEFAULT '',
  verdict TEXT NOT NULL DEFAULT '',
  confidence {int} NOT NULL DEFAULT 0,
  contain {bool} NOT NULL DEFAULT {false},
  summary TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '{}',
  error TEXT NOT NULL DEFAULT '',
  latency_ms {int} NOT NULL DEFAULT 0,
  created_ts {int} NOT NULL,
  PRIMARY KEY (incident_id, purpose)
);

-- Commands for agents, delivered in heartbeat answers (fleet-wide local
-- account lockout and restore).
CREATE TABLE agent_commands (
  id {serial},
  agent_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  arg TEXT NOT NULL,
  incident_id TEXT NOT NULL,
  status TEXT NOT NULL,
  result TEXT NOT NULL DEFAULT '',
  created_ts {int} NOT NULL,
  sent_ts {int} NOT NULL DEFAULT 0,
  done_ts {int} NOT NULL DEFAULT 0
);
CREATE INDEX agent_commands_agent ON agent_commands(agent_id, status);
CREATE INDEX agent_commands_incident ON agent_commands(incident_id);
";

/// Whether an incident is notified on its own (false once it is folded into
/// a cross-host group's summaries).
const V4: &str = "
ALTER TABLE incidents ADD COLUMN notify_self {bool} NOT NULL DEFAULT {true};
-- When the newest settings changed (agent command fan-out, ...).
INSERT INTO settings(key, value) VALUES('commands_version', '0') ON CONFLICT(key) DO NOTHING;
";

/// Highest severity a group has really paged anyone for.
const V5: &str = "
ALTER TABLE incident_groups ADD COLUMN notified_rank {int} NOT NULL DEFAULT -1;
";

/// Hash of the secret an agent enrolled with (to answer a repeat).
const V6: &str = "
ALTER TABLE agent_keys ADD COLUMN enroll_proof TEXT NOT NULL DEFAULT '';
";

/// Whose lock is on the account ('', trying, unsure, ours, theirs). A lockout
/// under way during the upgrade may have taken effect.
const V7: &str = "
ALTER TABLE directory_actions ADD COLUMN prior TEXT NOT NULL DEFAULT '';
UPDATE directory_actions SET prior = 'unsure' WHERE status = 'pending' AND attempts > 0;
";

/// Enrollments waiting for an administrator (server.enrollment = "approval").
/// One row per agent id and installation (the hash of its enrollment proof).
const V8: &str = "
CREATE TABLE enroll_requests (
  agent_id TEXT NOT NULL,
  proof TEXT NOT NULL,
  hostname TEXT NOT NULL DEFAULT '',
  os TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  first_ts {int} NOT NULL,
  last_ts {int} NOT NULL,
  PRIMARY KEY (agent_id, proof)
);
";

/// Fair notification queue, intake budgets, the fleet brake, and whether an
/// agent is armed.
const V9: &str = "
-- `lane`: whose notification this is. `turn`: when it is its turn, in
-- milliseconds; those of one lane are five minutes apart (see outbox.rs).
ALTER TABLE outbox ADD COLUMN lane TEXT NOT NULL DEFAULT '';
ALTER TABLE outbox ADD COLUMN turn {int} NOT NULL DEFAULT 0;
UPDATE outbox SET lane = COALESCE(
  (SELECT CASE WHEN i.source = 'agent' THEN 'a:' || i.agent_id ELSE '!upgrade' END
   FROM incidents i WHERE i.incident_id = outbox.incident_id), '!upgrade');
UPDATE outbox SET turn = q.first + q.n * 300000 FROM (
  SELECT id, MIN(created_ts) OVER (PARTITION BY notifier, lane) * 1000 AS first,
         ROW_NUMBER() OVER (PARTITION BY notifier, lane ORDER BY id) - 1 AS n FROM outbox
) q WHERE q.id = outbox.id;
-- With all that decides whether a row is due: rows that wait for a broken or
-- paused notifier are passed over without being read.
CREATE INDEX outbox_turn ON outbox(turn, id, next_ms, lease_ms, notifier);
CREATE INDEX outbox_lane ON outbox(notifier, lane, turn);

-- Notifiers that asked for fewer requests (HTTP 429).
CREATE TABLE notifier_pauses (
  notifier TEXT PRIMARY KEY,
  until_ms {int} NOT NULL,
  -- One delivery at a time until then.
  careful_ms {int} NOT NULL,
  -- When it began to refuse requests, without a quiet spell since.
  since_ms {int} NOT NULL,
  strikes {int} NOT NULL DEFAULT 0
);

-- What each agent (or address of unknown agents) sent in the current hour.
CREATE TABLE intake (
  scope TEXT PRIMARY KEY,
  hour {int} NOT NULL,
  incidents {int} NOT NULL,
  bytes {int} NOT NULL
);

-- Hosts the fleet brake let through, and those it held.
CREATE TABLE fleet_brake (
  agent_id TEXT NOT NULL,
  held {bool} NOT NULL,
  incident_id TEXT NOT NULL,
  hostname TEXT NOT NULL DEFAULT '',
  rules TEXT NOT NULL DEFAULT '',
  ts {int} NOT NULL,
  -- When the report (fleet.containment_held) this host is listed in began.
  report_ts {int} NOT NULL DEFAULT 0,
  PRIMARY KEY (agent_id, held)
);

-- 'yes', 'no', '' when the agent does not say, '?' when not heard yet.
ALTER TABLE agents ADD COLUMN armed TEXT NOT NULL DEFAULT '';
";

const V10: &str = "
-- Attacker addresses sent to CrowdSec as bans, and bans taken back.
CREATE TABLE ip_bans (
  id {serial},
  incident_id TEXT NOT NULL,
  address TEXT NOT NULL,
  rule TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  status TEXT NOT NULL,
  attempts {int} NOT NULL DEFAULT 0,
  next_ms {int} NOT NULL DEFAULT 0,
  lease_ms {int} NOT NULL DEFAULT 0,
  -- The id CrowdSec gave the alert, and when the ban runs out.
  remote_id TEXT NOT NULL DEFAULT '',
  until_ts {int} NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'system',
  created_ts {int} NOT NULL,
  updated_ts {int} NOT NULL
);
CREATE INDEX ip_bans_incident ON ip_bans(incident_id);
CREATE INDEX ip_bans_due ON ip_bans(status, next_ms);
CREATE INDEX ip_bans_address ON ip_bans(address, created_ts);

-- Where operators and agents connect from: never banned.
CREATE TABLE known_addresses (
  address TEXT NOT NULL,
  kind TEXT NOT NULL,
  who TEXT NOT NULL,
  last_ts {int} NOT NULL,
  PRIMARY KEY (address, kind, who)
);
CREATE INDEX known_addresses_who ON known_addresses(kind, who);
CREATE INDEX known_addresses_ts ON known_addresses(last_ts);
";

/// Paths that an agent watches only in part.
const V11: &str = "
-- As JSON (`PartlyWatched`), '' when the agent does not say, '?' when not
-- heard yet.
ALTER TABLE agents ADD COLUMN partly_watched TEXT NOT NULL DEFAULT '';
";

/// Hosts that nobody watches any more, and planned work.
const V12: &str = "
-- `last_seen` as it was when it was last told that this host has gone quiet.
ALTER TABLE agents ADD COLUMN quiet_seen {int} NOT NULL DEFAULT 0;
-- Until when it may be quiet without an alarm: 0 when it is always on.
ALTER TABLE agents ADD COLUMN quiet_ok_until {int} NOT NULL DEFAULT 0;
-- When the planned work on it ends (`tripvex-agent disarm --for`): 0 for
-- none, -1 when not heard yet.
ALTER TABLE agents ADD COLUMN work_until {int} NOT NULL DEFAULT 0;
-- When its agent was started, as far as it said so.
ALTER TABLE agents ADD COLUMN started_ts {int} NOT NULL DEFAULT 0;
-- When Tripvex cut the host off, and how ('isolate' or 'shutdown'): 0 as soon
-- as it is heard of again.
ALTER TABLE agents ADD COLUMN cut_ts {int} NOT NULL DEFAULT 0;
-- How many seconds its agent had things to do before a shutdown.
ALTER TABLE agents ADD COLUMN cut_takes {int} NOT NULL DEFAULT 0;
ALTER TABLE agents ADD COLUMN cut_by TEXT NOT NULL DEFAULT '';
-- Those that have been quiet since before the upgrade are not told of.
UPDATE agents SET quiet_seen = last_seen WHERE status <> 'online';
";

pub const LATEST: i64 = 12;

fn render(sql: &str, d: Dialect) -> String {
    let (int, serial, boolean, f, t) = match d {
        Dialect::Sqlite => (
            "INTEGER",
            "INTEGER PRIMARY KEY AUTOINCREMENT",
            "INTEGER",
            "0",
            "1",
        ),
        Dialect::Postgres => (
            "BIGINT",
            "BIGSERIAL PRIMARY KEY",
            "BOOLEAN",
            "FALSE",
            "TRUE",
        ),
    };
    sql.replace("{int}", int)
        .replace("{serial}", serial)
        .replace("{bool}", boolean)
        .replace("{false}", f)
        .replace("{true}", t)
}

pub(crate) fn script(version: i64, d: Dialect) -> String {
    match (version, d) {
        (1, _) => render(V1, d),
        (2, Dialect::Sqlite) => format!("{}{}", render(V2, d), V2_SQLITE),
        (2, Dialect::Postgres) => render(V2, d),
        (3, _) => render(V3, d),
        (4, _) => render(V4, d),
        (5, _) => render(V5, d),
        (6, _) => render(V6, d),
        (7, _) => render(V7, d),
        (8, _) => render(V8, d),
        (9, _) => render(V9, d),
        (10, _) => render(V10, d),
        (11, _) => render(V11, d),
        (12, _) => render(V12, d),
        _ => String::new(),
    }
}

pub fn run(store: &Store) -> Result<(), String> {
    let d = store.dialect();
    store.tx(|tx| {
        tx.lock(locks::MIGRATE)?;
        tx.batch(&render(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version {int} PRIMARY KEY, applied_ts {int} NOT NULL);",
            d,
        ))
    })?;
    let current = version(store)?;
    if current > LATEST {
        return Err(format!(
            "the database schema is version {} but this tripvex-server only knows up to {}: upgrade the server binary",
            current, LATEST
        ));
    }
    for v in 1..=LATEST {
        store.tx(|tx| {
            tx.lock(locks::MIGRATE)?;
            if tx
                .one(
                    "SELECT version FROM schema_migrations WHERE version = $1",
                    p![v],
                )?
                .is_some()
            {
                return Ok(());
            }
            tx.batch(&script(v, d))
                .map_err(|e| format!("schema migration {}: {}", v, e))?;
            tx.exec(
                "INSERT INTO schema_migrations(version, applied_ts) VALUES($1, $2)",
                p![v, crate::clock::now()],
            )?;
            crate::info!("database schema migrated to version {}", v);
            Ok(())
        })?;
    }
    Ok(())
}

pub fn version(store: &Store) -> Result<i64, String> {
    store.tx(|tx| {
        Ok(tx
            .one(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                p![],
            )?
            .map_or(0, |r| r.int(0)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{Location, Options};

    #[test]
    fn fresh_database_reaches_latest() {
        let s = Store::memory();
        assert_eq!(version(&s).unwrap(), LATEST);
        // Running again is a no-op.
        run(&s).unwrap();
        assert_eq!(version(&s).unwrap(), LATEST);
    }

    /// A server that was used with schema 9 goes on with what it had.
    #[test]
    fn address_bans_are_added_to_an_existing_database() {
        let s = Store::memory();
        s.tx(|tx| {
            tx.batch("DROP TABLE ip_bans; DROP TABLE known_addresses; ALTER TABLE agents DROP COLUMN partly_watched;
                      ALTER TABLE agents DROP COLUMN quiet_seen; ALTER TABLE agents DROP COLUMN quiet_ok_until; ALTER TABLE agents DROP COLUMN work_until;
                      ALTER TABLE agents DROP COLUMN started_ts; ALTER TABLE agents DROP COLUMN cut_ts; ALTER TABLE agents DROP COLUMN cut_takes; ALTER TABLE agents DROP COLUMN cut_by;
                      INSERT INTO agents(id, first_seen, last_seen, status) VALUES('off', 1, 77, 'stopped'), ('on', 1, 77, 'online'); DELETE FROM schema_migrations WHERE version >= 10;")?;
            tx.exec("INSERT INTO incidents(incident_id, agent_id, hostname, first_ts, last_ts, severity, sev_rank, summary, test, phases, source) VALUES('i', 'a', 'h', 1, 1, 'high', 3, 's', $1, 'detected', 'agent')", p![false])
        })
        .unwrap();
        assert_eq!(version(&s).unwrap(), 9);
        run(&s).unwrap();
        assert_eq!(version(&s).unwrap(), LATEST);
        let d = s.tx(|tx| crate::db::get_incident(tx, "i")).unwrap();
        assert_eq!(d.unwrap()["address_bans"], serde_json::json!([]));
        // Hosts that were off already raise no alarm because of the upgrade.
        let quiet = s
            .tx(|tx| {
                tx.query(
                    "SELECT quiet_seen, quiet_ok_until FROM agents ORDER BY id",
                    p![],
                )
            })
            .unwrap();
        let quiet: Vec<_> = quiet.iter().map(|r| (r.int(0), r.int(1))).collect();
        assert_eq!(quiet, [(77, 0), (0, 0)]);
        // An older server than the database says what to do.
        s.tx(|tx| {
            tx.exec(
                "INSERT INTO schema_migrations VALUES($1, 1)",
                p![LATEST + 1],
            )
        })
        .unwrap();
        let e = run(&s).unwrap_err();
        assert!(e.contains("upgrade the server binary"), "{}", e);
    }

    /// A lockout under way while the server is upgraded may have taken effect:
    /// a restore must be able to undo it.
    #[test]
    fn lockouts_under_way_survive_the_upgrade() {
        let dir = std::env::temp_dir().join(format!("tripvex-mig7-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v6.db");
        {
            let c = rusqlite::Connection::open(&path).unwrap();
            c.execute_batch("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_ts INTEGER NOT NULL);").unwrap();
            for v in 1..=6 {
                c.execute_batch(&script(v, Dialect::Sqlite)).unwrap();
                c.execute("INSERT INTO schema_migrations VALUES(?1, 1)", [v])
                    .unwrap();
            }
            for (login, status, attempts) in [
                ("tried", "pending", 1),
                ("new", "pending", 0),
                ("old", "done", 1),
            ] {
                c.execute(
                    "INSERT INTO directory_actions(incident_id, directory, account, login, action, status, next_ms, actor, created_ts, updated_ts, attempts)
                     VALUES('i', 'd', ?1, ?1, 'disable', ?2, 0, 's', 1, 1, ?3)",
                    rusqlite::params![login, status, attempts],
                )
                .unwrap();
            }
        }
        let s = Store::open(
            &Location::Sqlite(path.to_string_lossy().into()),
            &Options {
                pool_size: 1,
                ca_file: None,
            },
        )
        .unwrap();
        let got: Vec<(String, String)> = s
            .tx(|tx| {
                Ok(tx
                    .query(
                        "SELECT login, prior FROM directory_actions ORDER BY login",
                        p![],
                    )?
                    .iter()
                    .map(|r| (r.text(0), r.text(1)))
                    .collect())
            })
            .unwrap();
        let want = [("new", ""), ("old", ""), ("tried", "unsure")];
        assert_eq!(got, want.map(|(a, b)| (a.to_string(), b.to_string())));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Notifications waiting while the server is upgraded keep their place in
    /// line, now with their own agent's.
    #[test]
    fn queued_notifications_get_lanes_and_turns() {
        let dir = std::env::temp_dir().join(format!("tripvex-mig9-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v8.db");
        {
            let c = rusqlite::Connection::open(&path).unwrap();
            c.execute_batch("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_ts INTEGER NOT NULL);").unwrap();
            for v in 1..=8 {
                c.execute_batch(&script(v, Dialect::Sqlite)).unwrap();
                c.execute("INSERT INTO schema_migrations VALUES(?1, 1)", [v])
                    .unwrap();
            }
            for (id, agent, source) in [
                ("n1", "noisy", "agent"),
                ("n2", "noisy", "agent"),
                ("q", "quiet", "agent"),
                ("offline-1", "gone", "server"),
            ] {
                c.execute(
                    "INSERT INTO incidents(incident_id, agent_id, first_ts, last_ts, severity, sev_rank, source) VALUES(?1, ?2, 1, 1, 'high', 3, ?3)",
                    [id, agent, source],
                )
                .unwrap();
            }
            for id in ["n1", "n2", "q", "offline-1", "pruned"] {
                c.execute(
                    "INSERT INTO outbox(notifier, incident_id, phase, payload, next_ms, created_ts) VALUES('pd', ?1, 'detected', '{}', 0, 1)",
                    [id],
                )
                .unwrap();
            }
        }
        let s = Store::open(
            &Location::Sqlite(path.to_string_lossy().into()),
            &Options {
                pool_size: 1,
                ca_file: None,
            },
        )
        .unwrap();
        let got: Vec<(String, String, i64)> = s
            .tx(|tx| {
                Ok(tx
                    .query(
                        "SELECT incident_id, lane, turn FROM outbox ORDER BY turn, id",
                        p![],
                    )?
                    .iter()
                    .map(|r| (r.text(0), r.text(1), r.int(2)))
                    .collect())
            })
            .unwrap();
        let want = [
            ("n1", "a:noisy", 1000),
            ("q", "a:quiet", 1000),
            ("offline-1", "!upgrade", 1000),
            ("n2", "a:noisy", 301_000),
            ("pruned", "!upgrade", 301_000),
        ];
        assert_eq!(got, want.map(|(a, b, n)| (a.to_string(), b.to_string(), n)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn adopts_a_database_from_the_first_release() {
        let dir = std::env::temp_dir().join(format!("tripvex-migrate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("old.db");
        {
            // The schema exactly as release 0.1 created it, with some data.
            let c = rusqlite::Connection::open(&path).unwrap();
            c.execute_batch(&render(V1, Dialect::Sqlite)).unwrap();
            c.execute_batch(
                "INSERT INTO counters(key, value) VALUES('events', 7);
                 INSERT INTO incidents(incident_id, agent_id, first_ts, last_ts, severity, sev_rank) VALUES('i1', 'a1', 1, 1, 'critical', 4);
                 INSERT INTO events(incident_id, seq, phase, ts, received_ts, body)
                   VALUES('i1', 1, 'detected', 1, 1, '{\"findings\":[{\"rule\":\"proc.reverse_shell\",\"severity\":\"critical\"}]}');",
            )
            .unwrap();
        }
        let s = Store::open(
            &Location::Sqlite(path.to_string_lossy().into()),
            &Options {
                pool_size: 1,
                ca_file: None,
            },
        )
        .unwrap();
        assert_eq!(version(&s).unwrap(), LATEST);
        let (events, rules) = s
            .tx(|tx| {
                let e = tx
                    .one(
                        "SELECT CAST(SUM(value) AS BIGINT) FROM counters WHERE key = 'events'",
                        p![],
                    )?
                    .unwrap()
                    .int(0);
                let r = tx
                    .one(
                        "SELECT rule FROM incident_rules WHERE incident_id = 'i1'",
                        p![],
                    )?
                    .unwrap()
                    .text(0);
                Ok((e, r))
            })
            .unwrap();
        assert_eq!(events, 7, "counters survive the re-shard");
        assert_eq!(rules, "proc.reverse_shell", "old incidents are backfilled");
        drop(s);

        // A schema from the future is refused.
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute("INSERT INTO schema_migrations VALUES(99, 0)", [])
            .unwrap();
        drop(c);
        let err = Store::open(
            &Location::Sqlite(path.to_string_lossy().into()),
            &Options {
                pool_size: 1,
                ca_file: None,
            },
        )
        .err()
        .unwrap();
        assert!(err.contains("upgrade the server"), "{}", err);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
