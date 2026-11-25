//! Commands for agents, delivered in heartbeat answers.
//!
//! Used for fleet-wide local account lockout (directory type `fleet`): when
//! an account is cut off on one host, the same local account is locked on
//! every other host, because an attacker who has its password or SSH key can
//! use it wherever it exists. Accounts that live in no directory need this
//! to be cut off "everywhere".
//!
//! Commands only go to agents that authenticate with their own key, and are
//! signed with that key, so neither another host nor someone in the middle
//! can make an agent lock accounts. Each agent applies its own safety rules
//! (never root / uid 0, never `response.never_lock`, only accounts that
//! exist there) and reports back. Commands not acknowledged within ten
//! minutes are sent again.

use crate::p;
use crate::store::Tx;
use serde_json::{json, Value};
use tripvex_common::Command;

pub const LOCK: &str = "lock_account";
pub const UNLOCK: &str = "unlock_account";
const RESEND_SECS: u64 = 600;

/// Marker that changes whenever commands are queued, so servers know when
/// to re-read the waiting set instead of scanning it constantly.
pub fn version(tx: &mut dyn Tx) -> Result<String, String> {
    Ok(tx
        .one(
            "SELECT value FROM settings WHERE key = 'commands_version'",
            p![],
        )?
        .map(|r| r.text(0))
        .unwrap_or_default())
}

fn bump(tx: &mut dyn Tx) -> Result<(), String> {
    let v = crate::util::random_token()?;
    tx.exec(
        "INSERT INTO settings(key, value) VALUES('commands_version', $1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        p![v],
    )?;
    Ok(())
}

/// Queue `kind` for every known agent except `exclude`. Returns how many.
pub fn fan_out(
    tx: &mut dyn Tx,
    incident: &str,
    exclude: &str,
    kind: &str,
    arg: &str,
    now: u64,
) -> Result<u64, String> {
    let n = tx.exec(
        "INSERT INTO agent_commands(agent_id, kind, arg, incident_id, status, created_ts)
         SELECT id, $1, $2, $3, 'pending', $4 FROM agents WHERE id <> $5",
        p![kind, arg, incident, now, exclude],
    )?;
    bump(tx)?;
    Ok(n)
}

/// Undo a fleet lockout only where it actually happened.
pub fn fan_out_unlock(tx: &mut dyn Tx, incident: &str, arg: &str, now: u64) -> Result<u64, String> {
    let n = tx.exec(
        "INSERT INTO agent_commands(agent_id, kind, arg, incident_id, status, created_ts)
         SELECT agent_id, $1, arg, incident_id, 'pending', $2 FROM agent_commands
         WHERE incident_id = $3 AND kind = $4 AND arg = $5 AND status = 'done'",
        p![UNLOCK, now, incident, LOCK, arg],
    )?;
    bump(tx)?;
    Ok(n)
}

/// Agents with commands waiting (for the heartbeat fast path).
pub fn agents_with_work(tx: &mut dyn Tx, now: u64) -> Result<Vec<String>, String> {
    Ok(tx
        .query(
            "SELECT DISTINCT agent_id FROM agent_commands
             WHERE status = 'pending' OR (status = 'sent' AND sent_ts < $1)",
            p![now.saturating_sub(RESEND_SECS)],
        )?
        .iter()
        .map(|r| r.text(0))
        .collect())
}

/// Take up to 20 commands for an agent and mark them sent.
pub fn take(
    tx: &mut dyn Tx,
    agent: &str,
    now: u64,
) -> Result<Vec<(i64, String, String, String)>, String> {
    Ok(tx
        .query(
            "UPDATE agent_commands SET status = 'sent', sent_ts = $2
             WHERE id IN (SELECT id FROM agent_commands WHERE agent_id = $1
                          AND (status = 'pending' OR (status = 'sent' AND sent_ts < $3)) ORDER BY id LIMIT 20)
             RETURNING id, kind, arg, incident_id",
            p![agent, now, now.saturating_sub(RESEND_SECS)],
        )?
        .iter()
        .map(|r| (r.int(0), r.text(1), r.text(2), r.text(3)))
        .collect())
}

pub fn sign(key: &str, id: i64, kind: &str, arg: &str, incident: &str) -> Command {
    let mut c = Command {
        id,
        kind: kind.to_string(),
        arg: arg.to_string(),
        incident_id: incident.to_string(),
        sig: String::new(),
    };
    c.sig = tripvex_common::sign::hmac_hex(key.as_bytes(), c.payload().as_bytes());
    c
}

/// Record an agent's result. Only the agent the command was for can.
pub fn finish(
    tx: &mut dyn Tx,
    agent: &str,
    id: i64,
    status: &str,
    result: &str,
    now: u64,
) -> Result<bool, String> {
    Ok(tx.exec(
        "UPDATE agent_commands SET status = $3, result = $4, done_ts = $5 WHERE id = $1 AND agent_id = $2",
        p![id, agent, status, crate::util::trunc(result, 500), now],
    )? > 0)
}

pub fn summary_for(tx: &mut dyn Tx, incident: &str) -> Result<Value, String> {
    let counts: serde_json::Map<String, Value> = tx
        .query(
            "SELECT kind || ':' || status, COUNT(*) FROM agent_commands WHERE incident_id = $1 GROUP BY kind, status",
            p![incident],
        )?
        .iter()
        .map(|r| (r.text(0), json!(r.int(1))))
        .collect();
    let rows: Vec<Value> = tx
        .query(
            "SELECT c.agent_id, a.hostname, c.kind, c.arg, c.status, c.result, c.done_ts FROM agent_commands c
             LEFT JOIN agents a ON a.id = c.agent_id
             WHERE c.incident_id = $1 AND c.status IN ('done', 'failed') ORDER BY c.id LIMIT 200",
            p![incident],
        )?
        .iter()
        .map(|r| {
            json!({"agent_id": r.text(0), "hostname": r.text(1), "kind": r.text(2), "account": r.text(3),
                   "status": r.text(4), "result": r.text(5), "done_ts": r.int(6)})
        })
        .collect();
    Ok(json!({ "counts": counts, "results": rows }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::upsert_agent;
    use crate::store::Store;
    use tripvex_common::AgentInfo;

    #[test]
    fn fan_out_deliver_finish_and_undo() {
        let s = Store::memory();
        s.tx(|tx| {
            for id in ["web-01", "web-02", "db-01"] {
                upsert_agent(
                    tx,
                    &AgentInfo {
                        id: id.into(),
                        ..Default::default()
                    },
                    100,
                    "online",
                    None,
                )?;
            }
            let v0 = version(tx)?;
            assert_eq!(fan_out(tx, "inc-1", "web-01", LOCK, "deploy", 100)?, 2);
            assert_ne!(version(tx)?, v0, "queuing commands changes the version");
            let mut with: Vec<String> = agents_with_work(tx, 100)?;
            with.sort();
            assert_eq!(with, ["db-01", "web-02"]);
            let got = take(tx, "web-02", 101)?;
            assert_eq!(got.len(), 1);
            assert!(take(tx, "web-02", 102)?.is_empty(), "sent once...");
            assert_eq!(
                take(tx, "web-02", 102 + RESEND_SECS)?.len(),
                1,
                "...and again if never acknowledged"
            );
            assert!(
                !finish(tx, "db-01", got[0].0, "done", "x", 103)?,
                "only the addressee can finish it"
            );
            assert!(finish(tx, "web-02", got[0].0, "done", "locked", 103)?);
            let d = take(tx, "db-01", 104)?;
            finish(tx, "db-01", d[0].0, "skipped", "no such account", 104)?;
            // Restoring unlocks only where the lock happened.
            assert_eq!(fan_out_unlock(tx, "inc-1", "deploy", 200)?, 1);
            let s = summary_for(tx, "inc-1")?;
            assert_eq!(s["counts"]["lock_account:done"], 1);
            assert_eq!(s["counts"]["unlock_account:pending"], 1);
            let c = sign("k", 7, LOCK, "deploy", "inc-1");
            assert_eq!(
                c.sig,
                tripvex_common::sign::hmac_hex(b"k", b"7|lock_account|deploy|inc-1")
            );
            Ok(())
        })
        .unwrap();
    }
}
