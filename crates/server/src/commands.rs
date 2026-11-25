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
         SELECT a.id, $1, $2, $3, 'pending', $4 FROM agents a WHERE a.id <> $5 AND a.status <> 'blocked'
           -- Only hosts that can take commands; and once, if this is retried.
           AND EXISTS (SELECT 1 FROM agent_keys k WHERE k.agent_id = a.id)
           AND NOT EXISTS (SELECT 1 FROM agent_commands c WHERE c.agent_id = a.id AND c.incident_id = $3
                           AND c.kind = $1 AND c.arg = $2)",
        p![kind, arg, incident, now, exclude],
    )?;
    bump(tx)?;
    Ok(n)
}

/// Undo a fleet lockout only where it actually happened.
pub fn fan_out_unlock(tx: &mut dyn Tx, incident: &str, arg: &str, now: u64) -> Result<u64, String> {
    let n = tx.exec(
        "INSERT INTO agent_commands(agent_id, kind, arg, incident_id, status, created_ts)
         SELECT agent_id, $1, arg, incident_id, 'pending', $2 FROM agent_commands l
         WHERE incident_id = $3 AND kind = $4 AND arg = $5 AND status IN ('done', 'recalled')
           -- Once, if this is retried; again where it failed.
           AND NOT EXISTS (SELECT 1 FROM agent_commands u WHERE u.agent_id = l.agent_id
                           AND u.incident_id = $3 AND u.kind = $1 AND u.arg = $5
                           AND u.status <> 'failed')",
        p![UNLOCK, now, incident, LOCK, arg],
    )?;
    bump(tx)?;
    Ok(n)
}

/// Drop locks that no host has picked up yet (the incident was restored).
pub fn cancel_locks(tx: &mut dyn Tx, incident: &str, now: u64) -> Result<u64, String> {
    tx.exec(
        // Delivered but unanswered: recalled, never sent again, and undone.
        "UPDATE agent_commands SET status = CASE WHEN status = 'pending' THEN 'cancelled' ELSE 'recalled' END, done_ts = $2
         WHERE incident_id = $1 AND kind = $3 AND status IN ('pending', 'sent')",
        p![incident, now, LOCK],
    )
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
        "UPDATE agent_commands SET status = $3, result = $4, done_ts = $5 WHERE id = $1 AND agent_id = $2 AND status IN ('sent', 'recalled')",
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
                crate::agentkeys::enroll(tx, id, "", "", 100)?;
            }
            // Cannot receive commands (no key), or must not (blocked).
            for (id, blocked) in [("legacy", false), ("bad", true)] {
                let a = AgentInfo {
                    id: id.into(),
                    ..Default::default()
                };
                upsert_agent(tx, &a, 100, "online", None)?;
                if blocked {
                    crate::agentkeys::block(tx, id, 100)?;
                }
            }
            let v0 = version(tx)?;
            assert_eq!(fan_out(tx, "inc-1", "web-01", LOCK, "deploy", 100)?, 2);
            assert_ne!(version(tx)?, v0, "queuing commands changes the version");
            assert_eq!(
                fan_out(tx, "inc-1", "web-01", LOCK, "deploy", 100)?,
                0,
                "a retried job does not send it twice"
            );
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
            // Restored while one lock is unanswered and one not yet fetched.
            fan_out(tx, "inc-2", "web-01", LOCK, "ops", 300)?;
            assert_eq!(take(tx, "web-02", 301)?.len(), 1);
            cancel_locks(tx, "inc-2", 302)?;
            assert_eq!(
                fan_out_unlock(tx, "inc-2", "ops", 303)?,
                1,
                "only the host that may have acted"
            );
            assert_eq!(fan_out_unlock(tx, "inc-2", "ops", 304)?, 0, "once");
            tx.exec(
                "UPDATE agent_commands SET status = 'failed' WHERE kind = $1 AND arg = 'ops'",
                p![UNLOCK],
            )?;
            assert_eq!(
                fan_out_unlock(tx, "inc-2", "ops", 305)?,
                1,
                "it failed there"
            );
            tx.exec(
                "DELETE FROM agent_commands WHERE kind = $1 AND status = 'failed'",
                p![UNLOCK],
            )?;
            let later = take(tx, "web-02", 302 + 2 * RESEND_SECS)?;
            assert!(
                later.iter().all(|c| c.1 == UNLOCK),
                "a recalled lock is never resent: {:?}",
                later
            );
            assert!(take(tx, "db-01", 400)?.iter().all(|c| c.2 != "ops"));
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
