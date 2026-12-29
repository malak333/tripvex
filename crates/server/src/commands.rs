//! Commands for agents, delivered in heartbeat answers.
//!
//! Used to release an isolated host from the dashboard (`release_host`, as
//! `tripvex-agent release` on its console), and for fleet-wide local account
//! lockout (directory type `fleet`): when an account is cut off on one host, the same local account is locked on
//! every other host, because an attacker who has its password or SSH key can
//! use it wherever it exists. Accounts that live in no directory need this
//! to be cut off "everywhere".
//!
//! Commands only go to agents that authenticate with their own key, and are
//! signed with that key, so neither another host nor someone in the middle
//! can make an agent lock accounts. Each agent applies its own safety rules
//! (never root / uid 0, never `response.never_lock`, only accounts that
//! exist there) and reports back. Lock and unlock commands not acknowledged
//! within ten minutes are sent again.
//!
//! A release is sent once. It undoes whatever isolates the host at that
//! moment, so a second delivery minutes later could undo a newer isolation
//! that nobody has looked at. Without an answer it is shown as `unanswered`,
//! and a person decides whether to ask again.

use crate::p;
use crate::store::Tx;
use serde_json::{json, Value};
use tripvex_common::Command;

pub const LOCK: &str = "lock_account";
pub const UNLOCK: &str = "unlock_account";
pub const RELEASE: &str = "release_host";
/// `release_host` arguments: as `tripvex-agent release`, without and with
/// `--keep-accounts`.
pub const UNLOCK_ACCOUNTS: &str = "unlock_accounts";
pub const KEEP_ACCOUNTS: &str = "keep_accounts";
const RESEND_SECS: u64 = 600;
/// How long a host has to answer a release before another can be asked for.
/// It acts at once, up to 0.5.0 after its next pass, and reports within seconds.
const RELEASE_ANSWER_SECS: u64 = 90;
/// Shown for a release that the host was sent and did not answer.
pub const UNANSWERED: &str = "unanswered";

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

/// A release's status as people see it. A late answer still replaces it.
pub fn release_status(status: String, sent_ts: u64, now: u64) -> String {
    if !matches!(status.as_str(), "sent" | "recalled") {
        return status;
    }
    // (`abs_diff`: sent by a server whose clock is, or was, ahead.)
    if now.abs_diff(sent_ts) >= RELEASE_ANSWER_SECS {
        UNANSWERED.to_string()
    } else {
        "sent".to_string()
    }
}

/// Why a release could not be queued.
#[derive(Debug, PartialEq)]
pub enum NoRelease {
    NoIncident,
    /// The host's agent has no key of its own, so cannot take commands.
    NoKey,
    Blocked,
    /// One is already on its way to this host.
    Waiting,
}

/// Ask the host of `incident` to undo its isolation. Returns its agent id.
pub fn queue_release(
    tx: &mut dyn Tx,
    incident: &str,
    keep_accounts: bool,
    now: u64,
) -> Result<Result<String, NoRelease>, String> {
    // Two responders at once: the second one sees the first one's release.
    tx.lock(crate::store::locks::RELEASE)?;
    let Some(r) = tx.one(
        "SELECT i.agent_id, a.status, EXISTS (SELECT 1 FROM agent_keys k WHERE k.agent_id = i.agent_id)
         FROM incidents i LEFT JOIN agents a ON a.id = i.agent_id WHERE i.incident_id = $1",
        p![incident],
    )?
    else {
        return Ok(Err(NoRelease::NoIncident));
    };
    let agent = r.text(0);
    queue_release_on(
        tx,
        agent,
        &r.text(1),
        r.boolean(2),
        incident,
        keep_accounts,
        now,
    )
}

/// Ask `agent` to undo its isolation, from the Agents tab. The command is
/// filed under the newest incident that isolated the host, if there is one.
pub fn queue_release_agent(
    tx: &mut dyn Tx,
    agent: &str,
    keep_accounts: bool,
    now: u64,
) -> Result<Result<(String, String), NoRelease>, String> {
    tx.lock(crate::store::locks::RELEASE)?;
    let Some(r) = tx.one(
        "SELECT a.status, EXISTS (SELECT 1 FROM agent_keys k WHERE k.agent_id = a.id),
                COALESCE((SELECT i.incident_id FROM incidents i WHERE i.agent_id = a.id AND i.test = FALSE
                            AND i.dry_run = FALSE AND i.response IN ('isolate', 'shutdown')
                          ORDER BY i.last_ts DESC LIMIT 1), '')
         FROM agents a WHERE a.id = $1",
        p![agent],
    )?
    else {
        return Ok(Err(NoRelease::NoIncident));
    };
    let incident = r.text(2);
    Ok(queue_release_on(
        tx,
        agent.to_string(),
        &r.text(0),
        r.boolean(1),
        &incident,
        keep_accounts,
        now,
    )?
    .map(|a| (a, incident)))
}

fn queue_release_on(
    tx: &mut dyn Tx,
    agent: String,
    status: &str,
    has_key: bool,
    incident: &str,
    keep_accounts: bool,
    now: u64,
) -> Result<Result<String, NoRelease>, String> {
    if status == "blocked" {
        return Ok(Err(NoRelease::Blocked));
    }
    if !has_key {
        return Ok(Err(NoRelease::NoKey));
    }
    if tx
        .one(
            "SELECT 1 FROM agent_commands WHERE agent_id = $1 AND kind = $2
             AND (status = 'pending' OR (status IN ('sent', 'recalled') AND sent_ts > $3 AND sent_ts < $4))",
            p![&agent, RELEASE, now.saturating_sub(RELEASE_ANSWER_SECS), now + RELEASE_ANSWER_SECS],
        )?
        .is_some()
    {
        return Ok(Err(NoRelease::Waiting));
    }
    let arg = if keep_accounts {
        KEEP_ACCOUNTS
    } else {
        UNLOCK_ACCOUNTS
    };
    tx.exec(
        "INSERT INTO agent_commands(agent_id, kind, arg, incident_id, status, created_ts)
         VALUES($1, $2, $3, $4, 'pending', $5)",
        p![&agent, RELEASE, arg, incident, now],
    )?;
    bump(tx)?;
    Ok(Ok(agent))
}

/// The releases asked for from this incident, newest first.
pub fn releases_for(tx: &mut dyn Tx, incident: &str, now: u64) -> Result<Vec<Value>, String> {
    Ok(tx
        .query(
            "SELECT c.agent_id, a.hostname, c.arg, c.status, c.result, c.created_ts, c.done_ts, c.sent_ts FROM agent_commands c
             LEFT JOIN agents a ON a.id = c.agent_id
             WHERE c.incident_id = $1 AND c.kind = $2 ORDER BY c.id DESC LIMIT 20",
            p![incident, RELEASE],
        )?
        .iter()
        .map(|r| {
            json!({"agent_id": r.text(0), "hostname": r.text(1), "keep_accounts": r.text(2) == KEEP_ACCOUNTS,
                   "status": release_status(r.text(3), r.int(7) as u64, now), "result": r.text(4),
                   "created_ts": r.int(5), "done_ts": r.int(6)})
        })
        .collect())
}

/// Agents with commands waiting (for the heartbeat fast path).
pub fn agents_with_work(tx: &mut dyn Tx, now: u64) -> Result<Vec<String>, String> {
    Ok(tx
        .query(
            "SELECT DISTINCT agent_id FROM agent_commands
             WHERE status = 'pending' OR (status = 'sent' AND sent_ts < $1 AND kind <> $2)",
            p![now.saturating_sub(RESEND_SECS), RELEASE],
        )?
        .iter()
        .map(|r| r.text(0))
        .collect())
}

/// Take up to 20 commands for an agent and mark them sent: the new ones, and
/// those it never acknowledged except releases.
pub fn take(
    tx: &mut dyn Tx,
    agent: &str,
    now: u64,
) -> Result<Vec<(i64, String, String, String)>, String> {
    Ok(tx
        .query(
            // A release is stored as recalled from the start: 0.5.0, beside this
            // server or after going back to it, sends whatever is `sent` again.
            "UPDATE agent_commands SET status = CASE WHEN kind = $4 THEN 'recalled' ELSE 'sent' END, sent_ts = $2
             WHERE id IN (SELECT id FROM agent_commands WHERE agent_id = $1
                          AND (status = 'pending' OR (status = 'sent' AND sent_ts < $3 AND kind <> $4)) ORDER BY id LIMIT 20)
             RETURNING id, kind, arg, incident_id",
            p![agent, now, now.saturating_sub(RESEND_SECS), RELEASE],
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
/// Returns the command's kind, if it was found.
pub fn finish(
    tx: &mut dyn Tx,
    agent: &str,
    id: i64,
    status: &str,
    result: &str,
    now: u64,
) -> Result<Option<String>, String> {
    let kind = tx
        .one(
            "UPDATE agent_commands SET status = $3, result = $4, done_ts = $5 WHERE id = $1 AND agent_id = $2 AND status IN ('sent', 'recalled')
             RETURNING kind",
            // A release reports a line per interface, route and account.
            p![id, agent, status, crate::util::trunc(result, 2000), now],
        )?
        .map(|r| r.text(0));
    // An agent that does not report isolation in its heartbeats (before
    // 0.3.2) is contained until this.
    if kind.as_deref() == Some(RELEASE) && status == "done" {
        tx.exec(
            "UPDATE agents SET status = 'online' WHERE id = $1 AND status = 'contained'",
            p![agent],
        )?;
    }
    Ok(kind)
}

pub fn summary_for(tx: &mut dyn Tx, incident: &str) -> Result<Value, String> {
    let counts: serde_json::Map<String, Value> = tx
        .query(
            "SELECT kind || ':' || status, COUNT(*) FROM agent_commands WHERE incident_id = $1 AND kind <> $2 GROUP BY kind, status",
            p![incident, RELEASE],
        )?
        .iter()
        .map(|r| (r.text(0), json!(r.int(1))))
        .collect();
    let rows: Vec<Value> = tx
        .query(
            "SELECT c.agent_id, a.hostname, c.kind, c.arg, c.status, c.result, c.done_ts FROM agent_commands c
             LEFT JOIN agents a ON a.id = c.agent_id
             WHERE c.incident_id = $1 AND c.kind <> $2 AND c.status IN ('done', 'failed') ORDER BY c.id LIMIT 200",
            p![incident, RELEASE],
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
                crate::agentkeys::enroll(tx, id, &Default::default(), "", false, 100)?;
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
                finish(tx, "db-01", got[0].0, "done", "x", 103)?.is_none(),
                "only the addressee can finish it"
            );
            assert_eq!(
                finish(tx, "web-02", got[0].0, "done", "locked", 103)?.as_deref(),
                Some(LOCK)
            );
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
            // A release goes to the incident's own host, once at a time,
            // and is not an account lockout.
            tx.exec(
                "INSERT INTO incidents(incident_id, agent_id, first_ts, last_ts, severity, sev_rank)
                 VALUES('inc-r', 'web-01', 1, 1, 'critical', 4), ('inc-l', 'legacy', 1, 1, 'critical', 4),
                       ('inc-b', 'bad', 1, 1, 'critical', 4)",
                p![],
            )?;
            assert_eq!(
                queue_release(tx, "inc-r", true, 500)?,
                Ok("web-01".to_string())
            );
            assert_eq!(queue_release(tx, "inc-r", false, 501)?, Err(NoRelease::Waiting));
            assert_eq!(queue_release(tx, "inc-l", false, 501)?, Err(NoRelease::NoKey));
            assert_eq!(queue_release(tx, "inc-b", false, 501)?, Err(NoRelease::Blocked));
            assert_eq!(queue_release(tx, "nope", false, 501)?, Err(NoRelease::NoIncident));
            let r = take(tx, "web-01", 502)?;
            assert_eq!(r.len(), 1);
            assert_eq!((r[0].1.as_str(), r[0].2.as_str()), (RELEASE, KEEP_ACCOUNTS));
            assert_eq!(
                finish(tx, "web-01", r[0].0, "done", "ok", 503)?.as_deref(),
                Some(RELEASE)
            );
            assert!(queue_release(tx, "inc-r", false, 504)?.is_ok(), "answered");
            let rel = releases_for(tx, "inc-r", 504)?;
            assert_eq!(rel.len(), 2);
            assert_eq!((&rel[0]["status"], &rel[0]["keep_accounts"]), (&json!("pending"), &json!(false)));
            assert_eq!((&rel[1]["status"], &rel[1]["result"]), (&json!("done"), &json!("ok")));
            assert!(summary_for(tx, "inc-r")?["counts"].as_object().unwrap().is_empty());
            let c = sign("k", 7, LOCK, "deploy", "inc-1");
            assert_eq!(
                c.sig,
                tripvex_common::sign::hmac_hex(b"k", b"7|lock_account|deploy|inc-1")
            );
            Ok(())
        })
        .unwrap();
    }

    /// The host was restarted just as its release arrived, so nobody
    /// answered. Sent again ten minutes later, the release undid a newer
    /// isolation; and until then no other could be asked for.
    #[test]
    fn an_unanswered_release_is_not_sent_again() {
        let s = Store::memory();
        s.tx(|tx| {
            let a = AgentInfo {
                id: "web-01".into(),
                ..Default::default()
            };
            upsert_agent(tx, &a, 100, "online", None)?;
            crate::agentkeys::enroll(tx, "web-01", &Default::default(), "", false, 100)?;
            tx.exec(
                "INSERT INTO incidents(incident_id, agent_id, first_ts, last_ts, severity, sev_rank)
                 VALUES('inc-1', 'web-01', 1, 1, 'critical', 4)",
                p![],
            )?;
            let shown = |tx: &mut dyn Tx, now| -> Result<Vec<String>, String> {
                Ok(releases_for(tx, "inc-1", now)?
                    .iter()
                    .map(|r| r["status"].as_str().unwrap_or_default().to_string())
                    .collect())
            };
            // Waiting for a host that is away is not the same: it was never sent.
            assert!(queue_release(tx, "inc-1", false, 1000)?.is_ok());
            assert_eq!(shown(tx, 9000)?, ["pending"]);
            assert_eq!(
                queue_release(tx, "inc-1", false, 9000)?,
                Err(NoRelease::Waiting)
            );
            assert_eq!(agents_with_work(tx, 9000)?, ["web-01"]);

            let first = take(tx, "web-01", 9000)?;
            assert_eq!(first.len(), 1);
            let last = 9000 + RELEASE_ANSWER_SECS - 1;
            assert_eq!(shown(tx, last)?, ["sent"]);
            assert_eq!(
                queue_release(tx, "inc-1", false, last)?,
                Err(NoRelease::Waiting)
            );

            // No answer: people see it, and it never goes out by itself.
            let after = 9000 + RELEASE_ANSWER_SECS;
            assert_eq!(shown(tx, after)?, [UNANSWERED]);
            let long = 9000 + 10 * RESEND_SECS;
            assert!(agents_with_work(tx, long)?.is_empty());
            assert!(take(tx, "web-01", long)?.is_empty());
            // Nor from 0.5.0, which sends whatever is `sent` again.
            assert!(tx
                .one("SELECT 1 FROM agent_commands WHERE status = 'sent'", p![])?
                .is_none());
            // Sent by a server whose clock was ahead: it does not block for longer.
            assert_eq!(
                release_status("recalled".into(), 9000 + 600, 9000),
                UNANSWERED
            );

            // Asking again works, and sends only the new one.
            assert!(queue_release(tx, "inc-1", false, after)?.is_ok());
            let second = take(tx, "web-01", after)?;
            assert_eq!(second.len(), 1);
            assert_ne!(second[0].0, first[0].0);
            assert_eq!(shown(tx, after)?, ["sent", UNANSWERED]);

            // An answer that comes late is still taken.
            finish(tx, "web-01", first[0].0, "done", "reconnected", after + 1)?;
            assert_eq!(shown(tx, after + 1)?, ["sent", "done"]);

            // Other commands are sent again as before.
            fan_out(tx, "inc-1", "", LOCK, "deploy", after)?;
            assert_eq!(take(tx, "web-01", after)?.len(), 1);
            let again = take(tx, "web-01", after + RESEND_SECS + 1)?;
            assert_eq!(again.len(), 1);
            assert_eq!(again[0].1, LOCK);
            Ok(())
        })
        .unwrap();
    }
}
