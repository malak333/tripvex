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
//! A release undoes whatever isolates the host at that moment, so one that
//! arrives late could undo a newer isolation that nobody has looked at. It is
//! not sent once the host has reported another isolation, and sent again only
//! for 90 seconds. Without an answer it is then shown as `unanswered`, and a
//! person decides whether to ask again. For a host that does not report it
//! waits an hour: after that nobody expects the host to be reconnected
//! because of it.

use crate::p;
use crate::store::{Dialect, Tx};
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
/// Until then a release goes out again with each heartbeat that comes at
/// least this long after the first. It can get lost while the database fails
/// over: the server's answer then takes longer than the host waits. A host
/// carries out the same release only once.
const RELEASE_AGAIN_SECS: u64 = 10;
/// How long a release waits for its host to report.
pub const RELEASE_WAIT_SECS: u64 = 3600;
/// Commands handed out with one heartbeat answer.
pub const AT_ONCE: usize = 20;

/// An isolation the server heard of this shortly before a release was asked
/// for counts as newer: nobody has seen it by then, and the clocks of two
/// servers never agree to the second.
const UNSEEN_SECS: u64 = 5;

/// What `agent` has isolated itself for since `release` was asked for, other
/// than the incident that release is for. (By when the call about the
/// response came in: the others of an incident may come later.) `latest` is
/// `latest_time(now)`: nobody could ever release a host if incidents counted
/// that came in before the server's clock was set back.
fn isolated_since(agent: &str, release: &str, latest: &str) -> String {
    format!(
        "FROM incidents x JOIN events e ON e.incident_id = x.incident_id AND e.phase = 'action'
         WHERE x.agent_id = {agent} AND x.test = FALSE AND x.dry_run = FALSE
         AND x.response IN ('isolate', 'shutdown') AND x.incident_id <> {release}.incident_id
         AND e.received_ts + {UNSEEN_SECS} >= {release}.created_ts AND e.received_ts < {latest}"
    )
}

/// No time from here on can be right, whichever server noted it.
fn latest_time(now: u64) -> u64 {
    now + RELEASE_ANSWER_SECS
}

/// A release that may go out again to agent $1: the newest one, first sent
/// after $2, if the host has reported no other isolation since (`latest` as
/// for `isolated_since`). Nor once the host has been told to lock an account:
/// the release would unlock it.
fn may_go_again(latest: &str) -> String {
    let newer = isolated_since("$1", "agent_commands", latest);
    format!(
        "status = 'recalled' AND sent_ts > $2 AND NOT EXISTS (SELECT 1 {newer})
         AND id = (SELECT MAX(c.id) FROM agent_commands c WHERE c.agent_id = $1 AND c.kind = 'release_host')
         AND NOT EXISTS (SELECT 1 FROM agent_commands l WHERE l.agent_id = $1 AND l.kind = 'lock_account'
                         AND l.status <> 'pending' AND l.id > agent_commands.id)"
    )
}

/// A release that was sent and is given up stays so, whatever the server's
/// clock does later. After it was set back, commands also carry times that
/// have not come yet: a release that waits counts as asked for now, and
/// another command that was not answered goes out again. For one agent, or
/// for all.
fn mend_times(tx: &mut dyn Tx, agent: Option<&str>, now: u64) -> Result<(), String> {
    // (Two statements, so that the one for a single agent uses the index: it
    // runs for every host that fetches a command.)
    let (whose, agent) = match agent {
        Some(a) => ("agent_id = $3", a),
        None => ("$3 = ''", ""),
    };
    tx.exec(
        &format!(
            "UPDATE agent_commands SET sent_ts = 0 WHERE {whose} AND sent_ts > 0
             AND ((status = 'recalled' AND kind = $2 AND (sent_ts >= $1 OR sent_ts <= $4))
                  OR (status = 'sent' AND kind <> $2 AND sent_ts >= $1))"
        ),
        p![
            latest_time(now),
            RELEASE,
            agent,
            now.saturating_sub(RELEASE_ANSWER_SECS)
        ],
    )?;
    tx.exec(
        &format!(
            "UPDATE agent_commands SET created_ts = $4 WHERE {whose} AND created_ts >= $1
             AND status = 'pending' AND kind = $2"
        ),
        p![latest_time(now), RELEASE, agent, now],
    )?;
    Ok(())
}

/// The result of a release that waited too long for its host.
const EXPIRED: &str = "not sent: no report from this host reached the server within an hour after this release was asked for. If it is still isolated when it reports again, release it again";

/// The result of a release that waited when the database was backed up.
const RESTORED: &str = "given up: the server's database was restored from a backup, and the host may have carried out this release before. If it is still isolated, release it again";

/// The database was restored from a backup. A release that would go out now
/// was asked for before that: the host may have carried it out, and have been
/// isolated again since. Returns how many are given up.
pub fn give_up_releases(tx: &mut dyn Tx, now: u64) -> Result<u64, String> {
    // (One that is over stays so.)
    mend_times(tx, None, now)?;
    tx.exec(
        "UPDATE agent_commands SET status = 'skipped', done_ts = $2, result = $3
         WHERE kind = $1 AND (status = 'pending' OR (status IN ('sent', 'recalled') AND sent_ts > $4))",
        p![
            RELEASE,
            now,
            RESTORED,
            now.saturating_sub(RELEASE_ANSWER_SECS)
        ],
    )
}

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

/// Commands are about to be queued.
fn queueing(tx: &mut dyn Tx, now: u64) -> Result<(), String> {
    let v = crate::util::random_token()?;
    // (First: this row makes a second server wait until these are queued.)
    tx.exec(
        "INSERT INTO settings(key, value) VALUES('commands_version', $1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        p![v],
    )?;
    // A host knows a command by its number, and carries out each only once.
    let n = crate::util::fresh(now)?;
    match tx.dialect() {
        Dialect::Sqlite => {
            let set = tx.exec(
                "UPDATE sqlite_sequence SET seq = CASE WHEN seq < $1 THEN $1 ELSE seq END + $2 WHERE name = 'agent_commands'",
                p![n.from, n.step],
            )?;
            if set == 0 {
                tx.exec(
                    "INSERT INTO sqlite_sequence(name, seq) VALUES('agent_commands', $1)",
                    p![n.from + n.step],
                )?;
            }
        }
        Dialect::Postgres => {
            tx.query(
                "SELECT setval('agent_commands_id_seq', CASE WHEN last_value < $1 THEN $1 ELSE last_value END + $2)
                 FROM agent_commands_id_seq",
                p![n.from, n.step],
            )?;
        }
    }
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
    queueing(tx, now)?;
    tx.exec(
        "INSERT INTO agent_commands(agent_id, kind, arg, incident_id, status, created_ts)
         SELECT a.id, $1, $2, $3, 'pending', $4 FROM agents a WHERE a.id <> $5 AND a.status <> 'blocked'
           -- Only hosts that can take commands; and once, if this is retried.
           AND EXISTS (SELECT 1 FROM agent_keys k WHERE k.agent_id = a.id)
           AND NOT EXISTS (SELECT 1 FROM agent_commands c WHERE c.agent_id = a.id AND c.incident_id = $3
                           AND c.kind = $1 AND c.arg = $2)",
        p![kind, arg, incident, now, exclude],
    )
}

/// Undo a fleet lockout only where it actually happened.
pub fn fan_out_unlock(tx: &mut dyn Tx, incident: &str, arg: &str, now: u64) -> Result<u64, String> {
    queueing(tx, now)?;
    tx.exec(
        "INSERT INTO agent_commands(agent_id, kind, arg, incident_id, status, created_ts)
         SELECT agent_id, $1, arg, incident_id, 'pending', $2 FROM agent_commands l
         WHERE incident_id = $3 AND kind = $4 AND arg = $5 AND status IN ('done', 'recalled')
           -- Once, if this is retried; again where it failed.
           AND NOT EXISTS (SELECT 1 FROM agent_commands u WHERE u.agent_id = l.agent_id
                           AND u.incident_id = $3 AND u.kind = $1 AND u.arg = $5
                           AND u.status <> 'failed')",
        p![UNLOCK, now, incident, LOCK, arg],
    )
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
    audit_key: Option<&[u8]>,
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
    drop_stale(tx, audit_key, &agent, now)?;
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
    audit_key: Option<&[u8]>,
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
    drop_stale(tx, audit_key, agent, now)?;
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
            // (One that will not go out again, because the host has isolated
            // itself since, does not keep anybody waiting.)
            &format!(
                "SELECT 1 FROM agent_commands WHERE agent_id = $1 AND kind = $2
                 AND (status = 'pending' OR (status IN ('sent', 'recalled') AND sent_ts > $3 AND sent_ts < $4
                                             AND NOT EXISTS (SELECT 1 {})))",
                isolated_since("$1", "agent_commands", "$4")
            ),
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
    queueing(tx, now)?;
    tx.exec(
        "INSERT INTO agent_commands(agent_id, kind, arg, incident_id, status, created_ts)
         VALUES($1, $2, $3, $4, 'pending', $5)",
        p![&agent, RELEASE, arg, incident, now],
    )?;
    Ok(Ok(agent))
}

/// When a release that still waits for its host is given up: null for any
/// other.
pub fn release_expires(status: &str, created_ts: i64) -> Value {
    if status == "pending" {
        json!(created_ts + RELEASE_WAIT_SECS as i64)
    } else {
        Value::Null
    }
}

/// The releases asked for from this incident, newest first.
pub fn releases_for(tx: &mut dyn Tx, incident: &str, now: u64) -> Result<Vec<Value>, String> {
    Ok(tx
        .query(
            // (The last one: what the host isolated itself for since. Then it
            // does not go out again, whether or not the host has got it.)
            &format!(
                "SELECT c.agent_id, a.hostname, c.arg, c.status, c.result, c.created_ts, c.done_ts, c.sent_ts,
                        CASE WHEN c.status = 'recalled' THEN
                             (SELECT x.incident_id {} ORDER BY e.received_ts DESC, e.id DESC LIMIT 1) END
                 FROM agent_commands c LEFT JOIN agents a ON a.id = c.agent_id
                 WHERE c.incident_id = $1 AND c.kind = $2 ORDER BY c.id DESC LIMIT 20",
                isolated_since("c.agent_id", "c", "$3")
            ),
            p![incident, RELEASE, latest_time(now)],
        )?
        .iter()
        .map(|r| {
            let (status, result) = match r.text(8) {
                newer if newer.is_empty() => {
                    (release_status(r.text(3), r.int(7) as u64, now), r.text(4))
                }
                newer => (
                    UNANSWERED.to_string(),
                    format!("not sent again: the host has isolated itself again since (incident {newer}). Look at that incident first"),
                ),
            };
            json!({"agent_id": r.text(0), "hostname": r.text(1), "keep_accounts": r.text(2) == KEEP_ACCOUNTS,
                   "expires_ts": release_expires(&status, r.int(5)),
                   "status": status, "result": result,
                   "created_ts": r.int(5), "done_ts": r.int(6)})
        })
        .collect())
}

/// Agents with commands waiting (for the heartbeat fast path).
pub fn agents_with_work(tx: &mut dyn Tx, now: u64) -> Result<Vec<String>, String> {
    mend_times(tx, None, now)?;
    Ok(tx
        .query(
            "SELECT DISTINCT agent_id FROM agent_commands
             WHERE status = 'pending' OR (status = 'sent' AND sent_ts < $1 AND kind <> $2)
                OR (status = 'recalled' AND sent_ts > $3 AND kind = $2)",
            p![
                now.saturating_sub(RESEND_SECS),
                RELEASE,
                now.saturating_sub(RELEASE_ANSWER_SECS)
            ],
        )?
        .iter()
        .map(|r| r.text(0))
        .collect())
}

/// Give up a release that still waits for its host, if the host has isolated
/// itself again since (nobody has looked at that yet), or if it has waited
/// for too long. The operator sees why; the reasons are returned.
pub fn drop_stale(
    tx: &mut dyn Tx,
    audit_key: Option<&[u8]>,
    agent: &str,
    now: u64,
) -> Result<Vec<String>, String> {
    mend_times(tx, Some(agent), now)?;
    let newer = isolated_since("$1", "agent_commands", "$4");
    let dropped = tx.query(
        &format!(
            "UPDATE agent_commands SET status = 'skipped', done_ts = $3,
                    result = 'not sent: after this release was asked for, the host isolated itself again (incident '
                             || (SELECT x.incident_id {newer} ORDER BY e.received_ts DESC, e.id DESC LIMIT 1)
                             || '). Look at that incident, then release the host again'
             WHERE agent_id = $1 AND kind = $2 AND status = 'pending' AND EXISTS (SELECT 1 {newer})
             RETURNING id, result"
        ),
        p![agent, RELEASE, now, latest_time(now)],
    )?;
    // (Only what is left: where both are true, people have to know the first.)
    let expired = tx.query(
        "UPDATE agent_commands SET status = 'skipped', done_ts = $3, result = $4
         WHERE agent_id = $1 AND kind = $2 AND status = 'pending' AND created_ts <= $5
         RETURNING id, result",
        p![
            agent,
            RELEASE,
            now,
            EXPIRED,
            now.saturating_sub(RELEASE_WAIT_SECS)
        ],
    )?;
    let mut reasons = Vec::new();
    for r in dropped.iter().chain(&expired) {
        let (id, result) = (r.int(0), r.text(1));
        let e = crate::audit::Entry::system("host.release", &id.to_string())
            .outcome("failed")
            .details(json!({ "agent": agent, "result": result }));
        crate::audit::append(tx, audit_key, &e, now)?;
        reasons.push(result);
    }
    Ok(reasons)
}

/// The agents with a release that has waited too long, for `drop_stale`. (One
/// transaction for each: it notes what it does in the audit log, and holding
/// on to that while waiting for the next agent's rows could deadlock.)
pub fn waited_too_long(tx: &mut dyn Tx, now: u64) -> Result<Vec<String>, String> {
    mend_times(tx, None, now)?;
    Ok(tx
        .query(
            "SELECT DISTINCT agent_id FROM agent_commands
             WHERE kind = $1 AND status = 'pending' AND created_ts <= $2",
            p![RELEASE, now.saturating_sub(RELEASE_WAIT_SECS)],
        )?
        .iter()
        .map(|r| r.text(0))
        .collect())
}

/// Whether a release for this agent may have to go out once more.
pub fn release_on_its_way(tx: &mut dyn Tx, agent: &str, now: u64) -> Result<bool, String> {
    Ok(tx
        .one(
            &format!(
                "SELECT 1 FROM agent_commands WHERE agent_id = $1 AND {}",
                may_go_again("$3")
            ),
            p![
                agent,
                now.saturating_sub(RELEASE_ANSWER_SECS),
                latest_time(now)
            ],
        )?
        .is_some())
}

/// Take up to 20 commands for an agent and mark them sent: the new ones, and
/// those it did not acknowledge (a release only as `may_go_again` says; its
/// `sent_ts` stays that of the first time).
pub fn take(
    tx: &mut dyn Tx,
    agent: &str,
    now: u64,
) -> Result<Vec<(i64, String, String, String)>, String> {
    let mut taken: Vec<_> = tx
        .query(
            // A release is stored as recalled from the start: 0.5.0, beside this
            // server or after going back to it, sends whatever is `sent` again.
            // (The status is in the outer WHERE too: PostgreSQL looks at that
            // again if the host's answer was being stored at the same time.)
            &format!(
                "UPDATE agent_commands SET sent_ts = CASE WHEN status = 'recalled' THEN sent_ts ELSE $3 END,
                                           status = CASE WHEN kind = $5 THEN 'recalled' ELSE 'sent' END
                 WHERE status IN ('pending', 'sent', 'recalled')
                   AND id IN (SELECT id FROM agent_commands WHERE agent_id = $1
                              AND (status = 'pending' OR (status = 'sent' AND sent_ts < $4 AND kind <> $5)
                                   OR (sent_ts <= $6 AND {})) ORDER BY id LIMIT {AT_ONCE})
                 RETURNING id, kind, arg, incident_id",
                may_go_again("$7")
            ),
            p![
                agent,
                now.saturating_sub(RELEASE_ANSWER_SECS),
                now,
                now.saturating_sub(RESEND_SECS),
                RELEASE,
                now.saturating_sub(RELEASE_AGAIN_SECS),
                latest_time(now)
            ],
        )?
        .iter()
        .map(|r| (r.int(0), r.text(1), r.text(2), r.text(3)))
        .collect();
    // As they were asked for: a lock that came after a release must hold.
    taken.sort_by_key(|c| c.0);
    Ok(taken)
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

/// Whether this agent's command has its answer.
pub fn answered(tx: &mut dyn Tx, agent: &str, id: i64) -> Result<bool, String> {
    Ok(tx
        .one(
            "SELECT 1 FROM agent_commands WHERE id = $1 AND agent_id = $2 AND status IN ('done', 'failed', 'skipped')",
            p![id, agent],
        )?
        .is_some())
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

    /// A restored database counts on from where it was when the backup was made.
    #[test]
    fn a_number_does_not_come_twice_if_the_database_is_set_back() {
        let s = Store::memory();
        s.tx(|tx| {
            let a = AgentInfo {
                id: "web-01".into(),
                ..Default::default()
            };
            upsert_agent(tx, &a, 100, "online", None)?;
            crate::agentkeys::enroll(tx, "web-01", &Default::default(), "", false, 100)?;
            let set_back = match tx.dialect() {
                Dialect::Sqlite => {
                    "UPDATE sqlite_sequence SET seq = $1 WHERE name = 'agent_commands'"
                }
                Dialect::Postgres => "SELECT setval('agent_commands_id_seq', $1)",
            };
            // The clock is right; or it was ahead for a while before that.
            let ahead = 900_000 * 1_000_000_i64;
            for (seq, from) in [(1, 2000 * 1_000_000), (ahead, ahead)] {
                let mut ids = std::collections::BTreeSet::new();
                for n in 0..5 {
                    tx.query(set_back, p![seq])?;
                    // (SQLite also counts on from the last row.)
                    tx.exec("DELETE FROM agent_commands", p![])?;
                    let incident = format!("inc-{seq}-{n}");
                    assert_eq!(fan_out(tx, &incident, "", LOCK, "deploy", 2000)?, 1);
                    let id = take(tx, "web-01", 2000)?[0].0;
                    assert!(id > from, "{id}");
                    assert!(ids.insert(id), "{id} in {ids:?}");
                }
            }
            Ok(())
        })
        .unwrap();
    }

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
                queue_release(tx, None, "inc-r", true, 500)?,
                Ok("web-01".to_string())
            );
            assert_eq!(queue_release(tx, None, "inc-r", false, 501)?, Err(NoRelease::Waiting));
            assert_eq!(queue_release(tx, None, "inc-l", false, 501)?, Err(NoRelease::NoKey));
            assert_eq!(queue_release(tx, None, "inc-b", false, 501)?, Err(NoRelease::Blocked));
            assert_eq!(queue_release(tx, None, "nope", false, 501)?, Err(NoRelease::NoIncident));
            let r = take(tx, "web-01", 502)?;
            assert_eq!(r.len(), 1);
            assert_eq!((r[0].1.as_str(), r[0].2.as_str()), (RELEASE, KEEP_ACCOUNTS));
            assert_eq!(
                finish(tx, "web-01", r[0].0, "done", "ok", 503)?.as_deref(),
                Some(RELEASE)
            );
            assert!(queue_release(tx, None, "inc-r", false, 504)?.is_ok(), "answered");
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
    fn an_unanswered_release_is_sent_again_only_for_a_while() {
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
            assert!(queue_release(tx, None, "inc-1", false, 6000)?.is_ok());
            assert_eq!(shown(tx, 9000)?, ["pending"]);
            assert_eq!(
                queue_release(tx, None, "inc-1", false, 9000)?,
                Err(NoRelease::Waiting)
            );
            assert_eq!(agents_with_work(tx, 9000)?, ["web-01"]);

            let first = take(tx, "web-01", 9000)?;
            assert_eq!(first.len(), 1);
            let last = 9000 + RELEASE_ANSWER_SECS - 1;
            assert_eq!(shown(tx, last)?, ["sent"]);
            assert_eq!(
                queue_release(tx, None, "inc-1", false, last)?,
                Err(NoRelease::Waiting)
            );

            // Its answer may be lost: it goes out again, from either server,
            // as long as nobody can ask for another.
            assert!(take(tx, "web-01", 9000 + RELEASE_AGAIN_SECS - 1)?.is_empty());
            assert!(release_on_its_way(tx, "web-01", 9001)?);
            assert_eq!(agents_with_work(tx, last)?, ["web-01"]);
            for t in [9000 + RELEASE_AGAIN_SECS, last] {
                assert_eq!(take(tx, "web-01", t)?, first);
            }
            // Not once the host has isolated itself again: it would undo that.
            // Whoever has seen that can ask for another at once.
            contain(tx, "web-01", "inc-2", 9005, "isolate")?;
            assert!(take(tx, "web-01", last)?.is_empty());
            assert!(!release_on_its_way(tx, "web-01", last)?);
            assert!(queue_release(tx, None, "inc-1", false, last)?.is_ok());
            tx.exec("DELETE FROM agent_commands WHERE id > $1", p![first[0].0])?;
            // An alert alone, a dry run, a test, another host, and an
            // isolation from before (whose other calls come late) change
            // nothing. Nor does the incident the release is for.
            for other in [
                "UPDATE incidents SET response = 'alert' WHERE incident_id = 'inc-2'",
                "UPDATE incidents SET response = 'isolate', dry_run = TRUE WHERE incident_id = 'inc-2'",
                "UPDATE incidents SET dry_run = FALSE, test = TRUE WHERE incident_id = 'inc-2'",
                "UPDATE incidents SET test = FALSE, agent_id = 'web-02' WHERE incident_id = 'inc-2'",
                "UPDATE incidents SET agent_id = 'web-01', last_ts = 9050 WHERE incident_id = 'inc-2'",
            ] {
                tx.exec(other, p![])?;
                if other.contains("last_ts") {
                    tx.exec(
                        "UPDATE events SET received_ts = 5994 WHERE incident_id = 'inc-2'",
                        p![],
                    )?;
                    tx.exec(
                        "INSERT INTO events(incident_id, seq, phase, ts, received_ts, body) VALUES('inc-2', 2, 'evidence', 999, 9050, '')",
                        p![],
                    )?;
                }
                assert_eq!(take(tx, "web-01", last)?, first, "{other}");
            }
            contain(tx, "web-01", "inc-1", 9005, "isolate")?;
            assert_eq!(take(tx, "web-01", last)?, first, "its own incident");

            // Not after a lock either: it would unlock that account again.
            fan_out(tx, "inc-9", "", LOCK, "deploy", 9020)?;
            let both = take(tx, "web-01", last)?;
            assert_eq!(both[0], first[0]);
            assert_eq!(both[1].1, LOCK, "in the order they were asked for");
            assert!(take(tx, "web-01", last)?.is_empty());
            finish(tx, "web-01", both[1].0, "done", "locked", last)?;
            assert!(take(tx, "web-01", last)?.is_empty());
            assert!(!release_on_its_way(tx, "web-01", last)?);
            tx.exec("DELETE FROM agent_commands WHERE id = $1", p![both[1].0])?;
            assert_eq!(take(tx, "web-01", last)?, first);

            // No answer: people see it, and it never goes out by itself.
            let after = 9000 + RELEASE_ANSWER_SECS;
            assert_eq!(shown(tx, after)?, [UNANSWERED]);
            assert!(take(tx, "web-01", after)?.is_empty());
            assert!(!release_on_its_way(tx, "web-01", after)?);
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
            assert!(queue_release(tx, None, "inc-1", false, after)?.is_ok());
            let second = take(tx, "web-01", after)?;
            assert_eq!(second.len(), 1);
            assert_ne!(second[0].0, first[0].0);
            assert_eq!(shown(tx, after)?, ["sent", UNANSWERED]);
            // (Also for a server whose clock is behind, to which the first
            // one still looks fresh.)
            assert!(take(tx, "web-01", last)?.is_empty());

            // An answer that comes late is still taken.
            finish(tx, "web-01", first[0].0, "done", "reconnected", after + 1)?;
            assert_eq!(shown(tx, after + 1)?, ["sent", "done"]);

            // Once the host has answered it is not sent again.
            finish(tx, "web-01", second[0].0, "done", "reconnected", after + 2)?;
            assert!(take(tx, "web-01", after + RELEASE_AGAIN_SECS)?.is_empty());
            assert!(agents_with_work(tx, after + RELEASE_AGAIN_SECS)?.is_empty());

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

    /// The release waits for a host that is away. Meanwhile the host isolates
    /// itself for something else: that must stand until somebody looks.
    #[test]
    fn a_waiting_release_does_not_undo_a_newer_isolation() {
        let s = Store::memory();
        s.tx(|tx| {
            let a = AgentInfo {
                id: "web-01".into(),
                ..Default::default()
            };
            upsert_agent(tx, &a, 100, "contained", None)?;
            crate::agentkeys::enroll(tx, "web-01", &Default::default(), "", false, 100)?;
            contain(tx, "web-01", "inc-1", 100, "isolate")?;
            contain(tx, "web-01", "inc-2", 200, "alert")?;
            assert!(queue_release(tx, None, "inc-1", false, 150)?.is_ok());
            drop_stale(tx, None, "web-01", 210)?;
            assert_eq!(
                releases_for(tx, "inc-1", 210)?[0]["status"],
                "pending",
                "only an alert"
            );

            tx.exec(
                "UPDATE incidents SET response = 'shutdown' WHERE incident_id = 'inc-2'",
                p![],
            )?;
            drop_stale(tx, None, "web-01", 210)?;
            assert!(take(tx, "web-01", 210)?.is_empty());
            let r = releases_for(tx, "inc-1", 210)?;
            assert_eq!(r[0]["status"], "skipped");
            assert_eq!(r[0]["done_ts"], 210);
            assert!(
                r[0]["result"]
                    .as_str()
                    .unwrap()
                    .contains("(incident inc-2)"),
                "{r:?}"
            );
            assert_eq!(
                tx.one(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'host.release'",
                    p![]
                )?
                .unwrap()
                .int(0),
                1
            );

            // Whoever has seen the newer one can release the host at once, even
            // if the host has not fetched (and so not given up) the older one:
            // from the incident and from the Agents tab.
            tx.exec(
                "UPDATE agent_commands SET status = 'pending', done_ts = 0",
                p![],
            )?;
            assert!(queue_release(tx, None, "inc-2", false, 220)?.is_ok());
            tx.exec(
                "DELETE FROM agent_commands WHERE incident_id = 'inc-2'",
                p![],
            )?;
            tx.exec(
                "UPDATE agent_commands SET status = 'pending', done_ts = 0",
                p![],
            )?;
            assert_eq!(
                queue_release_agent(tx, None, "web-01", false, 220)?,
                Ok(("web-01".into(), "inc-2".into()))
            );
            drop_stale(tx, None, "web-01", 230)?;
            assert_eq!(take(tx, "web-01", 230)?.len(), 1, "only the new one");
            assert_eq!(releases_for(tx, "inc-2", 230)?[0]["status"], "sent");
            Ok(())
        })
        .unwrap();
    }

    /// The host stays away. Whoever asked for the release does not expect it
    /// to be reconnected by that hours or days later.
    #[test]
    fn a_release_waits_an_hour_for_its_host() {
        let asked = 10_000;
        let over = asked + RELEASE_WAIT_SECS;
        // Given up by the check of all hosts, or, if the host is back before
        // that, by its heartbeat; or by whoever asks again.
        for by in ["check", "heartbeat", "incident", "agents tab"] {
            let s = Store::memory();
            s.tx(|tx| {
                isolated_host(tx, &[("inc-1", 900)])?;
                assert!(queue_release(tx, None, "inc-1", false, asked)?.is_ok());
                // Neither a release that was sent nor a lock is concerned.
                tx.exec(
                    "INSERT INTO agent_commands(agent_id, kind, arg, incident_id, status, created_ts, sent_ts)
                     VALUES('web-02', 'release_host', 'keep_accounts', 'inc-7', 'recalled', 100, 100),
                           ('web-01', 'lock_account', 'deploy', 'inc-7', 'pending', 100, 0)",
                    p![],
                )?;
                assert!(waited_too_long(tx, over - 1)?.is_empty());
                assert!(drop_stale(tx, None, "web-01", over - 1)?.is_empty());
                let r = &releases_for(tx, "inc-1", over - 1)?[0];
                assert_eq!((&r["status"], &r["expires_ts"]), (&json!("pending"), &json!(over)));
                assert_eq!(
                    queue_release(tx, None, "inc-1", false, over - 1)?,
                    Err(NoRelease::Waiting)
                );

                match by {
                    "check" => {
                        assert_eq!(waited_too_long(tx, over)?, ["web-01"]);
                        assert_eq!(drop_stale(tx, None, "web-01", over)?, [EXPIRED]);
                    }
                    "heartbeat" => assert_eq!(drop_stale(tx, None, "web-01", over)?.len(), 1),
                    "incident" => {
                        assert!(queue_release(tx, None, "inc-1", false, over)?.is_ok())
                    }
                    _ => assert!(queue_release_agent(tx, None, "web-01", false, over)?.is_ok()),
                }
                let all = releases_for(tx, "inc-1", over)?;
                let asked_again = all.len() == 2;
                assert_eq!(asked_again, ["incident", "agents tab"].contains(&by));
                let r = all.last().unwrap();
                assert_eq!(r["status"], "skipped", "{by}: {r}");
                assert_eq!(r["done_ts"], over);
                assert_eq!(r["expires_ts"], Value::Null);
                assert!(r["result"].as_str().unwrap().contains("within an hour"));
                // The host is back: only what was asked for again goes out.
                let sent: Vec<String> = take(tx, "web-01", over + 1)?
                    .into_iter()
                    .map(|c| c.1)
                    .collect();
                let want: &[&str] = if asked_again { &[LOCK, RELEASE] } else { &[LOCK] };
                assert_eq!(sent, want, "{by}");
                assert_eq!(releases_for(tx, "inc-7", over)?[0]["status"], UNANSWERED);
                // Noted once.
                assert!(waited_too_long(tx, over + 5)?.is_empty());
                assert!(drop_stale(tx, None, "web-01", over + 5)?.is_empty());
                assert_eq!(
                    tx.one(
                        "SELECT COUNT(*) FROM audit_log WHERE action = 'host.release' AND outcome = 'failed'",
                        p![]
                    )?
                    .unwrap()
                    .int(0),
                    1
                );
                Ok(())
            })
            .unwrap();
        }
    }

    /// The host isolated itself again before it went away: that is the reason
    /// people have to know. And a clock that was set back does not make a
    /// release older or younger than it is.
    #[test]
    fn what_ends_a_waiting_release_is_told_apart() {
        let s = Store::memory();
        s.tx(|tx| {
            isolated_host(tx, &[("inc-1", 900)])?;
            assert!(queue_release(tx, None, "inc-1", false, 1000)?.is_ok());
            contain(tx, "web-01", "inc-2", 1010, "isolate")?;
            // The check of all hosts finds it, for a host that stays away.
            assert_eq!(waited_too_long(tx, 9000)?, ["web-01"]);
            assert_eq!(drop_stale(tx, None, "web-01", 9000)?.len(), 1);
            let r = releases_for(tx, "inc-1", 9000)?[0]["result"].clone();
            assert!(r.as_str().unwrap().contains("(incident inc-2)"), "{r}");
            Ok(())
        })
        .unwrap();

        let s = Store::memory();
        s.tx(|tx| {
            isolated_host(tx, &[("inc-1", 900)])?;
            assert!(queue_release(tx, None, "inc-1", false, 20_000)?.is_ok());
            // Set back by more than an hour: it waits an hour from now.
            assert!(waited_too_long(tx, 10_000)?.is_empty());
            let r = &releases_for(tx, "inc-1", 10_000)?[0];
            assert_eq!(r["expires_ts"], json!(10_000 + RELEASE_WAIT_SECS));
            assert!(waited_too_long(tx, 13_599)?.is_empty());
            assert_eq!(waited_too_long(tx, 13_600)?, ["web-01"]);
            Ok(())
        })
        .unwrap();
    }

    /// As the agent's call about its response leaves it.
    fn contain(
        tx: &mut dyn Tx,
        agent: &str,
        incident: &str,
        ts: u64,
        response: &str,
    ) -> Result<(), String> {
        tx.exec(
            "INSERT INTO incidents(incident_id, agent_id, first_ts, last_ts, severity, sev_rank, response)
             VALUES($1, $2, $3, $3, 'critical', 4, $4) ON CONFLICT(incident_id) DO UPDATE SET response = excluded.response",
            p![incident, agent, ts, response],
        )?;
        tx.exec(
            "INSERT INTO events(incident_id, seq, phase, ts, received_ts, body) VALUES($1, 3, 'action', $2, $2, '')",
            p![incident, ts],
        )?;
        Ok(())
    }

    /// A host that can take commands and isolated itself for these incidents.
    fn isolated_host(tx: &mut dyn Tx, incidents: &[(&str, u64)]) -> Result<(), String> {
        let a = AgentInfo {
            id: "web-01".into(),
            ..Default::default()
        };
        upsert_agent(tx, &a, 100, "contained", None)?;
        crate::agentkeys::enroll(tx, "web-01", &Default::default(), "", false, 100)?;
        for (id, ts) in incidents {
            contain(tx, "web-01", id, *ts, "isolate")?;
        }
        Ok(())
    }

    /// The server's clock is set back after a release was sent: it must not go
    /// out again when it is the old time once more.
    #[test]
    fn a_release_from_before_the_clock_was_set_back_stays_given_up() {
        // By an hour, by five minutes, and by one, after it was given up.
        for (noticed, back) in [(10_000, 6400), (10_000, 9700), (10_090, 10_030)] {
            // By the waiting set being read anew, or by the host's heartbeat.
            for reload in [true, false] {
                let s = Store::memory();
                s.tx(|tx| {
                    isolated_host(tx, &[("inc-1", 900)])?;
                    assert!(queue_release(tx, None, "inc-1", false, 10_000)?.is_ok());
                    assert_eq!(take(tx, "web-01", 10_000)?.len(), 1);
                    for now in [noticed, back, 10_020] {
                        if reload {
                            let work = agents_with_work(tx, now)?;
                            assert_eq!(work.is_empty(), now != 10_000, "{back} {now}");
                        } else {
                            drop_stale(tx, None, "web-01", now)?;
                        }
                        if now != 10_000 {
                            assert!(!release_on_its_way(tx, "web-01", now)?, "{back} {now}");
                            assert!(take(tx, "web-01", now)?.is_empty(), "{back} {now}");
                            let r = &releases_for(tx, "inc-1", now)?[0];
                            assert_eq!(r["status"], UNANSWERED, "{back} {now}");
                        }
                    }
                    Ok(())
                })
                .unwrap();
            }
        }
    }

    /// What else must work after the clock was set back.
    #[test]
    fn commands_work_at_once_after_the_clock_was_set_back() {
        // Nobody could tell which of two known incidents came after which
        // release, so neither may hold it back until it is the old time.
        let s = Store::memory();
        s.tx(|tx| {
            isolated_host(tx, &[("inc-1", 9000), ("inc-2", 9010)])?;
            assert!(queue_release(tx, None, "inc-1", false, 6400)?.is_ok());
            drop_stale(tx, None, "web-01", 6401)?;
            assert_eq!(take(tx, "web-01", 6401)?.len(), 1);
            assert!(release_on_its_way(tx, "web-01", 6402)?);
            assert_eq!(releases_for(tx, "inc-1", 6402)?[0]["status"], "sent");
            assert_eq!(take(tx, "web-01", 6412)?.len(), 1);
            assert_eq!(
                queue_release(tx, None, "inc-2", false, 6412)?,
                Err(NoRelease::Waiting)
            );
            Ok(())
        })
        .unwrap();

        // A release that waits still does not undo what comes after it, and
        // an account lock without an answer goes out again.
        let s = Store::memory();
        s.tx(|tx| {
            isolated_host(tx, &[("inc-1", 9000)])?;
            fan_out(tx, "inc-9", "", LOCK, "deploy", 9990)?;
            assert_eq!(take(tx, "web-01", 9990)?[0].1, LOCK);
            assert!(queue_release(tx, None, "inc-1", false, 10_000)?.is_ok());
            assert_eq!(agents_with_work(tx, 6400)?, ["web-01"]);
            contain(tx, "web-01", "inc-2", 6500, "isolate")?;
            drop_stale(tx, None, "web-01", 6504)?;
            let r = &releases_for(tx, "inc-1", 6504)?[0];
            assert_eq!(r["status"], "skipped", "{r}");
            let again = take(tx, "web-01", 6504)?;
            assert_eq!(again.len(), 1);
            assert_eq!(again[0].1, LOCK);
            assert!(take(tx, "web-01", 6505)?.is_empty());
            Ok(())
        })
        .unwrap();
    }

    /// Two servers, whose clocks never agree to the second.
    #[test]
    fn an_isolation_just_before_the_release_counts_as_newer() {
        for (came_in, overtaken) in [(994, false), (995, true), (1000, true), (1089, true)] {
            let s = Store::memory();
            s.tx(|tx| {
                isolated_host(tx, &[("inc-1", 900), ("inc-2", came_in)])?;
                assert!(queue_release(tx, None, "inc-1", false, 1000)?.is_ok());
                drop_stale(tx, None, "web-01", 1000)?;
                assert_eq!(take(tx, "web-01", 1000)?.is_empty(), overtaken, "{came_in}");
                Ok(())
            })
            .unwrap();
        }
    }

    /// A release was sent, and nobody knows whether the host got it. Then the
    /// host isolates itself for something else.
    #[test]
    fn a_lost_release_names_the_isolation_that_came_after_it() {
        let s = Store::memory();
        s.tx(|tx| {
            isolated_host(tx, &[("inc-1", 900)])?;
            assert!(queue_release(tx, None, "inc-1", false, 1000)?.is_ok());
            let id = take(tx, "web-01", 1000)?[0].0;
            assert_eq!(releases_for(tx, "inc-1", 1020)?[0]["status"], "sent");
            contain(tx, "web-01", "inc-2", 1010, "shutdown")?;
            for now in [1020, 2000] {
                let r = &releases_for(tx, "inc-1", now)?[0];
                assert_eq!(r["status"], UNANSWERED, "{r}");
                assert!(
                    r["result"].as_str().unwrap().contains("(incident inc-2)"),
                    "{r}"
                );
            }
            // It had, and the answer comes late.
            finish(tx, "web-01", id, "done", "reconnected", 2000)?;
            let r = &releases_for(tx, "inc-1", 2000)?[0];
            assert_eq!(
                (&r["status"], &r["result"]),
                (&json!("done"), &json!("reconnected"))
            );
            Ok(())
        })
        .unwrap();
    }

    /// The host's answer is being stored while its next heartbeat asks for
    /// commands: the answer must stand, and the release not go out again.
    #[test]
    fn an_answer_stored_at_the_same_time_is_not_overwritten() {
        let s = std::sync::Arc::new(Store::memory());
        let id = s
            .tx(|tx| {
                let a = AgentInfo {
                    id: "web-01".into(),
                    ..Default::default()
                };
                upsert_agent(tx, &a, 100, "contained", None)?;
                crate::agentkeys::enroll(tx, "web-01", &Default::default(), "", false, 100)?;
                contain(tx, "web-01", "inc-1", 900, "isolate")?;
                assert!(queue_release(tx, None, "inc-1", false, 1000)?.is_ok());
                Ok(take(tx, "web-01", 1000)?[0].0)
            })
            .unwrap();
        let (told, stored) = std::sync::mpsc::channel();
        let other = s.clone();
        let answer = std::thread::spawn(move || {
            other.tx(|tx| {
                finish(tx, "web-01", id, "done", "reconnected", 1020)?;
                let _ = told.send(());
                std::thread::sleep(std::time::Duration::from_millis(500));
                Ok(())
            })
        });
        stored.recv().unwrap();
        assert!(s.tx(|tx| take(tx, "web-01", 1020)).unwrap().is_empty());
        answer.join().unwrap().unwrap();
        let r = s.tx(|tx| releases_for(tx, "inc-1", 1021)).unwrap();
        assert_eq!(r[0]["status"], "done");
    }
}
