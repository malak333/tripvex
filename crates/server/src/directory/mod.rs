//! Account lockout in identity providers.
//!
//! When an agent contains a host and locks the account named in the finding,
//! that only cuts the account off on that one machine. With `[[directory]]`
//! blocks configured, the server extends the lockout to where the account
//! really lives, so the attacker cannot simply sign in somewhere else:
//!
//! * **Okta**: the user is suspended and all sessions and OAuth tokens are
//!   revoked.
//! * **Microsoft Entra ID**: sign-in is blocked (`accountEnabled = false`)
//!   and refresh tokens / sessions are revoked.
//! * **Active Directory**: the account is disabled (userAccountControl
//!   ACCOUNTDISABLE) over LDAPS. Existing Kerberos tickets stay valid until
//!   they expire (10 hours by default).
//!
//! Safety rails, because an attacker who controls one host can make its
//! agent name any account:
//!
//! * only containment actions that were really carried out count (not
//!   alert-only, dry runs or tests), and only at or above `min_severity`,
//! * `protect` lists accounts that are never touched (break-glass admins,
//!   service accounts),
//! * `max_per_hour` caps disables per directory; the rest are recorded as
//!   skipped so a responder can act on them by hand,
//! * `dry_run` records what would happen without calling the provider,
//! * every request and result is in the audit log, and a responder can
//!   restore all accounts of an incident with one call.
//!
//! Work is queued durably in `directory_actions` and retried with backoff,
//! like notifications.

pub mod entra;
pub mod ldap;
pub mod okta;

use crate::audit::{self, Entry};
use crate::config::{Config, DirectoryCfg};
use crate::p;
use crate::store::{Dialect, Tx};
use serde_json::{json, Value};
use tripvex_common::{Envelope, Phase, ResponseKind};

pub const MAX_ATTEMPTS: u32 = 10;
/// Accounts of one incident that are considered at all.
const MAX_ACCOUNTS: usize = 20;

/// A bare local account name. Anything else (a UPN, an id, look-alike
/// characters, "me") could resolve to an account `protect` names otherwise.
pub fn plain_name(a: &str) -> bool {
    !a.is_empty()
        && a.len() <= 64
        && !a.eq_ignore_ascii_case("me")
        && a.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Why a call to a provider failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fail {
    /// Retrying cannot help (unknown user, bad credentials, refused).
    Permanent(String),
    /// Network trouble, throttling, provider errors, before the account was
    /// touched.
    Transient(String),
    /// The same, while locking it: that may or may not have happened.
    Unsure(String),
    /// No such account in this directory.
    NoUser(String),
    /// The account is disabled, but its sessions could not be ended.
    Partial { note: String, retry: bool },
}

impl Fail {
    pub fn from_status(what: &str, status: u16, body: &str) -> Fail {
        let msg = format!(
            "{}: HTTP {} {}",
            what,
            status,
            crate::util::trunc(body.trim(), 200)
        );
        if status == 429 || status == 408 || status >= 500 {
            Fail::Transient(msg)
        } else {
            Fail::Permanent(msg)
        }
    }
    /// A failure of the very call that locks the account. Refused or
    /// throttled (4xx) means not done; anything else may have been done.
    pub fn while_locking(self) -> Fail {
        match self {
            Fail::Transient(s) if !s.contains("HTTP 429") && !s.contains("HTTP 401") => {
                Fail::Unsure(s)
            }
            f => f,
        }
    }
    /// Account disabled, session revocation answered with this status.
    pub fn partial(what: &str, status: u16, body: &str) -> Fail {
        Fail::Partial {
            note: format!(
                "{}, but sessions could NOT be ended (HTTP {}): {}",
                what,
                status,
                crate::util::trunc(body.trim(), 120)
            ),
            retry: matches!(Fail::from_status("", status, ""), Fail::Transient(_)),
        }
    }
    pub fn text(&self) -> &str {
        match self {
            Fail::Permanent(s) | Fail::Transient(s) | Fail::Unsure(s) | Fail::NoUser(s) => s,
            Fail::Partial { note, .. } => note,
        }
    }
}

/// Percent-encode one URL path segment or form value.
pub fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// Accounts this action wants disabled in directories, if any.
fn accounts_to_disable(env: &Envelope) -> &[String] {
    match (&env.action, env.phase) {
        (Some(a), Phase::Action)
            if !env.test && !a.dry_run && a.response != ResponseKind::Alert =>
        {
            &a.accounts
        }
        _ => &[],
    }
}

/// One row of `directory_actions` to create.
struct NewAction<'a> {
    incident: &'a str,
    account: &'a str,
    login: &'a str,
    action: &'a str,
    status: &'a str,
    error: &'a str,
    actor: &'a str,
}

fn insert(tx: &mut dyn Tx, d: &DirectoryCfg, a: &NewAction<'_>, now: u64) -> Result<(), String> {
    tx.exec(
        "INSERT INTO directory_actions(incident_id, directory, account, login, action, status, error, actor, next_ms, created_ts, updated_ts)
         VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)",
        p![a.incident, &d.name, a.account, a.login, a.action, a.status, a.error, a.actor, now * 1000, now],
    )?;
    Ok(())
}

/// Queue directory lockouts for an `action` call. Runs inside the ingest
/// transaction, so the decision is stored together with the incident.
pub fn plan(
    tx: &mut dyn Tx,
    cfg: &Config,
    env: &Envelope,
    now: u64,
) -> Result<(usize, Vec<String>), String> {
    let accounts = accounts_to_disable(env);
    let mut refused = Vec::new();
    if accounts.is_empty() {
        return Ok((0, refused));
    }
    let key = cfg.server.audit_key.as_deref().map(str::as_bytes);
    let mut queued = 0;
    for d in cfg.directories.iter().filter(|d| d.enabled) {
        if env.severity < d.min() {
            continue;
        }
        // One server at a time counts against max_per_hour.
        let h = tripvex_common::sha256_hex(d.name.as_bytes());
        tx.lock(0x0100_0000_0000_0000 | i64::from_str_radix(&h[..12], 16).unwrap_or(0))?;
        for account in accounts.iter().take(MAX_ACCOUNTS) {
            let login = d.login_for(account);
            let dup = tx
                .one(
                    "SELECT id FROM directory_actions WHERE incident_id = $1 AND directory = $2 AND login = $3 AND action = 'disable'",
                    p![&env.incident_id, &d.name, &login],
                )?
                .is_some();
            if dup {
                continue;
            }
            let recent = tx
                .one(
                    "SELECT COUNT(*) FROM directory_actions WHERE directory = $1 AND action = 'disable'
                     AND status IN ('pending', 'done', 'unchanged') AND created_ts >= $2",
                    p![&d.name, now.saturating_sub(3600)],
                )?
                .map_or(0, |r| r.int(0));
            // One host may use at most half the hourly cap, so a compromised
            // one cannot spend it all and leave real lockouts skipped.
            let own = tx
                .one(
                    "SELECT COUNT(*) FROM directory_actions a JOIN incidents i ON i.incident_id = a.incident_id
                     WHERE a.directory = $1 AND a.action = 'disable' AND i.agent_id = $2
                     AND a.status IN ('pending', 'done', 'failed', 'unchanged') AND a.created_ts >= $3",
                    p![&d.name, &env.agent.id, now.saturating_sub(3600)],
                )?
                .map_or(0, |r| r.int(0));
            let own_cap = (d.max_per_hour as i64 / 2).max(1);
            let (status, error) = if !plain_name(account) {
                (
                    "skipped",
                    "not a plain account name; refused so it cannot alias a protected account"
                        .to_string(),
                )
            } else if d.protects(&login) || d.protects(account) {
                (
                    "skipped",
                    "protected account (directory.protect)".to_string(),
                )
            } else if own >= own_cap {
                refused.push(format!("{} in {}", login, d.name));
                (
                    "skipped",
                    format!("this host already had {} accounts disabled this hour (half of max_per_hour)", own),
                )
            } else if recent >= d.max_per_hour as i64 {
                refused.push(format!("{} in {}", login, d.name));
                (
                    "skipped",
                    format!(
                        "rate limit: {} accounts already disabled in {} this hour (max_per_hour)",
                        recent, d.name
                    ),
                )
            } else if d.dry_run {
                ("dry_run", "dry run: not sent to the directory".to_string())
            } else {
                queued += 1;
                ("pending", String::new())
            };
            insert(
                tx,
                d,
                &NewAction {
                    incident: &env.incident_id,
                    account,
                    login: &login,
                    action: "disable",
                    status,
                    error: &error,
                    actor: "system",
                },
                now,
            )?;
            audit::append(
                tx,
                key,
                &Entry::system(
                    "directory.disable.requested",
                    &format!("{}:{}", d.name, login),
                )
                .outcome(status)
                .details(json!({
                    "incident_id": env.incident_id,
                    "host": env.agent.hostname,
                    "local_account": account,
                    "reason": error,
                })),
                now,
            )?;
        }
    }
    Ok((queued, refused))
}

/// The alarm that a lockout did not happen (or only half): someone has to do
/// it by hand. It belongs to the host whose incident asked for it.
pub fn alarm(agent: tripvex_common::AgentInfo, id: &str, title: String, now: u64) -> Envelope {
    let mut f = tripvex_common::Finding::new("directory.lockout_failed", tripvex_common::Severity::High, title)
        .detail("Tripvex was to lock an account in a directory and did not, or not completely. The account may still be in use by the intruder.")
        .key(id);
    f.next_steps = vec![
        "Lock the account in the directory by hand and end its sessions.".into(),
        "Open the incident to see which accounts were to be locked and why it failed.".into(),
    ];
    Envelope {
        incident_id: format!(
            "lockout-{}",
            &tripvex_common::sha256_hex(id.as_bytes())[..20]
        ),
        phase: tripvex_common::Phase::Detected,
        seq: 1,
        ts: now,
        agent,
        severity: f.severity,
        summary: f.title.clone(),
        findings: vec![f],
        context: None,
        action: None,
        test: false,
    }
}

/// Queue re-enabling every account this incident disabled. Returns how many.
pub fn plan_restore(
    tx: &mut dyn Tx,
    cfg: &Config,
    incident: &str,
    actor: &str,
    now: u64,
) -> Result<Vec<String>, String> {
    // Lockouts that have not finished must not run after the restore. One
    // that has done nothing is dropped and one that found the account locked
    // already leaves it so (re-enabling it would undo an admin's own lock);
    // any other may have taken effect.
    tx.exec(
        "UPDATE directory_actions SET status = CASE WHEN prior = 'theirs' THEN 'unchanged'
             WHEN attempts = 0 OR prior = 'untouched:' || CAST(attempts AS TEXT) THEN 'cancelled'
             ELSE 'interrupted' END,
           error = 'restored before it finished', updated_ts = $2
         WHERE incident_id = $1 AND action = 'disable' AND status = 'pending'",
        p![incident, now],
    )?;
    crate::commands::cancel_locks(tx, incident, now)?;
    let rows = tx.query(
        "SELECT directory, account, login, lease_ms, id FROM directory_actions WHERE incident_id = $1 AND action = 'disable' AND status IN ('done', 'interrupted')",
        p![incident],
    )?;
    let mut out = Vec::new();
    for r in rows {
        let (dir, account, login) = (r.text(0), r.text(1), r.text(2));
        let Some(d) = cfg.directories.iter().find(|d| d.name == dir) else {
            continue;
        };
        let open = tx
            .one(
                "SELECT id FROM directory_actions WHERE incident_id = $1 AND directory = $2 AND login = $3
                 AND action = 'enable' AND status IN ('pending', 'done')",
                p![incident, &dir, &login],
            )?
            .is_some();
        // (Local accounts: again, for the hosts where unlocking failed. Only
        // those are sent anything.)
        let running = tx
            .one(
                "SELECT id FROM directory_actions WHERE incident_id = $1 AND directory = $2 AND login = $3
                 AND action = 'enable' AND status = 'pending'",
                p![incident, &dir, &login],
            )?
            .is_some();
        if running || (open && d.kind != "fleet") {
            continue;
        }
        // Locked again since, for an incident that is not restored: that one
        // decides. (Only a later one, or two could block each other.)
        // Not for local accounts: there every host knows itself for which
        // incidents it holds a lock, and unlocks after the last.
        let held = if d.kind == "fleet" {
            None
        } else {
            tx.one(
            "SELECT a.incident_id FROM directory_actions a WHERE a.incident_id <> $1 AND a.directory = $2 AND a.login = $3
             AND a.id > $4 AND a.action = 'disable' AND a.status = 'done' AND NOT EXISTS (
               SELECT 1 FROM directory_actions e WHERE e.incident_id = a.incident_id AND e.directory = a.directory
               AND e.login = a.login AND e.action = 'enable' AND e.status IN ('pending', 'done'))
             ORDER BY a.id DESC LIMIT 1",
            p![incident, &dir, &login, r.int(4)],
        )?
        };
        if let Some(h) = held {
            insert(
                tx,
                d,
                &NewAction {
                    incident,
                    account: &account,
                    login: &login,
                    action: "enable",
                    status: "skipped",
                    error: &format!("kept locked: locked again for incident {}", h.text(0)),
                    actor,
                },
                now,
            )?;
            continue;
        }
        insert(
            tx,
            d,
            &NewAction {
                incident,
                account: &account,
                login: &login,
                action: "enable",
                status: "pending",
                error: "",
                actor,
            },
            now,
        )?;
        // Not before a lockout that may still be running has ended.
        tx.exec(
            "UPDATE directory_actions SET next_ms = $4 WHERE incident_id = $1 AND directory = $2 AND login = $3
             AND action = 'enable' AND status = 'pending' AND next_ms < $4",
            p![incident, &dir, &login, r.int(3)],
        )?;
        out.push(format!("{}:{}", dir, login));
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct Job {
    pub id: i64,
    pub incident_id: String,
    pub directory: String,
    pub login: String,
    pub action: String,
    pub attempts: u32,
    /// What is known about who locked the account, before this attempt.
    pub prior: Prior,
}

/// Who locked an account that a lockout found, or left, locked. Kept with
/// the job: restoring must undo our own locks, and only those.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prior {
    /// Nothing has been done to it so far.
    Untouched,
    /// An earlier attempt may have locked it (no answer, or a crash).
    Unsure,
    Ours,
    /// It was locked before we touched it.
    Theirs,
}

impl Prior {
    fn text(self) -> &'static str {
        match self {
            // With the number of attempts so far (see `claim`).
            Prior::Untouched => "untouched:",
            Prior::Unsure => "unsure",
            Prior::Ours => "ours",
            Prior::Theirs => "theirs",
        }
    }
    fn parse(s: &str) -> Prior {
        match s {
            "unsure" => Prior::Unsure,
            "ours" => Prior::Ours,
            "theirs" => Prior::Theirs,
            _ => Prior::Untouched,
        }
    }
}

/// How to record an attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settled {
    pub status: &'static str,
    pub note: String,
    pub retry: bool,
    pub prior: Prior,
}

pub fn settle(job: &Job, res: &Result<String, Fail>) -> Settled {
    let more = job.attempts < MAX_ATTEMPTS;
    let end = |status, note: &str, prior| Settled {
        status,
        note: note.to_string(),
        retry: false,
        prior,
    };
    let again = |note: &str, prior| Settled {
        status: "pending",
        note: note.to_string(),
        retry: true,
        prior,
    };
    if job.action != "disable" {
        return match res {
            Ok(n) => end("done", n, job.prior),
            Err(Fail::Transient(e) | Fail::Unsure(e)) if more => again(e, job.prior),
            Err(f) => end("failed", f.text(), job.prior),
        };
    }
    // Locked now. "already" means by someone else, unless an earlier attempt
    // of ours did it or may have.
    let locked = |note: &str| match job.prior {
        Prior::Untouched if note.starts_with(ALREADY) => Prior::Theirs,
        // (Unless it was opened again since, and we locked it after all.)
        Prior::Theirs if note.starts_with(ALREADY) => Prior::Theirs,
        _ => Prior::Ours,
    };
    // Ours can be restored, theirs is left alone.
    let as_locked = |note: &str, prior| match prior {
        Prior::Theirs => end("unchanged", note, prior),
        _ => end("done", note, prior),
    };
    match res {
        Ok(n) => as_locked(n, locked(n)),
        // Locked, sessions not ended: try that again, then record it as it
        // is, with the problem spelled out.
        Err(Fail::Partial { note, retry }) => {
            let p = locked(note);
            if *retry && more {
                again(note, p)
            } else {
                as_locked(note, p)
            }
        }
        Err(Fail::Transient(e)) if more => again(e, job.prior),
        Err(Fail::Unsure(e)) if more => again(
            e,
            match job.prior {
                // ("Theirs": it was open again, or this was not tried.)
                Prior::Untouched | Prior::Theirs => Prior::Unsure,
                p => p,
            },
        ),
        Err(f) => {
            let prior = match (f, job.prior) {
                (Fail::Unsure(_), Prior::Untouched | Prior::Theirs) => Prior::Unsure,
                (_, p) => p,
            };
            match prior {
                Prior::Untouched => end("failed", f.text(), prior),
                // May be locked: a restore must be able to undo that.
                Prior::Unsure => end("interrupted", f.text(), prior),
                p => as_locked(
                    &format!("locked, but sessions could NOT be ended: {}", f.text()),
                    p,
                ),
            }
        }
    }
}

/// How a note says that the account was locked already.
const ALREADY: &str = "already";

pub fn claim(
    tx: &mut dyn Tx,
    now_ms: u64,
    lease_until_ms: u64,
    limit: u32,
) -> Result<Vec<Job>, String> {
    let lock = if tx.dialect() == Dialect::Postgres {
        "FOR UPDATE SKIP LOCKED"
    } else {
        ""
    };
    // "trying" that is still there at the next claim means that an attempt
    // ended without a word (a crash): it may have taken effect.
    let sql = format!(
        "UPDATE directory_actions SET lease_ms = $1, attempts = attempts + 1,
           -- ('' after an attempt: a server from before this was recorded made it.)
           -- (Nor is an attempt by such a server since then known about.)
           prior = CASE WHEN prior = 'trying' OR (prior = '' AND attempts > 0) THEN 'unsure'
                        WHEN prior = '' OR prior = 'untouched:' || CAST(attempts AS TEXT) THEN 'trying'
                        WHEN prior LIKE 'untouched%' THEN 'unsure' ELSE prior END
         WHERE id IN (SELECT id FROM directory_actions WHERE status = 'pending' AND next_ms <= $2 AND lease_ms <= $2
                      ORDER BY id LIMIT $3 {})
         RETURNING id, incident_id, directory, login, action, attempts, prior",
        lock
    );
    Ok(tx
        .query(&sql, p![lease_until_ms, now_ms, limit])?
        .iter()
        .map(|r| Job {
            id: r.int(0),
            incident_id: r.text(1),
            directory: r.text(2),
            login: r.text(3),
            action: r.text(4),
            attempts: r.int(5).max(0) as u32,
            prior: Prior::parse(&r.text(6)),
        })
        .collect())
}

/// A lockout that is given up half-way: what an earlier attempt did, or may
/// have done, stays restorable, and is not passed over in silence.
pub fn given_up(job: &Job, untouched: &'static str, why: &str) -> Settled {
    let (status, note) = match job.prior {
        _ if job.action != "disable" => (untouched, why.to_string()),
        Prior::Untouched => (untouched, why.to_string()),
        Prior::Theirs => ("unchanged", why.to_string()),
        Prior::Ours => (
            "done",
            format!("locked, but sessions could NOT be ended: {}", why),
        ),
        Prior::Unsure => ("interrupted", format!("may be locked: {}", why)),
    };
    Settled {
        status,
        note,
        retry: false,
        prior: job.prior,
    }
}

/// Record an attempt. Ignored when another attempt has begun since (this one
/// took longer than its lease), or the job was cancelled.
pub fn finish(
    tx: &mut dyn Tx,
    job: &Job,
    status: &str,
    note: &str,
    prior: Prior,
    next_ms: u64,
    now: u64,
) -> Result<bool, String> {
    let known = match prior {
        Prior::Untouched => format!("{}{}", prior.text(), job.attempts),
        p => p.text().to_string(),
    };
    let n = tx.exec(
        "UPDATE directory_actions SET status = $2, error = $3, next_ms = $4, lease_ms = 0, updated_ts = $5, prior = $6 WHERE id = $1 AND status = 'pending' AND attempts = $7",
        p![job.id, status, crate::util::trunc(note, 500), next_ms, now, known, job.attempts],
    )?;
    Ok(n > 0)
}

pub fn actions_for(tx: &mut dyn Tx, incident: &str) -> Result<Vec<Value>, String> {
    Ok(tx
        .query(
            "SELECT directory, account, login, action, status, attempts, error, actor, created_ts, updated_ts
             FROM directory_actions WHERE incident_id = $1 ORDER BY id",
            p![incident],
        )?
        .iter()
        .map(|r| {
            json!({
                "directory": r.text(0), "account": r.text(1), "login": r.text(2), "action": r.text(3),
                "status": r.text(4), "attempts": r.int(5), "note": r.text(6), "actor": r.text(7),
                "created_ts": r.int(8), "updated_ts": r.int(9),
            })
        })
        .collect())
}

/// Carry out one job against its provider. Returns a note for the record.
pub async fn execute(
    http: &tripvex_common::http::HttpClient,
    d: &DirectoryCfg,
    login: &str,
    disable: bool,
) -> Result<String, Fail> {
    match d.kind.as_str() {
        "okta" => {
            let (http, d, login) = (http.clone(), d.clone(), login.to_string());
            tokio::task::spawn_blocking(move || okta::set_disabled(&http, &d, &login, disable))
                .await
                .unwrap_or_else(|e| Err(Fail::Transient(format!("task failed: {}", e))))
        }
        "entra" => {
            let (http, d, login) = (http.clone(), d.clone(), login.to_string());
            tokio::task::spawn_blocking(move || entra::set_disabled(&http, &d, &login, disable))
                .await
                .unwrap_or_else(|e| Err(Fail::Transient(format!("task failed: {}", e))))
        }
        "active_directory" => ldap::set_disabled(d, login, disable).await,
        other => Err(Fail::Permanent(format!("unknown directory type {}", other))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::base;
    use crate::notify::tests::sample;
    use crate::store::Store;
    use tripvex_common::Action;

    fn cfg(extra: &str) -> Config {
        Config::parse(&format!(
            "{}[[directory]]\ntype = \"okta\"\nurl = \"https://example.okta.com\"\napi_token = \"t\"\nlogin_format = \"{{user}}@example.com\"\nprotect = [\"breakglass@example.com\"]\nmax_per_hour = 2\n{}",
            base(),
            extra
        ))
        .unwrap()
    }

    fn action(accounts: &[&str], dry: bool) -> Envelope {
        let mut e = sample(Phase::Action);
        e.action = Some(Action {
            response: ResponseKind::Isolate,
            dry_run: dry,
            accounts: accounts.iter().map(|s| s.to_string()).collect(),
            ..Action::default()
        });
        e
    }

    #[test]
    fn only_our_own_lockouts_are_ours_to_undo() {
        // Runs a lockout through these answers; the recorded end of it.
        let run = |answers: Vec<Result<&str, Fail>>| {
            let mut job = Job {
                id: 1,
                incident_id: "i".into(),
                directory: "okta".into(),
                login: "alice".into(),
                action: "disable".into(),
                attempts: 0,
                prior: Prior::Untouched,
            };
            let last = answers.len();
            for (i, a) in answers.into_iter().enumerate() {
                job.attempts = if i + 1 == last {
                    MAX_ATTEMPTS
                } else {
                    i as u32 + 1
                };
                let s = settle(&job, &a.map(String::from));
                if !s.retry {
                    assert_eq!(i + 1, last, "ended early: {:?}", s);
                    return s.status;
                }
                job.prior = s.prior;
            }
            panic!("never ended");
        };
        let t = || Err(Fail::Transient("okta: HTTP 429".into()));
        let unsure = || Err(Fail::Unsure("okta: timed out".into()));
        let part = |n: &str| {
            Err(Fail::Partial {
                note: n.into(),
                retry: true,
            })
        };
        let (ours, theirs) = ("suspended, could NOT", "already suspended, could NOT");
        let denied = || Err(Fail::Permanent("okta: HTTP 403".into()));
        assert_eq!(run(vec![Ok("suspended")]), "done");
        assert_eq!(run(vec![Ok("already suspended")]), "unchanged");
        // Nothing had been done to it before: someone else's lock.
        assert_eq!(run(vec![t(), t(), Ok("already suspended")]), "unchanged");
        // Our own first attempt; only the answer was lost.
        assert_eq!(run(vec![unsure(), Ok("already suspended")]), "done");
        assert_eq!(run(vec![unsure(), t(), Ok("already suspended")]), "done");
        // Ending the sessions takes several tries.
        assert_eq!(run(vec![part(ours), part(theirs), part(theirs)]), "done");
        assert_eq!(
            run(vec![part(ours), part(theirs), Ok("already suspended")]),
            "done"
        );
        assert_eq!(run(vec![part(ours), t(), denied()]), "done");
        assert_eq!(
            run(vec![part(theirs), t(), Ok("already suspended")]),
            "unchanged"
        );
        assert_eq!(run(vec![part(theirs), denied()]), "unchanged");
        // Opened again by an admin meanwhile, and then locked by us.
        assert_eq!(
            run(vec![part(theirs), unsure(), Ok("already suspended")]),
            "done"
        );
        assert_eq!(run(vec![part(theirs), unsure()]), "interrupted");
        assert_eq!(run(vec![part(theirs), Ok("suspended")]), "done");
        // Not known: a restore must be able to undo it.
        assert_eq!(run(vec![unsure(), t()]), "interrupted");
        assert_eq!(run(vec![unsure()]), "interrupted");
        assert_eq!(run(vec![t()]), "failed");
        assert_eq!(run(vec![denied()]), "failed");
        assert!(matches!(
            Fail::Transient("okta: timed out".into()).while_locking(),
            Fail::Unsure(_)
        ));
        assert!(matches!(
            Fail::Transient("okta: HTTP 429 slow".into()).while_locking(),
            Fail::Transient(_)
        ));
    }

    /// The record survives in the database, and a crash is not forgotten.
    #[test]
    fn an_attempt_that_ended_without_a_word_may_have_locked_the_account() {
        let s = Store::memory();
        let c = cfg("");
        s.tx(|tx| {
            plan(tx, &c, &action(&["alice"], false), 100)?;
            let j = claim(tx, 200_000, 201_000, 1)?;
            assert_eq!(j[0].prior, Prior::Untouched);
            // Settled as "nothing done", then tried again.
            finish(tx, &j[0], "pending", "429", Prior::Untouched, 0, 1)?;
            assert_eq!(claim(tx, 300_000, 301_000, 1)?[0].prior, Prior::Untouched);
            // That attempt never came back.
            assert_eq!(claim(tx, 400_000, 401_000, 1)?[0].prior, Prior::Unsure);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn what_was_half_done_stays_restorable() {
        let s = Store::memory();
        let c = cfg("");
        // (what is known, what the restore must do): one account each.
        for (prior, queued) in [
            (Prior::Ours, 1),
            (Prior::Unsure, 1),
            (Prior::Theirs, 0),
            (Prior::Untouched, 0),
        ] {
            for dropped in [true, false] {
                s.tx(|tx| {
                    tx.exec("DELETE FROM directory_actions", p![])?;
                    let a = action(&["alice"], false);
                    plan(tx, &c, &a, 100)?;
                    let j = claim(tx, 200_000, 201_000, 1)?;
                    finish(tx, &j[0], "pending", "x", prior, 0, 1)?;
                    if dropped {
                        // The admin protected the account meanwhile.
                        let j = claim(tx, 300_000, 301_000, 1)?;
                        assert_eq!(j[0].prior, prior);
                        let g = given_up(&j[0], "skipped", "settings changed");
                        finish(tx, &j[0], g.status, &g.note, g.prior, 0, 2)?;
                    }
                    let n = plan_restore(tx, &c, &a.incident_id, "r", 3)?.len();
                    assert_eq!(n, queued, "{:?}, dropped: {}", prior, dropped);
                    Ok(())
                })
                .unwrap();
            }
        }
    }

    /// Two incidents locked the same local account on the fleet: each is
    /// restored on its own, the hosts know what they hold.
    #[test]
    fn fleet_restores_do_not_wait_for_each_other() {
        let s = Store::memory();
        let c = Config::parse(&format!(
            "{}[[directory]]\ntype = \"fleet\"\nname = \"all-hosts\"\n",
            crate::config::tests::base()
        ))
        .unwrap();
        s.tx(|tx| {
            let mut a = action(&["alice"], false);
            for (inc, at) in [("inc-a", 100u64), ("inc-b", 200)] {
                a.incident_id = inc.into();
                plan(tx, &c, &a, at)?;
                let j = claim(tx, at * 1000 + 100_000, at * 1000 + 101_000, 1)?;
                finish(tx, &j[0], "done", "lock sent", Prior::Ours, 0, at)?;
            }
            assert_eq!(plan_restore(tx, &c, "inc-a", "r", 300)?.len(), 1);
            assert_eq!(plan_restore(tx, &c, "inc-b", "r", 301)?.len(), 1);
            // Again once that is through, for hosts where it failed.
            assert!(plan_restore(tx, &c, "inc-b", "r", 302)?.is_empty());
            for j in claim(tx, 9_000_000, 9_001_000, 9)? {
                finish(tx, &j, "done", "unlock sent", Prior::Untouched, 0, 303)?;
            }
            assert_eq!(plan_restore(tx, &c, "inc-b", "r", 304)?.len(), 1);
            Ok(())
        })
        .unwrap();
    }

    /// A worker that took longer than its lease must not overwrite what the
    /// next one has recorded; nor is an older server's attempt forgotten.
    #[test]
    fn late_answers_and_older_servers() {
        let s = Store::memory();
        let c = cfg("");
        s.tx(|tx| {
            plan(tx, &c, &action(&["alice"], false), 100)?;
            let slow = claim(tx, 200_000, 201_000, 1)?.remove(0);
            let next = claim(tx, 300_000, 301_000, 1)?.remove(0);
            assert_eq!(next.prior, Prior::Unsure);
            assert!(!finish(
                tx,
                &slow,
                "pending",
                "429",
                Prior::Untouched,
                0,
                2
            )?);
            let third = claim(tx, 400_000, 401_000, 1)?.remove(0);
            assert_eq!(third.prior, Prior::Unsure, "not overwritten");
            // As a server from before version 7 leaves a row.
            tx.exec(
                "UPDATE directory_actions SET prior = '', lease_ms = 0, next_ms = 0",
                p![],
            )?;
            assert_eq!(claim(tx, 500_000, 501_000, 1)?[0].prior, Prior::Unsure);
            tx.exec(
                "UPDATE directory_actions SET prior = 'untouched', lease_ms = 0, next_ms = 0",
                p![],
            )?;
            assert_eq!(claim(tx, 550_000, 551_000, 1)?[0].prior, Prior::Unsure);
            // Such a server claims a row that a new one has left untouched.
            for then_restore in [true, false] {
                tx.exec("DELETE FROM directory_actions", p![])?;
                let a = action(&["alice"], false);
                plan(tx, &c, &a, 100)?;
                let j = claim(tx, 600_000, 601_000, 1)?.remove(0);
                assert!(finish(tx, &j, "pending", "429", Prior::Untouched, 0, 2)?);
                tx.exec("UPDATE directory_actions SET attempts = attempts + 1", p![])?;
                if then_restore {
                    assert_eq!(plan_restore(tx, &c, &a.incident_id, "r", 3)?.len(), 1);
                } else {
                    assert_eq!(claim(tx, 700_000, 701_000, 1)?[0].prior, Prior::Unsure);
                }
            }
            Ok(())
        })
        .unwrap();
    }

    /// Restoring an incident (again) must not undo a newer incident's lock.
    #[test]
    fn a_newer_incident_keeps_the_account_locked() {
        let s = Store::memory();
        let c = cfg("");
        s.tx(|tx| {
            let first = action(&["alice"], false);
            let mut second = first.clone();
            second.incident_id = "inc-second".into();
            plan(tx, &c, &first, 100)?;
            let j = claim(tx, 200_000, 201_000, 1)?;
            finish(tx, &j[0], "done", "suspended", Prior::Ours, 0, 101)?;
            assert_eq!(plan_restore(tx, &c, &first.incident_id, "r", 102)?.len(), 1);
            let j = claim(tx, 300_000, 301_000, 1)?;
            finish(tx, &j[0], "done", "unsuspended", Prior::Untouched, 0, 103)?;
            plan(tx, &c, &second, 104)?;
            let j = claim(tx, 400_000, 401_000, 1)?;
            finish(tx, &j[0], "done", "suspended", Prior::Ours, 0, 105)?;
            assert!(plan_restore(tx, &c, &first.incident_id, "r", 106)?.is_empty());
            assert_eq!(plan_restore(tx, &c, "inc-second", "r", 107)?.len(), 1);
            // Already restored, and nothing has locked it since: not again (an
            // admin may have locked it for reasons of their own).
            let third = action(&["bob"], false);
            plan(tx, &c, &third, 5000)?;
            let j = claim(tx, 6_000_000, 6_001_000, 5)?;
            let j = j.iter().find(|j| j.login.starts_with("bob")).unwrap();
            finish(tx, j, "done", "suspended", Prior::Ours, 0, 5001)?;
            let n = plan_restore(tx, &c, &third.incident_id, "r", 5002)?.len();
            assert_eq!(n, 1);
            let j = claim(tx, 7_000_000, 7_001_000, 5)?;
            let j = j.iter().find(|j| j.login.starts_with("bob")).unwrap();
            finish(tx, j, "done", "unsuspended", Prior::Untouched, 0, 5003)?;
            assert!(plan_restore(tx, &c, &third.incident_id, "r", 5004)?.is_empty());
            // Not restored, and locked again for a newer incident: that one
            // decides.
            let mut a = action(&["carol"], false);
            a.incident_id = "inc-a".into();
            let mut b = a.clone();
            b.incident_id = "inc-b".into();
            for (e, at) in [(&a, 20_000), (&b, 30_000)] {
                plan(tx, &c, e, at)?;
                let j = claim(tx, at * 1000 + 1000, at * 1000 + 2000, 5)?;
                let j = j.iter().find(|j| j.login.starts_with("carol")).unwrap();
                finish(tx, j, "done", "suspended", Prior::Ours, 0, at)?;
            }
            assert!(plan_restore(tx, &c, "inc-a", "r", 30_001)?.is_empty());
            let why = actions_for(tx, "inc-a")?;
            assert!(why
                .iter()
                .any(|a| a["note"].as_str().unwrap_or("").contains("inc-b")));
            // The newer one can be restored; they do not block each other.
            assert_eq!(plan_restore(tx, &c, "inc-b", "r", 30_002)?.len(), 1);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn planning_respects_the_safety_rails() {
        let s = Store::memory();
        let c = cfg("");
        s.tx(|tx| {
            // Dry-run containment on the host: nothing in the directory.
            assert_eq!(plan(tx, &c, &action(&["alice"], true), 100)?.0, 0);
            assert!(actions_for(tx, "inc-0123456789abcdef")?.is_empty());

            let (n, refused) = plan(
                tx,
                &c,
                &action(&["alice", "breakglass", "bob", "carol"], false),
                100,
            )?;
            // Over the limit: announced. Protected: as configured, quiet.
            assert_eq!(refused, ["carol@example.com in okta"]);
            assert_eq!(
                n, 2,
                "alice and bob; breakglass protected; carol over the hourly cap"
            );
            let acts = actions_for(tx, "inc-0123456789abcdef")?;
            let status = |login: &str| {
                acts.iter()
                    .find(|a| a["login"] == login)
                    .map(|a| a["status"].as_str().unwrap().to_string())
                    .unwrap()
            };
            assert_eq!(status("alice@example.com"), "pending");
            assert_eq!(status("breakglass@example.com"), "skipped");
            assert_eq!(status("carol@example.com"), "skipped");
            // The same action again does not queue duplicates.
            assert_eq!(plan(tx, &c, &action(&["alice"], false), 101)?.0, 0);
            // Every decision is audited.
            let audited = tx.one(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'directory.disable.requested'",
                p![],
            )?;
            assert_eq!(audited.unwrap().int(0), 4);

            // Claim, finish, then restore what was really disabled.
            let jobs = claim(tx, 100_000, 160_000, 10)?;
            assert_eq!(jobs.len(), 2);
            finish(tx, &jobs[0], "done", "suspended", Prior::Ours, 0, 101)?;
            finish(
                tx,
                &jobs[1],
                "failed",
                "no such user",
                Prior::Untouched,
                0,
                101,
            )?;
            let restored = plan_restore(tx, &c, "inc-0123456789abcdef", "alice", 200)?;
            assert_eq!(restored, vec![format!("okta:{}", jobs[0].login)]);
            assert!(plan_restore(tx, &c, "inc-0123456789abcdef", "alice", 201)?.is_empty());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn one_host_cannot_spend_the_whole_cap() {
        let s = Store::memory();
        let mut c = cfg("");
        c.directories[0].max_per_hour = 4;
        s.tx(|tx| {
            let e = action(&["a1", "a2", "a3", "a4", "a5"], false);
            crate::db::store_event(tx, &e, "{}", 100, true)?;
            assert_eq!(plan(tx, &c, &e, 100)?.0, 2, "half the cap for one host");
            let mut other = action(&["real"], false);
            other.incident_id = "other".into();
            other.agent.id = "db-01".into();
            crate::db::store_event(tx, &other, "{}", 100, true)?;
            assert_eq!(plan(tx, &c, &other, 100)?.0, 1, "another host still can");
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn restore_never_enables_what_was_never_disabled() {
        let s = Store::memory();
        let c = cfg("");
        s.tx(|tx| {
            assert_eq!(plan(tx, &c, &action(&["alice", "bob"], false), 100)?.0, 2);
            // alice was tried (and may be disabled), bob never was.
            let j = claim(tx, 100_000, 160_000, 1)?;
            assert_eq!(j[0].login, "alice@example.com");
            let restored = plan_restore(tx, &c, "inc-0123456789abcdef", "r", 101)?;
            assert_eq!(restored, ["okta:alice@example.com"]);
            assert!(
                claim(tx, 150_000, 151_000, 10)?.is_empty(),
                "waits for the lockout under way"
            );
            // Neither lockout runs any more, and a late result is ignored.
            finish(tx, &j[0], "done", "late", Prior::Ours, 0, 102)?;
            let left = claim(tx, 999_000, 999_999, 10)?;
            assert!(left.iter().all(|j| j.action == "enable"), "{:?}", left);
            // Aliases of protected or unintended accounts are refused.
            for bad in ["alice@corp.local", "me", "\u{ff41}dmin", "a b"] {
                assert!(!plain_name(bad), "{}", bad);
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn severity_threshold_and_dry_run_directory() {
        let s = Store::memory();
        let c = cfg("dry_run = true\n");
        s.tx(|tx| {
            assert_eq!(plan(tx, &c, &action(&["alice"], false), 100)?.0, 0);
            assert_eq!(
                actions_for(tx, "inc-0123456789abcdef")?[0]["status"],
                "dry_run"
            );
            let mut low = action(&["dave"], false);
            low.incident_id = "low".into();
            low.severity = tripvex_common::Severity::High;
            assert_eq!(plan(tx, &c, &low, 100)?.0, 0);
            assert!(actions_for(tx, "low")?.is_empty(), "below min_severity");
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn encoding() {
        assert_eq!(enc("alice@example.com"), "alice%40example.com");
        assert_eq!(enc("a b/c#d"), "a%20b%2Fc%23d");
        assert!(matches!(
            Fail::from_status("x", 503, ""),
            Fail::Transient(_)
        ));
        assert!(matches!(
            Fail::from_status("x", 404, ""),
            Fail::Permanent(_)
        ));
    }
}

#[cfg(test)]
pub mod tests_support {
    use axum::body::Bytes;
    use axum::http::{HeaderMap, Method, StatusCode, Uri};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Debug)]
    pub struct Call {
        pub method: String,
        pub path: String,
        pub auth: String,
        pub body: String,
    }
    pub type Calls = Arc<Mutex<Vec<Call>>>;

    /// A local HTTP server answering with `reply(method, path?query, body)`.
    pub async fn mock<F>(reply: F) -> (String, Calls)
    where
        F: Fn(&str, &str, &str) -> (u16, String) + Send + Sync + 'static,
    {
        let calls: Calls = Arc::new(Mutex::new(Vec::new()));
        let reply = Arc::new(reply);
        let app = axum::Router::new().fallback({
            let calls = calls.clone();
            move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
                let (calls, reply) = (calls.clone(), reply.clone());
                async move {
                    let path = uri
                        .path_and_query()
                        .map(|p| p.as_str().to_string())
                        .unwrap_or_default();
                    let body = String::from_utf8_lossy(&body).to_string();
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let (status, text) = reply(method.as_str(), &path, &body);
                    calls.lock().unwrap().push(Call {
                        method: method.to_string(),
                        path,
                        auth,
                        body,
                    });
                    (StatusCode::from_u16(status).unwrap(), text)
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{}", addr), calls)
    }
}
