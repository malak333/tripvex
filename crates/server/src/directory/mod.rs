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

pub const MAX_ATTEMPTS: u32 = 6;

/// Why a call to a provider failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fail {
    /// Retrying cannot help (unknown user, bad credentials, refused).
    Permanent(String),
    /// Network trouble, throttling, provider errors.
    Transient(String),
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
    pub fn text(&self) -> &str {
        match self {
            Fail::Permanent(s) | Fail::Transient(s) => s,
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
pub fn plan(tx: &mut dyn Tx, cfg: &Config, env: &Envelope, now: u64) -> Result<usize, String> {
    let accounts = accounts_to_disable(env);
    if accounts.is_empty() {
        return Ok(0);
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
        for account in accounts {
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
                     AND status IN ('pending', 'done') AND created_ts >= $2",
                    p![&d.name, now.saturating_sub(3600)],
                )?
                .map_or(0, |r| r.int(0));
            let (status, error) = if d.protects(&login) {
                (
                    "skipped",
                    "protected account (directory.protect)".to_string(),
                )
            } else if recent >= d.max_per_hour as i64 {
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
    Ok(queued)
}

/// Queue re-enabling every account this incident disabled. Returns how many.
pub fn plan_restore(
    tx: &mut dyn Tx,
    cfg: &Config,
    incident: &str,
    actor: &str,
    now: u64,
) -> Result<Vec<String>, String> {
    let rows = tx.query(
        "SELECT directory, account, login FROM directory_actions WHERE incident_id = $1 AND action = 'disable' AND status = 'done'",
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
        if open {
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
}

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
    let sql = format!(
        "UPDATE directory_actions SET lease_ms = $1, attempts = attempts + 1
         WHERE id IN (SELECT id FROM directory_actions WHERE status = 'pending' AND next_ms <= $2 AND lease_ms <= $2
                      ORDER BY id LIMIT $3 {})
         RETURNING id, incident_id, directory, login, action, attempts",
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
        })
        .collect())
}

pub fn finish(
    tx: &mut dyn Tx,
    id: i64,
    status: &str,
    note: &str,
    next_ms: u64,
    now: u64,
) -> Result<(), String> {
    tx.exec(
        "UPDATE directory_actions SET status = $2, error = $3, next_ms = $4, lease_ms = 0, updated_ts = $5 WHERE id = $1",
        p![id, status, crate::util::trunc(note, 500), next_ms, now],
    )?;
    Ok(())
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
    fn planning_respects_the_safety_rails() {
        let s = Store::memory();
        let c = cfg("");
        s.tx(|tx| {
            // Dry-run containment on the host: nothing in the directory.
            assert_eq!(plan(tx, &c, &action(&["alice"], true), 100)?, 0);
            assert!(actions_for(tx, "inc-0123456789abcdef")?.is_empty());

            let n = plan(
                tx,
                &c,
                &action(&["alice", "breakglass", "bob", "carol"], false),
                100,
            )?;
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
            assert_eq!(plan(tx, &c, &action(&["alice"], false), 101)?, 0);
            // Every decision is audited.
            let audited = tx.one(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'directory.disable.requested'",
                p![],
            )?;
            assert_eq!(audited.unwrap().int(0), 4);

            // Claim, finish, then restore what was really disabled.
            let jobs = claim(tx, 100_000, 160_000, 10)?;
            assert_eq!(jobs.len(), 2);
            finish(tx, jobs[0].id, "done", "suspended", 0, 101)?;
            finish(tx, jobs[1].id, "failed", "no such user", 0, 101)?;
            let restored = plan_restore(tx, &c, "inc-0123456789abcdef", "alice", 200)?;
            assert_eq!(restored, vec![format!("okta:{}", jobs[0].login)]);
            assert!(plan_restore(tx, &c, "inc-0123456789abcdef", "alice", 201)?.is_empty());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn severity_threshold_and_dry_run_directory() {
        let s = Store::memory();
        let c = cfg("dry_run = true\n");
        s.tx(|tx| {
            assert_eq!(plan(tx, &c, &action(&["alice"], false), 100)?, 0);
            assert_eq!(
                actions_for(tx, "inc-0123456789abcdef")?[0]["status"],
                "dry_run"
            );
            let mut low = action(&["dave"], false);
            low.incident_id = "low".into();
            low.severity = tripvex_common::Severity::High;
            assert_eq!(plan(tx, &c, &low, 100)?, 0);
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
