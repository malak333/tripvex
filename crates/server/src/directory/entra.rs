//! Microsoft Entra ID (Azure AD): block sign-in and revoke sessions through
//! Microsoft Graph.
//!
//! Needs an app registration with the application permissions
//! `User.EnableDisableAccount.All` and `User.RevokeSessions.All` (or
//! `User.ReadWrite.All`), admin-consented, and a client secret. Note that
//! Graph refuses to disable accounts holding privileged admin roles unless
//! the app has a matching role: such failures are reported, not retried.

use super::{enc, Fail};
use crate::config::DirectoryCfg;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use tripvex_common::http::HttpClient;

/// Access tokens per directory name: (token, expiry unix time).
static TOKENS: Mutex<Option<HashMap<String, (String, u64)>>> = Mutex::new(None);

pub fn login_base(d: &DirectoryCfg) -> String {
    d.login_url
        .clone()
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "https://login.microsoftonline.com".into())
        .trim_end_matches('/')
        .to_string()
}

pub fn graph_base(d: &DirectoryCfg) -> String {
    d.graph_url
        .clone()
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "https://graph.microsoft.com".into())
        .trim_end_matches('/')
        .to_string()
}

fn token(http: &HttpClient, d: &DirectoryCfg) -> Result<String, Fail> {
    let now = tripvex_common::now();
    if let Some((t, exp)) = TOKENS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
        .and_then(|m| m.get(&d.name).cloned())
    {
        if exp > now + 60 {
            return Ok(t);
        }
    }
    let form = format!(
        "client_id={}&client_secret={}&scope={}&grant_type=client_credentials",
        enc(d.client_id.as_deref().unwrap_or_default()),
        enc(d.client_secret.as_deref().unwrap_or_default()),
        enc("https://graph.microsoft.com/.default"),
    );
    let url = format!(
        "{}/{}/oauth2/v2.0/token",
        login_base(d),
        enc(d.tenant_id.as_deref().unwrap_or_default())
    );
    let r = http
        .request(
            "POST",
            &url,
            &[(
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            )],
            form.as_bytes(),
        )
        .map_err(|e| Fail::Transient(format!("entra token: {}", e)))?;
    if !(200..300).contains(&r.status) {
        // Never echo the response: it can repeat parts of the request.
        return Err(Fail::from_status("entra token", r.status, ""));
    }
    let v: Value = serde_json::from_str(&r.body)
        .map_err(|_| Fail::Transient("entra token: unreadable response".into()))?;
    let t = v["access_token"]
        .as_str()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| Fail::Permanent("entra token: no access_token".into()))?
        .to_string();
    let exp = now + v["expires_in"].as_u64().unwrap_or(600);
    TOKENS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get_or_insert_with(HashMap::new)
        .insert(d.name.clone(), (t.clone(), exp));
    Ok(t)
}

fn graph(
    http: &HttpClient,
    d: &DirectoryCfg,
    method: &str,
    path: &str,
    body: &Value,
) -> Result<(u16, String), Fail> {
    let t = token(http, d)?;
    let bytes = if body.is_null() {
        Vec::new()
    } else {
        body.to_string().into_bytes()
    };
    let r = http
        .request(
            method,
            &format!("{}{}", graph_base(d), path),
            &[
                ("Authorization".to_string(), format!("Bearer {}", t)),
                ("Content-Type".to_string(), "application/json".to_string()),
            ],
            &bytes,
        )
        .map_err(|e| Fail::Transient(format!("graph: {}", e)))?;
    if r.status == 401 {
        // The cached token was revoked or has expired early: get another.
        if let Some(m) = TOKENS.lock().unwrap_or_else(|p| p.into_inner()).as_mut() {
            m.remove(&d.name);
        }
        return Err(Fail::Transient(
            "graph: HTTP 401, the access token was refused".into(),
        ));
    }
    Ok((r.status, r.body))
}

pub fn set_disabled(
    http: &HttpClient,
    d: &DirectoryCfg,
    login: &str,
    disable: bool,
) -> Result<String, Fail> {
    let user = format!("/v1.0/users/{}", enc(login));
    // Best effort (needs read permission): was it disabled before us?
    let before = if disable {
        match graph(
            http,
            d,
            "GET",
            &format!("{}?$select=accountEnabled", user),
            &Value::Null,
        ) {
            // Not now is not "cannot tell": without the answer, an account an
            // admin had blocked would later be restored as if it were ours.
            Err(Fail::Transient(e)) => return Err(Fail::Transient(e)),
            Ok((s, b)) if s == 429 || s >= 500 => {
                return Err(Fail::from_status("entra lookup", s, &b))
            }
            r => r.ok(),
        }
        .filter(|(s, _)| *s == 200)
        .and_then(|(_, b)| serde_json::from_str::<Value>(&b).ok())
        .and_then(|v| v["accountEnabled"].as_bool())
    } else {
        None
    };
    let (status, body) = if before == Some(false) {
        // Blocked by someone else: nothing to change, and nothing that could
        // later be mistaken for our own doing.
        (204, String::new())
    } else {
        graph(
            http,
            d,
            "PATCH",
            &user,
            &json!({ "accountEnabled": !disable }),
        )
        .map_err(Fail::while_locking)?
    };
    match status {
        200..=299 => {}
        404 => return Err(Fail::NoUser(format!("entra: no user {}", login))),
        s if disable => return Err(Fail::from_status("entra update", s, &body).while_locking()),
        s => return Err(Fail::from_status("entra update", s, &body)),
    }
    if !disable {
        return Ok("sign-in re-enabled in Entra ID".into());
    }
    // From here on sign-in IS blocked: never report a plain failure.
    let (status, body) = graph(
        http,
        d,
        "POST",
        &format!("{}/revokeSignInSessions", user),
        &Value::Null,
    )
    .unwrap_or_else(|f| (503, f.text().to_string()));
    if !(200..300).contains(&status) {
        let what = if before == Some(false) {
            "already blocked in Entra ID"
        } else {
            "sign-in blocked in Entra ID"
        };
        return Err(Fail::partial(what, status, &body));
    }
    if before == Some(false) {
        return Ok("already blocked in Entra ID; sessions and refresh tokens revoked".into());
    }
    Ok("sign-in blocked in Entra ID; sessions and refresh tokens revoked".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::directory::tests_support::mock;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sessions_that_could_not_be_ended_are_reported() {
        let (url, _calls) = mock(|method, path, _body| match (method, path) {
            ("POST", "/t/oauth2/v2.0/token") => {
                (200, r#"{"access_token":"tok","expires_in":3600}"#.into())
            }
            ("GET", "/v1.0/users/bob?$select=accountEnabled") => {
                (200, r#"{"accountEnabled":false}"#.into())
            }
            ("PATCH", _) => (204, String::new()),
            ("POST", "/v1.0/users/alice/revokeSignInSessions") => (500, "{}".into()),
            ("POST", "/v1.0/users/bob/revokeSignInSessions") => (403, "{}".into()),
            _ => (404, "{}".into()),
        })
        .await;
        let d = DirectoryCfg {
            kind: "entra".into(),
            name: "entra-partial".into(),
            tenant_id: Some("t".into()),
            client_id: Some("app".into()),
            client_secret: Some("s".into()),
            login_url: Some(url.clone()),
            graph_url: Some(url),
            ..Default::default()
        };
        let http = HttpClient::new(None, std::time::Duration::from_secs(5)).unwrap();
        let (a, b) = tokio::task::spawn_blocking(move || {
            (
                set_disabled(&http, &d, "alice", true),
                set_disabled(&http, &d, "bob", true),
            )
        })
        .await
        .unwrap();
        match a {
            Err(Fail::Partial { note, retry: true }) => assert!(note.contains("could NOT")),
            other => panic!("{:?}", other),
        }
        match b {
            Err(Fail::Partial { note, retry: false }) => assert!(note.starts_with("already")),
            other => panic!("{:?}", other),
        }
    }

    /// A refused token is dropped, and the next attempt gets a new one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_revoked_token_is_replaced() {
        let tokens = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let n = tokens.clone();
        let (url, calls) = mock(move |method, path, _b| match (method, path) {
            ("POST", "/t/oauth2/v2.0/token") => {
                n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                (200, r#"{"access_token":"tok","expires_in":3600}"#.into())
            }
            // The revoked token is noticed by the first call, the lookup.
            (_, _) if n.load(std::sync::atomic::Ordering::SeqCst) < 2 => (401, "{}".into()),
            ("GET", _) => (200, r#"{"accountEnabled":false}"#.into()),
            ("PATCH", _) => (204, String::new()),
            ("POST", _) => (200, "{}".into()),
            _ => (404, "{}".into()),
        })
        .await;
        let d = DirectoryCfg {
            kind: "entra".into(),
            name: "entra-401".into(),
            tenant_id: Some("t".into()),
            client_id: Some("app".into()),
            client_secret: Some("s".into()),
            login_url: Some(url.clone()),
            graph_url: Some(url),
            ..Default::default()
        };
        let http = HttpClient::new(None, std::time::Duration::from_secs(5)).unwrap();
        let (a, b) = tokio::task::spawn_blocking(move || {
            (
                set_disabled(&http, &d, "alice", true),
                set_disabled(&http, &d, "alice", true),
            )
        })
        .await
        .unwrap();
        assert!(matches!(a, Err(Fail::Transient(_))), "{:?}", a);
        let b = b.unwrap();
        assert!(b.starts_with("already"), "an admin had blocked it: {}", b);
        let seen = calls.lock().unwrap().clone();
        assert!(seen.iter().all(|c| c.method != "PATCH"), "left as it is");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn block_and_unblock() {
        let (url, calls) = mock(|method, path, body| match (method, path) {
            ("POST", "/tenant-1/oauth2/v2.0/token") => {
                assert!(body.contains("grant_type=client_credentials"));
                assert!(body.contains("client_secret=s%26cret"));
                (200, r#"{"access_token":"tok-1","expires_in":3600}"#.into())
            }
            ("GET", _) => (403, "{}".into()), // no read permission
            ("PATCH", "/v1.0/users/alice%40example.com") => (204, String::new()),
            ("POST", "/v1.0/users/alice%40example.com/revokeSignInSessions") => (200, "{}".into()),
            ("PATCH", "/v1.0/users/ghost%40example.com") => (404, "{}".into()),
            _ => (500, "unexpected".into()),
        })
        .await;
        let d = DirectoryCfg {
            kind: "entra".into(),
            name: "entra-test".into(),
            tenant_id: Some("tenant-1".into()),
            client_id: Some("app".into()),
            client_secret: Some("s&cret".into()),
            login_url: Some(url.clone()),
            graph_url: Some(url),
            ..Default::default()
        };
        let http = HttpClient::new(None, std::time::Duration::from_secs(5)).unwrap();
        let out = tokio::task::spawn_blocking(move || {
            let a = set_disabled(&http, &d, "alice@example.com", true);
            let b = set_disabled(&http, &d, "ghost@example.com", true);
            let c = set_disabled(&http, &d, "alice@example.com", false);
            (a, b, c)
        })
        .await
        .unwrap();
        assert!(out.0.unwrap().contains("revoked"));
        assert!(matches!(out.1, Err(Fail::NoUser(_))));
        assert!(out.2.unwrap().contains("re-enabled"));
        let seen = calls.lock().unwrap().clone();
        // One token request, cached for the later calls.
        assert_eq!(seen.iter().filter(|c| c.path.contains("oauth2")).count(), 1);
        let patch = seen.iter().find(|c| c.method == "PATCH").unwrap();
        assert_eq!(patch.auth, "Bearer tok-1");
        assert_eq!(patch.body, r#"{"accountEnabled":false}"#);
    }
}
