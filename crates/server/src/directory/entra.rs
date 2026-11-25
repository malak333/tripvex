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

fn login_base(d: &DirectoryCfg) -> String {
    d.login_url
        .clone()
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "https://login.microsoftonline.com".into())
        .trim_end_matches('/')
        .to_string()
}

fn graph_base(d: &DirectoryCfg) -> String {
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
    Ok((r.status, r.body))
}

pub fn set_disabled(
    http: &HttpClient,
    d: &DirectoryCfg,
    login: &str,
    disable: bool,
) -> Result<String, Fail> {
    let user = format!("/v1.0/users/{}", enc(login));
    let (status, body) = graph(
        http,
        d,
        "PATCH",
        &user,
        &json!({ "accountEnabled": !disable }),
    )?;
    match status {
        200..=299 => {}
        404 => return Err(Fail::Permanent(format!("entra: no user {}", login))),
        s => return Err(Fail::from_status("entra update", s, &body)),
    }
    if !disable {
        return Ok("sign-in re-enabled in Entra ID".into());
    }
    let (status, body) = graph(
        http,
        d,
        "POST",
        &format!("{}/revokeSignInSessions", user),
        &Value::Null,
    )?;
    if !(200..300).contains(&status) {
        return Err(Fail::from_status("entra session revoke", status, &body));
    }
    Ok("sign-in blocked in Entra ID; sessions and refresh tokens revoked".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::directory::tests_support::mock;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn block_and_unblock() {
        let (url, calls) = mock(|method, path, body| match (method, path) {
            ("POST", "/tenant-1/oauth2/v2.0/token") => {
                assert!(body.contains("grant_type=client_credentials"));
                assert!(body.contains("client_secret=s%26cret"));
                (200, r#"{"access_token":"tok-1","expires_in":3600}"#.into())
            }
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
        assert!(matches!(out.1, Err(Fail::Permanent(_))));
        assert!(out.2.unwrap().contains("re-enabled"));
        let seen = calls.lock().unwrap().clone();
        // One token request, cached for the later calls.
        assert_eq!(seen.iter().filter(|c| c.path.contains("oauth2")).count(), 1);
        let patch = seen.iter().find(|c| c.method == "PATCH").unwrap();
        assert_eq!(patch.auth, "Bearer tok-1");
        assert_eq!(patch.body, r#"{"accountEnabled":false}"#);
    }
}
