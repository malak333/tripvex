//! Okta: suspend the user and revoke every session and OAuth token.
//!
//! Needs an API token of an admin with permission to manage users
//! (`okta.users.manage` / "Help Desk Administrator" or higher).

use super::{enc, Fail};
use crate::config::DirectoryCfg;
use serde_json::Value;
use tripvex_common::http::HttpClient;

fn call(
    http: &HttpClient,
    d: &DirectoryCfg,
    method: &str,
    path: &str,
) -> Result<(u16, String), Fail> {
    let url = format!(
        "{}{}",
        d.url.as_deref().unwrap_or_default().trim_end_matches('/'),
        path
    );
    let headers = vec![
        (
            "Authorization".to_string(),
            format!("SSWS {}", d.api_token.as_deref().unwrap_or_default()),
        ),
        ("Accept".to_string(), "application/json".to_string()),
        ("Content-Type".to_string(), "application/json".to_string()),
    ];
    let r = http
        .request(method, &url, &headers, b"")
        .map_err(|e| Fail::Transient(format!("okta: {}", e)))?;
    Ok((r.status, r.body))
}

fn ok(what: &str, (status, body): (u16, String)) -> Result<String, Fail> {
    if (200..300).contains(&status) {
        Ok(body)
    } else {
        Err(Fail::from_status(&format!("okta {}", what), status, &body))
    }
}

pub fn set_disabled(
    http: &HttpClient,
    d: &DirectoryCfg,
    login: &str,
    disable: bool,
) -> Result<String, Fail> {
    let user = call(http, d, "GET", &format!("/api/v1/users/{}", enc(login)))?;
    if user.0 == 404 {
        return Err(Fail::NoUser(format!("okta: no user {}", login)));
    }
    let user: Value = serde_json::from_str(&ok("user lookup", user)?)
        .map_err(|_| Fail::Transient("okta: unreadable user record".into()))?;
    let id = user["id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Fail::Permanent("okta: user record has no id".into()))?
        .to_string();
    let status = user["status"].as_str().unwrap_or("").to_string();
    if disable {
        let note = match status.as_str() {
            "ACTIVE" | "RECOVERY" | "PASSWORD_EXPIRED" | "LOCKED_OUT" => {
                let r = call(
                    http,
                    d,
                    "POST",
                    &format!("/api/v1/users/{}/lifecycle/suspend", enc(&id)),
                )
                .map_err(Fail::while_locking)?;
                if let Err(f) = ok("suspend", r).map_err(Fail::while_locking) {
                    // Okta suspends only active users (an intruder can lock
                    // the account on purpose): at least end the sessions.
                    if status != "ACTIVE" {
                        let _ = call(
                            http,
                            d,
                            "DELETE",
                            &format!("/api/v1/users/{}/sessions?oauthTokens=true", enc(&id)),
                        );
                    }
                    return Err(f);
                }
                "suspended in Okta"
            }
            "SUSPENDED" => "already suspended in Okta",
            other => {
                return Err(Fail::Permanent(format!(
                    "okta: user is {} and cannot be suspended",
                    other
                )))
            }
        };
        // From here on the user IS suspended: never report a plain failure.
        let r = call(
            http,
            d,
            "DELETE",
            &format!("/api/v1/users/{}/sessions?oauthTokens=true", enc(&id)),
        )
        .unwrap_or_else(|f| (503, f.text().to_string()));
        if !(200..300).contains(&r.0) {
            return Err(Fail::partial(note, r.0, &r.1));
        }
        Ok(format!("{}; sessions and OAuth tokens revoked", note))
    } else {
        if status != "SUSPENDED" {
            return Ok(format!(
                "not suspended in Okta (status {}); nothing to do",
                status
            ));
        }
        ok(
            "unsuspend",
            call(
                http,
                d,
                "POST",
                &format!("/api/v1/users/{}/lifecycle/unsuspend", enc(&id)),
            )?,
        )?;
        Ok("unsuspended in Okta".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::directory::tests_support::{mock, Calls};

    fn cfg(url: &str) -> DirectoryCfg {
        DirectoryCfg {
            kind: "okta".into(),
            name: "okta".into(),
            url: Some(url.into()),
            api_token: Some("00abc".into()),
            ..Default::default()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sessions_that_could_not_be_ended_are_reported() {
        let (url, _c): (String, Calls) = mock(|method, path, _body| match (method, path) {
            ("GET", "/api/v1/users/alice") => (200, r#"{"id":"u1","status":"ACTIVE"}"#.into()),
            ("GET", "/api/v1/users/bob") => (200, r#"{"id":"u2","status":"SUSPENDED"}"#.into()),
            ("POST", "/api/v1/users/u1/lifecycle/suspend") => (200, "{}".into()),
            ("DELETE", "/api/v1/users/u1/sessions?oauthTokens=true") => (500, "{}".into()),
            ("DELETE", "/api/v1/users/u2/sessions?oauthTokens=true") => (403, "{}".into()),
            _ => (500, "unexpected".into()),
        })
        .await;
        let http = HttpClient::new(None, std::time::Duration::from_secs(5)).unwrap();
        let d = cfg(&url);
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_locked_out_user_still_loses_the_sessions() {
        let (url, calls): (String, Calls) = mock(|method, path, _body| match (method, path) {
            ("GET", "/api/v1/users/alice") => (200, r#"{"id":"u1","status":"LOCKED_OUT"}"#.into()),
            ("POST", _) => (403, r#"{"errorSummary":"not active"}"#.into()),
            ("DELETE", "/api/v1/users/u1/sessions?oauthTokens=true") => (204, String::new()),
            _ => (500, "unexpected".into()),
        })
        .await;
        let http = HttpClient::new(None, std::time::Duration::from_secs(5)).unwrap();
        let d = cfg(&url);
        let r = tokio::task::spawn_blocking(move || set_disabled(&http, &d, "alice", true))
            .await
            .unwrap();
        assert!(matches!(r, Err(Fail::Permanent(_))), "{:?}", r);
        let seen = calls.lock().unwrap().clone();
        assert!(seen.iter().any(|c| c.method == "DELETE"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn suspend_and_restore() {
        let (url, calls): (String, Calls) = mock(|method, path, _body| match (method, path) {
            ("GET", "/api/v1/users/alice%40example.com") => {
                (200, r#"{"id":"00u1","status":"ACTIVE"}"#.into())
            }
            ("GET", "/api/v1/users/ghost%40example.com") => (404, "{}".into()),
            ("POST", "/api/v1/users/00u1/lifecycle/suspend") => (200, "{}".into()),
            ("DELETE", "/api/v1/users/00u1/sessions?oauthTokens=true") => (204, String::new()),
            _ => (500, "unexpected".into()),
        })
        .await;
        let http = HttpClient::new(None, std::time::Duration::from_secs(5)).unwrap();
        let d = cfg(&url);
        let note = tokio::task::spawn_blocking({
            let (http, d) = (http.clone(), d.clone());
            move || set_disabled(&http, &d, "alice@example.com", true)
        })
        .await
        .unwrap()
        .unwrap();
        assert!(
            note.contains("suspended") && note.contains("revoked"),
            "{}",
            note
        );
        let seen = calls.lock().unwrap().clone();
        assert_eq!(seen.len(), 3);
        assert!(seen.iter().all(|c| c.auth == "SSWS 00abc"));
        assert_eq!(seen[1].method, "POST");
        assert_eq!(seen[2].method, "DELETE");

        let missing = tokio::task::spawn_blocking({
            let (http, d) = (http.clone(), d.clone());
            move || set_disabled(&http, &d, "ghost@example.com", true)
        })
        .await
        .unwrap();
        assert!(matches!(missing, Err(Fail::NoUser(_))));
        // Restoring a user who is not suspended is a no-op.
        let r = tokio::task::spawn_blocking(move || {
            set_disabled(&http, &d, "alice@example.com", false)
        })
        .await
        .unwrap()
        .unwrap();
        assert!(r.contains("nothing to do"));
    }
}
