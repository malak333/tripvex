//! End-to-end tests over real HTTP.

use super::*;
use crate::config::tests::{base, ADMIN_TOKEN, AGENT_TOKEN};
use crate::notify::tests::sample;
use crate::worker;
use axum::http::HeaderValue;
use std::io::{Read, Write};
use tripvex_common::{Action, Decoy, Phase, ResponseKind};

fn signed_headers(token: &str, ts: u64, body: &[u8]) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", token)).unwrap(),
    );
    h.insert(
        sign::HDR_TIMESTAMP,
        HeaderValue::from_str(&ts.to_string()).unwrap(),
    );
    h.insert(
        sign::HDR_SIGNATURE,
        HeaderValue::from_str(&sign::sign(token, ts, body)).unwrap(),
    );
    h
}

#[test]
fn agent_auth_rules() {
    let tokens = vec![
        AGENT_TOKEN.to_string(),
        "second-agent-token-0123456789abcd".to_string(),
    ];
    let body = b"{\"x\":1}";
    let now = 1_700_000_000;
    assert!(check_agent_auth(&tokens, &signed_headers(AGENT_TOKEN, now, body), body, now).is_ok());
    assert!(check_agent_auth(&tokens, &signed_headers(&tokens[1], now, body), body, now).is_ok());
    // Wrong token, tampered body, stale timestamp, missing pieces.
    assert!(check_agent_auth(
        &tokens,
        &signed_headers("wrong-token-0123456789abcdefgh", now, body),
        body,
        now
    )
    .is_err());
    assert!(check_agent_auth(
        &tokens,
        &signed_headers(AGENT_TOKEN, now, body),
        b"{\"x\":2}",
        now
    )
    .is_err());
    assert!(check_agent_auth(
        &tokens,
        &signed_headers(AGENT_TOKEN, now - 10_000, body),
        body,
        now
    )
    .is_err());
    assert!(check_agent_auth(
        &tokens,
        &signed_headers(AGENT_TOKEN, now + 10_000, body),
        body,
        now
    )
    .is_err());
    let mut h = signed_headers(AGENT_TOKEN, now, body);
    h.remove(sign::HDR_SIGNATURE);
    assert!(check_agent_auth(&tokens, &h, body, now).is_err());
    let mut h = signed_headers(AGENT_TOKEN, now, body);
    h.remove(header::AUTHORIZATION);
    assert!(check_agent_auth(&tokens, &h, body, now).is_err());
    // Signature made with a different valid token must not verify.
    let mut h = signed_headers(AGENT_TOKEN, now, body);
    h.insert(
        sign::HDR_SIGNATURE,
        HeaderValue::from_str(&sign::sign(&tokens[1], now, body)).unwrap(),
    );
    assert!(check_agent_auth(&tokens, &h, body, now).is_err());
}

#[test]
fn metrics_rendering_escapes_labels() {
    let snap = db::MetricsSnapshot {
        counters: vec![
            (vec!["events".into()], 3),
            (vec!["incidents".into(), "critical".into()], 1),
            (
                vec!["findings".into(), "evil\"rule\n".into(), "high".into()],
                2,
            ),
            (vec!["notifications".into(), "pd".into(), "ok".into()], 4),
            (vec!["notifications_grouped".into(), "detected".into()], 5),
        ],
        agents_by_status: vec![("online".into(), 1)],
        agents: vec![("a\"1".into(), "online".into(), 42)],
        outbox_pending: 7,
        directory_pending: 0,
    };
    let fa = json!({"overall": {"false_alarm_rate": 0.25, "coverage": 0.5}, "rules": [{"rule": "r\"x", "false_alarm_rate": 0.5}]});
    let text = render_metrics(&snap, Some(&fa));
    assert!(text.contains("tripvex_events_received_total 3\n"));
    assert!(text.contains("tripvex_incidents_total{severity=\"critical\"} 1\n"));
    assert!(text.contains("tripvex_findings_total{rule=\"evil\\\"rule\\n\",severity=\"high\"} 2\n"));
    assert!(text.contains("tripvex_notifications_total{notifier=\"pd\",status=\"ok\"} 4\n"));
    assert!(text.contains("tripvex_notifications_grouped_total{phase=\"detected\"} 5\n"));
    assert!(text.contains("tripvex_agents{status=\"online\"} 1\n"));
    assert!(text.contains("tripvex_agents{status=\"offline\"} 0\n"));
    assert!(text.contains("tripvex_agent_last_seen_timestamp_seconds{agent=\"a\\\"1\"} 42\n"));
    assert!(text.contains("tripvex_outbox_pending 7\n"));
    assert!(text.contains("tripvex_false_alarm_ratio{rule=\"all\"} 0.25\n"));
    assert!(text.contains("tripvex_false_alarm_ratio{rule=\"r\\\"x\"} 0.5\n"));
    assert!(text.contains("tripvex_review_coverage_ratio 0.5\n"));
}

type Received = Arc<Mutex<Vec<Value>>>;

/// Local webhook receiver; fails the first request to exercise retries.
async fn spawn_receiver() -> (String, Received) {
    let got: Received = Arc::new(Mutex::new(Vec::new()));
    let failed_once = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let app = Router::new().route(
        "/hook",
        post({
            let got = got.clone();
            move |headers: HeaderMap, body: Bytes| {
                let got = got.clone();
                let failed_once = failed_once.clone();
                async move {
                    if !failed_once.swap(true, std::sync::atomic::Ordering::SeqCst) {
                        return StatusCode::SERVICE_UNAVAILABLE;
                    }
                    let ts: u64 = headers[sign::HDR_TIMESTAMP]
                        .to_str()
                        .unwrap()
                        .parse()
                        .unwrap();
                    let sig = headers[sign::HDR_SIGNATURE].to_str().unwrap();
                    assert!(sign::verify("hook-secret", ts, &body, sig));
                    got.lock()
                        .unwrap()
                        .push(serde_json::from_slice(&body).unwrap());
                    StatusCode::OK
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{}/hook", addr), got)
}

fn hook(url: &str) -> String {
    format!(
        "[[notifier]]\ntype = \"webhook\"\nname = \"hook\"\nurl = \"{}\"\nsecret = \"hook-secret\"\nmin_severity = \"low\"\n",
        url
    )
}

/// `database_url = ...` for a fresh test database (empty for SQLite).
fn db_line() -> String {
    match crate::store::test_location() {
        crate::store::Location::Postgres(u) => format!("database_url = \"{}\"\n", u),
        crate::store::Location::Sqlite(_) => String::new(),
    }
}

async fn spawn_server(extra: &str) -> (String, Arc<AppState>) {
    // `extra` may hold [server] keys first, then other tables.
    let cfg = Config::parse(&format!(
        "{}{}offline_after_secs = 60\nheartbeat_flush_ms = 0\n{}",
        base(),
        db_line(),
        extra
    ))
    .unwrap();
    let state = AppState::build(cfg, 10, 20).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::spawn(worker::deliveries(state.clone()));
    tokio::spawn(worker::directory_jobs(state.clone()));
    (format!("http://{}", addr), state)
}

async fn call(
    method: &'static str,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
) -> tripvex_common::http::Response {
    tokio::task::spawn_blocking(move || {
        HttpClient::new(None, Duration::from_secs(5))
            .unwrap()
            .request(method, &url, &headers, &body)
            .unwrap()
    })
    .await
    .unwrap()
}

async fn post_signed(
    base: &str,
    path: &str,
    token: &str,
    body: Vec<u8>,
) -> tripvex_common::http::Response {
    let ts = tripvex_common::now();
    let headers = vec![
        ("Authorization".to_string(), format!("Bearer {}", token)),
        (sign::HDR_TIMESTAMP.to_string(), ts.to_string()),
        (
            sign::HDR_SIGNATURE.to_string(),
            sign::sign(token, ts, &body),
        ),
        ("Content-Type".to_string(), "application/json".to_string()),
    ];
    call("POST", format!("{}{}", base, path), headers, body).await
}

async fn admin_get(base: &str, path: &str, token: &str) -> tripvex_common::http::Response {
    call(
        "GET",
        format!("{}{}", base, path),
        vec![("Authorization".to_string(), format!("Bearer {}", token))],
        vec![],
    )
    .await
}

async fn admin_send(
    method: &'static str,
    base: &str,
    path: &str,
    token: &str,
    body: Value,
) -> tripvex_common::http::Response {
    call(
        method,
        format!("{}{}", base, path),
        vec![
            ("Authorization".to_string(), format!("Bearer {}", token)),
            ("Content-Type".to_string(), "application/json".to_string()),
        ],
        if body.is_null() {
            vec![]
        } else {
            body.to_string().into_bytes()
        },
    )
    .await
}

fn json_of(r: &tripvex_common::http::Response) -> Value {
    serde_json::from_str(&r.body).unwrap_or(Value::Null)
}

async fn wait_for(got: &Received, n: usize) {
    for _ in 0..500 {
        if got.lock().unwrap().len() >= n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "expected {} notifications, got {}",
        n,
        got.lock().unwrap().len()
    );
}

async fn create_key(base: &str, name: &str, role: &str) -> String {
    let r = admin_send(
        "POST",
        base,
        "/api/v1/keys",
        ADMIN_TOKEN,
        json!({"name": name, "role": role}),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.body);
    json_of(&r)["token"].as_str().unwrap().to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn three_phase_incident_end_to_end() {
    let (hook_url, got) = spawn_receiver().await;
    let (base, state) = spawn_server(&hook(&hook_url)).await;

    // Unauthenticated and badly signed requests are refused.
    let body = serde_json::to_vec(&sample(Phase::Detected)).unwrap();
    let r = call(
        "POST",
        format!("{}{}", base, API_EVENTS),
        vec![],
        body.clone(),
    )
    .await;
    assert_eq!(r.status, 401);
    let r = post_signed(
        &base,
        API_EVENTS,
        "not-a-real-token-0123456789abcdef",
        body.clone(),
    )
    .await;
    assert_eq!(r.status, 401);
    let r = post_signed(&base, API_EVENTS, AGENT_TOKEN, b"{not json".to_vec()).await;
    assert_eq!(r.status, 400);

    // The three calls of one incident, with a retried first call.
    let mut action = sample(Phase::Action);
    action.action = Some(Action {
        response: ResponseKind::Shutdown,
        mode: "poweroff".into(),
        reason: "critical".into(),
        ..Action::default()
    });
    for env in [
        sample(Phase::Detected),
        sample(Phase::Detected),
        sample(Phase::Evidence),
        action,
    ] {
        let r = post_signed(
            &base,
            API_EVENTS,
            AGENT_TOKEN,
            serde_json::to_vec(&env).unwrap(),
        )
        .await;
        assert_eq!(r.status, 200, "{}", r.body);
        assert!(r.body.contains("\"ok\":true"));
    }
    wait_for(&got, 3).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    {
        let got = got.lock().unwrap();
        assert_eq!(got.len(), 3, "duplicate delivery must not re-notify");
        let mut events: Vec<&str> = got.iter().map(|v| v["event"].as_str().unwrap()).collect();
        events.sort();
        assert_eq!(
            events,
            ["tripvex.action", "tripvex.detected", "tripvex.evidence"]
        );
        assert!(got
            .iter()
            .all(|v| v["envelope"]["incident_id"] == "inc-0123456789abcdef"));
    }

    // Admin API.
    assert_eq!(
        admin_get(&base, "/api/v1/incidents", "wrong").await.status,
        401
    );
    assert_eq!(
        admin_get(&base, "/api/v1/incidents", AGENT_TOKEN)
            .await
            .status,
        401
    );
    let r = admin_get(
        &base,
        "/api/v1/incidents?min_severity=high&agent=web-01",
        ADMIN_TOKEN,
    )
    .await;
    assert_eq!(r.status, 200);
    let v = json_of(&r);
    assert_eq!(v["incidents"].as_array().unwrap().len(), 1);
    assert_eq!(v["incidents"][0]["response"], "shutdown");
    assert_eq!(
        admin_get(&base, "/api/v1/incidents?min_severity=bogus", ADMIN_TOKEN)
            .await
            .status,
        400
    );
    assert_eq!(
        admin_get(&base, "/api/v1/incidents/nope", ADMIN_TOKEN)
            .await
            .status,
        404
    );

    // Deliveries are recorded (the first one needed a retry).
    let mut detail = Value::Null;
    for _ in 0..200 {
        let r = admin_get(&base, "/api/v1/incidents/inc-0123456789abcdef", ADMIN_TOKEN).await;
        detail = json_of(&r);
        if detail["deliveries"].as_array().map_or(0, |d| d.len()) == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(detail["events"].as_array().unwrap().len(), 3);
    let deliveries = detail["deliveries"].as_array().unwrap();
    assert_eq!(deliveries.len(), 3);
    assert!(deliveries.iter().all(|d| d["status"] == "ok"));
    assert!(deliveries
        .iter()
        .any(|d| d["attempts"].as_i64().unwrap() > 1));

    let r = admin_get(&base, "/api/v1/agents", ADMIN_TOKEN).await;
    let v = json_of(&r);
    assert_eq!(v["agents"][0]["status"], "contained");
    assert_eq!(v["counts"]["contained"], 1);

    // Metrics, health, readiness and the dashboard are served.
    let m = call("GET", format!("{}/metrics", base), vec![], vec![]).await;
    assert!(m.body.contains("tripvex_events_received_total 3"));
    assert!(m
        .body
        .contains("tripvex_notifications_total{notifier=\"hook\",status=\"ok\"} 3"));
    assert!(m.body.contains("tripvex_agents{status=\"contained\"} 1"));
    assert!(m.body.contains("tripvex_outbox_pending 0"));
    assert_eq!(
        call("GET", format!("{}/healthz", base), vec![], vec![])
            .await
            .status,
        200
    );
    assert_eq!(
        call("GET", format!("{}/readyz", base), vec![], vec![])
            .await
            .status,
        200
    );
    let dash = call("GET", format!("{}/", base), vec![], vec![]).await;
    assert!(dash.body.contains("Tripvex"));

    // A contained agent going quiet is expected: no offline alert.
    assert_eq!(
        worker::deadman_pass(&state, tripvex_common::now() + 10_000)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_agent_raises_offline_incident_once() {
    let (hook_url, got) = spawn_receiver().await;
    let (base, state) = spawn_server(&hook(&hook_url)).await;
    let hb = Heartbeat {
        agent: sample(Phase::Detected).agent,
        ts: tripvex_common::now(),
        uptime_secs: 5,
        response: ResponseKind::Alert,
        findings_total: 0,
        alert_only_until: 0,
        stopping: false,
    };
    let r = post_signed(
        &base,
        API_HEARTBEAT,
        AGENT_TOKEN,
        serde_json::to_vec(&hb).unwrap(),
    )
    .await;
    assert_eq!(r.status, 200);
    let now = tripvex_common::now();
    assert_eq!(worker::deadman_pass(&state, now).await.unwrap(), 0);
    assert_eq!(worker::deadman_pass(&state, now + 61).await.unwrap(), 1);
    assert_eq!(worker::deadman_pass(&state, now + 120).await.unwrap(), 0);
    wait_for(&got, 1).await;
    let first = got.lock().unwrap()[0].clone();
    assert_eq!(first["envelope"]["findings"][0]["rule"], "agent.offline");
    assert_eq!(first["envelope"]["severity"], "high");
    let r = admin_get(&base, "/api/v1/agents", ADMIN_TOKEN).await;
    assert!(r.body.contains("\"status\":\"offline\""));

    // The agent comes back, then stops cleanly: no second alert.
    let mut stop = hb.clone();
    stop.stopping = true;
    post_signed(
        &base,
        API_HEARTBEAT,
        AGENT_TOKEN,
        serde_json::to_vec(&stop).unwrap(),
    )
    .await;
    assert_eq!(worker::deadman_pass(&state, now + 10_000).await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn heartbeats_are_coalesced() {
    let cfg = Config::parse(&format!("{}{}heartbeat_flush_ms = 50\n", base(), db_line())).unwrap();
    let state = AppState::build(cfg, 10, 20).unwrap();
    let mut hb = Heartbeat {
        agent: sample(Phase::Detected).agent,
        ts: 1,
        uptime_secs: 1,
        response: ResponseKind::Isolate,
        findings_total: 0,
        alert_only_until: 0,
        stopping: false,
    };
    for i in 0..5 {
        hb.uptime_secs = i;
        state
            .heartbeats
            .lock()
            .unwrap()
            .insert(hb.agent.id.clone(), (hb.clone(), 1000 + i));
    }
    assert_eq!(
        state.heartbeats.lock().unwrap().len(),
        1,
        "latest per agent only"
    );
    worker::flush_heartbeats(&state).await;
    let (rows, _) = state
        .tx(|tx| {
            db::list_agents(
                tx,
                &db::AgentFilter {
                    limit: 10,
                    ..Default::default()
                },
            )
        })
        .await
        .unwrap();
    assert_eq!(rows[0]["last_seen"], 1004);
    assert_eq!(rows[0]["response"], "isolate");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_token_and_body_limit() {
    let (base, _state) = spawn_server("metrics_token = \"metrics-token-0123456789abcdef\"\n").await;
    assert_eq!(
        call("GET", format!("{}/metrics", base), vec![], vec![])
            .await
            .status,
        401
    );
    let ok = admin_get(&base, "/metrics", "metrics-token-0123456789abcdef").await;
    assert_eq!(ok.status, 200);
    // Oversized bodies are refused. The server may close the socket
    // before the client finishes writing, which is also a refusal.
    let big = vec![b'a'; BODY_LIMIT + 1024];
    let url = format!("{}{}", base, API_EVENTS);
    let res = tokio::task::spawn_blocking(move || {
        let ts = tripvex_common::now();
        let headers = vec![
            (
                "Authorization".to_string(),
                format!("Bearer {}", AGENT_TOKEN),
            ),
            (sign::HDR_TIMESTAMP.to_string(), ts.to_string()),
            (
                sign::HDR_SIGNATURE.to_string(),
                sign::sign(AGENT_TOKEN, ts, &big),
            ),
        ];
        HttpClient::new(None, Duration::from_secs(5))
            .unwrap()
            .request("POST", &url, &headers, &big)
    })
    .await
    .unwrap();
    assert!(res.map_or(true, |r| r.status == 413));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roles_keys_verdicts_and_audit_trail() {
    let (base, _state) = spawn_server("audit_key = \"audit-key-0123456789abcdef-0123\"\n").await;
    let r = post_signed(
        &base,
        API_EVENTS,
        AGENT_TOKEN,
        serde_json::to_vec(&sample(Phase::Detected)).unwrap(),
    )
    .await;
    assert_eq!(r.status, 200);

    let viewer = create_key(&base, "dashboard-tv", "viewer").await;
    let responder = create_key(&base, "alice", "responder").await;
    let auditor = create_key(&base, "compliance", "auditor").await;
    let r = admin_get(&base, "/api/v1/whoami", &responder).await;
    assert_eq!(json_of(&r)["role"], "responder");
    assert!(json_of(&r)["actor"]
        .as_str()
        .unwrap()
        .starts_with("alice ("));

    // Viewers read but cannot change; responders record verdicts.
    assert_eq!(
        admin_get(&base, "/api/v1/incidents", &viewer).await.status,
        200
    );
    let verdict = json!({"verdict": "false_positive", "note": "backup job"});
    let path = "/api/v1/incidents/inc-0123456789abcdef/verdict";
    assert_eq!(
        admin_send("POST", &base, path, &viewer, verdict.clone())
            .await
            .status,
        403
    );
    assert_eq!(
        admin_send("POST", &base, path, &responder, json!({"verdict": "maybe"}))
            .await
            .status,
        400
    );
    let r = admin_send("POST", &base, path, &responder, verdict).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = admin_get(&base, "/api/v1/incidents?verdict=false_positive", &viewer).await;
    assert_eq!(
        json_of(&r)["incidents"][0]["verdict_by"]
            .as_str()
            .unwrap()
            .split(' ')
            .next(),
        Some("alice")
    );
    assert_eq!(
        json_of(&admin_get(&base, "/api/v1/incidents?verdict=unreviewed", &viewer).await)
            ["incidents"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // Statistics follow the verdicts; the public view is off by default.
    let r = admin_get(&base, "/api/v1/stats/false-alarms?days=7", &viewer).await;
    let v = json_of(&r);
    assert_eq!(v["overall"]["false_positive"], 1);
    assert_eq!(v["overall"]["false_alarm_rate"], 1.0);
    assert_eq!(
        call(
            "GET",
            format!("{}/api/v1/public/false-alarm-rate", base),
            vec![],
            vec![]
        )
        .await
        .status,
        404
    );

    // Only admins manage keys; only auditors and admins read the trail.
    assert_eq!(
        admin_get(&base, "/api/v1/keys", &responder).await.status,
        403
    );
    assert_eq!(
        admin_get(&base, "/api/v1/audit", &responder).await.status,
        403
    );
    let r = admin_get(&base, "/api/v1/audit?limit=100", &auditor).await;
    assert_eq!(r.status, 200);
    let entries = json_of(&r)["entries"].as_array().unwrap().clone();
    let actions: Vec<&str> = entries
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    for want in [
        "auth.break_glass",
        "apikey.create",
        "auth.forbidden",
        "incident.verdict",
    ] {
        assert!(
            actions.contains(&want),
            "audit trail lacks {}: {:?}",
            want,
            actions
        );
    }
    assert!(
        !r.body.contains(&responder),
        "secrets never reach the audit trail"
    );
    let ndjson = admin_get(&base, "/api/v1/audit?format=ndjson", &auditor).await;
    assert!(ndjson.body.lines().count() >= entries.len());
    let v = json_of(&admin_get(&base, "/api/v1/audit/verify", &auditor).await);
    assert_eq!(v["ok"], true, "{}", v);

    // Revocation is immediate.
    let keys = json_of(&admin_get(&base, "/api/v1/keys", ADMIN_TOKEN).await);
    let vid = keys["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["name"] == "dashboard-tv")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        admin_send(
            "DELETE",
            &base,
            &format!("/api/v1/keys/{}", vid),
            ADMIN_TOKEN,
            Value::Null
        )
        .await
        .status,
        200
    );
    assert_eq!(
        admin_get(&base, "/api/v1/incidents", &viewer).await.status,
        401
    );

    // Repeated failures from one address are throttled.
    let mut last = 0;
    for _ in 0..25 {
        last = admin_get(&base, "/api/v1/incidents", "tvx_000000000000_0000")
            .await
            .status;
    }
    assert_eq!(last, 429);
}

/// Raw HTTP request with an arbitrary Host header.
async fn raw_get(base: &str, host: &str, path: &str) -> String {
    let addr = base.trim_start_matches("http://").to_string();
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: git/2.43\r\nConnection: close\r\n\r\n",
        path, host
    );
    tokio::task::spawn_blocking(move || {
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn decoys_report_their_use_from_anywhere() {
    let (hook_url, got) = spawn_receiver().await;
    let extra = format!(
        "publish_false_alarm_rate = true\n{}[canary]\ndomain = \"canary.example.net\"\naws_ingest_token = \"aws-ingest-0123456789abcdef-0123\"\n\
         [[canary.aws_key]]\naccess_key_id = \"AKIAABCDEFGHIJKLMNOP\"\nsecret_access_key = \"0123456789012345678901234567890123456789\"\n",
        hook(&hook_url)
    );
    let (base, _state) = spawn_server(&extra).await;
    let agent = sample(Phase::Detected).agent;

    // The agent asks what to plant, then registers what it planted.
    let reg = json!({"agent": agent, "decoys": []});
    let r = post_signed(&base, API_DECOYS, AGENT_TOKEN, reg.to_string().into_bytes()).await;
    let cfg = json_of(&r)["config"].clone();
    assert_eq!(cfg["domain"], "canary.example.net");
    assert_eq!(cfg["aws"]["access_key_id"], "AKIAABCDEFGHIJKLMNOP");
    let token = "qwertyuiopasdfgh2345";
    let decoys = vec![
        Decoy {
            token: token.into(),
            kind: "dns".into(),
            path: "/root/.git-credentials.bak".into(),
        },
        Decoy {
            token: "AKIAABCDEFGHIJKLMNOP".into(),
            kind: "aws".into(),
            path: "/root/.aws/credentials.old".into(),
        },
    ];
    let reg = json!({"agent": agent, "decoys": decoys});
    let r = post_signed(&base, API_DECOYS, AGENT_TOKEN, reg.to_string().into_bytes()).await;
    assert_eq!(json_of(&r)["registered"], 2, "{}", r.body);
    let bad = json!({"agent": agent, "decoys": [{"token": "AKIAOTHERKEY00000000", "kind": "aws", "path": "/x"}]});
    assert_eq!(
        post_signed(&base, API_DECOYS, AGENT_TOKEN, bad.to_string().into_bytes())
            .await
            .status,
        400
    );

    // Someone uses the stolen git credentials: the HTTPS request lands here.
    let resp = raw_get(
        &base,
        &format!("{}.canary.example.net", token),
        "/acme/app.git/info/refs",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 404"), "{}", resp);
    // Canary hostnames never reach the dashboard, even for unknown tokens.
    let resp = raw_get(&base, "canary.example.net", "/").await;
    assert!(resp.starts_with("HTTP/1.1 404") && !resp.contains("<html"));

    wait_for(&got, 1).await;
    let n = got.lock().unwrap()[0].clone();
    let f = &n["envelope"]["findings"][0];
    assert_eq!(f["rule"], "honeytoken.used_elsewhere");
    assert_eq!(f["evidence"]["via"], "http");
    assert_eq!(f["evidence"]["decoy_path"], "/root/.git-credentials.bak");
    assert_eq!(f["evidence"]["user_agent"], "git/2.43");
    assert_eq!(n["envelope"]["agent"]["id"], "web-01");

    // CloudTrail reports a call made with the decoy AWS key.
    let event = json!({"detail-type": "AWS API Call via CloudTrail", "detail": {
        "eventName": "ListBuckets", "eventSource": "s3.amazonaws.com", "sourceIPAddress": "198.51.100.7",
        "userIdentity": {"accessKeyId": "AKIAABCDEFGHIJKLMNOP"}}});
    let url = format!("{}/api/v1/canary/aws", base);
    let r = call(
        "POST",
        url.clone(),
        vec![("Authorization".into(), "Bearer wrong".into())],
        event.to_string().into_bytes(),
    )
    .await;
    assert_eq!(r.status, 401);
    let r = call(
        "POST",
        url,
        vec![(
            "X-Tripvex-Canary-Token".into(),
            "aws-ingest-0123456789abcdef-0123".into(),
        )],
        event.to_string().into_bytes(),
    )
    .await;
    assert_eq!(json_of(&r)["hits"], 1, "{}", r.body);
    wait_for(&got, 2).await;
    let aws = got.lock().unwrap()[1].clone();
    assert_eq!(
        aws["envelope"]["findings"][0]["evidence"]["aws_event"],
        "ListBuckets"
    );

    let list = json_of(&admin_get(&base, "/api/v1/decoys", ADMIN_TOKEN).await);
    assert_eq!(list["decoys"].as_array().unwrap().len(), 2);
    assert!(list["decoys"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["hits"].as_i64() == Some(1)));
    // Published rate: aggregate only, no hosts.
    let pubr = call(
        "GET",
        format!("{}/api/v1/public/false-alarm-rate", base),
        vec![],
        vec![],
    )
    .await;
    assert_eq!(pubr.status, 200);
    assert!(!pubr.body.contains("web-01"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_attack_on_many_hosts_pages_once() {
    let (hook_url, got) = spawn_receiver().await;
    let (base, _state) = spawn_server(&hook(&hook_url).replace(
        "min_severity = \"low\"",
        "min_severity = \"low\"\nphases = [\"detected\"]",
    ))
    .await;
    for host in ["web-01", "web-02", "web-03"] {
        let mut e = sample(Phase::Detected);
        e.incident_id = format!("inc-{}", host);
        e.agent.id = host.into();
        e.agent.hostname = format!("{}.example.com", host);
        let r = post_signed(
            &base,
            API_EVENTS,
            AGENT_TOKEN,
            serde_json::to_vec(&e).unwrap(),
        )
        .await;
        assert_eq!(r.status, 200);
    }
    // First host's page plus the "2 hosts" summary; the third host is
    // recorded but stays quiet until the next threshold (5).
    wait_for(&got, 2).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let got = got.lock().unwrap().clone();
    assert_eq!(got.len(), 2);
    // Arrival order varies: the receiver fails its first request on purpose.
    let summary = got
        .iter()
        .find(|n| n["envelope"]["findings"][0]["rule"] == "correlation.multi_host")
        .expect("a group summary");
    assert_eq!(
        summary["envelope"]["incident_id"], "inc-web-01",
        "summary folds into the first alert"
    );
    assert!(got
        .iter()
        .any(|n| n["envelope"]["incident_id"] == "inc-web-01"
            && n["envelope"]["findings"][0]["rule"] == "proc.reverse_shell"));

    let groups = json_of(&admin_get(&base, "/api/v1/groups", ADMIN_TOKEN).await);
    assert_eq!(groups["groups"][0]["host_count"], 3);
    let g = json_of(&admin_get(&base, "/api/v1/groups/inc-web-01", ADMIN_TOKEN).await);
    assert_eq!(g["incidents"].as_array().unwrap().len(), 3);
    let m = call("GET", format!("{}/metrics", base), vec![], vec![]).await;
    assert!(
        m.body
            .contains("tripvex_notifications_grouped_total{phase=\"detected\"} 2"),
        "{}",
        m.body
    );
}

/// Two servers behind a load balancer, one PostgreSQL database: the same
/// attack hitting both at once still makes one group, every page goes out
/// exactly once, and the audit chain stays linear. Runs only when
/// TRIPVEX_TEST_POSTGRES_URL is set.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_servers_share_one_database() {
    let url = match crate::store::test_location() {
        crate::store::Location::Postgres(u) => u,
        crate::store::Location::Sqlite(_) => return,
    };
    let (hook_url, got) = spawn_receiver().await;
    let extra = format!(
        "database_url = \"{}\"\nheartbeat_flush_ms = 0\naudit_key = \"audit-key-0123456789abcdef-0123\"\n{}",
        url,
        hook(&hook_url).replace("min_severity = \"low\"", "min_severity = \"low\"\nphases = [\"detected\"]")
    );
    let mut nodes = Vec::new();
    for _ in 0..2 {
        let cfg = Config::parse(&format!("{}{}", base(), extra)).unwrap();
        let state = AppState::build(cfg, 10, 20).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        tokio::spawn(worker::deliveries(state.clone()));
        nodes.push(format!("http://{}", addr));
    }
    // Ten hosts report the same attack, alternating between the servers,
    // all at once.
    let mut calls = Vec::new();
    for i in 0..10 {
        let node = nodes[i % 2].clone();
        calls.push(tokio::spawn(async move {
            let mut e = sample(Phase::Detected);
            e.incident_id = format!("inc-host-{:02}", i);
            e.agent.id = format!("host-{:02}", i);
            e.agent.hostname = e.agent.id.clone();
            post_signed(
                &node,
                API_EVENTS,
                AGENT_TOKEN,
                serde_json::to_vec(&e).unwrap(),
            )
            .await
            .status
        }));
        // Keys created on both servers interleave in the audit chain.
        let node = nodes[(i + 1) % 2].clone();
        calls.push(tokio::spawn(async move {
            admin_send(
                "POST",
                &node,
                "/api/v1/keys",
                ADMIN_TOKEN,
                json!({"name": format!("k{}", i), "role": "viewer"}),
            )
            .await
            .status
        }));
    }
    for c in calls {
        let s = c.await.unwrap();
        assert!(s == 200 || s == 201, "status {}", s);
    }
    // One first page plus summaries at 2, 5 and 10 hosts. Concurrent
    // arrivals can skip a threshold (two hosts joining at once), but no
    // page may ever go out twice.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let got = got.lock().unwrap().clone();
    let firsts = got
        .iter()
        .filter(|n| n["envelope"]["findings"][0]["rule"] == "proc.reverse_shell")
        .count();
    let summaries: Vec<i64> = got
        .iter()
        .filter(|n| n["envelope"]["findings"][0]["rule"] == "correlation.multi_host")
        .map(|n| {
            n["envelope"]["findings"][0]["evidence"]["host_count"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap()
        })
        .collect();
    assert_eq!(firsts, 1, "exactly one host pages normally: {:?}", got);
    assert!(
        (1..=3).contains(&summaries.len()),
        "summaries: {:?}",
        summaries
    );
    let mut dedup = summaries.clone();
    dedup.dedup();
    assert_eq!(
        dedup.len(),
        summaries.len(),
        "no summary twice: {:?}",
        summaries
    );
    let groups = json_of(&admin_get(&nodes[0], "/api/v1/groups", ADMIN_TOKEN).await);
    assert_eq!(groups["groups"].as_array().unwrap().len(), 1, "{}", groups);
    assert_eq!(groups["groups"][0]["host_count"], 10);
    let v = json_of(&admin_get(&nodes[1], "/api/v1/audit/verify", ADMIN_TOKEN).await);
    assert_eq!(v["ok"], true, "{}", v);
    assert!(v["entries"].as_i64().unwrap() >= 10);
}

async fn post_as_agent(
    base: &str,
    path: &str,
    agent_id: &str,
    key: &str,
    body: Vec<u8>,
) -> tripvex_common::http::Response {
    let ts = tripvex_common::now();
    let headers = vec![
        (sign::HDR_AGENT.to_string(), agent_id.to_string()),
        (sign::HDR_TIMESTAMP.to_string(), ts.to_string()),
        (sign::HDR_SIGNATURE.to_string(), sign::sign(key, ts, &body)),
        ("Content-Type".to_string(), "application/json".to_string()),
    ];
    call("POST", format!("{}{}", base, path), headers, body).await
}

async fn enroll_agent(base: &str, id: &str) -> tripvex_common::http::Response {
    let mut agent = sample(Phase::Detected).agent;
    agent.id = id.into();
    let body = json!({ "agent": agent }).to_string().into_bytes();
    post_signed(base, tripvex_common::API_ENROLL, AGENT_TOKEN, body).await
}

fn heartbeat_for(id: &str, stopping: bool) -> Vec<u8> {
    let mut agent = sample(Phase::Detected).agent;
    agent.id = id.into();
    serde_json::to_vec(&Heartbeat {
        agent,
        ts: tripvex_common::now(),
        uptime_secs: 1,
        response: ResponseKind::Isolate,
        findings_total: 0,
        alert_only_until: 0,
        stopping,
    })
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn per_agent_keys_stop_one_host_speaking_for_another() {
    let (base, state) = spawn_server("").await;
    let r = enroll_agent(&base, "web-01").await;
    assert_eq!(r.status, 200, "{}", r.body);
    let k1: tripvex_common::AgentKey = serde_json::from_str(&r.body).unwrap();
    assert_eq!(k1.agent_id, "web-01");
    let k2: tripvex_common::AgentKey =
        serde_json::from_str(&enroll_agent(&base, "db-01").await.body).unwrap();
    assert_ne!(k1.key, k2.key);

    // Each agent speaks for itself with its own key.
    let r = post_as_agent(
        &base,
        API_HEARTBEAT,
        "web-01",
        &k1.key,
        heartbeat_for("web-01", false),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = post_as_agent(
        &base,
        API_HEARTBEAT,
        "db-01",
        &k2.key,
        heartbeat_for("db-01", false),
    )
    .await;
    assert_eq!(r.status, 200);

    // Root on web-01 tries to announce a clean stop for db-01, which would
    // silence db-01's dead-man alert: with web-01's key...
    let r = post_as_agent(
        &base,
        API_HEARTBEAT,
        "web-01",
        &k1.key,
        heartbeat_for("db-01", true),
    )
    .await;
    assert_eq!(r.status, 403);
    // ...claiming to be db-01 with web-01's key...
    let r = post_as_agent(
        &base,
        API_HEARTBEAT,
        "db-01",
        &k1.key,
        heartbeat_for("db-01", true),
    )
    .await;
    assert_eq!(r.status, 401);
    // ...or with the shared token, which no longer speaks for enrolled agents.
    let r = post_signed(
        &base,
        API_HEARTBEAT,
        AGENT_TOKEN,
        heartbeat_for("db-01", true),
    )
    .await;
    assert_eq!(r.status, 401);
    // Nor can it take over db-01's identity by enrolling again.
    assert_eq!(enroll_agent(&base, "db-01").await.status, 409);
    // db-01 is still being watched: going quiet raises the alarm.
    assert_eq!(
        worker::deadman_pass(&state, tripvex_common::now() + 1000)
            .await
            .unwrap(),
        2
    );

    // Forged incidents in another host's name are refused too.
    let mut env = sample(Phase::Detected);
    env.agent.id = "db-01".into();
    let r = post_as_agent(
        &base,
        API_EVENTS,
        "web-01",
        &k1.key,
        serde_json::to_vec(&env).unwrap(),
    )
    .await;
    assert_eq!(r.status, 403);

    // An admin reset invalidates the old key and lets the agent enroll again.
    let r = admin_send(
        "POST",
        &base,
        "/api/v1/agents/db-01/reset-key",
        ADMIN_TOKEN,
        Value::Null,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = post_as_agent(
        &base,
        API_HEARTBEAT,
        "db-01",
        &k2.key,
        heartbeat_for("db-01", false),
    )
    .await;
    assert_eq!(r.status, 401, "the old key stops working");
    let k3: tripvex_common::AgentKey =
        serde_json::from_str(&enroll_agent(&base, "db-01").await.body).unwrap();
    assert_ne!(k3.key, k2.key);
    assert_eq!(
        post_as_agent(
            &base,
            API_HEARTBEAT,
            "db-01",
            &k3.key,
            heartbeat_for("db-01", false)
        )
        .await
        .status,
        200
    );

    // Agents that never enrolled keep working on the shared token in the
    // default "mixed" mode.
    assert_eq!(
        post_signed(
            &base,
            API_HEARTBEAT,
            AGENT_TOKEN,
            heartbeat_for("legacy-01", false)
        )
        .await
        .status,
        200
    );
    let audit = json_of(&admin_get(&base, "/api/v1/audit?action=agent", ADMIN_TOKEN).await);
    let actions: Vec<&str> = audit["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert!(
        actions.contains(&"agent.enroll") && actions.contains(&"agent.key_reset"),
        "{:?}",
        actions
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn per_agent_mode_refuses_the_shared_token() {
    let (base, _state) = spawn_server("agent_auth = \"per_agent\"\n").await;
    assert_eq!(
        post_signed(
            &base,
            API_HEARTBEAT,
            AGENT_TOKEN,
            heartbeat_for("web-09", false)
        )
        .await
        .status,
        401
    );
    let k: tripvex_common::AgentKey =
        serde_json::from_str(&enroll_agent(&base, "web-09").await.body).unwrap();
    assert_eq!(
        post_as_agent(
            &base,
            API_HEARTBEAT,
            "web-09",
            &k.key,
            heartbeat_for("web-09", false)
        )
        .await
        .status,
        200
    );
}

fn claude_answer(verdict: &str, confidence: f64, contain: bool) -> String {
    json!({"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-sonnet-5-5",
        "content": [{"type": "tool_use", "id": "t1", "name": "record_assessment", "input": {
            "verdict": verdict, "confidence": confidence, "contain": contain,
            "summary": "A cron job of the backup tool opened a shell.", "reasoning": "r",
            "next_steps": ["Confirm with the backup team"], "manipulation_suspected": false}}],
        "stop_reason": "tool_use"})
    .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ai_review_advises_and_can_hold_containment() {
    let verdict = Arc::new(Mutex::new(("benign".to_string(), 0.95, false)));
    let v2 = verdict.clone();
    let (claude, calls) = crate::directory::tests_support::mock(move |method, path, body| {
        assert_eq!((method, path), ("POST", "/v1/messages"));
        assert!(body.contains("<incident>") && body.contains("record_assessment"));
        let (v, c, k) = v2.lock().unwrap().clone();
        (200, claude_answer(&v, c, k))
    })
    .await;
    let extra = format!(
        "[ai]\nenabled = true\napi_key = \"sk-test\"\nbase_url = \"{}\"\ngate = \"veto\"\nmin_severity = \"high\"\n",
        claude
    );
    let (base, _state) = spawn_server(&extra).await;
    let k: tripvex_common::AgentKey =
        serde_json::from_str(&enroll_agent(&base, "web-01").await.body).unwrap();
    for env in [sample(Phase::Detected), sample(Phase::Evidence)] {
        let r = post_as_agent(
            &base,
            API_EVENTS,
            "web-01",
            &k.key,
            serde_json::to_vec(&env).unwrap(),
        )
        .await;
        assert_eq!(r.status, 200);
    }
    // The advisory review runs in the background once the snapshot is in.
    let mut detail = Value::Null;
    for _ in 0..200 {
        detail =
            json_of(&admin_get(&base, "/api/v1/incidents/inc-0123456789abcdef", ADMIN_TOKEN).await);
        if detail["ai_reviews"]
            .as_array()
            .is_some_and(|a| a.iter().any(|r| r["status"] == "ok"))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let adv = &detail["ai_reviews"][0];
    assert_eq!(
        (adv["purpose"].as_str(), adv["verdict"].as_str()),
        (Some("advisory"), Some("benign")),
        "{}",
        detail
    );
    assert!(calls.lock().unwrap()[0].body.contains("proc.reverse_shell"));

    // The double-check before isolating: a confident "benign" holds it.
    let ask = |action: Action| {
        let mut agent = sample(Phase::Detected).agent;
        agent.id = "web-01".into();
        serde_json::to_vec(&tripvex_common::ReviewRequest {
            agent,
            incident_id: "inc-0123456789abcdef".into(),
            action,
        })
        .unwrap()
    };
    let isolate = Action {
        response: ResponseKind::Isolate,
        ..Action::default()
    };
    let r = post_as_agent(
        &base,
        tripvex_common::API_REVIEW,
        "web-01",
        &k.key,
        ask(isolate.clone()),
    )
    .await;
    let d: tripvex_common::ReviewDecision = serde_json::from_str(&r.body).unwrap();
    assert!(!d.proceed, "{:?}", d);
    assert_eq!(d.status, "ok");
    // A malicious verdict lets it go ahead.
    *verdict.lock().unwrap() = ("malicious".into(), 0.9, true);
    let d: tripvex_common::ReviewDecision = serde_json::from_str(
        &post_as_agent(
            &base,
            tripvex_common::API_REVIEW,
            "web-01",
            &k.key,
            ask(isolate.clone()),
        )
        .await
        .body,
    )
    .unwrap();
    assert!(d.proceed && d.reason.contains("malicious"));
    // Another agent cannot ask about (or learn about) this incident.
    let k2: tripvex_common::AgentKey =
        serde_json::from_str(&enroll_agent(&base, "db-01").await.body).unwrap();
    let mut other = sample(Phase::Detected).agent;
    other.id = "db-01".into();
    let body = serde_json::to_vec(&tripvex_common::ReviewRequest {
        agent: other,
        incident_id: "inc-0123456789abcdef".into(),
        action: isolate.clone(),
    })
    .unwrap();
    assert_eq!(
        post_as_agent(&base, tripvex_common::API_REVIEW, "db-01", &k2.key, body)
            .await
            .status,
        404
    );
    let audit = json_of(&admin_get(&base, "/api/v1/audit?action=ai", ADMIN_TOKEN).await);
    let outcomes: Vec<&str> = audit["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["outcome"].as_str().unwrap())
        .collect();
    assert_eq!(outcomes, ["held", "proceed"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ai_review_unreachable_never_blocks_containment() {
    // The API is firewalled: nothing listens there.
    let extra = "[ai]\nenabled = true\napi_key = \"sk-test\"\nbase_url = \"http://127.0.0.1:1\"\ngate = \"veto\"\ngate_timeout_secs = 2\n";
    let (base, _state) = spawn_server(extra).await;
    let mut env = sample(Phase::Detected);
    env.findings[0].rule = "honeytoken.tripped".into();
    post_signed(
        &base,
        API_EVENTS,
        AGENT_TOKEN,
        serde_json::to_vec(&env).unwrap(),
    )
    .await;
    let body = serde_json::to_vec(&tripvex_common::ReviewRequest {
        agent: env.agent.clone(),
        incident_id: env.incident_id.clone(),
        action: Action {
            response: ResponseKind::Isolate,
            ..Action::default()
        },
    })
    .unwrap();
    let started = std::time::Instant::now();
    let r = post_signed(&base, tripvex_common::API_REVIEW, AGENT_TOKEN, body.clone()).await;
    let d: tripvex_common::ReviewDecision = serde_json::from_str(&r.body).unwrap();
    assert!(d.proceed, "{:?}", d);
    assert_eq!(d.status, "unavailable");
    assert!(d.reason.contains("proceeding"), "{}", d.reason);
    // The breaker is open now: the next answer comes at once.
    let t = std::time::Instant::now();
    let d: tripvex_common::ReviewDecision = serde_json::from_str(
        &post_signed(&base, tripvex_common::API_REVIEW, AGENT_TOKEN, body)
            .await
            .body,
    )
    .unwrap();
    assert!(d.proceed);
    assert!(
        t.elapsed() < Duration::from_millis(500),
        "breaker open: {:?}",
        t.elapsed()
    );
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_compromised_local_account_is_locked_on_every_host() {
    let (base, _state) =
        spawn_server("[[directory]]\ntype = \"fleet\"\nname = \"all-hosts\"\n").await;
    let mut keys = HashMap::new();
    for id in ["web-01", "web-02", "db-01"] {
        let k: tripvex_common::AgentKey =
            serde_json::from_str(&enroll_agent(&base, id).await.body).unwrap();
        assert_eq!(
            post_as_agent(&base, API_HEARTBEAT, id, &k.key, heartbeat_for(id, false))
                .await
                .status,
            200
        );
        keys.insert(id, k.key);
    }
    // A legacy host on the shared token: it must never receive commands.
    post_signed(
        &base,
        API_HEARTBEAT,
        AGENT_TOKEN,
        heartbeat_for("legacy-01", false),
    )
    .await;

    // web-01 isolates itself and locks "deploy".
    let mut act = sample(Phase::Action);
    act.agent.id = "web-01".into();
    act.action = Some(Action {
        response: ResponseKind::Isolate,
        accounts: vec!["deploy".into()],
        ..Action::default()
    });
    let r = post_as_agent(
        &base,
        API_EVENTS,
        "web-01",
        &keys["web-01"],
        serde_json::to_vec(&act).unwrap(),
    )
    .await;
    assert_eq!(r.status, 200);

    // The other hosts get a signed lock command in their next heartbeat.
    let mut got = None;
    for _ in 0..300 {
        let r = post_as_agent(
            &base,
            API_HEARTBEAT,
            "web-02",
            &keys["web-02"],
            heartbeat_for("web-02", false),
        )
        .await;
        let v = json_of(&r);
        if let Some(c) = v["commands"].as_array().and_then(|a| a.first()).cloned() {
            got = Some(serde_json::from_value::<tripvex_common::Command>(c).unwrap());
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let c = got.expect("web-02 received the lock");
    assert_eq!(
        (c.kind.as_str(), c.arg.as_str()),
        ("lock_account", "deploy")
    );
    assert_eq!(
        c.sig,
        sign::hmac_hex(keys["web-02"].as_bytes(), c.payload().as_bytes()),
        "signed with web-02's own key"
    );
    let legacy = json_of(
        &post_signed(
            &base,
            API_HEARTBEAT,
            AGENT_TOKEN,
            heartbeat_for("legacy-01", false),
        )
        .await,
    );
    assert!(legacy.get("commands").is_none());
    // The host where it happened is not asked again.
    let own = json_of(
        &post_as_agent(
            &base,
            API_HEARTBEAT,
            "web-01",
            &keys["web-01"],
            heartbeat_for("web-01", false),
        )
        .await,
    );
    assert!(own.get("commands").is_none());

    // web-02 locks it, db-01 does not have it.
    let report = |agent: &str, id: i64, status: &str| {
        let mut a = sample(Phase::Detected).agent;
        a.id = agent.into();
        serde_json::to_vec(&tripvex_common::CommandResult {
            agent: a,
            id,
            status: status.into(),
            result: "r".into(),
        })
        .unwrap()
    };
    let r = post_as_agent(
        &base,
        tripvex_common::API_COMMAND_RESULT,
        "web-02",
        &keys["web-02"],
        report("web-02", c.id, "done"),
    )
    .await;
    assert_eq!(r.status, 200);
    // Nobody can report for a command that is not theirs.
    let r = post_as_agent(
        &base,
        tripvex_common::API_COMMAND_RESULT,
        "db-01",
        &keys["db-01"],
        report("db-01", c.id, "done"),
    )
    .await;
    assert_eq!(r.status, 404);

    let detail =
        json_of(&admin_get(&base, "/api/v1/incidents/inc-0123456789abcdef", ADMIN_TOKEN).await);
    assert_eq!(
        detail["fleet_commands"]["counts"]["lock_account:done"], 1,
        "{}",
        detail
    );
    assert_eq!(detail["directory_actions"][0]["directory"], "all-hosts");

    // Restoring sends the unlock only where the lock happened.
    let r = admin_send(
        "POST",
        &base,
        "/api/v1/incidents/inc-0123456789abcdef/restore-accounts",
        ADMIN_TOKEN,
        Value::Null,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let mut unlocked = false;
    for _ in 0..300 {
        let v = json_of(
            &post_as_agent(
                &base,
                API_HEARTBEAT,
                "web-02",
                &keys["web-02"],
                heartbeat_for("web-02", false),
            )
            .await,
        );
        if v["commands"]
            .as_array()
            .is_some_and(|a| a.iter().any(|c| c["kind"] == "unlock_account"))
        {
            unlocked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(unlocked);
}
