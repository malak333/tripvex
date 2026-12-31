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
        ],
        agents_by_status: vec![("online".into(), 1)],
        agents: vec![("a\"1".into(), "online".into(), 42)],
        outbox_pending: 7,
        directory_pending: 0,
        crowdsec_pending: 0,
        enrollments_pending: 0,
    };
    let fa = json!({"overall": {"false_alarm_rate": 0.25, "coverage": 0.5}, "rules": [{"rule": "r\"x", "false_alarm_rate": 0.5}]});
    let text = render_metrics(&snap, Some(&fa));
    assert!(text.contains("tripvex_events_received_total 3\n"));
    assert!(text.contains("tripvex_incidents_total{severity=\"critical\"} 1\n"));
    assert!(text.contains("tripvex_findings_total{rule=\"evil\\\"rule\\n\",severity=\"high\"} 2\n"));
    assert!(text.contains("tripvex_notifications_total{notifier=\"pd\",status=\"ok\"} 4\n"));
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
    if state.cfg.crowdsec.enabled {
        tokio::spawn(worker::crowdsec_jobs(state.clone()));
    }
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
    let ts = crate::clock::now();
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
    // Sorting and filtering on every column.
    let shutdown = if v["incidents"][0]["dry_run"] == true {
        "shutdown_dry_run"
    } else {
        "shutdown"
    };
    let r = admin_get(
        &base,
        &format!(
            "/api/v1/incidents?sort=severity&order=asc&severity=critical,high&response=pending,{}\
             &verdict=unreviewed,benign&host=WEB-01&summary=reverse%20SHELL&since=1&until=99999999999&count=true",
            shutdown
        ),
        ADMIN_TOKEN,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let v = json_of(&r);
    assert_eq!(v["incidents"].as_array().unwrap().len(), 1);
    assert_eq!(v["total"], 1);
    let v = json_of(
        &admin_get(
            &base,
            "/api/v1/incidents?host=nowhere&summary=reverse&count=true",
            ADMIN_TOKEN,
        )
        .await,
    );
    assert_eq!(
        (v["incidents"].as_array().unwrap().len(), &v["total"]),
        (0, &json!(0))
    );
    assert!(
        json_of(&admin_get(&base, "/api/v1/incidents", ADMIN_TOKEN).await)
            .get("total")
            .is_none()
    );
    // A sorted listing pages with its own cursors.
    let v = json_of(&admin_get(&base, "/api/v1/incidents?sort=host&limit=1", ADMIN_TOKEN).await);
    let next = v["next"].as_str().unwrap().to_string();
    assert!(next.starts_with("host:"), "{}", next);
    let r = admin_get(
        &base,
        &format!("/api/v1/incidents?sort=host&limit=1&before={}", next),
        ADMIN_TOKEN,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(json_of(&r)["incidents"].as_array().unwrap().is_empty());
    let long = "a".repeat(201);
    for bad in [
        "sort=bogus".to_string(),
        "order=up".into(),
        "severity=critical,bogus".into(),
        "verdict=unreviewed,bogus".into(),
        "response=reboot".into(),
        format!("host={}", long),
        format!("summary={}", long),
        "since=yesterday".into(),
        format!("sort=summary&before={}", next),
        "sort=host&before=1700000000:inc-1".into(),
    ] {
        let r = admin_get(&base, &format!("/api/v1/incidents?{}", bad), ADMIN_TOKEN).await;
        assert_eq!(r.status, 400, "{}: {}", bad, r.body);
    }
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
    let m = admin_get(&base, "/metrics", ADMIN_TOKEN).await;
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
        worker::deadman_pass(&state, crate::clock::now() + 10_000)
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
        ts: crate::clock::now(),
        uptime_secs: 5,
        response: ResponseKind::Alert,
        findings_total: 0,
        alert_only_until: 0,
        stopping: false,
        isolated: None,
        armed: None,
        partly_watched: None,
        work_until: None,
    };
    let r = post_signed(
        &base,
        API_HEARTBEAT,
        AGENT_TOKEN,
        serde_json::to_vec(&hb).unwrap(),
    )
    .await;
    assert_eq!(r.status, 200);
    let now = crate::clock::now();
    assert_eq!(worker::deadman_pass(&state, now).await.unwrap(), 0);
    // A minute goes by.
    let later = "UPDATE agents SET last_seen = last_seen - 61";
    state.tx(|tx| tx.exec(later, crate::p![])).await.unwrap();
    // While this server is not ready, a load balancer keeps the agents away.
    *state.ready.lock().await = Some((std::time::Instant::now(), false));
    assert_eq!(
        worker::deadman_check(&state, now, &mut None).await,
        Ok(worker::Looked::NotReady)
    );
    *state.ready.lock().await = None;
    assert_eq!(
        worker::deadman_check(&state, now, &mut None).await,
        Ok(worker::Looked::Found(1))
    );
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

/// A host that nobody watches any more is told of once, also when its agent
/// was stopped politely, unless it may be quiet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quiet_host_raises_one_critical_alarm() {
    let (hook_url, got) = spawn_receiver().await;
    let more =
        format!("quiet_after_secs = 900\n{}", hook(&hook_url)).replace("\"low\"", "\"critical\"");
    let (base, state) = spawn_server(&more).await;
    let beat = |id: &str, stopping: bool| {
        let mut agent = sample(Phase::Detected).agent;
        agent.id = id.into();
        agent.hostname = format!("{}.example.com", id);
        let hb = json!({ "agent": agent, "ts": 1, "stopping": stopping, "work_until": 4_000_000_000u64 });
        let (base, body) = (base.clone(), hb.to_string().into_bytes());
        async move {
            let r = post_signed(&base, API_HEARTBEAT, AGENT_TOKEN, body).await;
            assert_eq!(r.status, 200);
        }
    };
    let quiet = |n: usize, now: u64| {
        let state = state.clone();
        async move { assert_eq!(worker::quiet_hosts(&state, now, false).await, Ok(n)) }
    };
    beat("web-01", true).await;
    beat("web-02", false).await;
    beat("laptop", true).await;
    let r = admin_send(
        "POST",
        &base,
        "/api/v1/agents/laptop/quiet",
        ADMIN_TOKEN,
        json!({ "allow": "always" }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let now = crate::clock::now();
    // An upgrade or a restart takes less than this.
    quiet(0, now + 800).await;
    quiet(1, now + 1000).await;
    quiet(0, now + 5000).await;
    wait_for(&got, 1).await;
    let first = got.lock().unwrap()[0]["envelope"].clone();
    let f = &first["findings"][0];
    assert_eq!(
        (&f["rule"], &first["severity"]),
        (&json!("agent.quiet"), &json!("critical"))
    );
    assert!(f["title"].as_str().unwrap().contains("web-01.example.com"));
    assert!(f["title"].as_str().unwrap().contains("was stopped"));
    assert_eq!(f["evidence"]["planned_work_until"], "2096-10-02T07:06:40Z");
    assert!(f["next_steps"][2]
        .as_str()
        .unwrap()
        .contains("agent quiet web-01 --allow always"));

    // The one that went silent counts as offline first, then as quiet.
    assert_eq!(worker::deadman_pass(&state, now + 5000).await.unwrap(), 1);
    quiet(1, now + 5000).await;
    quiet(0, now + 9000).await;
    // Heard again, and stopped again: that is news.
    beat("web-01", false).await;
    beat("web-01", true).await;
    state
        .tx(|tx| {
            tx.exec(
                "UPDATE agents SET last_seen = last_seen + 10000",
                crate::p![],
            )
        })
        .await
        .unwrap();
    // (Both web hosts: one alarm.)
    quiet(1, now + 20_000).await;
    wait_for(&got, 3).await;
    let last = got.lock().unwrap()[2]["envelope"]["findings"][0].clone();
    assert_eq!(last["evidence"]["host_count"], "2");
    let hosts = last["evidence"]["hosts"].as_str().unwrap();
    assert!(hosts.contains("web-01.example.com (stopped, last heard 2"));
    assert!(hosts.contains("web-02"));
    // The agent that was stopped is no power cut.
    let detail = last["detail"].as_str().unwrap();
    assert!(detail.contains("one of them was stopped") && !detail.contains("looks like a power"));

    let v = json_of(&admin_get(&base, "/api/v1/agents", ADMIN_TOKEN).await);
    let one = |id: &str| {
        let all = v["agents"].as_array().unwrap();
        all.iter().find(|a| a["id"] == id).unwrap().clone()
    };
    assert_eq!(one("laptop")["quiet_allowed"], "always");
    assert_eq!(one("web-01")["quiet_allowed"], "no");
    assert_eq!(one("web-01")["work_until"], 4_000_000_000u64);

    // For a while; bad values; unknown hosts; and it is on record.
    for (id, allow, status) in [
        ("web-01", "3d", 200),
        ("web-01", "forever", 400),
        ("web-01", "0h", 400),
        ("web-01", "400d", 400),
        ("nobody", "no", 404),
        ("laptop", "no", 200),
    ] {
        let path = format!("/api/v1/agents/{}/quiet", id);
        let r = admin_send("POST", &base, &path, ADMIN_TOKEN, json!({ "allow": allow })).await;
        assert_eq!(r.status, status, "{} {}: {}", id, allow, r.body);
    }
    let v = json_of(&admin_get(&base, "/api/v1/agents", ADMIN_TOKEN).await);
    let until = |i: usize| v["agents"][i]["quiet_allowed"].as_u64();
    assert!((0..3).any(|i| until(i).is_some_and(|t| t >= now + 3 * 86_400)));
    let audit = admin_get(&base, "/api/v1/audit", ADMIN_TOKEN).await;
    assert!(audit.body.contains("agent.quiet_allowed"));
    // The laptop has been quiet for long: it is always on from now on.
    quiet(1, now + 20_000).await;
}

/// Tripvex told everybody when it cut a host off: that it is silent since is
/// no news. That it goes silent later is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosts_that_tripvex_silenced_are_not_quiet() {
    let (_, state) = spawn_server("quiet_after_secs = 900\n").await;
    // What the third call says, and what is heard after it (at 1000): when,
    // for how long the agent has run by then, and whether it stops.
    type Beat = (u64, u64, bool);
    let hosts: [(&str, &str, ResponseKind, &[Beat]); 19] = [
        ("isolated", "", ResponseKind::Isolate, &[(1010, 500, false)]),
        (
            "shut-down",
            "",
            ResponseKind::Shutdown,
            &[(1010, 500, false), (1200, 690, true)],
        ),
        ("shut-down-at-once", "", ResponseKind::Shutdown, &[]),
        (
            "dry-run",
            "dry",
            ResponseKind::Shutdown,
            &[(1010, 500, true)],
        ),
        ("alert-only", "", ResponseKind::Alert, &[(1010, 500, true)]),
        (
            "a-test",
            "test",
            ResponseKind::Isolate,
            &[(1010, 500, true)],
        ),
        (
            "isolated-then-stopped",
            "",
            ResponseKind::Isolate,
            &[(1070, 500, false), (1071, 501, true)],
        ),
        (
            "back-up",
            "",
            ResponseKind::Shutdown,
            &[(1005, 500, true), (1040, 5, false), (1050, 15, true)],
        ),
        (
            "not-shut-down",
            "",
            ResponseKind::Shutdown,
            &[(1100, 600, false), (1110, 610, true)],
        ),
        (
            "failed",
            "failed",
            ResponseKind::Isolate,
            &[(1010, 510, true)],
        ),
        // (What failed was locking an account.)
        (
            "shut-down-account-not-locked",
            "failed",
            ResponseKind::Shutdown,
            &[(1010, 510, true)],
        ),
        // (It locks two accounts first, which takes long. Or it does not go
        // down after that either.)
        (
            "shut-down-after-locks",
            "locks",
            ResponseKind::Shutdown,
            &[(1100, 600, false), (1170, 670, true)],
        ),
        (
            "not-shut-down-after-locks",
            "locks",
            ResponseKind::Shutdown,
            &[(1100, 600, false), (1190, 690, false), (1200, 700, true)],
        ),
        // (Somebody switched it on again within that time.)
        (
            "back-up-after-locks",
            "locks",
            ResponseKind::Shutdown,
            &[(1005, 505, true), (1050, 5, false), (1090, 45, true)],
        ),
        // (The call was delivered after the restart.)
        (
            "told-late",
            "late",
            ResponseKind::Shutdown,
            &[(1010, 60, false), (1070, 120, false), (1080, 130, true)],
        ),
        // It was on the network after the cut, or reports in spite of it: its
        // silence is not from that.
        (
            "undone",
            "undone",
            ResponseKind::Isolate,
            &[(1010, 510, true)],
        ),
        (
            "still-reports",
            "isolated",
            ResponseKind::Isolate,
            &[(1010, 510, false), (1020, 520, true)],
        ),
        // (That one came in before it.)
        (
            "reported-before",
            "isolated",
            ResponseKind::Isolate,
            &[(1000, 500, false)],
        ),
        ("online", "", ResponseKind::Alert, &[(1010, 500, false)]),
    ];
    for (id, how, response, beats) in hosts {
        let call = move |phase: Phase, incident: &str| {
            let mut e = sample(phase);
            e.incident_id = format!("{}-{}", id, incident);
            e.agent.id = id.into();
            e.agent.hostname = id.into();
            e
        };
        let mut calls = vec![call(Phase::Detected, "1"), call(Phase::Action, "1")];
        let a = calls[1].action.as_mut().unwrap();
        a.response = response;
        a.dry_run = how == "dry";
        a.accounts.clear();
        if how == "locks" || how == "late" {
            a.accounts = vec!["bob".into(), "mallory".into()];
        }
        let late = if how == "late" { 100 } else { 0 };
        calls[1].test = how == "test";
        if how == "failed" {
            calls.push(call(Phase::Detected, "2"));
            calls[2].findings[0].rule = "response.failed".into();
        }
        if how == "undone" {
            calls.push(call(Phase::Detected, "2"));
            calls[2].findings[0].rule = "agent.isolation_undone".into();
        }
        let isolated = (how == "isolated").then_some(true);
        let store = move |tx: &mut dyn crate::store::Tx| {
            for e in &calls {
                db::store_event(tx, e, "{}", 1000, late, true)?;
            }
            for (at, up, stopping) in beats {
                let hb = json!({ "agent": calls[0].agent, "ts": 1, "uptime_secs": up, "stopping": stopping, "isolated": isolated });
                let hb: Heartbeat = serde_json::from_value(hb).unwrap();
                db::heartbeats(tx, &[(hb, *at)])?;
            }
            Ok(())
        };
        state.tx(store).await.unwrap();
    }
    // (Its alarm is another one.)
    let quiet = "UPDATE agents SET status = 'offline', quiet_seen = last_seen WHERE id = 'online'";
    state
        .tx(move |tx| tx.exec(quiet, crate::p![]))
        .await
        .unwrap();
    assert_eq!(worker::quiet_hosts(&state, 5000, false).await, Ok(1));
    let told = state
        .tx(|tx| {
            tx.one(
                "SELECT body FROM events e JOIN incidents i ON i.incident_id = e.incident_id WHERE i.source = 'server'",
                crate::p![],
            )
        })
        .await
        .unwrap()
        .unwrap()
        .text(0);
    let v: Value = serde_json::from_str(&told).unwrap();
    let listed = v["findings"][0]["evidence"]["hosts"].as_str().unwrap();
    let listed: Vec<_> = listed
        .split("), ")
        .map(|h| h.split(' ').next().unwrap())
        .collect();
    assert_eq!(
        listed,
        [
            "a-test",
            "alert-only",
            "dry-run",
            "failed",
            "undone",
            "still-reports",
            "back-up",
            "isolated-then-stopped",
            "told-late",
            "back-up-after-locks",
            "not-shut-down",
            "not-shut-down-after-locks"
        ]
    );
    // Hosts that are due soon come along, but do not bring an alarm about.
    let seen = |id: &'static str, t: u64| {
        state.tx(move |tx| {
            tx.exec(
                "UPDATE agents SET last_seen = $2 WHERE id = $1",
                crate::p![id, t],
            )
        })
    };
    seen("dry-run", 6060).await.unwrap();
    assert_eq!(worker::quiet_hosts(&state, 6950, false).await, Ok(0));
    seen("alert-only", 6000).await.unwrap();
    assert_eq!(worker::quiet_hosts(&state, 6950, false).await, Ok(1));
    assert_eq!(worker::quiet_hosts(&state, 9000, false).await, Ok(0));
}

/// An agent that could not reach the server says so after the restart: that
/// its host was shut down then is no reason for silence now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shutdown_told_late_does_not_excuse_silence() {
    let (base, state) = spawn_server("quiet_after_secs = 900\n").await;
    let now = crate::clock::now();
    // By a clock that is `behind`.
    let send = |path: &'static str, id: &str, body: Value, behind: u64| {
        let (base, mut body) = (base.clone(), body);
        body["agent"]["id"] = json!(id);
        body["agent"]["hostname"] = json!(id);
        async move {
            let (ts, body) = (now - behind, body.to_string().into_bytes());
            let headers = vec![
                (
                    "Authorization".to_string(),
                    format!("Bearer {}", AGENT_TOKEN),
                ),
                (sign::HDR_TIMESTAMP.to_string(), ts.to_string()),
                (
                    sign::HDR_SIGNATURE.to_string(),
                    sign::sign(AGENT_TOKEN, ts, &body),
                ),
            ];
            let r = call("POST", format!("{}{}", base, path), headers, body).await;
            assert_eq!(r.status, 200, "{}", r.body);
        }
    };
    let beat =
        |up: u64| json!({ "agent": sample(Phase::Detected).agent, "ts": 1, "uptime_secs": up });
    let shutdown = |id: &str, written: u64| {
        let mut e = sample(Phase::Action);
        e.incident_id = format!("{}-1", id);
        e.ts = written;
        let a = e.action.as_mut().unwrap();
        a.response = ResponseKind::Shutdown;
        a.dry_run = false;
        a.accounts = vec!["bob".into(), "mallory".into()];
        serde_json::to_value(&e).unwrap()
    };
    // Started a minute ago, told of five minutes ago, and never heard again.
    send(API_HEARTBEAT, "before", beat(60), 0).await;
    send(API_EVENTS, "before", shutdown("before", now - 300), 0).await;
    send(API_EVENTS, "after", shutdown("after", now - 300), 0).await;
    send(API_HEARTBEAT, "after", beat(60), 0).await;
    // (In the same second, so that it still counts as contained.)
    // Shut down just now. Its clock is two minutes behind.
    send(API_HEARTBEAT, "down", beat(5000), 120).await;
    send(API_EVENTS, "down", shutdown("down", now - 121), 120).await;
    state
        .tx(|tx| {
            let status = "SELECT id, status FROM agents ORDER BY id";
            let rows = tx.query(status, crate::p![])?;
            let all: Vec<_> = rows.iter().map(|r| (r.text(0), r.text(1))).collect();
            let want = [("after", "contained"), ("before", "online"), ("down", "contained")];
            assert_eq!(all, want.map(|(a, b)| (a.to_string(), b.to_string())));
            // It locks two accounts first, and says that its agent stops.
            let last = "UPDATE agents SET last_seen = last_seen + 170, status = 'stopped' WHERE id = 'down'";
            tx.exec(last, crate::p![])
        })
        .await
        .unwrap();
    assert_eq!(worker::deadman_pass(&state, now + 500).await, Ok(1));
    assert_eq!(worker::quiet_hosts(&state, now + 5000, false).await, Ok(1));
    let told = state
        .tx(|tx| {
            tx.one(
                "SELECT body FROM events WHERE body LIKE '%agent.quiet%'",
                crate::p![],
            )
        })
        .await
        .unwrap()
        .unwrap()
        .text(0);
    let v: Value = serde_json::from_str(&told).unwrap();
    assert_eq!(v["findings"][0]["evidence"]["host_count"], "2");
    assert!(!told.contains("down ("), "{}", told);
}

/// Once told of, a host is told of again after the time it may be quiet, and
/// one that is let in again gets time to report.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_allowance_ends() {
    let (_, state) = spawn_server("quiet_after_secs = 900\n").await;
    let quiet = |now: u64| worker::quiet_hosts(&state, now, false);
    let row = "INSERT INTO agents(id, hostname, status, first_seen, last_seen) VALUES('a', 'a', 'stopped', 1, 1000)";
    state.tx(move |tx| tx.exec(row, crate::p![])).await.unwrap();
    assert_eq!(quiet(5000).await, Ok(1));
    let allow =
        |allow: &'static str, now: u64| state.tx(move |tx| db::allow_quiet(tx, "a", allow, now));
    allow("1h", 5000).await.unwrap();
    assert_eq!(quiet(8000).await, Ok(0));
    assert_eq!(quiet(8700).await, Ok(1));
    assert_eq!(quiet(9000).await, Ok(0));
    allow("no", 9000).await.unwrap();
    assert_eq!(quiet(9030).await, Ok(1));
    assert_eq!(quiet(9060).await, Ok(0));

    // Blocked, and let in again.
    let block = |tx: &mut dyn crate::store::Tx| crate::agentkeys::block(tx, "a", 10_000);
    state.tx(block).await.unwrap();
    assert_eq!(quiet(20_000).await, Ok(0));
    let reset = |tx: &mut dyn crate::store::Tx| crate::agentkeys::reset(tx, "a", 30_000);
    assert_eq!(state.tx(reset).await, Ok(true));
    assert_eq!(quiet(30_030).await, Ok(0));
    assert_eq!(quiet(33_700).await, Ok(1));
}

/// A power cut is one alarm however many hosts it takes away, and whoever is
/// told of any of them gets it once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn many_quiet_hosts_are_one_alarm() {
    let n = |name: &str, more: &str| {
        format!(
            "[[notifier]]\ntype = \"ntfy\"\nname = \"{}\"\nurl = \"http://127.0.0.1:1/t\"\n{}\n",
            name, more
        )
    };
    let more = format!(
        "quiet_after_secs = 900\n{}{}{}",
        n("phone", ""),
        n("db", "only_hosts = [\"db-*\"]"),
        n("lab", "only_hosts = [\"lab-*\"]")
    );
    let (_, state) = spawn_server(&more).await;
    let fill = |tx: &mut dyn crate::store::Tx| {
        for i in 0..120 {
            let id = format!("{}-{:03}", if i % 2 == 0 { "db" } else { "web" }, i);
            tx.exec(
                "INSERT INTO agents(id, hostname, status, first_seen, last_seen) VALUES($1, $1, 'offline', 1, $2)",
                crate::p![id, 1000 + i / 4],
            )?;
        }
        Ok(())
    };
    state.tx(fill).await.unwrap();
    assert_eq!(worker::quiet_hosts(&state, 5000, false).await, Ok(1));
    let (body, told) = state
        .tx(|tx| {
            let body = tx
                .one("SELECT body FROM events", crate::p![])?
                .unwrap()
                .text(0);
            let told = tx.query("SELECT notifier FROM outbox ORDER BY notifier", crate::p![])?;
            Ok((body, told.iter().map(|r| r.text(0)).collect::<Vec<_>>()))
        })
        .await
        .unwrap();
    assert_eq!(told, ["db", "phone"]);
    let v: Value = serde_json::from_str(&body).unwrap();
    let f = &v["findings"][0];
    assert_eq!(f["evidence"]["host_count"], "120");
    let hosts = f["evidence"]["hosts"].as_str().unwrap();
    assert!(hosts.ends_with(", and 70 more"), "{}", hosts);
    assert!(f["title"]
        .as_str()
        .unwrap()
        .starts_with("Nobody is watching 120 hosts: db-000"));
    let detail = f["detail"].as_str().unwrap();
    assert!(detail.contains("looks like a power cut"), "{}", detail);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quiet_hosts_can_be_left_alone() {
    let (_, state) = spawn_server("quiet_after_secs = 0\n").await;
    let row = "INSERT INTO agents(id, hostname, status, first_seen, last_seen) VALUES('a', 'a', 'stopped', 1, 1)";
    state.tx(move |tx| tx.exec(row, crate::p![])).await.unwrap();
    assert_eq!(worker::quiet_hosts(&state, 1_000_000, false).await, Ok(0));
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
        isolated: None,
        armed: None,
        partly_watched: None,
        work_until: None,
    };
    let at = crate::clock::now() - 10;
    for i in 0..5 {
        hb.uptime_secs = i;
        state
            .heartbeats
            .lock()
            .unwrap()
            .insert(hb.agent.id.clone(), (hb.clone(), at + i));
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
    assert_eq!(rows[0]["last_seen"], at + 4);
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
        let ts = crate::clock::now();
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

/// Without a metrics token, and without `admin_networks` to keep strangers
/// out, /metrics is only for those who can sign in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_are_not_open_to_everyone() {
    let (base, _state) = spawn_server("").await;
    let anon = call("GET", format!("{}/metrics", base), vec![], vec![]).await;
    assert_eq!(anon.status, 401);
    assert!(!anon.body.contains("tripvex_"), "{}", anon.body);
    let viewer = create_key(&base, "prometheus", "viewer").await;
    let m = admin_get(&base, "/metrics", &viewer).await;
    assert_eq!(m.status, 200);
    assert!(m.body.contains("tripvex_build_info"));
    assert_eq!(admin_get(&base, "/metrics", ADMIN_TOKEN).await.status, 200);
    // Wrong credentials count as failed sign-ins; a good key still gets in.
    for _ in 0..25 {
        admin_get(&base, "/metrics", "tvx_000000000000_0000").await;
    }
    let r = admin_get(&base, "/metrics", "tvx_000000000000_0000").await;
    assert_eq!(r.status, 429);
    assert_eq!(admin_get(&base, "/metrics", &viewer).await.status, 200);

    // `admin_networks` alone: those networks need no credential.
    let (base, _state) = spawn_server("admin_networks = [\"127.0.0.1\"]\n").await;
    let m = call("GET", format!("{}/metrics", base), vec![], vec![]).await;
    assert_eq!(m.status, 200);
    assert!(m.body.contains("tripvex_build_info"));

    // Wrong metrics tokens are throttled too; the right one never is.
    let (base, _state) = spawn_server("metrics_token = \"metrics-token-0123456789abcdef\"\n").await;
    for _ in 0..25 {
        admin_get(&base, "/metrics", "wrong").await;
    }
    assert_eq!(admin_get(&base, "/metrics", "wrong").await.status, 429);
    let ok = admin_get(&base, "/metrics", "metrics-token-0123456789abcdef").await;
    assert_eq!(ok.status, 200);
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
async fn one_attack_on_many_hosts_is_one_group() {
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
    // A page for each host plus the "2 hosts" summary.
    wait_for(&got, 4).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let got = got.lock().unwrap().clone();
    assert_eq!(got.len(), 4);
    // Arrival order varies: the receiver fails its first request on purpose.
    let summary = got
        .iter()
        .find(|n| n["envelope"]["findings"][0]["rule"] == "correlation.multi_host")
        .expect("a group summary");
    assert_eq!(
        summary["envelope"]["incident_id"], "inc-web-01",
        "summary folds into the first alert"
    );
    for id in ["inc-web-01", "inc-web-02", "inc-web-03"] {
        assert!(
            got.iter().any(|n| n["envelope"]["incident_id"] == id
                && n["envelope"]["findings"][0]["rule"] == "proc.reverse_shell"),
            "{} pages",
            id
        );
    }

    let groups = json_of(&admin_get(&base, "/api/v1/groups", ADMIN_TOKEN).await);
    assert_eq!(groups["groups"][0]["host_count"], 3);
    let g = json_of(&admin_get(&base, "/api/v1/groups/inc-web-01", ADMIN_TOKEN).await);
    assert_eq!(g["incidents"].as_array().unwrap().len(), 3);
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
    // One page per host plus summaries at 2, 5 and 10 hosts. Concurrent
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
    assert_eq!(firsts, 10, "every host pages exactly once: {:?}", got);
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
    let ts = crate::clock::now();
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

/// After a key reset nobody gets the id's key, in open mode either, until an
/// administrator says who.
async fn enroll_after_reset(base: &str, id: &str) -> tripvex_common::AgentKey {
    let (mine, theirs) = ("c".repeat(64), "d".repeat(64));
    assert_eq!(enroll_with_proof(base, id, &theirs).await.status, 202);
    assert_eq!(enroll_with_proof(base, id, &mine).await.status, 202);
    let r = admin_send(
        "POST",
        base,
        &format!("/api/v1/enrollments/{}/approve", id),
        ADMIN_TOKEN,
        json!({ "request": tripvex_common::sha256_hex(mine.as_bytes())[..12] }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(enroll_with_proof(base, id, &theirs).await.status, 409);
    let r = enroll_with_proof(base, id, &mine).await;
    assert_eq!(r.status, 200, "{}", r.body);
    serde_json::from_str(&r.body).unwrap()
}

fn heartbeat_for(id: &str, stopping: bool) -> Vec<u8> {
    let mut agent = sample(Phase::Detected).agent;
    agent.id = id.into();
    serde_json::to_vec(&Heartbeat {
        agent,
        ts: crate::clock::now(),
        uptime_secs: 1,
        response: ResponseKind::Isolate,
        findings_total: 0,
        alert_only_until: 0,
        stopping,
        isolated: None,
        armed: None,
        partly_watched: None,
        work_until: None,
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
        worker::deadman_pass(&state, crate::clock::now() + 1000)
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

    // An admin reset invalidates the old key; the next one takes an approval.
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
    let k3 = enroll_after_reset(&base, "db-01").await;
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

/// Behind a load balancer, one server may have cached "not enrolled" just
/// before another one enrolled the agent. The agent's first call must still
/// be accepted, or it would treat its brand-new key as dead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enrollment_on_another_server_is_seen_at_once() {
    let (base, state) = spawn_server("").await;
    assert_eq!(state.agent_generation("web-77").await.unwrap(), None);
    // "The other server" enrolls it straight in the database.
    let generation = state
        .tx(|tx| {
            crate::agentkeys::enroll(tx, "web-77", &Default::default(), "", false, 1)?;
            Ok(crate::agentkeys::generation(tx, "web-77")?.unwrap().0)
        })
        .await
        .unwrap();
    let key = crate::agentkeys::derive(&state.agent_secret().await.unwrap(), "web-77", generation);
    let r = post_as_agent(
        &base,
        API_HEARTBEAT,
        "web-77",
        &key,
        heartbeat_for("web-77", false),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    // A reset and an approval elsewhere: the new key works here at once.
    let generation = state
        .tx(|tx| {
            crate::agentkeys::reset(tx, "web-77", 2)?;
            crate::agentkeys::enroll(tx, "web-77", &Default::default(), &"p".repeat(64), false, 3)?;
            Ok(crate::agentkeys::approve(tx, "web-77", None, 4)?.0)
        })
        .await
        .unwrap();
    let new = crate::agentkeys::derive(&state.agent_secret().await.unwrap(), "web-77", generation);
    let r = post_as_agent(
        &base,
        API_HEARTBEAT,
        "web-77",
        &new,
        heartbeat_for("web-77", false),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn junk_from_elsewhere_does_not_use_up_an_agents_rechecks() {
    let (_base, state) = spawn_server("").await;
    let (bad, good): (IpAddr, IpAddr) =
        ("203.0.113.1".parse().unwrap(), "10.0.0.1".parse().unwrap());
    let tries = (0..50)
        .filter(|_| state.may_recheck(bad, "web-1", 100))
        .count();
    assert_eq!(tries, RECHECKS_PER_WINDOW as usize);
    assert!(state.may_recheck(good, "web-1", 100));
    assert!(state.may_recheck(bad, "web-1", 100 + RECHECK_WINDOW_SECS));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blocked_agent_stays_out() {
    let (base, _state) = spawn_server("").await;
    let k: tripvex_common::AgentKey =
        serde_json::from_str(&enroll_agent(&base, "web-66").await.body).unwrap();
    let hb = || heartbeat_for("web-66", false);
    assert_eq!(
        post_as_agent(&base, API_HEARTBEAT, "web-66", &k.key, hb())
            .await
            .status,
        200
    );
    let r = admin_send(
        "POST",
        &base,
        "/api/v1/agents/web-66/block",
        ADMIN_TOKEN,
        Value::Null,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        post_as_agent(&base, API_HEARTBEAT, "web-66", &k.key, hb())
            .await
            .status,
        401
    );
    assert_eq!(
        post_signed(&base, API_HEARTBEAT, AGENT_TOKEN, hb())
            .await
            .status,
        401
    );
    assert_eq!(enroll_agent(&base, "web-66").await.status, 409);

    // A heartbeat accepted just before does not bring it back to "online"...
    let status = || {
        _state.tx(|tx| {
            Ok(tx
                .one("SELECT status FROM agents WHERE id = 'web-66'", crate::p![])?
                .map(|r| r.text(0)))
        })
    };
    assert_eq!(status().await.unwrap().as_deref(), Some("blocked"));
    let late: Heartbeat = serde_json::from_slice(&hb()).unwrap();
    _state
        .tx(move |tx| db::heartbeats(tx, &[(late.clone(), crate::clock::now())]))
        .await
        .unwrap();
    assert_eq!(status().await.unwrap().as_deref(), Some("blocked"));
    // ...only a reset does, and then it can be approved again.
    let r = admin_send(
        "POST",
        &base,
        "/api/v1/agents/web-66/reset-key",
        ADMIN_TOKEN,
        Value::Null,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(status().await.unwrap().as_deref(), Some("offline"));
    // (Until then no key is good for it.)
    let (generation, open) = _state.agent_generation("web-66").await.unwrap().unwrap();
    assert!(open);
    let next =
        crate::agentkeys::derive(&_state.agent_secret().await.unwrap(), "web-66", generation);
    assert_eq!(
        post_as_agent(&base, API_HEARTBEAT, "web-66", &next, hb())
            .await
            .status,
        401
    );
    let k = enroll_after_reset(&base, "web-66").await;
    assert_eq!(
        post_as_agent(&base, API_HEARTBEAT, "web-66", &k.key, hb())
            .await
            .status,
        200
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocking_needs_per_agent_keys() {
    let (base, _state) = spawn_server("agent_auth = \"shared\"\n").await;
    let r = admin_send(
        "POST",
        &base,
        "/api/v1/agents/web-66/block",
        ADMIN_TOKEN,
        Value::Null,
    )
    .await;
    assert_eq!(r.status, 409, "{}", r.body);
}

/// A key reset by another server stops working here within seconds, without
/// waiting for the cache to expire.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_reset_elsewhere_stops_working_here() {
    let (base, state) = spawn_server("").await;
    let k: tripvex_common::AgentKey =
        serde_json::from_str(&enroll_agent(&base, "web-55").await.body).unwrap();
    let hb = || heartbeat_for("web-55", false);
    let r = post_as_agent(&base, API_HEARTBEAT, "web-55", &k.key, hb()).await;
    assert_eq!(r.status, 200);
    state
        .tx(|tx| crate::agentkeys::reset(tx, "web-55", 2).map(|_| ()))
        .await
        .unwrap();
    state.keys_version.lock().unwrap().1 = 0; // the five seconds are over
    let r = post_as_agent(&base, API_HEARTBEAT, "web-55", &k.key, hb()).await;
    assert_eq!(r.status, 401);
}

/// A client can send a header line of its own; the proxy adds another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forged_forwarded_for_line_is_not_believed() {
    let (base, state) = spawn_server("trusted_proxies = [\"127.0.0.0/8\"]\n").await;
    let headers = vec![
        ("X-Forwarded-For".to_string(), "198.51.100.1".to_string()),
        ("X-Forwarded-For".to_string(), "203.0.113.9".to_string()),
        ("Authorization".to_string(), "Bearer wrong".to_string()),
    ];
    let r = call("GET", format!("{}/api/v1/incidents", base), headers, vec![]).await;
    assert_eq!(r.status, 401);
    let ip = state
        .tx(|tx| {
            Ok(tx
                .one(
                    "SELECT source_ip FROM audit_log ORDER BY seq DESC LIMIT 1",
                    crate::p![],
                )?
                .map(|r| r.text(0)))
        })
        .await
        .unwrap();
    assert_eq!(ip.as_deref(), Some("203.0.113.9"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_agent_cannot_use_up_the_ai_reviews() {
    let (_base, state) = spawn_server("").await;
    let n = (0..50).filter(|_| state.may_review("web-1", 7)).count();
    assert_eq!(n, AI_REVIEWS_PER_AGENT_HOUR as usize);
    assert!(state.may_review("web-2", 7), "others are not affected");
    assert!(state.may_review("web-1", 8), "the next hour starts afresh");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reviews_beyond_the_limit_are_not_started() {
    let (claude, calls) =
        crate::directory::tests_support::mock(|_, _, _| (200, claude_answer("benign", 0.9, false)))
            .await;
    let extra = format!(
        "[ai]\nenabled = true\napi_key = \"sk-test\"\nbase_url = \"{}\"\nmin_severity = \"high\"\n",
        claude
    );
    let (_base, state) = spawn_server(&extra).await;
    let env = sample(Phase::Evidence);
    let hour = crate::clock::now() / 3600;
    while state.may_review(&env.agent.id, hour) {}
    let raw = serde_json::to_string(&env).unwrap();
    let (st, e) = (state.clone(), env.clone());
    state
        .tx(move |tx| crate::pipeline::ingest(tx, &st.cfg, &e, &raw, 1000, true).map(|_| ()))
        .await
        .unwrap();
    state.review_in_background(&env);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(calls.lock().unwrap().is_empty());
    // Another agent's is.
    state.ai_per_agent.lock().unwrap().clear();
    state.review_in_background(&env);
    for _ in 0..100 {
        if !calls.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(calls.lock().unwrap().len(), 1);
}

/// A key generation read before a reset must not be cached after it: the
/// old key would be good for ten more minutes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_that_straddles_a_reset_is_not_cached() {
    let (_base, state) = spawn_server("").await;
    let cached = |id: &str| state.key_cache.lock().unwrap().contains_key(id);
    let epoch = state.keys_epoch.load(std::sync::atomic::Ordering::SeqCst);
    state.cache_generation("web-1", Some((1, false)), 100, epoch);
    assert!(cached("web-1"));
    state.forget_agent_key("web-1"); // the reset, meanwhile
    state.cache_generation("web-1", Some((1, false)), 100, epoch);
    assert!(!cached("web-1"));
    // Also when another server reset it.
    let epoch = state.keys_epoch.load(std::sync::atomic::Ordering::SeqCst);
    state
        .tx(|tx| {
            crate::agentkeys::enroll(tx, "web-1", &Default::default(), "", false, 1)?;
            crate::agentkeys::reset(tx, "web-1", 2)
        })
        .await
        .unwrap();
    state.keys_version.lock().unwrap().1 = 0;
    state.agent_generation("other").await.unwrap();
    state.cache_generation("web-1", Some((1, false)), 100, epoch);
    assert!(!cached("web-1"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_enrollments_do_not_flood_the_audit_log() {
    let (base, state) = spawn_server("").await;
    assert_eq!(enroll_agent(&base, "web-44").await.status, 200);
    for _ in 0..5 {
        assert_eq!(enroll_agent(&base, "web-44").await.status, 409);
    }
    let n = state
        .tx(|tx| {
            Ok(tx
                .one(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'agent.enroll' AND outcome = 'denied'",
                    crate::p![],
                )?
                .map_or(0, |r| r.int(0)))
        })
        .await
        .unwrap();
    assert_eq!(n, 1);
    assert!(state.audit_denied("web-44", crate::clock::now() + 600));
    // Every one is counted, for an alert rule.
    let m = admin_get(&base, "/metrics", ADMIN_TOKEN).await;
    let line = "tripvex_enrollments_refused_total{reason=\"taken\"} 5\n";
    assert!(m.body.contains(line), "{}", m.body);
    assert!(m.body.contains("tripvex_connections_open "), "{}", m.body);
}

/// CloudTrail events with the right token get in, whatever others at the
/// same address (a NAT) got wrong.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_valid_cloudtrail_token_is_never_throttled() {
    let (base, _state) = spawn_server(
        "[canary]\naws_ingest_token = \"aws-ingest-0123456789abcdef-0123\"\n[[canary.aws_key]]\naccess_key_id = \"AKIAABCDEFGHIJKLMNOP\"\nsecret_access_key = \"ssssssssssssssssssssssssssssssssssssssss\"\n",
    )
    .await;
    let send = |token: &'static str| {
        call(
            "POST",
            format!("{}/api/v1/canary/aws", base),
            vec![("Authorization".into(), format!("Bearer {}", token))],
            b"{}".to_vec(),
        )
    };
    for _ in 0..25 {
        send("wrong").await;
    }
    assert_eq!(send("wrong").await.status, 429);
    assert_eq!(send("aws-ingest-0123456789abcdef-0123").await.status, 200);
}

/// With every slot taken, health checks still answer and the rest is turned
/// away instead of queueing without end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_checks_answer_under_load() {
    let (base, state) = spawn_server("max_concurrent_requests = 1\n").await;
    // A request that is being handled holds the only slot.
    let _held = state.slots.clone().acquire_owned().await.unwrap();
    let t = std::time::Instant::now();
    for p in ["/healthz", "/readyz"] {
        let r = call("GET", format!("{}{}", base, p), vec![], vec![]).await;
        assert_eq!(r.status, 200, "{}", p);
    }
    assert!(t.elapsed() < Duration::from_secs(2));
    let r = tokio::task::spawn_blocking({
        let url = format!("{}/api/v1/whoami", base);
        move || {
            HttpClient::new(None, Duration::from_secs(15))
                .unwrap()
                .request("GET", &url, &[], b"")
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(r.status, 503, "{}", r.body);
}

/// Starts a POST with a body of `total` bytes and sends only `sent` of them.
async fn unfinished_post(addr: &str, sent: usize, total: usize) -> std::net::TcpStream {
    let addr = addr.to_string();
    tokio::task::spawn_blocking(move || {
        let mut s = std::net::TcpStream::connect(&addr).unwrap();
        let head = format!(
            "POST /api/v1/events HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n",
            total
        );
        s.write_all(head.as_bytes()).unwrap();
        s.write_all(&vec![b'a'; sent]).unwrap();
        s
    })
    .await
    .unwrap()
}

/// Waits until the bodies that have no slot yet hold `bytes` together.
async fn wait_for_uploads(state: &AppState, bytes: usize) {
    for _ in 0..500 {
        if state.uploads.lock().unwrap().bytes == bytes {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "expected {} bytes waiting, got {}",
        bytes,
        state.uploads.lock().unwrap().bytes
    );
}

/// A client that never finishes its request body holds no slot: the others
/// are served as if it were not there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unfinished_body_holds_no_slot() {
    let (base, state) = spawn_server("max_concurrent_requests = 1\n").await;
    let addr = base.trim_start_matches("http://").to_string();
    let hog = unfinished_post(&addr, 7, 1000).await;
    wait_for_uploads(&state, 7).await;
    assert_eq!(state.slots.available_permits(), 1);
    let t = std::time::Instant::now();
    let r = post_signed(
        &base,
        API_EVENTS,
        AGENT_TOKEN,
        serde_json::to_vec(&sample(Phase::Detected)).unwrap(),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = admin_get(&base, "/api/v1/whoami", ADMIN_TOKEN).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(t.elapsed() < Duration::from_secs(2));
    // Still there, and still without a slot.
    assert_eq!(state.uploads.lock().unwrap().bytes, 7);
    assert_eq!(state.slots.available_permits(), 1);
    drop(hog);
    wait_for_uploads(&state, 0).await;
}

/// Unfinished bodies get a fixed amount of memory between them. When it is
/// full, the one that has been arriving longest is dropped for the newer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unfinished_bodies_share_a_budget() {
    let (base, state) = spawn_server("").await;
    state.uploads.lock().unwrap().budget = 100_000;
    let addr = base.trim_start_matches("http://").to_string();
    let mut first = unfinished_post(&addr, 40_000, 50_000).await;
    wait_for_uploads(&state, 40_000).await;
    let second = unfinished_post(&addr, 40_000, 50_000).await;
    wait_for_uploads(&state, 80_000).await;
    // A third does not fit: the first is told to come back, at once.
    let third = unfinished_post(&addr, 40_000, 50_000).await;
    let answer = tokio::task::spawn_blocking(move || {
        first
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut status = [0u8; 12];
        first.read_exact(&mut status).unwrap();
        status
    })
    .await
    .unwrap();
    assert_eq!(&answer, b"HTTP/1.1 503");
    wait_for_uploads(&state, 80_000).await;
    // Whoever sends a whole request is served meanwhile.
    let r = post_signed(
        &base,
        API_EVENTS,
        AGENT_TOKEN,
        serde_json::to_vec(&sample(Phase::Detected)).unwrap(),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(state.uploads.lock().unwrap().bytes, 80_000);
    drop((second, third));
    wait_for_uploads(&state, 0).await;
}

#[test]
fn the_oldest_upload_makes_room() {
    let all = Mutex::new(Uploads {
        budget: 10,
        ..Default::default()
    });
    let upload = || Upload {
        all: &all,
        id: None,
        dropped: Arc::new(Notify::new()),
    };
    let held = || all.lock().unwrap().bytes;
    let (mut a, mut b, mut c) = (upload(), upload(), upload());
    assert!(b.grow(4));
    assert!(a.grow(4));
    assert!(a.grow(2), "exactly the budget fits");
    // The order is that of the first byte: `b` goes, not `a`.
    assert!(c.grow(3));
    assert!(!b.grow(1), "dropped for good");
    assert_eq!((held(), all.lock().unwrap().held.len()), (9, 2));
    drop(b);
    assert_eq!(held(), 9, "counted once");
    drop(a);
    assert_eq!(held(), 3);
    // One that is over the budget on its own is dropped itself.
    assert!(!c.grow(8));
    assert_eq!((held(), all.lock().unwrap().held.len()), (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_metrics_page_is_rendered_once_in_a_while() {
    let (base, state) = spawn_server("").await;
    let get = || admin_get(&base, "/metrics", ADMIN_TOKEN);
    assert!(get().await.body.contains("tripvex_build_info"));
    let soon = crate::clock::now() + 1;
    *state.metrics_page.lock().unwrap() = Some((soon, "cached".into()));
    assert_eq!(get().await.body, "cached");
    *state.metrics_page.lock().unwrap() = Some((soon - 60, "old".into()));
    assert!(get().await.body.contains("tripvex_build_info"));
}

/// During a rolling config change one server may not know a directory yet:
/// the lockout waits for one that does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_directory_unknown_here_is_left_for_another_server() {
    let (_base, state) = spawn_server("").await;
    state
        .tx(|tx| {
            tx.exec(
                "INSERT INTO directory_actions(incident_id, directory, account, login, action, status, next_ms, actor, created_ts, updated_ts)
                 VALUES('inc-1', 'elsewhere', 'a', 'a', 'disable', 'pending', 0, 'system', 1, 1)",
                crate::p![],
            )
        })
        .await
        .unwrap();
    let mut row = (String::new(), 0);
    for _ in 0..200 {
        row = state
            .tx(|tx| {
                let r = tx
                    .one(
                        "SELECT status, attempts FROM directory_actions",
                        crate::p![],
                    )?
                    .unwrap();
                Ok((r.text(0), r.int(1)))
            })
            .await
            .unwrap();
        if row.1 > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(row.1 > 0, "never tried");
    let status = state
        .tx(|tx| {
            Ok(tx
                .one("SELECT status FROM directory_actions", crate::p![])?
                .unwrap()
                .text(0))
        })
        .await
        .unwrap();
    assert_eq!(status, "pending");
}

/// A network split takes many agents at once: all of them are reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_silent_agent_is_reported() {
    let (_base, state) = spawn_server("").await;
    state
        .tx(|tx| {
            for i in 0..230 {
                let a = tripvex_common::AgentInfo {
                    id: format!("h-{}", i),
                    ..Default::default()
                };
                db::upsert_agent(tx, &a, 1000, "online", None)?;
            }
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(worker::deadman_pass(&state, 5000).await.unwrap(), 230);
    assert_eq!(worker::deadman_pass(&state, 5001).await.unwrap(), 0);
}

/// Junk signed for random ids must not stop other agents' keys from being
/// cached.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn junk_does_not_disturb_the_key_cache() {
    let (base, state) = spawn_server("").await;
    let epoch = || state.keys_epoch.load(std::sync::atomic::Ordering::SeqCst);
    let before = epoch();
    for i in 0..5 {
        let id = format!("junk-{}", i);
        let r = post_as_agent(&base, API_HEARTBEAT, &id, "k", heartbeat_for(&id, false)).await;
        assert_eq!(r.status, 401);
    }
    // (Version checks may move it once; junk must not.)
    assert!(epoch() <= before + 1, "{} -> {}", before, epoch());
}

/// What a review request and a command result signed with the shared token
/// are answered when their body names agent `id`. (The handlers are called
/// directly: nothing listens, nothing connects.)
async fn review_and_result_for(state: &Arc<AppState>, id: &str) -> (StatusCode, StatusCode) {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let signed = |body: &[u8]| signed_headers(AGENT_TOKEN, crate::clock::now(), body);
    let status = |r: ApiResult| match r {
        Ok(answer) => answer.status(),
        Err((code, _)) => code,
    };
    let mut agent = sample(Phase::Detected).agent;
    agent.id = id.into();
    let body = serde_json::to_vec(&tripvex_common::ReviewRequest {
        agent: agent.clone(),
        incident_id: "inc-0123456789abcdef".into(),
        action: Action::default(),
    })
    .unwrap();
    let reviewed = review(State(state.clone()), Caller(ip), signed(&body), body.into()).await;
    let body = serde_json::to_vec(&tripvex_common::CommandResult {
        agent,
        id: 1,
        status: "done".into(),
        result: "r".into(),
    })
    .unwrap();
    let reported =
        command_result(State(state.clone()), Caller(ip), signed(&body), body.into()).await;
    (status(reviewed), status(reported))
}

/// The agent id in a body is looked up and remembered in the key cache: one
/// that the other endpoints refuse (too long, empty, control characters)
/// must be refused here too, before it gets that far.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_invalid_agent_id_is_not_looked_up_or_cached() {
    let cfg = Config::parse(&format!("{}{}", base(), db_line())).unwrap();
    let state = AppState::build(cfg, 10, 20).unwrap();
    let refused = (StatusCode::BAD_REQUEST, StatusCode::BAD_REQUEST);
    for id in [
        "x".repeat(129),
        "x".repeat(BODY_LIMIT / 2),
        String::new(),
        "web\n01".to_string(),
    ] {
        assert_eq!(
            review_and_result_for(&state, &id).await,
            refused,
            "an id of {} bytes",
            id.len()
        );
        assert!(state.key_cache.lock().unwrap().is_empty());
    }
    // The longest id the other endpoints take is answered as before: no
    // reviewer is configured, and no such command exists.
    let id = "x".repeat(128);
    assert_eq!(
        review_and_result_for(&state, &id).await,
        (StatusCode::OK, StatusCode::NOT_FOUND)
    );
    assert!(state.key_cache.lock().unwrap().contains_key(&id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readiness_asks_the_database_once_a_second() {
    let (base, state) = spawn_server("").await;
    let get = || call("GET", format!("{}/readyz", base), vec![], vec![]);
    assert_eq!(get().await.status, 200);
    *state.ready.lock().await = Some((std::time::Instant::now(), false));
    assert_eq!(get().await.status, 503, "answered from the last check");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(get().await.status, 200);
}

/// An account that does not exist in a directory is nobody's emergency.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_account_does_not_page() {
    let (okta, calls) = crate::directory::tests_support::mock(|_, _, _| (404, "{}".into())).await;
    let (base, state) = spawn_server(&format!(
        "[[directory]]\ntype = \"okta\"\nurl = \"{}\"\napi_token = \"t\"\n",
        okta
    ))
    .await;
    let mut act = sample(Phase::Action);
    act.action = Some(Action {
        response: ResponseKind::Isolate,
        accounts: vec!["ghost".into()],
        ..Action::default()
    });
    let body = serde_json::to_vec(&act).unwrap();
    let r = post_signed(&base, API_EVENTS, AGENT_TOKEN, body).await;
    assert_eq!(r.status, 200, "{}", r.body);
    for _ in 0..200 {
        if !calls.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let n = state
        .tx(|tx| {
            Ok(tx
                .one("SELECT COUNT(*) FROM incidents", crate::p![])?
                .unwrap()
                .int(0))
        })
        .await
        .unwrap();
    assert_eq!(n, 1, "only the incident itself");
}

/// Tripvex locked the account and was still ending its sessions when the
/// settings changed: the lock must stay restorable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lock_outlives_a_settings_change_restorably() {
    let (_base, state) = spawn_server(
        "[[directory]]\ntype = \"okta\"\nname = \"okta\"\nurl = \"http://127.0.0.1:1\"\napi_token = \"t\"\nprotect = [\"alice\"]\n",
    )
    .await;
    state
        .tx(|tx| {
            for (dir, attempts) in [
                ("okta", 1),
                ("gone", crate::directory::MAX_ATTEMPTS as i64 - 1),
            ] {
                tx.exec(
                    "INSERT INTO directory_actions(incident_id, directory, account, login, action, status, next_ms, actor, created_ts, updated_ts, attempts, prior)
                     VALUES('inc-1', $1, 'alice', 'alice', 'disable', 'pending', 0, 'system', 1, 1, $2, 'ours')",
                    crate::p![dir, attempts],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();
    let mut got = Vec::new();
    for _ in 0..200 {
        got = state
            .tx(|tx| {
                Ok(tx
                    .query(
                        "SELECT status FROM directory_actions ORDER BY directory",
                        crate::p![],
                    )?
                    .iter()
                    .map(|r| r.text(0))
                    .collect::<Vec<_>>())
            })
            .await
            .unwrap();
        if got.iter().all(|s| s != "pending") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(got, ["done", "done"]);
    // And someone is told that the sessions were left open.
    let audited = state
        .tx(|tx| {
            Ok(tx
                .one(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'directory.disable' AND outcome = 'failed'",
                    crate::p![],
                )?
                .map_or(0, |r| r.int(0)))
        })
        .await
        .unwrap();
    assert_eq!(audited, 2);
}

/// An answer that came after another attempt had begun no longer counts: no
/// alarm and no audit entry about it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_answer_is_not_announced() {
    let cfg = Config::parse(&format!("{}{}", base(), db_line())).unwrap();
    let state = AppState::build(cfg, 10, 20).unwrap();
    let id = state
        .tx(|tx| {
            tx.exec(
                "INSERT INTO directory_actions(incident_id, directory, account, login, action, status, next_ms, actor, created_ts, updated_ts, attempts)
                 VALUES('inc-1', 'okta', 'a', 'a', 'disable', 'pending', 0, 'system', 1, 1, 2)",
                crate::p![],
            )?;
            Ok(tx.one("SELECT id FROM directory_actions", crate::p![])?.unwrap().int(0))
        })
        .await
        .unwrap();
    let entries = || {
        state.tx(|tx| {
            Ok(tx
                .one(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'directory.disable'",
                    crate::p![],
                )?
                .unwrap()
                .int(0))
        })
    };
    for (attempts, want) in [(1, 0), (2, 1)] {
        let job = crate::directory::Job {
            id,
            incident_id: "inc-1".into(),
            directory: "okta".into(),
            login: "a".into(),
            action: "disable".into(),
            attempts,
            prior: crate::directory::Prior::Untouched,
        };
        let s = crate::directory::given_up(&job, "failed", "x");
        worker::record_directory_job(&state, &job, s, 0, false).await;
        assert_eq!(entries().await.unwrap(), want);
    }
}

/// The DNS decoy listener itself, over UDP: a lookup of a planted name raises
/// the alarm and is answered; anything else is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_decoy_name_looked_up_raises_the_alarm() {
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let (hook_url, got) = spawn_receiver().await;
    let extra = format!(
        "{}[canary]\ndomain = \"canary.example.net\"\ndns_listen = \"127.0.0.1:{}\"\ndns_answer_ip = \"192.0.2.10\"\n",
        hook(&hook_url),
        port
    );
    let (base, state) = spawn_server(&extra).await;
    tokio::spawn(crate::canary::serve_dns(state.clone()));
    let agent = sample(Phase::Detected).agent;
    let token = "zxcvbnmasdfghjkl2345";
    let reg = json!({"agent": agent, "decoys": [{"token": token, "kind": "dns", "path": "/root/.ssh/config.bak"}]});
    let r = post_signed(&base, API_DECOYS, AGENT_TOKEN, reg.to_string().into_bytes()).await;
    assert_eq!(json_of(&r)["registered"], 1, "{}", r.body);
    // A query as a resolver sends it: (rcode, answers, last 4 bytes).
    let ask = move |name: String| {
        tokio::task::spawn_blocking(move || {
            let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            for l in name.split('.') {
                q.push(l.len() as u8);
                q.extend_from_slice(l.as_bytes());
            }
            q.extend_from_slice(&[0, 0, 1, 0, 1]);
            let mut b = [0u8; 512];
            for _ in 0..20 {
                s.send_to(&q, ("127.0.0.1", port)).unwrap();
                if let Ok(n) = s.recv(&mut b) {
                    assert_eq!(&b[..2], &[0x12, 0x34], "same id");
                    let an = u16::from_be_bytes([b[6], b[7]]);
                    return (b[3] & 0x0f, an, b[n - 4..n].to_vec());
                }
            }
            panic!("no answer from the DNS listener");
        })
    };
    let hit = ask(format!("bastion.{}.canary.example.net", token))
        .await
        .unwrap();
    assert_eq!(hit, (0, 1, vec![192, 0, 2, 10]), "answered with the server");
    let (rcode, an, _) = ask("aaaaaaaaaaaaaaaa2345.canary.example.net".into())
        .await
        .unwrap();
    assert_eq!((rcode, an), (3, 0), "a name nobody planted: no such name");
    let (rcode, _, _) = ask("example.org".into()).await.unwrap();
    assert_eq!(rcode, 5, "not our zone: refused");
    wait_for(&got, 1).await;
    let n = got.lock().unwrap()[0].clone();
    let f = &n["envelope"]["findings"][0];
    assert_eq!(f["rule"], "honeytoken.used_elsewhere");
    assert_eq!(f["evidence"]["via"], "dns");
    assert_eq!(f["evidence"]["decoy_path"], "/root/.ssh/config.bak");
    let q = f["evidence"]["dns_query"].as_str().unwrap();
    assert!(!q.contains(token), "the token is not shown: {}", q);
    assert_eq!(got.lock().unwrap().len(), 1, "only the planted name");
}

/// A lockout that failed for good is paged, not only recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_lockout_pages() {
    let (okta, _c) = crate::directory::tests_support::mock(|_, _, _| (403, "{}".into())).await;
    let (hook_url, got) = spawn_receiver().await;
    let (base, _state) = spawn_server(&format!(
        "{}[[directory]]\ntype = \"okta\"\nurl = \"{}\"\napi_token = \"t\"\n",
        hook(&hook_url),
        okta
    ))
    .await;
    let k: tripvex_common::AgentKey =
        serde_json::from_str(&enroll_agent(&base, "web-01").await.body).unwrap();
    let mut act = sample(Phase::Action);
    act.agent.id = "web-01".into();
    act.action = Some(Action {
        response: ResponseKind::Isolate,
        accounts: vec!["ghost".into()],
        ..Action::default()
    });
    let r = post_as_agent(
        &base,
        API_EVENTS,
        "web-01",
        &k.key,
        serde_json::to_vec(&act).unwrap(),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    wait_for(&got, 2).await;
    let all = format!("{:?}", got.lock().unwrap());
    assert!(all.contains("Account lockout failed: ghost"), "{}", all);
}

/// NUL in text: PostgreSQL cannot store it, and an attacker controls what is
/// in a command line. The alert must get through regardless.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_nul_byte_does_not_stop_an_alert() {
    let (base, _state) = spawn_server("").await;
    let mut e = sample(Phase::Detected);
    e.summary = "reverse\0shell".into();
    e.findings[0].title = "a\0b".into();
    e.findings[0]
        .evidence
        .insert("cmdline".into(), "x\0y".into());
    e.agent.hostname = "web\0".into();
    let r = post_signed(
        &base,
        API_EVENTS,
        AGENT_TOKEN,
        serde_json::to_vec(&e).unwrap(),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_cannot_write_to_another_agents_incident() {
    let (base, _state) = spawn_server("").await;
    let mut keys = HashMap::new();
    for id in ["web-01", "web-02"] {
        let k: tripvex_common::AgentKey =
            serde_json::from_str(&enroll_agent(&base, id).await.body).unwrap();
        keys.insert(id, k.key);
    }
    let send = |id: &'static str, phase| {
        let mut e = sample(phase);
        e.agent.id = id.into();
        serde_json::to_vec(&e).unwrap()
    };
    let r = post_as_agent(
        &base,
        API_EVENTS,
        "web-01",
        &keys["web-01"],
        send("web-01", Phase::Detected),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = post_as_agent(
        &base,
        API_EVENTS,
        "web-02",
        &keys["web-02"],
        send("web-02", Phase::Evidence),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.body);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_sign_ins_never_lock_out_a_valid_key() {
    let (base, _state) = spawn_server("").await;
    for _ in 0..30 {
        admin_get(&base, "/api/v1/incidents", "wrong").await;
    }
    assert_eq!(
        admin_get(&base, "/api/v1/incidents", "wrong").await.status,
        429
    );
    assert_eq!(
        admin_get(&base, "/api/v1/incidents", ADMIN_TOKEN)
            .await
            .status,
        200
    );
}

async fn enroll_with_proof(base: &str, id: &str, proof: &str) -> tripvex_common::http::Response {
    let mut agent = sample(Phase::Detected).agent;
    agent.id = id.into();
    let body = json!({ "agent": agent, "proof": proof })
        .to_string()
        .into_bytes();
    post_signed(base, tripvex_common::API_ENROLL, AGENT_TOKEN, body).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enrollment_waits_for_an_administrator() {
    let (base, state) = spawn_server("enrollment = \"approval\"\n").await;
    let mine = "a".repeat(64);
    let theirs = "b".repeat(64);

    // Asking is recorded, and answered "wait".
    let r = enroll_with_proof(&base, "web-01", &mine).await;
    assert_eq!(r.status, 202, "{}", r.body);
    assert_eq!(json_of(&r)["pending"], true);
    // Without a proof there is nothing to tie a key to.
    assert_eq!(enroll_agent(&base, "web-01").await.status, 400);
    // Meanwhile the shared token speaks for nobody.
    let r = post_signed(
        &base,
        API_HEARTBEAT,
        AGENT_TOKEN,
        heartbeat_for("web-01", false),
    )
    .await;
    assert_eq!(r.status, 401);

    // A second installation claims the same id: both wait.
    assert_eq!(
        enroll_with_proof(&base, "web-01", &theirs).await.status,
        202
    );
    let r = admin_get(&base, "/api/v1/enrollments", ADMIN_TOKEN).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let pending = json_of(&r)["pending"].as_array().unwrap().clone();
    assert_eq!(pending.len(), 2);

    // Approving needs to say which one.
    let r = admin_send(
        "POST",
        &base,
        "/api/v1/enrollments/web-01/approve",
        ADMIN_TOKEN,
        Value::Null,
    )
    .await;
    assert_eq!(r.status, 409, "{}", r.body);
    let mine_id = tripvex_common::sha256_hex(mine.as_bytes())[..12].to_string();
    // A database that fails is no conflict, and its words are for the log.
    if state.store.dialect() == crate::store::Dialect::Sqlite {
        state.store.set_read_only(true);
        for what in ["approve", "reject"] {
            let r = admin_send(
                "POST",
                &base,
                &format!("/api/v1/enrollments/web-01/{}", what),
                ADMIN_TOKEN,
                json!({ "request": mine_id }),
            )
            .await;
            assert_eq!(r.status, 500, "{}", r.body);
            assert!(!r.body.contains("database"), "{}", r.body);
        }
        state.store.set_read_only(false);
    }
    let r = admin_send(
        "POST",
        &base,
        "/api/v1/enrollments/web-01/approve",
        ADMIN_TOKEN,
        json!({ "request": mine_id }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);

    // The approved installation gets its key; the other is refused.
    let r = enroll_with_proof(&base, "web-01", &mine).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let k: tripvex_common::AgentKey = serde_json::from_str(&r.body).unwrap();
    assert_eq!(
        enroll_with_proof(&base, "web-01", &theirs).await.status,
        409
    );
    let r = post_as_agent(
        &base,
        API_HEARTBEAT,
        "web-01",
        &k.key,
        heartbeat_for("web-01", false),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = admin_get(&base, "/api/v1/enrollments", ADMIN_TOKEN).await;
    assert!(json_of(&r)["pending"].as_array().unwrap().is_empty());

    // A reset needs approval again.
    let r = admin_send(
        "POST",
        &base,
        "/api/v1/agents/web-01/reset-key",
        ADMIN_TOKEN,
        Value::Null,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        enroll_with_proof(&base, "web-01", &theirs).await.status,
        202
    );
    let r = admin_send(
        "POST",
        &base,
        "/api/v1/enrollments/web-01/reject",
        ADMIN_TOKEN,
        Value::Null,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(enroll_with_proof(&base, "web-01", &mine).await.status, 202);
    let r = admin_send(
        "POST",
        &base,
        "/api/v1/enrollments/web-01/approve",
        ADMIN_TOKEN,
        Value::Null,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = enroll_with_proof(&base, "web-01", &mine).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let k2: tripvex_common::AgentKey = serde_json::from_str(&r.body).unwrap();
    assert_ne!(k.key, k2.key, "a reset issues a new key");

    // Every step is in the audit log.
    let r = admin_get(&base, "/api/v1/audit?limit=100", ADMIN_TOKEN).await;
    let actions: Vec<String> = json_of(&r)["entries"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|e| e["action"].as_str().map(str::to_string))
        .collect();
    for a in [
        "agent.enroll_requested",
        "agent.enroll_approved",
        "agent.enroll_rejected",
    ] {
        assert!(
            actions.iter().any(|x| x == a),
            "{} missing: {:?}",
            a,
            actions
        );
    }
    let m = admin_get(&base, "/metrics", ADMIN_TOKEN).await;
    assert!(
        m.body.contains("tripvex_enrollments_pending 0"),
        "{}",
        m.body
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_networks_keep_the_admin_api_private() {
    let (base, _state) = spawn_server("admin_networks = [\"192.0.2.0/24\"]\n").await;
    // From 127.0.0.1: no dashboard, no admin API, no metrics.
    for path in ["/", "/api/v1/incidents", "/api/v1/whoami", "/metrics"] {
        let r = admin_get(&base, path, ADMIN_TOKEN).await;
        assert_eq!(r.status, 404, "{} answered {}", path, r.status);
    }
    // Agents and health checks still get through.
    assert_eq!(admin_get(&base, "/healthz", "").await.status, 200);
    let r = enroll_agent(&base, "web-01").await;
    assert_eq!(r.status, 200, "{}", r.body);

    let (base, _state) = spawn_server("admin_networks = [\"192.0.2.0/24\", \"127.0.0.1\"]\n").await;
    assert_eq!(
        admin_get(&base, "/api/v1/whoami", ADMIN_TOKEN).await.status,
        200
    );
}

/// A responder reconnects an isolated host from the dashboard: the host gets
/// a signed release in its next heartbeat answer and its report is shown
/// with the incident.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_isolated_host_is_released_from_the_dashboard() {
    let (base, state) = spawn_server("").await;
    let k: tripvex_common::AgentKey =
        serde_json::from_str(&enroll_agent(&base, "web-01").await.body).unwrap();
    let mut act = sample(Phase::Action);
    act.agent.id = "web-01".into();
    act.action = Some(Action {
        response: ResponseKind::Isolate,
        ..Action::default()
    });
    let r = post_as_agent(
        &base,
        API_EVENTS,
        "web-01",
        &k.key,
        serde_json::to_vec(&act).unwrap(),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let path = "/api/v1/incidents/inc-0123456789abcdef/release-host";

    // Viewers cannot; unknown options and incidents are refused.
    let viewer = create_key(&base, "dashboard-tv", "viewer").await;
    assert_eq!(
        admin_send("POST", &base, path, &viewer, json!({}))
            .await
            .status,
        403
    );
    assert_eq!(
        admin_send(
            "POST",
            &base,
            path,
            ADMIN_TOKEN,
            json!({"everything": true})
        )
        .await
        .status,
        400
    );
    assert_eq!(
        admin_send(
            "POST",
            &base,
            "/api/v1/incidents/inc-nope/release-host",
            ADMIN_TOKEN,
            json!({})
        )
        .await
        .status,
        404
    );

    let responder = create_key(&base, "alice", "responder").await;
    let r = admin_send(
        "POST",
        &base,
        path,
        &responder,
        json!({"keep_accounts": true}),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(json_of(&r)["agent"], "web-01");
    let again = admin_send("POST", &base, path, &responder, Value::Null).await;
    assert_eq!(again.status, 409, "one at a time: {}", again.body);

    let detail = || async {
        json_of(&admin_get(&base, "/api/v1/incidents/inc-0123456789abcdef", ADMIN_TOKEN).await)
    };
    assert_eq!(detail().await["host_releases"][0]["status"], "pending");

    // The agent is being restarted: its last heartbeat's answer is not read,
    // so the release waits for it to come back.
    state.refresh_pending_commands().await;
    let r = post_as_agent(
        &base,
        API_HEARTBEAT,
        "web-01",
        &k.key,
        heartbeat_for("web-01", true),
    )
    .await;
    assert!(json_of(&r)["commands"].is_null(), "{}", r.body);
    assert_eq!(detail().await["host_releases"][0]["status"], "pending");
    // The server's clock is set back: the release does not wait until it is
    // the old time again.
    *state.pending_commands.lock().unwrap() = PendingCommands {
        checked: crate::clock::now() + 500,
        loaded: crate::clock::now() + 500,
        ..Default::default()
    };

    let mut got = None;
    for _ in 0..300 {
        let v = json_of(
            &post_as_agent(
                &base,
                API_HEARTBEAT,
                "web-01",
                &k.key,
                heartbeat_for("web-01", false),
            )
            .await,
        );
        if let Some(c) = v["commands"].as_array().and_then(|a| a.first()).cloned() {
            got = Some(serde_json::from_value::<tripvex_common::Command>(c).unwrap());
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let c = got.expect("web-01 received the release");
    assert_eq!(
        (c.kind.as_str(), c.arg.as_str()),
        ("release_host", "keep_accounts")
    );

    // That answer got lost: the release comes again, but not at once.
    let beat = || async {
        let r = post_as_agent(
            &base,
            API_HEARTBEAT,
            "web-01",
            &k.key,
            heartbeat_for("web-01", false),
        )
        .await;
        json_of(&r)["commands"][0]["id"].as_i64()
    };
    assert_eq!(beat().await, None);
    state
        .tx(|tx| {
            tx.exec(
                "UPDATE agent_commands SET sent_ts = sent_ts - 11, created_ts = created_ts - 11",
                crate::p![],
            )
        })
        .await
        .unwrap();
    assert_eq!(beat().await, Some(c.id));
    assert_eq!(
        c.sig,
        sign::hmac_hex(k.key.as_bytes(), c.payload().as_bytes()),
        "signed with web-01's own key"
    );

    let mut a = sample(Phase::Detected).agent;
    a.id = "web-01".into();
    let report = serde_json::to_vec(&tripvex_common::CommandResult {
        agent: a,
        id: c.id,
        status: "done".into(),
        result: "removed iptables isolation chain\naccount 'deploy' stays locked".into(),
    })
    .unwrap();
    let r = post_as_agent(
        &base,
        tripvex_common::API_COMMAND_RESULT,
        "web-01",
        &k.key,
        report.clone(),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    // The same answer again (the release came twice) is no error.
    let r = post_as_agent(
        &base,
        tripvex_common::API_COMMAND_RESULT,
        "web-01",
        &k.key,
        report,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);

    let d = detail().await;
    let rel = &d["host_releases"][0];
    assert_eq!(rel["status"], "done", "{}", d);
    assert_eq!(rel["keep_accounts"], true);
    assert!(rel["result"].as_str().unwrap().contains("stays locked"));
    assert!(
        d["fleet_commands"]["counts"]
            .as_object()
            .is_some_and(|m| m.is_empty()),
        "not counted as an account lockout: {}",
        d
    );
    assert_eq!(beat().await, None, "answered");
    // Answered: it can be asked again (a release that went wrong).
    let r = admin_send("POST", &base, path, &responder, json!({})).await;
    assert_eq!(r.status, 200, "{}", r.body);

    // Before the host fetches it, it isolates itself for something else.
    state
        .tx(|tx| {
            tx.exec(
                "UPDATE agent_commands SET created_ts = created_ts - 11",
                crate::p![],
            )
        })
        .await
        .unwrap();
    act.incident_id = "inc-newer".into();
    let r = post_as_agent(
        &base,
        API_EVENTS,
        "web-01",
        &k.key,
        serde_json::to_vec(&act).unwrap(),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    state.refresh_pending_commands().await;
    assert_eq!(beat().await, None);
    let d = detail().await;
    let rel = &d["host_releases"][0];
    assert_eq!(rel["status"], "skipped", "{}", d);
    assert!(
        rel["result"].as_str().unwrap().contains("inc-newer"),
        "{}",
        d
    );

    let audit = json_of(&admin_get(&base, "/api/v1/audit", ADMIN_TOKEN).await).to_string();
    assert!(audit.contains("host.release.requested") && audit.contains("\"host.release\""));
}

/// A host that was away has more account locks waiting than one answer takes,
/// and behind them its release.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_behind_many_locks_comes_with_the_next_answer() {
    let (base, state) = spawn_server("").await;
    let k: tripvex_common::AgentKey =
        serde_json::from_str(&enroll_agent(&base, "web-01").await.body).unwrap();
    let now = crate::clock::now();
    state
        .tx(move |tx| {
            let a = tripvex_common::AgentInfo {
                id: "web-01".into(),
                ..Default::default()
            };
            crate::db::upsert_agent(tx, &a, now, "contained", None)?;
            for i in 0..22 {
                let user = format!("u{i}");
                assert_eq!(
                    crate::commands::fan_out(tx, "inc-9", "", crate::commands::LOCK, &user, now)?,
                    1
                );
            }
            assert!(crate::commands::queue_release_agent(tx, None, "web-01", false, now)?.is_ok());
            Ok(())
        })
        .await
        .unwrap();
    state.refresh_pending_commands().await;
    let mut got = Vec::new();
    for _ in 0..3 {
        let r = post_as_agent(
            &base,
            API_HEARTBEAT,
            "web-01",
            &k.key,
            heartbeat_for("web-01", false),
        )
        .await;
        let kinds: Vec<String> = json_of(&r)["commands"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|c| c["kind"].as_str().unwrap().to_string())
            .collect();
        got.push(kinds);
    }
    assert_eq!(got[0].len(), 20);
    assert_eq!(got[1], ["lock_account", "lock_account", "release_host"]);
    assert!(got[2].is_empty());
}

/// The server's clock is set back by five minutes just after an account lock
/// was sent, and its answer got lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clock_set_back_a_little_holds_no_command_back() {
    // The waiting set was read just before that, or a while ago.
    for read_before in [2, 400] {
        clock_set_back_after_a_lock(read_before).await;
    }
}

async fn clock_set_back_after_a_lock(read_before: u64) {
    let (base, state) = spawn_server("").await;
    let k: tripvex_common::AgentKey =
        serde_json::from_str(&enroll_agent(&base, "web-01").await.body).unwrap();
    let before = crate::clock::now() + 300;
    state
        .tx(move |tx| {
            let a = tripvex_common::AgentInfo {
                id: "web-01".into(),
                ..Default::default()
            };
            crate::db::upsert_agent(tx, &a, before, "online", None)?;
            crate::commands::fan_out(tx, "inc-9", "", crate::commands::LOCK, "deploy", before)?;
            assert_eq!(crate::commands::take(tx, "web-01", before)?.len(), 1);
            Ok(())
        })
        .await
        .unwrap();
    state.refresh_pending_commands().await;
    {
        let mut g = state.pending_commands.lock().unwrap();
        g.agents.clear();
        (g.loaded, g.checked) = (before - read_before, before);
    }
    for expected in [1, 0] {
        let r = post_as_agent(
            &base,
            API_HEARTBEAT,
            "web-01",
            &k.key,
            heartbeat_for("web-01", false),
        )
        .await;
        let v = json_of(&r);
        assert_eq!(
            v["commands"].as_array().map_or(0, |c| c.len()),
            expected,
            "{v}"
        );
    }
}

/// The Agents tab shows which hosts are breached and cut off, and releases
/// one without going through its incident.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_isolated_host_is_shown_and_released_from_the_agents_tab() {
    let (base, state) = spawn_server("").await;
    let k: tripvex_common::AgentKey =
        serde_json::from_str(&enroll_agent(&base, "web-01").await.body).unwrap();
    let mut act = sample(Phase::Action);
    act.agent.id = "web-01".into();
    act.action = Some(Action {
        response: ResponseKind::Isolate,
        ..Action::default()
    });
    let r = post_as_agent(
        &base,
        API_EVENTS,
        "web-01",
        &k.key,
        serde_json::to_vec(&act).unwrap(),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);

    let agent = || async {
        let v = json_of(&admin_get(&base, "/api/v1/agents", ADMIN_TOKEN).await);
        v["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"] == "web-01")
            .cloned()
            .unwrap()
    };
    let a = agent().await;
    assert_eq!(a["status"], "contained", "{}", a);
    assert_eq!(
        a["connected"], true,
        "an isolated host still reports: {}",
        a
    );
    assert_eq!(
        a["last_incident"]["incident_id"], "inc-0123456789abcdef",
        "{}",
        a
    );
    assert_eq!(a["last_incident"]["response"], "isolate");
    assert!(a["release"].is_null());

    let path = "/api/v1/agents/web-01/release";
    let viewer = create_key(&base, "dashboard-tv", "viewer").await;
    assert_eq!(
        admin_send("POST", &base, path, &viewer, json!({}))
            .await
            .status,
        403
    );
    assert_eq!(
        admin_send(
            "POST",
            &base,
            "/api/v1/agents/nope/release",
            ADMIN_TOKEN,
            json!({})
        )
        .await
        .status,
        404
    );
    let responder = create_key(&base, "alice", "responder").await;
    let r = admin_send("POST", &base, path, &responder, json!({})).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(json_of(&r)["incident"], "inc-0123456789abcdef");
    assert_eq!(
        admin_send("POST", &base, path, &responder, json!({}))
            .await
            .status,
        409
    );
    assert_eq!(agent().await["release"]["status"], "pending");
    // Filed with the incident too.
    let d = json_of(&admin_get(&base, "/api/v1/incidents/inc-0123456789abcdef", ADMIN_TOKEN).await);
    assert_eq!(d["host_releases"][0]["status"], "pending", "{}", d);

    let mut got = None;
    for _ in 0..300 {
        let v = json_of(
            &post_as_agent(
                &base,
                API_HEARTBEAT,
                "web-01",
                &k.key,
                heartbeat_for("web-01", false),
            )
            .await,
        );
        if let Some(c) = v["commands"].as_array().and_then(|a| a.first()).cloned() {
            got = Some(serde_json::from_value::<tripvex_common::Command>(c).unwrap());
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let c = got.expect("web-01 received the release");
    assert_eq!(
        (c.kind.as_str(), c.arg.as_str()),
        ("release_host", "unlock_accounts")
    );
    assert_eq!(agent().await["release"]["status"], "sent");

    // The host never answers: the tab says so, and another can be asked for.
    let age = |secs: i64| {
        state.tx(move |tx| {
            tx.exec(
                "UPDATE agent_commands SET sent_ts = sent_ts - $1, created_ts = created_ts - $1",
                crate::p![secs],
            )?;
            tx.exec(
                "UPDATE incidents SET first_ts = first_ts - $1",
                crate::p![secs],
            )
        })
    };
    age(90).await.unwrap();
    assert_eq!(agent().await["release"]["status"], "unanswered");
    // Isolated again since: that release says nothing about this isolation.
    state
        .tx(|tx| tx.exec("UPDATE incidents SET first_ts = first_ts + 60", crate::p![]))
        .await
        .unwrap();
    assert!(agent().await["release"].is_null());
    // Nor one that was sent just before: it does not go out again.
    state
        .tx(|tx| {
            tx.exec(
                "UPDATE agent_commands SET sent_ts = $1",
                crate::p![crate::clock::now()],
            )
        })
        .await
        .unwrap();
    assert!(agent().await["release"].is_null());
    // One that still waits is shown until the host's next heartbeat drops it.
    let set = |status: &'static str| {
        state.tx(move |tx| tx.exec("UPDATE agent_commands SET status = $1", crate::p![status]))
    };
    set("pending").await.unwrap();
    assert_eq!(agent().await["release"]["status"], "pending");
    // Unless the host did not carry it out because of that. (It says so before
    // or after its call about the incident comes in.)
    state
        .tx(|tx| {
            tx.exec(
                "UPDATE agent_commands SET status = 'skipped', done_ts = 1,
                        result = 'isolated again (incident inc-0123456789abcdef and 1 more)'",
                crate::p![],
            )
        })
        .await
        .unwrap();
    assert_eq!(agent().await["release"]["status"], "skipped");
    state
        .tx(|tx| {
            tx.exec(
                "UPDATE agent_commands SET status = 'skipped', result = 'isolated again', done_ts = $1",
                crate::p![crate::clock::now()],
            )
        })
        .await
        .unwrap();
    let a = agent().await;
    assert_eq!(a["release"]["status"], "skipped", "{}", a);
    assert_eq!(a["release"]["result"], "isolated again");
    let r = admin_send("POST", &base, path, &responder, json!({})).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(agent().await["release"]["status"], "pending");
}

/// A host on the shared token cannot take commands: say so instead of
/// queuing something it will never get.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_without_its_own_key_is_released_on_its_console() {
    let (base, _state) = spawn_server("").await;
    let r = post_signed(
        &base,
        API_EVENTS,
        AGENT_TOKEN,
        serde_json::to_vec(&sample(Phase::Action)).unwrap(),
    )
    .await;
    assert_eq!(r.status, 200);
    let r = admin_send(
        "POST",
        &base,
        "/api/v1/incidents/inc-0123456789abcdef/release-host",
        ADMIN_TOKEN,
        json!({}),
    )
    .await;
    assert_eq!(r.status, 409);
    assert!(r.body.contains("tripvex-agent release"), "{}", r.body);
}

fn openai_answer(verdict: &str) -> String {
    let args = json!({"verdict": verdict, "confidence": 0.85, "contain": true,
        "summary": "A reverse shell to a known scanner.", "next_steps": ["Rotate the web service's credentials"],
        "manipulation_suspected": false, "techniques": ["T1059.004 Unix Shell"], "scope": "Check the other web hosts."});
    json!({"id": "chatcmpl-1", "object": "chat.completion", "choices": [{"index": 0, "finish_reason": "tool_calls",
        "message": {"role": "assistant", "content": null, "tool_calls": [{"id": "call_1", "type": "function",
            "function": {"name": "record_assessment", "arguments": args.to_string()}}]}}]})
    .to_string()
}

/// A key added from the dashboard turns AI analysis on at once, and people
/// can ask for an analysis of any incident.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ai_key_from_the_dashboard_and_analysis_on_request() {
    let (gpt, calls) = crate::directory::tests_support::mock(move |method, path, body| {
        assert_eq!((method, path), ("POST", "/v1/chat/completions"));
        assert!(body.contains("<incident>") && body.contains("record_assessment"));
        (200, openai_answer("malicious"))
    })
    .await;
    // Only the endpoint comes from the file (a mock here); AI is off.
    let extra = format!(
        "[ai]\nprovider = \"openai\"\nbase_url = \"{}\"\nmin_severity = \"critical\"\n",
        gpt
    );
    let (base, state) = spawn_server(&extra).await;
    assert!(state.reviewer().is_none());
    let mut env = sample(Phase::Detected);
    env.severity = tripvex_common::Severity::High;
    post_signed(
        &base,
        API_EVENTS,
        AGENT_TOKEN,
        serde_json::to_vec(&env).unwrap(),
    )
    .await;
    let iid = env.incident_id.clone();
    let analyze = format!("/api/v1/incidents/{}/analyze", iid);

    let r = admin_send("POST", &base, &analyze, ADMIN_TOKEN, Value::Null).await;
    assert_eq!(r.status, 409, "{}", r.body);
    let a = json_of(&admin_get(&base, "/api/v1/ai", ADMIN_TOKEN).await);
    assert_eq!(
        (a["enabled"].as_bool(), a["source"].as_str()),
        (Some(false), Some("none"))
    );

    // Turning it on needs a key; a key with a line break is refused.
    let r = admin_send(
        "PUT",
        &base,
        "/api/v1/ai",
        ADMIN_TOKEN,
        json!({"provider": "openai", "enabled": true}),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.body);
    let r = admin_send(
        "PUT",
        &base,
        "/api/v1/ai",
        ADMIN_TOKEN,
        json!({"provider": "openai", "api_key": "sk-a\nb"}),
    )
    .await;
    assert_eq!(r.status, 400);
    let r = admin_send(
        "PUT",
        &base,
        "/api/v1/ai",
        ADMIN_TOKEN,
        json!({"provider": "openai", "api_key": "sk-proj-secret-1234", "model": "gpt-5-mini"}),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(
        !r.body.contains("secret"),
        "the key is never sent back: {}",
        r.body
    );
    let a = json_of(&r);
    assert_eq!(
        (
            a["enabled"].as_bool(),
            a["key_hint"].as_str(),
            a["model"].as_str()
        ),
        (Some(true), Some("…1234"), Some("gpt-5-mini"))
    );
    assert!(state.reviewer().is_some());

    // Saving again without a key keeps it.
    let r = admin_send(
        "PUT",
        &base,
        "/api/v1/ai",
        ADMIN_TOKEN,
        json!({"model": "gpt-5"}),
    )
    .await;
    assert_eq!(json_of(&r)["key_hint"], "…1234");

    // The connection test reaches the provider.
    let t = json_of(&admin_send("POST", &base, "/api/v1/ai/test", ADMIN_TOKEN, Value::Null).await);
    assert_eq!(t["ok"], true, "{}", t);
    assert!(calls
        .lock()
        .unwrap()
        .iter()
        .any(|c| c.body.contains("tripvex-connection-test")));

    // A viewer may not change settings, and sees no key details.
    let viewer = create_key(&base, "v", "viewer").await;
    assert_eq!(
        admin_send(
            "PUT",
            &base,
            "/api/v1/ai",
            &viewer,
            json!({"enabled": false})
        )
        .await
        .status,
        403
    );
    let v = json_of(&admin_get(&base, "/api/v1/ai", &viewer).await);
    assert!(
        v["key_hint"].is_null() && v["enabled"] == true && v["can_analyze"] == false,
        "{}",
        v
    );
    assert_eq!(
        admin_send("POST", &base, &analyze, &viewer, Value::Null)
            .await
            .status,
        403
    );

    // Below the automatic threshold, but analyzed on request.
    let r = admin_send("POST", &base, &analyze, ADMIN_TOKEN, Value::Null).await;
    assert_eq!(r.status, 202, "{}", r.body);
    let mut detail = Value::Null;
    for _ in 0..300 {
        detail =
            json_of(&admin_get(&base, &format!("/api/v1/incidents/{}", iid), ADMIN_TOKEN).await);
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
        (adv["verdict"].as_str(), adv["model"].as_str()),
        (Some("malicious"), Some("gpt-5")),
        "{}",
        detail
    );
    assert_eq!(adv["detail"]["techniques"][0], "T1059.004 Unix Shell");
    assert_eq!(adv["detail"]["scope"], "Check the other web hosts.");
    // And again on request.
    assert_eq!(
        admin_send("POST", &base, &analyze, ADMIN_TOKEN, Value::Null)
            .await
            .status,
        202
    );
    assert_eq!(
        admin_send(
            "POST",
            &base,
            "/api/v1/incidents/inc-nope/analyze",
            ADMIN_TOKEN,
            Value::Null
        )
        .await
        .status,
        404
    );

    let audit = json_of(&admin_get(&base, "/api/v1/audit?action=ai", ADMIN_TOKEN).await);
    let actions: Vec<&str> = audit["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    for want in ["ai.settings.update", "ai.settings.test", "ai.analyze"] {
        assert!(actions.contains(&want), "{:?}", actions);
    }
    assert!(
        !audit.to_string().contains("secret-1234"),
        "the key is not in the audit log"
    );

    // Removing the saved settings falls back to the file: off.
    let a = json_of(&admin_send("DELETE", &base, "/api/v1/ai", ADMIN_TOKEN, Value::Null).await);
    assert_eq!(
        (a["enabled"].as_bool(), a["source"].as_str()),
        (Some(false), Some("none"))
    );
    assert!(state.reviewer().is_none());
}

/// A webhook that answers what it is told to: (status, Retry-After).
async fn spawn_moody(answer: Arc<Mutex<(u16, &'static str)>>) -> (String, Received) {
    let got: Received = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new().route(
        "/hook",
        post({
            let got = got.clone();
            move |body: Bytes| {
                let (got, (status, wait)) = (got.clone(), *answer.lock().unwrap());
                async move {
                    if status == 200 {
                        got.lock()
                            .unwrap()
                            .push(serde_json::from_slice(&body).unwrap());
                    }
                    let mut r = StatusCode::from_u16(status).unwrap().into_response();
                    if !wait.is_empty() {
                        r.headers_mut()
                            .insert(header::RETRY_AFTER, HeaderValue::from_static(wait));
                    }
                    r
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{}/hook", addr), got)
}

fn incident_on(agent: &str, id: &str, phase: Phase) -> Envelope {
    let mut e = sample(phase);
    e.agent.id = agent.into();
    e.agent.hostname = agent.into();
    e.incident_id = id.into();
    e
}

/// A provider that refuses for lack of capacity gets everything later, however
/// often it refuses, and another one is not held up meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_busy_notifier_loses_nothing_and_holds_nobody_up() {
    let mood = Arc::new(Mutex::new((429, "0")));
    let (slow_url, slow) = spawn_moody(mood.clone()).await;
    let (fast_url, fast) = spawn_moody(Arc::new(Mutex::new((200, "")))).await;
    let one = |name: &str, url: &str| {
        format!(
            "[[notifier]]\ntype = \"webhook\"\nname = \"{}\"\nurl = \"{}\"\nphases = [\"detected\"]\n",
            name, url
        )
    };
    let extra = format!("{}{}", one("slow", &slow_url), one("fast", &fast_url));
    let (base, state) = spawn_server(&extra).await;
    for i in 0..5 {
        let e = incident_on("web-01", &format!("i{}", i), Phase::Detected);
        let r = post_signed(
            &base,
            API_EVENTS,
            AGENT_TOKEN,
            serde_json::to_vec(&e).unwrap(),
        )
        .await;
        assert_eq!(r.status, 200, "{}", r.body);
    }
    // (The five calls are one group of one host: no summary.)
    wait_for(&fast, 5).await;
    // Far more refusals than a delivery has attempts.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let most = state
        .tx(|tx| {
            let r = tx.one("SELECT MAX(attempts), COUNT(*) FROM outbox", crate::p![])?;
            Ok(r.map(|r| (r.int(0), r.int(1))))
        })
        .await
        .unwrap()
        .unwrap();
    assert!(most.0 <= 1 && most.1 == 5, "{:?}", most);
    *mood.lock().unwrap() = (200, "");
    wait_for(&slow, 5).await;
    let ids: Vec<String> = slow
        .lock()
        .unwrap()
        .iter()
        .map(|n| n["envelope"]["incident_id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids, ["i0", "i1", "i2", "i3", "i4"], "in their order");
}

/// A provider that has refused everything for a day: what is older is given
/// up and shows as failed, even while newer notifications go before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_notifier_busy_for_a_day_does_not_keep_a_queue_forever() {
    let (url, _got) = spawn_moody(Arc::new(Mutex::new((429, "600")))).await;
    let (base, state) = spawn_server(&format!(
        "[[notifier]]\ntype = \"webhook\"\nname = \"slow\"\nurl = \"{}\"\n",
        url
    ))
    .await;
    let day_ago = crate::clock::now() - 25 * 3600;
    let old = serde_json::to_string(&incident_on("web-01", "old", Phase::Detected)).unwrap();
    state
        .tx(move |tx| {
            tx.exec(
                "INSERT INTO outbox(notifier, incident_id, phase, payload, next_ms, created_ts, turn) VALUES('slow', 'old', 'detected', $2, 0, $1, 99)",
                crate::p![day_ago, &old],
            )?;
            tx.exec(
                "INSERT INTO notifier_pauses(notifier, until_ms, careful_ms, since_ms, strikes) VALUES('slow', 0, $1, $2, 9)",
                crate::p![(day_ago + 26 * 3600) * 1000, day_ago * 1000],
            )
        })
        .await
        .unwrap();
    let e = incident_on("web-01", "new", Phase::Detected);
    let body = serde_json::to_vec(&e).unwrap();
    let r = post_signed(&base, API_EVENTS, AGENT_TOKEN, body).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let mut left = Vec::new();
    for _ in 0..100 {
        left = state
            .tx(|tx| {
                let rows = tx.query("SELECT incident_id FROM outbox", crate::p![])?;
                Ok(rows.iter().map(|r| r.text(0)).collect::<Vec<_>>())
            })
            .await
            .unwrap();
        if left == ["new"] {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(left, ["new"]);
    let failed = state
        .tx(|tx| {
            let r = tx.one(
                "SELECT COUNT(*) FROM deliveries WHERE incident_id = 'old' AND status = 'failed'",
                crate::p![],
            )?;
            Ok(r.map_or(0, |r| r.int(0)))
        })
        .await
        .unwrap();
    assert_eq!(failed, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_over_the_limit_is_told_to_come_back() {
    let (base, _state) = spawn_server("[limits]\nincidents_per_hour = 4\n").await;
    let k: tripvex_common::AgentKey =
        serde_json::from_str(&enroll_agent(&base, "web-01").await.body).unwrap();
    let send = |id: String, sev, phase| {
        let mut e = incident_on("web-01", &id, phase);
        e.severity = sev;
        let (base, key) = (base.clone(), k.key.clone());
        async move {
            post_as_agent(
                &base,
                API_EVENTS,
                "web-01",
                &key,
                serde_json::to_vec(&e).unwrap(),
            )
            .await
        }
    };
    use tripvex_common::Severity::{Critical, Low};
    for i in 0..2 {
        assert_eq!(
            send(format!("l{}", i), Low, Phase::Detected).await.status,
            200
        );
    }
    let r = send("l2".into(), Low, Phase::Detected).await;
    assert_eq!(r.status, 429, "{}", r.body);
    let wait: u64 = r.retry_after.unwrap().parse().unwrap();
    assert!((1..=3600).contains(&wait));
    assert_eq!(send("l0".into(), Low, Phase::Evidence).await.status, 200);
    assert_eq!(
        send("c".into(), Critical, Phase::Detected).await.status,
        200
    );
    let list = json_of(&admin_get(&base, "/api/v1/incidents?host=web-01", ADMIN_TOKEN).await);
    let flood: Vec<_> = list["incidents"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["incident_id"].as_str().unwrap().starts_with("flood-"))
        .collect();
    assert_eq!(flood.len(), 1, "{}", list);
    assert_eq!(flood[0]["source"], "server");
}

/// What is stored, shown and passed on is the clipped call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_calls_are_clipped_not_refused() {
    let (url, got) = spawn_moody(Arc::new(Mutex::new((200, "")))).await;
    let (base, _state) = spawn_server(&format!(
        "[[notifier]]\ntype = \"webhook\"\nurl = \"{}\"\n",
        url
    ))
    .await;
    let mut e = incident_on("web-01", "big", Phase::Detected);
    e.agent.hostname = "h".repeat(100_000);
    e.summary = "s".repeat(100_000);
    e.findings[0].rule = "<script>".into();
    let r = post_signed(
        &base,
        API_EVENTS,
        AGENT_TOKEN,
        serde_json::to_vec(&e).unwrap(),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    wait_for(&got, 1).await;
    let sent = got.lock().unwrap()[0]["envelope"].clone();
    let d = json_of(&admin_get(&base, "/api/v1/incidents/big", ADMIN_TOKEN).await);
    assert_eq!(d["events"][0]["envelope"], sent);
    assert_eq!(
        sent["agent"]["hostname"].as_str().unwrap().len(),
        254 + "…".len()
    );
    assert_eq!(sent["findings"][0]["rule"], "other");

    let mut hb: Heartbeat = serde_json::from_slice(&heartbeat_for("web-01", false)).unwrap();
    hb.agent.version = "v".repeat(100_000);
    hb.armed = Some(false);
    hb.partly_watched = Some(tripvex_common::PartlyWatched {
        limit: 2000,
        paths: vec!["p".repeat(1000); 500],
        more: 7,
    });
    let r = post_signed(
        &base,
        API_HEARTBEAT,
        AGENT_TOKEN,
        serde_json::to_vec(&hb).unwrap(),
    )
    .await;
    assert_eq!(r.status, 200);
    let a = json_of(&admin_get(&base, "/api/v1/agents", ADMIN_TOKEN).await);
    assert!(a["agents"][0]["version"].as_str().unwrap().len() < 100);
    assert_eq!(a["agents"][0]["armed"], false);
    let p = &a["agents"][0]["partly_watched"];
    assert_eq!((&p["limit"], &p["more"]), (&json!(2000), &json!(497)));
    let paths = p["paths"].as_array().unwrap();
    assert_eq!(paths.len(), 10);
    assert!(paths.iter().all(|p| p.as_str().unwrap().len() < 210));
}

/// The brake answers agents of any version, with no AI review set up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_on_every_host_does_not_isolate_every_host() {
    let (base, state) = spawn_server("[fleet_brake]\nmax_hosts = 2\n").await;
    let mut answers = Vec::new();
    for i in 0..4 {
        let id = format!("web-{:02}", i);
        let k: tripvex_common::AgentKey =
            serde_json::from_str(&enroll_agent(&base, &id).await.body).unwrap();
        state
            .tx(|tx| tx.exec("UPDATE agent_keys SET enrolled_ts = 1000", crate::p![]))
            .await
            .unwrap();
        let mut e = incident_on(&id, &format!("inc-{}", id), Phase::Detected);
        e.findings[0].rule = "fim.sudoers".into();
        let body = serde_json::to_vec(&e).unwrap();
        let r = post_as_agent(&base, API_EVENTS, &id, &k.key, body).await;
        assert_eq!(r.status, 200, "{}", r.body);
        let ask = tripvex_common::ReviewRequest {
            agent: e.agent.clone(),
            incident_id: e.incident_id.clone(),
            action: Action {
                response: ResponseKind::Isolate,
                ..Action::default()
            },
        };
        let body = serde_json::to_vec(&ask).unwrap();
        let r = post_as_agent(&base, tripvex_common::API_REVIEW, &id, &k.key, body).await;
        let d: tripvex_common::ReviewDecision = serde_json::from_str(&r.body).unwrap();
        answers.push((d.proceed, d.status, d.reason.is_empty()));
    }
    let yes = (true, "disabled".to_string(), true);
    let no = (false, "fleet_brake".to_string(), false);
    assert_eq!(answers, [yes.clone(), yes, no.clone(), no]);
    let list = json_of(&admin_get(&base, "/api/v1/incidents?host=fleet", ADMIN_TOKEN).await);
    assert_eq!(list["incidents"].as_array().unwrap().len(), 1, "{}", list);
    assert_eq!(list["incidents"][0]["severity"], "critical");
    let audit = json_of(&admin_get(&base, "/api/v1/audit?action=fleet", ADMIN_TOKEN).await);
    assert_eq!(audit["entries"].as_array().unwrap().len(), 2);
}

/// Hosts that wait for the brake's decision wait in one line, without a
/// database connection each, and an attack does not stand in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_routine_changes_wait_for_the_fleet_brake() {
    let (base, state) = spawn_server("").await;
    let turn = state.brake_turn.lock().await;
    let ask = |id: &'static str, rule: &'static str| {
        let base = base.clone();
        async move {
            let mut e = incident_on(id, &format!("inc-{}", id), Phase::Detected);
            e.findings[0].rule = rule.into();
            let body = serde_json::to_vec(&e).unwrap();
            let r = post_signed(&base, API_EVENTS, AGENT_TOKEN, body).await;
            assert_eq!(r.status, 200, "{}", r.body);
            let ask = tripvex_common::ReviewRequest {
                agent: e.agent.clone(),
                incident_id: e.incident_id.clone(),
                action: Action {
                    response: ResponseKind::Isolate,
                    ..Action::default()
                },
            };
            let body = serde_json::to_vec(&ask).unwrap();
            post_signed(&base, tripvex_common::API_REVIEW, AGENT_TOKEN, body).await
        }
    };
    assert_eq!(ask("web-01", "proc.reverse_shell").await.status, 200);
    let mut waits = tokio::spawn(ask("web-02", "fim.sudoers"));
    let early = tokio::time::timeout(Duration::from_millis(500), &mut waits).await;
    assert!(early.is_err(), "decided out of turn");
    drop(turn);
    assert_eq!(waits.await.unwrap().status, 200);
}

/// A database that answers but takes no writes (a full disk, a read-only
/// file system, a standby) could not store an incident: not ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_database_that_takes_no_writes_is_not_ready() {
    let state = AppState::build(Config::parse(&base()).unwrap(), 10, 20).unwrap();
    if state.store.dialect() != crate::store::Dialect::Sqlite {
        return;
    }
    assert!(state.check_ready().await);
    let read_only = |on: bool| {
        let s = state.clone();
        async move {
            s.store.set_read_only(on);
            // (Both answers are remembered for a moment.)
            *s.ready.lock().await = None;
            s.check_ready().await
        }
    };
    assert!(!read_only(true).await);
    assert!(read_only(false).await);
}

/// An answer that comes too late for `/readyz`, and so for a load balancer,
/// is too late for the search for silent agents as well.
#[tokio::test(start_paused = true)]
async fn a_database_that_hangs_is_not_ready() {
    let state = AppState::build(Config::parse(&base()).unwrap(), 10, 20).unwrap();
    let _asking = state.ready.clone().lock_owned().await;
    let mut last = None;
    let check = worker::deadman_check(&state, 1000, &mut last);
    let answer = tokio::time::timeout(Duration::from_secs(60), check).await;
    assert_eq!(
        answer.expect("it does not wait for good"),
        Ok(worker::Looked::NotReady)
    );
}

/// One host is attacked and contained; the address is banned for all of
/// them, and freed again when a responder says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attackers_address_is_banned_and_freed_again() {
    use crate::crowdsec::tests::{seen, stub};
    let (lapi_url, lapi) = stub().await;
    let (base, state) = spawn_server(&format!(
        "public_url = \"https://192.0.2.1:8443\"\n[crowdsec]\nenabled = true\nurl = \"{}\"\nmachine_id = \"tripvex\"\npassword = \"example-password\"\n",
        lapi_url
    ))
    .await;
    let mut keys = HashMap::new();
    for id in ["web-01", "new-01"] {
        let r = enroll_agent(&base, id).await;
        let k: tripvex_common::AgentKey = serde_json::from_str(&r.body).unwrap();
        keys.insert(id, k.key);
    }
    state
        .tx(|tx| {
            tx.exec(
                "UPDATE agent_keys SET enrolled_ts = 1 WHERE agent_id = 'web-01'",
                crate::p![],
            )
        })
        .await
        .unwrap();
    // The server knows where its agents and operators are.
    for id in ["web-01", "new-01"] {
        let r = post_as_agent(
            &base,
            API_HEARTBEAT,
            id,
            &keys[id],
            heartbeat_for(id, false),
        )
        .await;
        assert_eq!(r.status, 200);
    }
    let viewer = create_key(&base, "v", "viewer").await;
    let responder = create_key(&base, "r", "responder").await;
    let mut known = Vec::new();
    for _ in 0..200 {
        known = state
            .tx(|tx| {
                Ok(tx
                    .query(
                        "SELECT kind, who, address FROM known_addresses ORDER BY kind",
                        crate::p![],
                    )?
                    .iter()
                    .map(|r| (r.text(0), r.text(1), r.text(2)))
                    .collect::<Vec<_>>())
            })
            .await
            .unwrap();
        if known.len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let is = |k: &str, w: &str| (k.to_string(), w.to_string(), "127.0.0.1".to_string());
    assert_eq!(
        known,
        [
            is("agent", "web-01"),
            is("operator", "admin_token (break-glass)")
        ],
        "not the agent that joined today"
    );

    for (id, agent) in [("inc-real", "web-01"), ("inc-new", "new-01")] {
        let mut e = sample(Phase::Action);
        e.incident_id = id.into();
        e.agent.id = agent.into();
        e.ts = crate::clock::now();
        e.findings[0].rule = "proc.socket_shell".into();
        e.findings[0]
            .evidence
            .insert("remote".into(), "203.0.113.9:4444".into());
        let body = serde_json::to_vec(&e).unwrap();
        let r = post_as_agent(&base, API_EVENTS, agent, &keys[agent], body).await;
        assert_eq!(r.status, 200, "{}", r.body);
    }
    let settled = |n: usize| {
        let base = base.clone();
        async move {
            for _ in 0..300 {
                let d = json_of(&admin_get(&base, "/api/v1/incidents/inc-real", ADMIN_TOKEN).await);
                let b = d["address_bans"].as_array().unwrap().clone();
                if b.len() == n && b.iter().all(|b| b["status"] != "pending") {
                    return b;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            panic!("the ban was not settled");
        }
    };
    let b = settled(1).await;
    assert_eq!(
        (&b[0]["address"], &b[0]["status"], &b[0]["can_unban"]),
        (&json!("203.0.113.9"), &json!("done"), &json!(true))
    );
    assert_eq!(seen(&lapi).active, ["203.0.113.9"]);
    let d = json_of(&admin_get(&base, "/api/v1/incidents/inc-new", ADMIN_TOKEN).await);
    assert_eq!(d["address_bans"][0]["status"], "skipped", "{}", d);

    let unban = |id: &str, token: &str| {
        let (path, base, token) = (
            format!("/api/v1/incidents/{}/unban-addresses", id),
            base.clone(),
            token.to_string(),
        );
        async move { admin_send("POST", &base, &path, &token, Value::Null).await }
    };
    assert_eq!(unban("inc-real", &viewer).await.status, 403);
    assert_eq!(unban("no-such", &responder).await.status, 404);
    let r = unban("inc-real", &responder).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(json_of(&r)["queued"], json!(["203.0.113.9"]));
    let b = settled(2).await;
    assert_eq!(
        (&b[1]["action"], &b[1]["status"]),
        (&json!("unban"), &json!("done"))
    );
    assert!(
        b[1]["actor"].as_str().unwrap().starts_with("r ("),
        "{}",
        b[1]
    );
    assert_eq!(b[0]["can_unban"], false);
    let s = seen(&lapi);
    assert_eq!((s.posts, s.active.len()), (1, 0));

    let log = admin_get(&base, "/api/v1/audit?limit=100", ADMIN_TOKEN)
        .await
        .body;
    for action in [
        "crowdsec.ban.requested",
        "crowdsec.ban",
        "crowdsec.unban.requested",
        "crowdsec.unban",
    ] {
        assert!(
            log.contains(&format!("\"{}\"", action)),
            "{}: {}",
            action,
            log
        );
    }
    assert!(!log.contains("example-password"));
    let m = admin_get(&base, "/metrics", ADMIN_TOKEN).await.body;
    for line in [
        "tripvex_crowdsec_actions_total{action=\"ban\",status=\"done\"} 1",
        "tripvex_crowdsec_actions_total{action=\"unban\",status=\"done\"} 1",
        "tripvex_crowdsec_actions_pending 0",
    ] {
        assert!(m.contains(line), "{}: {}", line, m);
    }

    // Without CrowdSec there is no one to ask, and nothing to wait for: a row
    // left from before it was turned off would set off an alert for ever.
    let (plain, off) = spawn_server("").await;
    for (st, base, want) in [(&state, &base, 1), (&off, &plain, 0)] {
        st.tx(|tx| {
            tx.exec(
                "INSERT INTO ip_bans(incident_id, address, action, status, next_ms, created_ts, updated_ts)
                 VALUES('x', '203.0.113.77', 'ban', 'pending', $1, 1, 1)",
                crate::p![crate::clock::now_ms() + 3_600_000],
            )
        })
        .await
        .unwrap();
        *st.metrics_page.lock().unwrap() = None;
        let m = admin_get(base, "/metrics", ADMIN_TOKEN).await.body;
        let line = format!("tripvex_crowdsec_actions_pending {}\n", want);
        assert!(m.contains(&line), "{}: {}", line, m);
    }
    let r = admin_send(
        "POST",
        &plain,
        "/api/v1/incidents/x/unban-addresses",
        ADMIN_TOKEN,
        Value::Null,
    )
    .await;
    assert_eq!(r.status, 409);
    assert!(r.body.contains("cscli"), "{}", r.body);
}

/// A ban that fails for good raises an incident of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ban_that_fails_is_reported() {
    let (lapi_url, _) =
        crate::directory::tests_support::mock(|_, _, _| (403, "forbidden".into())).await;
    let (base, state) = spawn_server(&format!(
        "public_url = \"https://192.0.2.1:8443\"\n[crowdsec]\nenabled = true\nurl = \"{}\"\nmachine_id = \"tripvex\"\npassword = \"example-password\"\n",
        lapi_url
    ))
    .await;
    let mut e = sample(Phase::Action);
    e.ts = crate::clock::now();
    e.findings[0]
        .evidence
        .insert("session_source".into(), "203.0.113.9".into());
    let st = state.clone();
    state
        .tx(move |tx| {
            let now = crate::clock::now();
            let raw = serde_json::to_string(&e).unwrap();
            let lane = crate::outbox::Lane {
                name: "a:web-01".into(),
                server: false,
            };
            crate::pipeline::ingest_in_lane(tx, &st.cfg, &e, &raw, now, 0, Some(&lane), true)
                .map(|_| ())
        })
        .await
        .unwrap();
    state.wake();
    let mut found = Value::Null;
    for _ in 0..300 {
        let v = json_of(&admin_get(&base, "/api/v1/incidents", ADMIN_TOKEN).await);
        found = v["incidents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["incident_id"].as_str().unwrap().starts_with("ban-"))
            .cloned()
            .unwrap_or(Value::Null);
        if !found.is_null() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(found["severity"], "high", "{}", found);
    let summary = found["summary"].as_str().unwrap();
    assert!(
        summary.contains("Address ban failed: 203.0.113.9") && summary.contains("403"),
        "{}",
        summary
    );
}
