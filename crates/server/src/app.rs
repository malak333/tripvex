//! HTTP API: agent ingest, admin API, metrics, dashboard, background tasks.

use crate::config::Config;
use crate::db::Db;
use crate::notify;
use crate::util::{ct_eq, rfc3339};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use excubitor_common::http::HttpClient;
use excubitor_common::sign;
use excubitor_common::{Envelope, Finding, Heartbeat, Phase, Severity, API_EVENTS, API_HEARTBEAT};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

const BODY_LIMIT: usize = 2 * 1024 * 1024;
const DASHBOARD: &str = include_str!("dashboard.html");

pub struct AppState {
    pub cfg: Config,
    pub db: Db,
    pub http: HttpClient,
    /// First retry delay for notifier deliveries (doubles each attempt).
    pub backoff_ms: u64,
}

impl AppState {
    pub fn new(cfg: Config) -> Result<Arc<AppState>, String> {
        let db = Db::open(&cfg.server.db_path)?;
        let http = HttpClient::new(None, Duration::from_secs(10))?;
        Ok(Arc::new(AppState {
            cfg,
            db,
            http,
            backoff_ms: 1000,
        }))
    }

    /// Run a blocking database call off the async executor.
    pub async fn db<T, F>(&self, f: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(&Db) -> Result<T, String> + Send + 'static,
    {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || f(&db))
            .await
            .map_err(|e| format!("database task failed: {}", e))?
    }
}

type ApiError = (StatusCode, Json<Value>);
type ApiResult = Result<Response, ApiError>;

fn fail(code: StatusCode, msg: &str) -> ApiError {
    (code, Json(json!({ "ok": false, "error": msg })))
}

fn internal(e: String) -> ApiError {
    crate::error!("{}", e);
    fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        Some(token.trim())
    } else {
        None
    }
}

/// Authenticate an agent request: bearer token plus HMAC over the raw body.
pub fn check_agent_auth(
    tokens: &[String],
    headers: &HeaderMap,
    body: &[u8],
    now: u64,
) -> Result<(), &'static str> {
    let presented = bearer(headers).ok_or("missing bearer token")?;
    // Check every token (no early exit) so timing does not reveal which matched.
    let mut matched: Option<&String> = None;
    for t in tokens {
        if ct_eq(t, presented) {
            matched = Some(t);
        }
    }
    let token = matched.ok_or("invalid token")?;
    let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let ts: u64 = get(sign::HDR_TIMESTAMP)
        .and_then(|v| v.trim().parse().ok())
        .ok_or("missing or invalid timestamp")?;
    if now.abs_diff(ts) > sign::MAX_SKEW_SECS {
        return Err("timestamp outside the allowed clock skew");
    }
    let sig = get(sign::HDR_SIGNATURE).ok_or("missing signature")?;
    if !sign::verify(token, ts, body, sig.trim()) {
        return Err("bad signature");
    }
    Ok(())
}

fn agent_auth(state: &AppState, headers: &HeaderMap, body: &[u8]) -> Result<(), ApiError> {
    check_agent_auth(
        &state.cfg.server.agent_tokens,
        headers,
        body,
        excubitor_common::now(),
    )
    .map_err(|why| {
        crate::warn!("rejected agent request: {}", why);
        fail(StatusCode::UNAUTHORIZED, "unauthorized")
    })
}

fn admin_auth(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    match bearer(headers) {
        Some(t) if ct_eq(t, &state.cfg.server.admin_token) => Ok(()),
        _ => Err(fail(StatusCode::UNAUTHORIZED, "unauthorized")),
    }
}

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && !s.chars().any(|c| c.is_control())
}

async fn ingest_event(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    agent_auth(&state, &headers, &body)?;
    let env: Envelope = serde_json::from_slice(&body)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid envelope"))?;
    if !valid_id(&env.incident_id) || !valid_id(&env.agent.id) || !(1..=3).contains(&env.seq) {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid envelope"));
    }
    let raw = String::from_utf8_lossy(&body).to_string();
    let stored = env.clone();
    let fresh = state
        .db(move |db| db.ingest_event(&stored, &raw, excubitor_common::now(), true))
        .await
        .map_err(internal)?;
    if fresh {
        crate::info!(
            "incident {} {} ({}/3) from {} severity {}{}: {}",
            env.incident_id,
            env.phase.as_str(),
            env.seq,
            env.agent.id,
            env.severity,
            if env.test { " [test]" } else { "" },
            env.summary
        );
        notify::dispatch(&state, &env);
    }
    Ok(Json(json!({ "ok": true, "duplicate": !fresh })).into_response())
}

async fn ingest_heartbeat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    agent_auth(&state, &headers, &body)?;
    let hb: Heartbeat = serde_json::from_slice(&body)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid heartbeat"))?;
    if !valid_id(&hb.agent.id) {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid heartbeat"));
    }
    if hb.stopping {
        crate::info!("agent {} announced a clean stop", hb.agent.id);
    }
    state
        .db(move |db| db.heartbeat(&hb, excubitor_common::now()))
        .await
        .map_err(internal)?;
    Ok(Json(json!({ "ok": true })).into_response())
}

#[derive(Deserialize)]
struct ListQuery {
    limit: Option<u32>,
    agent: Option<String>,
    min_severity: Option<String>,
}

async fn list_incidents(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> ApiResult {
    admin_auth(&state, &headers)?;
    let min = match q.min_severity.as_deref().filter(|s| !s.is_empty()) {
        Some(s) => Some(
            s.parse::<Severity>()
                .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid min_severity"))?,
        ),
        None => None,
    };
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let agent = q.agent.filter(|a| !a.is_empty());
    let rows = state
        .db(move |db| db.list_incidents(limit, agent.as_deref(), min))
        .await
        .map_err(internal)?;
    Ok(Json(json!({ "incidents": rows })).into_response())
}

async fn get_incident(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    admin_auth(&state, &headers)?;
    match state
        .db(move |db| db.get_incident(&id))
        .await
        .map_err(internal)?
    {
        Some(v) => Ok(Json(v).into_response()),
        None => Err(fail(StatusCode::NOT_FOUND, "no such incident")),
    }
}

async fn list_agents(State(state): State<Arc<AppState>>, headers: HeaderMap) -> ApiResult {
    admin_auth(&state, &headers)?;
    let rows = state.db(|db| db.list_agents()).await.map_err(internal)?;
    Ok(
        Json(json!({ "agents": rows, "offline_after_secs": state.cfg.server.offline_after_secs }))
            .into_response(),
    )
}

async fn healthz() -> Json<Value> {
    Json(json!({ "ok": true, "version": env!("CARGO_PKG_VERSION") }))
}

async fn dashboard() -> Response {
    (
        [
            (header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Html(DASHBOARD),
    )
        .into_response()
}

fn label(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Render the Prometheus text exposition.
pub fn render_metrics(snap: &crate::db::MetricsSnapshot) -> String {
    let mut incidents = String::new();
    let mut findings = String::new();
    let mut notifications = String::new();
    let mut events = 0;
    for (key, value) in &snap.counters {
        let k: Vec<&str> = key.iter().map(String::as_str).collect();
        match k.as_slice() {
            ["events"] => events = *value,
            ["incidents", sev] => incidents.push_str(&format!(
                "excubitor_incidents_total{{severity=\"{}\"}} {}\n",
                label(sev),
                value
            )),
            ["findings", rule, sev] => findings.push_str(&format!(
                "excubitor_findings_total{{rule=\"{}\",severity=\"{}\"}} {}\n",
                label(rule),
                label(sev),
                value
            )),
            ["notifications", name, status] => notifications.push_str(&format!(
                "excubitor_notifications_total{{notifier=\"{}\",status=\"{}\"}} {}\n",
                label(name),
                label(status),
                value
            )),
            _ => {}
        }
    }
    let mut out = String::new();
    out.push_str("# HELP excubitor_incidents_total Incidents received, by highest severity at first report.\n# TYPE excubitor_incidents_total counter\n");
    out.push_str(&incidents);
    out.push_str("# HELP excubitor_findings_total Findings reported by agents, by rule and severity.\n# TYPE excubitor_findings_total counter\n");
    out.push_str(&findings);
    out.push_str("# HELP excubitor_notifications_total Notifier deliveries, by notifier and final status.\n# TYPE excubitor_notifications_total counter\n");
    out.push_str(&notifications);
    out.push_str("# HELP excubitor_events_received_total Agent API calls stored (three per incident).\n# TYPE excubitor_events_received_total counter\n");
    out.push_str(&format!("excubitor_events_received_total {}\n", events));
    out.push_str(
        "# HELP excubitor_agents Number of known agents, by status.\n# TYPE excubitor_agents gauge\n",
    );
    for status in ["online", "offline", "contained", "stopped"] {
        let n = snap.agents.iter().filter(|(_, s, _)| s == status).count();
        out.push_str(&format!(
            "excubitor_agents{{status=\"{}\"}} {}\n",
            status, n
        ));
    }
    out.push_str("# HELP excubitor_agent_last_seen_timestamp_seconds Unix time each agent last reported.\n# TYPE excubitor_agent_last_seen_timestamp_seconds gauge\n");
    for (id, _, seen) in &snap.agents {
        out.push_str(&format!(
            "excubitor_agent_last_seen_timestamp_seconds{{agent=\"{}\"}} {}\n",
            label(id),
            seen
        ));
    }
    out
}

async fn metrics(State(state): State<Arc<AppState>>, headers: HeaderMap) -> ApiResult {
    if let Some(expected) = &state.cfg.server.metrics_token {
        if !bearer(&headers).is_some_and(|t| ct_eq(t, expected)) {
            return Err(fail(StatusCode::UNAUTHORIZED, "unauthorized"));
        }
    }
    let snap = state.db(|db| db.metrics()).await.map_err(internal)?;
    Ok((
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        render_metrics(&snap),
    )
        .into_response())
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route(API_EVENTS, post(ingest_event))
        .route(API_HEARTBEAT, post(ingest_heartbeat))
        .route("/api/v1/incidents", get(list_incidents))
        .route("/api/v1/incidents/{id}", get(get_incident))
        .route("/api/v1/agents", get(list_agents))
        .route("/metrics", get(metrics))
        .route("/healthz", get(healthz))
        .route("/", get(dashboard))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .with_state(state)
}

/// One pass of the dead-man switch: alert on agents that went silent without
/// announcing containment or a clean stop.
pub async fn deadman_pass(state: &Arc<AppState>, now: u64) -> Result<usize, String> {
    let cutoff = now.saturating_sub(state.cfg.server.offline_after_secs);
    let gone = state.db(move |db| db.mark_offline(cutoff)).await?;
    let count = gone.len();
    for agent in gone {
        let silent = now.saturating_sub(agent.last_seen);
        let host = if agent.info.hostname.is_empty() {
            agent.info.id.clone()
        } else {
            agent.info.hostname.clone()
        };
        let finding = Finding::new("agent.offline", Severity::High, format!("Agent on {} stopped reporting", host))
            .detail(
                "The agent stopped sending heartbeats without announcing a shutdown, network isolation or a clean stop. \
                 The host may be down, off the network, or the agent may have been killed or tampered with.",
            )
            .key(&agent.info.id)
            .ev("last_seen", rfc3339(agent.last_seen))
            .ev("silent_for_secs", silent)
            .ev("offline_after_secs", state.cfg.server.offline_after_secs);
        let env = Envelope {
            incident_id: format!(
                "offline-{}",
                &excubitor_common::sha256_hex(format!("{}|{}", agent.info.id, now).as_bytes())
                    [..20]
            ),
            phase: Phase::Detected,
            seq: 1,
            ts: now,
            agent: agent.info,
            severity: Severity::High,
            summary: finding.title.clone(),
            findings: vec![finding],
            context: None,
            action: None,
            test: false,
        };
        crate::warn!("agent {} is offline (silent for {}s)", env.agent.id, silent);
        let raw = serde_json::to_string(&env).map_err(|e| e.to_string())?;
        let stored = env.clone();
        state
            .db(move |db| db.ingest_event(&stored, &raw, now, false))
            .await?;
        notify::dispatch(state, &env);
    }
    Ok(count)
}

/// Spawn the dead-man switch and retention pruning loops.
pub fn spawn_background(state: Arc<AppState>) {
    let s = state.clone();
    tokio::spawn(async move {
        let every = Duration::from_secs((s.cfg.server.offline_after_secs / 4).clamp(1, 30));
        loop {
            tokio::time::sleep(every).await;
            if let Err(e) = deadman_pass(&s, excubitor_common::now()).await {
                crate::error!("dead-man check failed: {}", e);
            }
        }
    });
    if state.cfg.server.retention_days > 0 {
        tokio::spawn(async move {
            loop {
                let cutoff = excubitor_common::now()
                    .saturating_sub(state.cfg.server.retention_days * 86_400);
                match state.db(move |db| db.prune(cutoff)).await {
                    Ok(0) => {}
                    Ok(n) => crate::info!("retention: pruned {} incident(s)", n),
                    Err(e) => crate::error!("retention pruning failed: {}", e),
                }
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::{base, ADMIN_TOKEN, AGENT_TOKEN};
    use crate::notify::tests::sample;
    use axum::http::HeaderValue;
    use excubitor_common::{Action, ResponseKind};
    use std::sync::Mutex;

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
        assert!(
            check_agent_auth(&tokens, &signed_headers(AGENT_TOKEN, now, body), body, now).is_ok()
        );
        assert!(
            check_agent_auth(&tokens, &signed_headers(&tokens[1], now, body), body, now).is_ok()
        );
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
        let snap = crate::db::MetricsSnapshot {
            counters: vec![
                (vec!["events".into()], 3),
                (vec!["incidents".into(), "critical".into()], 1),
                (
                    vec!["findings".into(), "evil\"rule\n".into(), "high".into()],
                    2,
                ),
                (vec!["notifications".into(), "pd".into(), "ok".into()], 4),
            ],
            agents: vec![("a\"1".into(), "online".into(), 42)],
        };
        let text = render_metrics(&snap);
        assert!(text.contains("excubitor_events_received_total 3\n"));
        assert!(text.contains("excubitor_incidents_total{severity=\"critical\"} 1\n"));
        assert!(text
            .contains("excubitor_findings_total{rule=\"evil\\\"rule\\n\",severity=\"high\"} 2\n"));
        assert!(text.contains("excubitor_notifications_total{notifier=\"pd\",status=\"ok\"} 4\n"));
        assert!(text.contains("excubitor_agents{status=\"online\"} 1\n"));
        assert!(text.contains("excubitor_agent_last_seen_timestamp_seconds{agent=\"a\\\"1\"} 42\n"));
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

    async fn spawn_server(extra: &str) -> (String, Arc<AppState>) {
        let cfg = Config::parse(&format!("{}offline_after_secs = 60\n{}", base(), extra)).unwrap();
        let db = Db::open(":memory:").unwrap();
        let http = HttpClient::new(None, Duration::from_secs(5)).unwrap();
        let state = Arc::new(AppState {
            cfg,
            db,
            http,
            backoff_ms: 10,
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router(state.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{}", addr), state)
    }

    async fn call(
        method: &'static str,
        url: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> excubitor_common::http::Response {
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
    ) -> excubitor_common::http::Response {
        let ts = excubitor_common::now();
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

    async fn admin_get(base: &str, path: &str, token: &str) -> excubitor_common::http::Response {
        call(
            "GET",
            format!("{}{}", base, path),
            vec![("Authorization".to_string(), format!("Bearer {}", token))],
            vec![],
        )
        .await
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn three_phase_incident_end_to_end() {
        let (hook, got) = spawn_receiver().await;
        let (base, state) = spawn_server(&format!(
            "[[notifier]]\ntype = \"webhook\"\nname = \"hook\"\nurl = \"{}\"\nsecret = \"hook-secret\"\nmin_severity = \"low\"\n",
            hook
        ))
        .await;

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
            dry_run: false,
            reason: "critical".into(),
            blocked: Vec::new(),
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
                [
                    "excubitor.action",
                    "excubitor.detected",
                    "excubitor.evidence"
                ]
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
        let v: Value = serde_json::from_str(&r.body).unwrap();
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

        // Deliveries are recorded (first one needed a retry).
        let mut detail = Value::Null;
        for _ in 0..200 {
            let r = admin_get(&base, "/api/v1/incidents/inc-0123456789abcdef", ADMIN_TOKEN).await;
            detail = serde_json::from_str(&r.body).unwrap();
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
        let v: Value = serde_json::from_str(&r.body).unwrap();
        assert_eq!(v["agents"][0]["status"], "contained");

        // Metrics, health and dashboard are served.
        let m = call("GET", format!("{}/metrics", base), vec![], vec![]).await;
        assert!(m.body.contains("excubitor_events_received_total 3"));
        assert!(m
            .body
            .contains("excubitor_notifications_total{notifier=\"hook\",status=\"ok\"} 3"));
        assert!(m.body.contains("excubitor_agents{status=\"contained\"} 1"));
        assert_eq!(
            call("GET", format!("{}/healthz", base), vec![], vec![])
                .await
                .status,
            200
        );
        assert!(call("GET", format!("{}/", base), vec![], vec![])
            .await
            .body
            .contains("Excubitor"));

        // A contained agent going quiet is expected: no offline alert.
        assert_eq!(
            deadman_pass(&state, excubitor_common::now() + 10_000)
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn silent_agent_raises_offline_incident_once() {
        let (hook, got) = spawn_receiver().await;
        let (base, state) = spawn_server(&format!(
            "[[notifier]]\ntype = \"webhook\"\nurl = \"{}\"\nsecret = \"hook-secret\"\n",
            hook
        ))
        .await;
        let hb = Heartbeat {
            agent: sample(Phase::Detected).agent,
            ts: excubitor_common::now(),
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
        let now = excubitor_common::now();
        assert_eq!(deadman_pass(&state, now).await.unwrap(), 0);
        assert_eq!(deadman_pass(&state, now + 61).await.unwrap(), 1);
        assert_eq!(deadman_pass(&state, now + 120).await.unwrap(), 0);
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
        assert_eq!(deadman_pass(&state, now + 10_000).await.unwrap(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn metrics_token_and_body_limit() {
        let (base, _state) =
            spawn_server("metrics_token = \"metrics-token-0123456789abcdef\"\n").await;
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
            let ts = excubitor_common::now();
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
}
