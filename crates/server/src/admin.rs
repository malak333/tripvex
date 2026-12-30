//! Admin API. Every handler authenticates first (see `app::authorize`) and
//! every change is written to the audit log in the same breath.

use crate::app::{authorize, fail, internal, ApiResult, AppState, Caller};
use crate::audit::{self, Entry};
use crate::auth::{self, Perm, Role};
use crate::{canary, correlate, crowdsec, db, directory, stats};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use tripvex_common::Severity;

fn body<T: for<'de> Deserialize<'de>>(b: &Bytes) -> Result<T, crate::app::ApiError> {
    serde_json::from_slice(b).map_err(|e| {
        fail(
            StatusCode::BAD_REQUEST,
            &format!("invalid request body: {}", e),
        )
    })
}

pub async fn whoami(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Read).await?;
    Ok(Json(json!({
        "actor": p.actor,
        "role": p.role.as_str(),
        "permissions": p.role.permissions(),
        "key_id": p.key_id,
    }))
    .into_response())
}

#[derive(Deserialize)]
pub struct IncidentQuery {
    limit: Option<u32>,
    agent: Option<String>,
    min_severity: Option<String>,
    /// Comma-separated severities.
    severity: Option<String>,
    group: Option<String>,
    /// Comma-separated: "unreviewed" or a verdict.
    verdict: Option<String>,
    /// Comma-separated: "pending", a response, or a response + "_dry_run".
    response: Option<String>,
    /// Host name or agent id contains this.
    host: Option<String>,
    /// Summary contains this.
    summary: Option<String>,
    since: Option<u64>,
    until: Option<u64>,
    sort: Option<String>,
    order: Option<String>,
    count: Option<bool>,
    before: Option<String>,
}

/// The longest text a `host` or `summary` filter may hold.
const MAX_MATCH: usize = 200;

/// Splits a comma-separated filter; an absent or empty one is empty.
fn list(v: &Option<String>) -> impl Iterator<Item = &str> {
    v.as_deref()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn text_match(v: Option<String>, name: &str) -> Result<Option<String>, crate::app::ApiError> {
    match v.filter(|s| !s.trim().is_empty()) {
        Some(s) if s.chars().count() > MAX_MATCH => Err(fail(
            StatusCode::BAD_REQUEST,
            &format!("{} filter longer than {} characters", name, MAX_MATCH),
        )),
        other => Ok(other.map(|s| s.trim().to_string())),
    }
}

pub async fn list_incidents(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    Query(q): Query<IncidentQuery>,
) -> ApiResult {
    authorize(&state, &headers, ip, Perm::Read).await?;
    let bad = |m: &str| fail(StatusCode::BAD_REQUEST, m);
    let min = match q.min_severity.as_deref().filter(|s| !s.is_empty()) {
        Some(s) => Some(
            s.parse::<Severity>()
                .map_err(|_| bad("invalid min_severity"))?,
        ),
        None => None,
    };
    let severities = list(&q.severity)
        .map(|s| {
            s.parse::<Severity>()
                .map_err(|_| bad("invalid severity filter"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let verdicts = list(&q.verdict)
        .map(|v| match v {
            "unreviewed" => Ok(String::new()),
            v if stats::VERDICTS.contains(&v) => Ok(v.to_string()),
            _ => Err(bad("invalid verdict filter")),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let responses = list(&q.response)
        .map(|r| db::ResponseMatch::parse(r).ok_or_else(|| bad("invalid response filter")))
        .collect::<Result<Vec<_>, _>>()?;
    let sort = match q.sort.as_deref().filter(|s| !s.is_empty()) {
        Some(s) => db::IncidentSort::parse(s).ok_or_else(|| bad("invalid sort"))?,
        None => db::IncidentSort::Time,
    };
    let ascending = match q.order.as_deref().filter(|s| !s.is_empty()) {
        Some("asc") => true,
        Some("desc") | None => false,
        Some(_) => return Err(bad("invalid order (asc or desc)")),
    };
    let before = match q.before.as_deref().filter(|s| !s.is_empty()) {
        Some(c) => Some(db::parse_cursor(c, sort).ok_or_else(|| bad("invalid cursor"))?),
        None => None,
    };
    let f = db::IncidentFilter {
        limit: q.limit.unwrap_or(100),
        agent: q.agent.filter(|a| !a.is_empty()),
        min,
        severities,
        group: q.group.filter(|g| !g.is_empty()),
        verdicts,
        responses,
        host: text_match(q.host, "host")?,
        summary: text_match(q.summary, "summary")?,
        since: q.since,
        until: q.until,
        sort,
        ascending,
        before,
        count: q.count.unwrap_or(false),
    };
    let page = state
        .tx(move |tx| db::list_incidents(tx, &f))
        .await
        .map_err(internal)?;
    let mut out = json!({ "incidents": page.rows, "next": page.next });
    if let Some(t) = page.total {
        out["total"] = json!(t);
    }
    Ok(Json(out).into_response())
}

pub async fn get_incident(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Read).await?;
    let lookup = id.clone();
    let found = state
        .tx(move |tx| db::get_incident(tx, &lookup))
        .await
        .map_err(internal)?;
    if state.cfg.server.audit_reads {
        state.audit(Entry::by(&p, "incident.view", &id)).await;
    }
    match found {
        Some(v) => Ok(Json(v).into_response()),
        None => Err(fail(StatusCode::NOT_FOUND, "no such incident")),
    }
}

#[derive(Deserialize)]
struct VerdictBody {
    verdict: String,
    #[serde(default)]
    note: String,
    /// Apply the same verdict to every incident in this incident's group.
    #[serde(default)]
    apply_to_group: bool,
}

pub async fn set_verdict(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    Path(id): Path<String>,
    raw: Bytes,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Respond).await?;
    let b: VerdictBody = body(&raw)?;
    if !stats::VERDICTS.contains(&b.verdict.as_str()) {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "verdict must be true_positive, benign, false_positive or undetermined",
        ));
    }
    if b.note.len() > 2000 || b.note.chars().any(|c| c.is_control() && c != '\n') {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "note must be at most 2000 printable characters",
        ));
    }
    let key = state.audit_key.clone();
    let (actor, role, ipstr) = (p.actor.clone(), p.role, p.ip.clone());
    let (iid, verdict, note, group) = (
        id.clone(),
        b.verdict.clone(),
        b.note.clone(),
        b.apply_to_group,
    );
    let changed = state
        .tx(move |tx| {
            let now = crate::clock::now();
            let mut ids = vec![iid.clone()];
            if group {
                if let Some(r) = tx.one(
                    "SELECT group_id FROM incidents WHERE incident_id = $1",
                    crate::p![&iid],
                )? {
                    let gid = r.text(0);
                    if !gid.is_empty() {
                        ids = tx
                            .query(
                                "SELECT incident_id FROM incidents WHERE group_id = $1",
                                crate::p![&gid],
                            )?
                            .iter()
                            .map(|r| r.text(0))
                            .collect();
                    }
                }
            }
            let mut changed = Vec::new();
            for i in &ids {
                if db::set_verdict(tx, i, &verdict, &note, &actor, now)? {
                    changed.push(i.clone());
                }
            }
            if !changed.is_empty() {
                let mut e = Entry::new(&actor, role.as_str(), "incident.verdict", &iid)
                    .ip(&ipstr)
                    .details(json!({ "verdict": verdict, "note": note, "incidents": changed }));
                if changed.len() == 1 {
                    e.details["incidents"] = json!(changed[0]);
                }
                audit::append(tx, key.as_deref(), &e, now)?;
            }
            Ok(changed)
        })
        .await
        .map_err(internal)?;
    if changed.is_empty() {
        return Err(fail(StatusCode::NOT_FOUND, "no such incident"));
    }
    Ok(Json(json!({ "ok": true, "updated": changed })).into_response())
}

pub async fn restore_accounts(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Respond).await?;
    let key = state.audit_key.clone();
    let st = state.clone();
    let (actor, role, ipstr, iid) = (p.actor.clone(), p.role, p.ip.clone(), id.clone());
    let queued = state
        .tx(move |tx| {
            let now = crate::clock::now();
            if tx
                .one(
                    "SELECT 1 FROM incidents WHERE incident_id = $1",
                    crate::p![&iid],
                )?
                .is_none()
            {
                return Ok(None);
            }
            let q = directory::plan_restore(tx, &st.cfg, &iid, &actor, now)?;
            audit::append(
                tx,
                key.as_deref(),
                &Entry::new(&actor, role.as_str(), "directory.restore.requested", &iid)
                    .ip(&ipstr)
                    .details(json!({ "accounts": q })),
                now,
            )?;
            Ok(Some(q))
        })
        .await
        .map_err(internal)?;
    let Some(queued) = queued else {
        return Err(fail(StatusCode::NOT_FOUND, "no such incident"));
    };
    state.wake();
    Ok(Json(json!({ "ok": true, "queued": queued })).into_response())
}

/// Take back the address bans this incident brought about.
pub async fn unban_addresses(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Respond).await?;
    if !state.cfg.crowdsec.enabled {
        return Err(fail(
            StatusCode::CONFLICT,
            "CrowdSec is not enabled on this server ([crowdsec] in its configuration): remove the ban on the CrowdSec machine with `cscli decisions delete --ip <address>`",
        ));
    }
    let key = state.audit_key.clone();
    let (actor, role, ipstr, iid) = (p.actor.clone(), p.role, p.ip.clone(), id.clone());
    let undone = state
        .tx(move |tx| {
            let now = crate::clock::now();
            if tx
                .one(
                    "SELECT 1 FROM incidents WHERE incident_id = $1",
                    crate::p![&iid],
                )?
                .is_none()
            {
                return Ok(None);
            }
            let u = crowdsec::plan_unban(tx, &iid, &actor, now)?;
            audit::append(
                tx,
                key.as_deref(),
                &Entry::new(&actor, role.as_str(), "crowdsec.unban.requested", &iid)
                    .ip(&ipstr)
                    .details(
                        json!({ "queued": u.queued, "cancelled": u.cancelled, "kept": u.kept }),
                    ),
                now,
            )?;
            Ok(Some(u))
        })
        .await
        .map_err(internal)?;
    let Some(u) = undone else {
        return Err(fail(StatusCode::NOT_FOUND, "no such incident"));
    };
    state.wake();
    Ok(
        Json(json!({ "ok": true, "queued": u.queued, "cancelled": u.cancelled, "kept": u.kept }))
            .into_response(),
    )
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ReleaseBody {
    /// As `tripvex-agent release --keep-accounts`: reconnect, unlock nobody.
    #[serde(default)]
    keep_accounts: bool,
}

/// Ask the incident's host to undo its isolation, as `tripvex-agent
/// release` on its console would. Sent signed in its next heartbeat answer.
pub async fn release_host(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    Path(id): Path<String>,
    raw: Bytes,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Respond).await?;
    let b: ReleaseBody = if raw.iter().all(|c| c.is_ascii_whitespace()) {
        ReleaseBody::default()
    } else {
        body(&raw)?
    };
    let key = state.audit_key.clone();
    let (actor, role, ipstr, iid, keep) = (
        p.actor.clone(),
        p.role,
        p.ip.clone(),
        id.clone(),
        b.keep_accounts,
    );
    let queued = state
        .tx(move |tx| {
            let now = crate::clock::now();
            let q = crate::commands::queue_release(tx, key.as_deref(), &iid, keep, now)?;
            if let Ok(agent) = &q {
                audit::append(
                    tx,
                    key.as_deref(),
                    &Entry::new(&actor, role.as_str(), "host.release.requested", &iid)
                        .ip(&ipstr)
                        .details(json!({ "agent": agent, "keep_accounts": keep })),
                    now,
                )?;
            }
            Ok(q)
        })
        .await
        .map_err(internal)?;
    use crate::commands::NoRelease;
    match queued {
        Ok(agent) => Ok(Json(json!({ "ok": true, "agent": agent, "keep_accounts": keep })).into_response()),
        Err(NoRelease::NoIncident) => Err(fail(StatusCode::NOT_FOUND, "no such incident")),
        Err(NoRelease::NoKey) => Err(fail(
            StatusCode::CONFLICT,
            "this host's agent has no key of its own, so it cannot take commands: run `tripvex-agent release` on the host",
        )),
        Err(NoRelease::Blocked) => Err(fail(
            StatusCode::CONFLICT,
            "this host's agent is blocked: run `tripvex-agent release` on the host",
        )),
        Err(NoRelease::Waiting) => Err(fail(
            StatusCode::CONFLICT,
            "a release is already on its way to this host",
        )),
    }
}

/// Ask an isolated host to reconnect, from the Agents tab.
pub async fn release_agent(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    Path(id): Path<String>,
    raw: Bytes,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Respond).await?;
    let b: ReleaseBody = if raw.iter().all(|c| c.is_ascii_whitespace()) {
        ReleaseBody::default()
    } else {
        body(&raw)?
    };
    let key = state.audit_key.clone();
    let (actor, role, ipstr, aid, keep) = (
        p.actor.clone(),
        p.role,
        p.ip.clone(),
        id.clone(),
        b.keep_accounts,
    );
    let queued = state
        .tx(move |tx| {
            let now = crate::clock::now();
            let q = crate::commands::queue_release_agent(tx, key.as_deref(), &aid, keep, now)?;
            if let Ok((agent, incident)) = &q {
                audit::append(
                    tx,
                    key.as_deref(),
                    &Entry::new(&actor, role.as_str(), "host.release.requested", agent)
                        .ip(&ipstr)
                        .details(
                            json!({ "agent": agent, "incident": incident, "keep_accounts": keep }),
                        ),
                    now,
                )?;
            }
            Ok(q)
        })
        .await
        .map_err(internal)?;
    use crate::commands::NoRelease;
    match queued {
        Ok((agent, incident)) => Ok(Json(
            json!({ "ok": true, "agent": agent, "incident": incident, "keep_accounts": keep }),
        )
        .into_response()),
        Err(NoRelease::NoIncident) => Err(fail(StatusCode::NOT_FOUND, "no such agent")),
        Err(NoRelease::NoKey) => Err(fail(
            StatusCode::CONFLICT,
            "this host's agent has no key of its own, so it cannot take commands: run `tripvex-agent release` on the host",
        )),
        Err(NoRelease::Blocked) => Err(fail(
            StatusCode::CONFLICT,
            "this host's agent is blocked: run `tripvex-agent release` on the host",
        )),
        Err(NoRelease::Waiting) => Err(fail(
            StatusCode::CONFLICT,
            "a release is already on its way to this host",
        )),
    }
}

#[derive(Deserialize)]
pub struct GroupQuery {
    min_hosts: Option<i64>,
    limit: Option<u32>,
}

pub async fn list_groups(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    Query(q): Query<GroupQuery>,
) -> ApiResult {
    authorize(&state, &headers, ip, Perm::Read).await?;
    let (min, limit) = (q.min_hosts.unwrap_or(2).max(1), q.limit.unwrap_or(100));
    let rows = state
        .tx(move |tx| correlate::list_groups(tx, min, limit))
        .await
        .map_err(internal)?;
    Ok(Json(json!({ "groups": rows })).into_response())
}

pub async fn get_group(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    authorize(&state, &headers, ip, Perm::Read).await?;
    match state
        .tx(move |tx| correlate::get_group(tx, &id))
        .await
        .map_err(internal)?
    {
        Some(g) => Ok(Json(g).into_response()),
        None => Err(fail(StatusCode::NOT_FOUND, "no such group")),
    }
}

#[derive(Deserialize)]
pub struct AgentQuery {
    limit: Option<u32>,
    status: Option<String>,
    after: Option<String>,
}

pub async fn list_agents(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    Query(q): Query<AgentQuery>,
) -> ApiResult {
    authorize(&state, &headers, ip, Perm::Read).await?;
    let f = db::AgentFilter {
        limit: q.limit.unwrap_or(1000),
        status: q.status.filter(|s| !s.is_empty()),
        after: q.after.filter(|s| !s.is_empty()),
    };
    let (rows, next, counts) = state
        .tx(move |tx| {
            let (rows, next) = db::list_agents(tx, &f)?;
            Ok((rows, next, db::agent_counts(tx)?))
        })
        .await
        .map_err(internal)?;
    let counts: serde_json::Map<String, Value> =
        counts.into_iter().map(|(s, n)| (s, json!(n))).collect();
    // Whether the agent is still in touch with this server. An isolated host
    // keeps its route to the server, so "contained" is not "disconnected".
    let (now, after) = (crate::clock::now(), state.cfg.server.offline_after_secs);
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut a| {
            let seen = a["last_seen"].as_u64().unwrap_or(0);
            let status = a["status"].as_str().unwrap_or("");
            let connected = !matches!(status, "offline" | "stopped" | "blocked")
                && now.saturating_sub(seen) <= after;
            a["connected"] = json!(connected);
            a
        })
        .collect();
    Ok(Json(json!({
        "agents": rows,
        "next": next,
        "counts": counts,
        "offline_after_secs": state.cfg.server.offline_after_secs,
    }))
    .into_response())
}

#[derive(Deserialize)]
pub struct DecoyQuery {
    agent: Option<String>,
    limit: Option<u32>,
}

pub async fn list_decoys(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    Query(q): Query<DecoyQuery>,
) -> ApiResult {
    authorize(&state, &headers, ip, Perm::Read).await?;
    let (agent, limit) = (q.agent.filter(|a| !a.is_empty()), q.limit.unwrap_or(1000));
    let rows = state
        .tx(move |tx| canary::list(tx, agent.as_deref(), limit))
        .await
        .map_err(internal)?;
    Ok(Json(json!({
        "decoys": rows,
        "canary_domain": state.cfg.canary.domain,
        "aws_keys": state.cfg.canary.aws_keys.len(),
    }))
    .into_response())
}

#[derive(Deserialize)]
pub struct StatsQuery {
    days: Option<u64>,
}

pub async fn false_alarms(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    Query(q): Query<StatsQuery>,
) -> ApiResult {
    authorize(&state, &headers, ip, Perm::Read).await?;
    let days = q.days.unwrap_or(90).clamp(1, 3650);
    let v = state
        .tx(move |tx| stats::report(tx, crate::clock::now(), days))
        .await
        .map_err(internal)?;
    Ok(Json(v).into_response())
}

/// The aggregate rate, without host names or incident details, for
/// publishing (status page, trust page). Off unless enabled.
pub async fn public_false_alarms(
    State(state): State<Arc<AppState>>,
    Query(q): Query<StatsQuery>,
) -> ApiResult {
    if !state.cfg.server.publish_false_alarm_rate {
        return Err(fail(StatusCode::NOT_FOUND, "not published"));
    }
    let days = q.days.unwrap_or(90).clamp(7, 3650);
    let v = state
        .tx(move |tx| stats::report(tx, crate::clock::now(), days))
        .await
        .map_err(internal)?;
    Ok((
        [(header::CACHE_CONTROL, "public, max-age=300")],
        Json(json!({
            "window_days": v["window_days"],
            "generated_at": v["generated_at"],
            "definition": v["definition"],
            "overall": v["overall"],
            "rules": v["rules"],
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct AuditQuery {
    after: Option<i64>,
    limit: Option<u32>,
    since: Option<u64>,
    action: Option<String>,
    actor: Option<String>,
    /// The last `limit` entries instead of the first.
    #[serde(default)]
    newest: bool,
    /// "json" (default) or "ndjson" for export.
    format: Option<String>,
}

pub async fn audit_list(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Audit).await?;
    let f = audit::Filter {
        after_seq: q.after.unwrap_or(0),
        limit: q.limit.unwrap_or(500),
        since_ts: q.since.unwrap_or(0),
        action: q.action.clone().filter(|a| !a.is_empty()),
        actor: q.actor.clone().filter(|a| !a.is_empty()),
        newest: q.newest,
    };
    let fc = f.clone();
    let rows = state
        .tx(move |tx| audit::list(tx, &fc))
        .await
        .map_err(internal)?;
    // Reading the audit trail is itself audited.
    state
        .audit(Entry::by(&p, "audit.read", "").details(json!({
            "after": f.after_seq, "count": rows.len(), "format": q.format.clone().unwrap_or_else(|| "json".into()),
        })))
        .await;
    let next = rows.last().and_then(|r| r["seq"].as_i64());
    if q.format.as_deref() == Some("ndjson") {
        let mut text = String::new();
        for r in &rows {
            text.push_str(&r.to_string());
            text.push('\n');
        }
        return Ok(([(header::CONTENT_TYPE, "application/x-ndjson")], text).into_response());
    }
    Ok(Json(json!({ "entries": rows, "next_after": next })).into_response())
}

pub async fn audit_verify(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Audit).await?;
    let key = state.audit_key.clone();
    let store = state.store.clone();
    let v = tokio::task::spawn_blocking(move || audit::verify_store(&store, key.as_deref()))
        .await
        .map_err(|e| internal(e.to_string()))?
        .map_err(internal)?;
    state
        .audit(
            Entry::by(&p, "audit.verify", "")
                .outcome(if v.ok() { "ok" } else { "failed" })
                .details(v.to_json()),
        )
        .await;
    Ok(Json(v.to_json()).into_response())
}

pub async fn keys_list(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
) -> ApiResult {
    authorize(&state, &headers, ip, Perm::Manage).await?;
    let rows = state.tx(auth::list_keys).await.map_err(internal)?;
    Ok(Json(json!({ "keys": rows })).into_response())
}

#[derive(Deserialize)]
struct KeyBody {
    name: String,
    role: String,
    /// 0 or absent = never expires.
    #[serde(default)]
    expires_days: u64,
}

pub async fn keys_create(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    raw: Bytes,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Manage).await?;
    let b: KeyBody = body(&raw)?;
    let role = Role::parse(&b.role).map_err(|e| fail(StatusCode::BAD_REQUEST, &e))?;
    auth::validate_name(&b.name).map_err(|e| fail(StatusCode::BAD_REQUEST, &e))?;
    let key = state.audit_key.clone();
    let (actor, prole, ipstr) = (p.actor.clone(), p.role, p.ip.clone());
    let (name, expires_days) = (b.name.clone(), b.expires_days);
    let (id, token, expires) = state
        .tx(move |tx| {
            let now = crate::clock::now();
            let expires = if expires_days == 0 {
                0
            } else {
                now + expires_days.min(3650) * 86_400
            };
            let (id, token) = auth::create_key(tx, &name, role, &actor, expires, now)?;
            audit::append(
                tx,
                key.as_deref(),
                &Entry::new(&actor, prole.as_str(), "apikey.create", &id)
                    .ip(&ipstr)
                    .details(json!({ "name": name, "role": role.as_str(), "expires_ts": expires })),
                now,
            )?;
            Ok((id, token, expires))
        })
        .await
        .map_err(internal)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id,
            "name": b.name,
            "role": role.as_str(),
            "expires_ts": expires,
            "token": token,
            "note": "store this token now: it is not shown again",
        })),
    )
        .into_response())
}

pub async fn keys_revoke(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Manage).await?;
    let key = state.audit_key.clone();
    let (actor, role, ipstr) = (p.actor.clone(), p.role, p.ip.clone());
    let kid = id.clone();
    let revoked = state
        .tx(move |tx| {
            let now = crate::clock::now();
            let r = auth::revoke(tx, &kid, now)?;
            if let Some(name) = &r {
                audit::append(
                    tx,
                    key.as_deref(),
                    &Entry::new(&actor, role.as_str(), "apikey.revoke", &kid)
                        .ip(&ipstr)
                        .details(json!({ "name": name })),
                    now,
                )?;
            }
            Ok(r)
        })
        .await
        .map_err(internal)?;
    match revoked {
        Some(_) => Ok(Json(json!({ "ok": true, "revoked": id })).into_response()),
        None => Err(fail(StatusCode::NOT_FOUND, "no such active key")),
    }
}

/// Shut a compromised agent out until an admin resets its key.
pub async fn block_agent(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Manage).await?;
    if state.cfg.server.agent_auth == "shared" {
        return Err(fail(
            StatusCode::CONFLICT,
            "agent_auth = shared has no per-agent keys to block",
        ));
    }
    let key = state.audit_key.clone();
    let aid = id.clone();
    state
        .tx(move |tx| {
            let now = crate::clock::now();
            crate::agentkeys::block(tx, &aid, now)?;
            audit::append(tx, key.as_deref(), &Entry::by(&p, "agent.block", &aid), now)
        })
        .await
        .map_err(internal)?;
    state.forget_agent_key(&id);
    Ok(Json(json!({ "ok": true, "agent_id": id, "note": "if the host was compromised, rotate agent_tokens too: the shared token can still enroll new agent ids" })).into_response())
}

/// Invalidate an agent's key and let it ask for a new one, which waits for
/// approval (a host was rebuilt, or its key may have leaked).
pub async fn reset_agent_key(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Manage).await?;
    let key = state.audit_key.clone();
    let (actor, role, ipstr, aid) = (p.actor.clone(), p.role, p.ip.clone(), id.clone());
    let found = state
        .tx(move |tx| {
            let now = crate::clock::now();
            let found = crate::agentkeys::reset(tx, &aid, now)?;
            if found {
                audit::append(
                    tx,
                    key.as_deref(),
                    &Entry::new(&actor, role.as_str(), "agent.key_reset", &aid).ip(&ipstr),
                    now,
                )?;
            }
            Ok(found)
        })
        .await
        .map_err(internal)?;
    state.forget_agent_key(&id);
    if !found {
        return Err(fail(
            StatusCode::NOT_FOUND,
            "no enrolled agent with that id",
        ));
    }
    Ok(Json(json!({ "ok": true, "agent_id": id, "note": "the old key no longer works. The agent asks for a new one within ten minutes; it then waits for approval (tripvex-server agent approve, or POST /api/v1/enrollments/{id}/approve)" })).into_response())
}

#[derive(Deserialize)]
struct QuietChoice {
    /// "no", "always" or how long ("2h").
    allow: String,
}

/// Whether an alarm is raised when this host goes quiet: some are not always
/// on, and some are retired.
pub async fn allow_quiet(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    Path(id): Path<String>,
    b: Bytes,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Manage).await?;
    let c: QuietChoice = body(&b)?;
    db::quiet_allowance(&c.allow, 0).map_err(|e| fail(StatusCode::BAD_REQUEST, &e))?;
    let key = state.audit_key.clone();
    let aid = id.clone();
    let says = state
        .tx(move |tx| {
            let now = crate::clock::now();
            let says = db::allow_quiet(tx, &aid, &c.allow, now)?;
            if says.is_some() {
                let e = Entry::by(&p, "agent.quiet_allowed", &aid)
                    .details(json!({ "allow": c.allow.trim() }));
                audit::append(tx, key.as_deref(), &e, now)?;
            }
            Ok(says)
        })
        .await
        .map_err(internal)?;
    match says {
        Some(s) => Ok(Json(json!({ "ok": true, "agent_id": id, "note": s })).into_response()),
        None => Err(fail(StatusCode::NOT_FOUND, "no such agent")),
    }
}

/// Enrollments waiting for an administrator (server.enrollment = "approval",
/// or the agent's key was reset).
pub async fn list_enrollments(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
) -> ApiResult {
    authorize(&state, &headers, ip, Perm::Read).await?;
    let rows = state
        .tx(|tx| crate::agentkeys::pending(tx, crate::clock::now()))
        .await
        .map_err(internal)?;
    Ok(Json(json!({
        "enrollment": state.cfg.server.enrollment,
        "pending": rows,
    }))
    .into_response())
}

#[derive(Deserialize, Default)]
struct EnrollmentChoice {
    #[serde(default)]
    request: Option<String>,
}

fn choice(b: &Bytes) -> Result<Option<String>, crate::app::ApiError> {
    if b.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    let c: EnrollmentChoice = body(b)?;
    Ok(c.request.filter(|r| !r.is_empty()))
}

/// Approve a pending enrollment: the installation that asked gets its key
/// the next time it asks (within ten minutes).
pub async fn approve_enrollment(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    Path(id): Path<String>,
    b: Bytes,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Manage).await?;
    let request = choice(&b)?;
    let key = state.audit_key.clone();
    let (actor, role, ipstr, aid) = (p.actor.clone(), p.role, p.ip.clone(), id.clone());
    let done = state
        .tx(move |tx| {
            let now = crate::clock::now();
            let r = crate::agentkeys::approve(tx, &aid, request.as_deref(), now);
            if let Err(e) = r.as_ref() {
                if crate::store::failed(e) {
                    return Err(e.clone());
                }
            }
            if let Ok((generation, req)) = &r {
                audit::append(
                    tx,
                    key.as_deref(),
                    &Entry::new(&actor, role.as_str(), "agent.enroll_approved", &aid)
                        .ip(&ipstr)
                        .details(json!({ "request": req, "generation": generation })),
                    now,
                )?;
            }
            Ok(r)
        })
        .await
        .map_err(internal)?;
    state.forget_agent_key(&id);
    match done {
        Ok((_, req)) => Ok(Json(json!({
            "ok": true,
            "agent_id": id,
            "request": req,
            "note": "the agent receives its key the next time it asks (within ten minutes)",
        }))
        .into_response()),
        Err(e) => Err(fail(StatusCode::CONFLICT, &e)),
    }
}

/// Turn pending enrollments away. They may ask again.
pub async fn reject_enrollment(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    Path(id): Path<String>,
    b: Bytes,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Manage).await?;
    let request = choice(&b)?;
    let key = state.audit_key.clone();
    let (actor, role, ipstr, aid) = (p.actor.clone(), p.role, p.ip.clone(), id.clone());
    let done = state
        .tx(move |tx| {
            let now = crate::clock::now();
            let r = crate::agentkeys::reject(tx, &aid, request.as_deref());
            if let Err(e) = r.as_ref() {
                if crate::store::failed(e) {
                    return Err(e.clone());
                }
            }
            if let Ok(n) = &r {
                if *n > 0 {
                    audit::append(
                        tx,
                        key.as_deref(),
                        &Entry::new(&actor, role.as_str(), "agent.enroll_rejected", &aid)
                            .ip(&ipstr)
                            .details(json!({ "request": request, "removed": n })),
                        now,
                    )?;
                }
            }
            Ok(r)
        })
        .await
        .map_err(internal)?;
    match done {
        Ok(0) => Err(fail(
            StatusCode::NOT_FOUND,
            "no pending enrollment for that agent id",
        )),
        Ok(n) => Ok(Json(json!({ "ok": true, "agent_id": id, "removed": n })).into_response()),
        Err(e) => Err(fail(StatusCode::CONFLICT, &e)),
    }
}

// ---------------------------------------------------------------------------
// AI analysis: provider and key from the dashboard, analysis on request.

/// What is in force, without the key. Anyone who can read incidents may
/// learn whether AI analysis is on; only managers see where it comes from.
pub async fn ai_get(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Read).await?;
    let saved = state.tx(crate::ai::load_saved).await.map_err(internal)?;
    let eff = crate::ai::effective(
        &state.cfg.ai,
        saved.as_ref(),
        state.cfg.server.request_timeout_secs,
    );
    let mut v = json!({
        "enabled": state.reviewer().is_some(),
        "provider": eff.provider,
        "provider_label": crate::ai::provider_label(&eff.provider),
        "model": eff.model,
        "can_analyze": p.role.allows(Perm::Respond) && state.reviewer().is_some(),
    });
    if p.role.allows(Perm::Manage) {
        v["source"] = json!(if saved.is_some() {
            "dashboard"
        } else if state.cfg.ai.enabled {
            "config"
        } else {
            "none"
        });
        v["key_hint"] = json!(crate::ai::key_hint(&eff.api_key));
        v["has_key"] = json!(!eff.api_key.trim().is_empty());
        v["config_file"] = json!({
            "enabled": state.cfg.ai.enabled,
            "provider": state.cfg.ai.provider,
            "has_key": !state.cfg.ai.api_key.trim().is_empty(),
        });
        v["min_severity"] = json!(eff.min_severity);
        v["review_incidents"] = json!(eff.review_incidents);
        v["gate"] = json!(eff.gate);
        v["proxy"] = json!(!eff.proxy.is_empty());
        v["custom_endpoint"] = json!(!state.cfg.ai.base_url.trim().is_empty());
        if let Some(s) = &saved {
            v["updated_by"] = json!(s.updated_by);
            v["updated_ts"] = json!(s.updated_ts);
        }
        v["default_models"] = json!({
            "anthropic": crate::ai::default_model("anthropic"),
            "openai": crate::ai::default_model("openai"),
        });
    }
    Ok(Json(v).into_response())
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AiBody {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    provider: Option<String>,
    /// Absent or empty: keep the key in force (if it is for the same provider).
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    model: Option<String>,
}

/// Settings from a request on top of what is in force. Err is for the caller.
fn settings_from(
    b: &AiBody,
    file: &crate::config::AiCfg,
    current: Option<&crate::ai::Saved>,
) -> Result<crate::ai::Saved, String> {
    let cur_provider = current
        .map(|s| s.provider.clone())
        .unwrap_or_else(|| file.provider.clone());
    let provider = b
        .provider
        .clone()
        .map(|p| p.trim().to_ascii_lowercase())
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| cur_provider.clone());
    if !crate::ai::PROVIDERS.contains(&provider.as_str()) {
        return Err("provider must be \"anthropic\" (Claude) or \"openai\" (ChatGPT)".into());
    }
    let key = match b
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
    {
        Some(k) => {
            crate::ai::check_key(k)?;
            k.to_string()
        }
        // A key only carries over to the provider it was made for.
        None if provider == cur_provider => current
            .map(|s| s.api_key.clone())
            .filter(|k| !k.is_empty())
            .unwrap_or_else(|| file.api_key.clone()),
        None => String::new(),
    };
    let model = b
        .model
        .clone()
        .map(|m| m.trim().to_string())
        .unwrap_or_else(|| {
            current
                .filter(|s| s.provider == provider)
                .map(|s| s.model.clone())
                .unwrap_or_default()
        });
    if model.len() > 100
        || !model
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._:/@".contains(c))
    {
        return Err("model must be a model name such as claude-sonnet-5-5 or gpt-5".into());
    }
    let enabled = b
        .enabled
        .unwrap_or_else(|| current.is_none_or(|s| s.enabled));
    if enabled && key.is_empty() {
        return Err(format!(
            "an API key for {} is needed to turn AI analysis on",
            crate::ai::provider_label(&provider)
        ));
    }
    Ok(crate::ai::Saved {
        enabled,
        provider,
        api_key: key,
        model,
        ..Default::default()
    })
}

pub async fn ai_put(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    raw: Bytes,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Manage).await?;
    let b: AiBody = body(&raw)?;
    let current = state.tx(crate::ai::load_saved).await.map_err(internal)?;
    let mut s = settings_from(&b, &state.cfg.ai, current.as_ref())
        .map_err(|e| fail(StatusCode::BAD_REQUEST, &e))?;
    // Check that it builds (proxy, endpoint) before saving.
    let eff = crate::ai::effective(
        &state.cfg.ai,
        Some(&s),
        state.cfg.server.request_timeout_secs,
    );
    if eff.enabled {
        crate::ai::Reviewer::new(&eff).map_err(|e| fail(StatusCode::BAD_REQUEST, &e))?;
    }
    let now = crate::clock::now();
    s.updated_by = p.actor.clone();
    s.updated_ts = now;
    let key_changed = current.as_ref().map(|c| &c.api_key) != Some(&s.api_key);
    let key = state.audit_key.clone();
    let (actor, role, ipstr, s2) = (p.actor.clone(), p.role, p.ip.clone(), s.clone());
    state
        .tx(move |tx| {
            crate::ai::save(tx, &s2)?;
            audit::append(
                tx,
                key.as_deref(),
                &Entry::new(&actor, role.as_str(), "ai.settings.update", "ai")
                    .ip(&ipstr)
                    .details(json!({
                        "enabled": s2.enabled, "provider": s2.provider, "model": s2.model,
                        "key_changed": key_changed, "key_hint": crate::ai::key_hint(&s2.api_key),
                    })),
                now,
            )
        })
        .await
        .map_err(internal)?;
    state.apply_ai(Some(s)).map_err(internal)?;
    ai_get(State(state), Caller(ip), headers).await
}

/// Forget the dashboard's settings: the configuration file's `[ai]` applies.
pub async fn ai_delete(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Manage).await?;
    let key = state.audit_key.clone();
    let (actor, role, ipstr) = (p.actor.clone(), p.role, p.ip.clone());
    state
        .tx(move |tx| {
            if crate::ai::forget(tx)? {
                audit::append(
                    tx,
                    key.as_deref(),
                    &Entry::new(&actor, role.as_str(), "ai.settings.remove", "ai").ip(&ipstr),
                    crate::clock::now(),
                )?;
            }
            Ok(())
        })
        .await
        .map_err(internal)?;
    state.apply_ai(None).map_err(internal)?;
    ai_get(State(state), Caller(ip), headers).await
}

/// Try settings (the body's, or those in force) on a made-up incident.
pub async fn ai_test(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    raw: Bytes,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Manage).await?;
    let mut b: AiBody = if raw.iter().all(|c| c.is_ascii_whitespace()) {
        AiBody::default()
    } else {
        body(&raw)?
    };
    b.enabled = Some(true);
    let current = state.tx(crate::ai::load_saved).await.map_err(internal)?;
    let s = settings_from(&b, &state.cfg.ai, current.as_ref())
        .map_err(|e| fail(StatusCode::BAD_REQUEST, &e))?;
    let mut eff = crate::ai::effective(
        &state.cfg.ai,
        Some(&s),
        state.cfg.server.request_timeout_secs,
    );
    // Answer within the request's own time limit.
    let limit = state
        .cfg
        .server
        .request_timeout_secs
        .saturating_sub(3)
        .max(2);
    eff.timeout_secs = eff.timeout_secs.min(limit);
    eff.breaker_secs = 0;
    let r = crate::ai::Reviewer::new(&eff).map_err(|e| fail(StatusCode::BAD_REQUEST, &e))?;
    let (out, ms) =
        tokio::task::spawn_blocking(move || r.assess(&crate::ai::sample_document(), false))
            .await
            .map_err(|e| internal(e.to_string()))?;
    let (msg, verdict) = match &out {
        crate::ai::Outcome::Ok(a) => (String::new(), a.verdict.clone()),
        crate::ai::Outcome::Unavailable(e)
        | crate::ai::Outcome::Error(e)
        | crate::ai::Outcome::Skipped(e) => (e.clone(), String::new()),
    };
    state
        .audit(
            Entry::new(&p.actor, p.role.as_str(), "ai.settings.test", "ai")
                .ip(&p.ip)
                .outcome(out.status())
                .details(json!({ "provider": eff.provider, "model": eff.model, "latency_ms": ms })),
        )
        .await;
    Ok(Json(json!({
        "ok": out.status() == "ok",
        "status": out.status(),
        "error": msg,
        "verdict": verdict,
        "provider": eff.provider,
        "model": eff.model,
        "latency_ms": ms,
    }))
    .into_response())
}

/// Analyze (or analyze again) one incident now, whatever its severity. The
/// answer is stored as the incident's AI review; the call returns at once.
pub async fn analyze_incident(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let p = authorize(&state, &headers, ip, Perm::Respond).await?;
    let Some(r) = state.reviewer() else {
        return Err(fail(
            StatusCode::CONFLICT,
            "AI analysis is not set up: an administrator can add a Claude or ChatGPT API key in the dashboard's AI analysis tab",
        ));
    };
    if !state.may_analyze(&p.actor, crate::clock::now() / 3600) {
        return Err(fail(
            StatusCode::TOO_MANY_REQUESTS,
            "too many AI analyses this hour: try again later",
        ));
    }
    let key = state.audit_key.clone();
    let (actor, role, ipstr, iid, model) = (
        p.actor.clone(),
        p.role,
        p.ip.clone(),
        id.clone(),
        r.cfg.model.clone(),
    );
    let provider = r.cfg.provider.clone();
    let claimed = state
        .tx(move |tx| {
            if tx
                .one(
                    "SELECT 1 FROM incidents WHERE incident_id = $1",
                    crate::p![&iid],
                )?
                .is_none()
            {
                return Ok(None);
            }
            let now = crate::clock::now();
            let ok = crate::ai::claim_again(tx, &iid, now)?;
            if ok {
                audit::append(
                    tx,
                    key.as_deref(),
                    &Entry::new(&actor, role.as_str(), "ai.analyze", &iid)
                        .ip(&ipstr)
                        .details(json!({ "provider": provider, "model": model })),
                    now,
                )?;
            }
            Ok(Some(ok))
        })
        .await
        .map_err(internal)?;
    match claimed {
        None => Err(fail(StatusCode::NOT_FOUND, "no such incident")),
        Some(false) => Err(fail(
            StatusCode::CONFLICT,
            "an AI analysis of this incident is already running",
        )),
        Some(true) => {
            state.run_review(r.clone(), id, true);
            Ok((
                StatusCode::ACCEPTED,
                Json(json!({
                    "ok": true, "status": "pending",
                    "provider": r.cfg.provider, "model": r.cfg.model,
                })),
            )
                .into_response())
        }
    }
}
