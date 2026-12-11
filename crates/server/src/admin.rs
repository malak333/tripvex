//! Admin API. Every handler authenticates first (see `app::authorize`) and
//! every change is written to the audit log in the same breath.

use crate::app::{authorize, fail, internal, ApiResult, AppState, Caller};
use crate::audit::{self, Entry};
use crate::auth::{self, Perm, Role};
use crate::{canary, correlate, db, directory, stats};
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
            let now = tripvex_common::now();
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
            let now = tripvex_common::now();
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
            let now = tripvex_common::now();
            let q = crate::commands::queue_release(tx, &iid, keep, now)?;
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
        .tx(move |tx| stats::report(tx, tripvex_common::now(), days))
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
        .tx(move |tx| stats::report(tx, tripvex_common::now(), days))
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
            let now = tripvex_common::now();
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
            let now = tripvex_common::now();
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
            let now = tripvex_common::now();
            crate::agentkeys::block(tx, &aid, now)?;
            audit::append(tx, key.as_deref(), &Entry::by(&p, "agent.block", &aid), now)
        })
        .await
        .map_err(internal)?;
    state.forget_agent_key(&id);
    Ok(Json(json!({ "ok": true, "agent_id": id, "note": "if the host was compromised, rotate agent_tokens too: the shared token can still enroll new agent ids" })).into_response())
}

/// Invalidate an agent's key and let it enroll again (a host was rebuilt,
/// or its key may have leaked).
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
            let now = tripvex_common::now();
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
    Ok(Json(json!({ "ok": true, "agent_id": id, "note": "the old key no longer works; the agent re-enrolls with the shared token" })).into_response())
}

/// Enrollments waiting for an administrator (server.enrollment = "approval").
pub async fn list_enrollments(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
) -> ApiResult {
    authorize(&state, &headers, ip, Perm::Read).await?;
    let rows = state
        .tx(|tx| crate::agentkeys::pending(tx, tripvex_common::now()))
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
            let now = tripvex_common::now();
            let r = crate::agentkeys::approve(tx, &aid, request.as_deref(), now);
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
            let now = tripvex_common::now();
            let r = crate::agentkeys::reject(tx, &aid, request.as_deref());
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
