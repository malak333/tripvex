//! Background work. Every loop is safe to run on several servers at once:
//! queue items are leased, state changes are single atomic statements.

use crate::app::AppState;
use crate::audit::{self, Entry};
use crate::pipeline::now_ms;
use crate::util::rfc3339;
use crate::{db, directory, notify, outbox};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tripvex_common::{Envelope, Finding, Phase, Severity};

/// How long a worker may hold a queue item before another may retry it.
const LEASE_MS: u64 = 120_000;

fn backoff(state: &AppState, attempts: u32) -> u64 {
    let shift = attempts.saturating_sub(1).min(12);
    (state.backoff_ms << shift).min(15 * 60 * 1000)
}

/// Deliver queued notifications until the process exits.
pub async fn deliveries(state: Arc<AppState>) {
    let slots = Arc::new(Semaphore::new(state.cfg.server.delivery_concurrency));
    loop {
        let free = slots.available_permits().max(1) as u32;
        let now = now_ms();
        let items = match state
            .tx(move |tx| outbox::claim(tx, now, now + LEASE_MS, free.min(256)))
            .await
        {
            Ok(i) => i,
            Err(e) => {
                crate::error!("notification queue: {}", e);
                Vec::new()
            }
        };
        let busy = !items.is_empty();
        for item in items {
            let Ok(permit) = slots.clone().acquire_owned().await else {
                return;
            };
            let st = state.clone();
            tokio::spawn(async move {
                deliver(&st, item).await;
                drop(permit);
            });
        }
        if !busy {
            let _ = tokio::time::timeout(
                Duration::from_millis(state.poll_ms),
                state.notify.notified(),
            )
            .await;
        }
    }
}

async fn deliver(state: &Arc<AppState>, item: outbox::Item) {
    let Some(n) = state.cfg.notifiers.iter().find(|n| n.name == item.notifier) else {
        // The notifier was removed from the config since this was queued.
        let id = item.id;
        let _ = state.tx(move |tx| outbox::done(tx, id)).await;
        crate::warn!(
            "dropped queued notification for removed notifier {}",
            item.notifier
        );
        return;
    };
    let env: Envelope = match serde_json::from_str(&item.payload) {
        Ok(e) => e,
        Err(e) => {
            crate::error!("unreadable queued notification {}: {}", item.id, e);
            let id = item.id;
            let _ = state.tx(move |tx| outbox::done(tx, id)).await;
            return;
        }
    };
    let res = notify::deliver_once(state, n, &env).await;
    let (id, name, inc, phase, attempts) = (
        item.id,
        n.name.clone(),
        item.incident_id.clone(),
        item.phase.clone(),
        item.attempts,
    );
    let outcome = match &res {
        Ok(()) => {
            crate::info!(
                "notified {} for incident {} ({}) after {} attempt(s)",
                name,
                inc,
                phase,
                attempts
            );
            state
                .tx(move |tx| {
                    outbox::done(tx, id)?;
                    db::record_delivery(tx, &name, &inc, &phase, true, attempts, "")
                })
                .await
        }
        Err(e) if attempts >= notify::MAX_ATTEMPTS => {
            crate::error!(
                "notifier {} failed for incident {} ({}) after {} attempt(s): {}",
                name,
                inc,
                phase,
                attempts,
                e
            );
            let e = e.clone();
            state
                .tx(move |tx| {
                    outbox::done(tx, id)?;
                    db::record_delivery(tx, &name, &inc, &phase, false, attempts, &e)
                })
                .await
        }
        Err(e) => {
            crate::warn!(
                "notifier {} attempt {} for incident {} failed, will retry: {}",
                name,
                attempts,
                inc,
                e
            );
            let next = now_ms() + backoff(state, attempts);
            let e = e.clone();
            let r = state.tx(move |tx| outbox::retry(tx, id, next, &e)).await;
            // Wake up for the retry instead of waiting for the next poll.
            let st = state.clone();
            let wait = backoff(state, attempts);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(wait)).await;
                st.wake();
            });
            r
        }
    };
    if let Err(e) = outcome {
        crate::error!("cannot record delivery: {}", e);
    }
}

/// Carry out queued directory lockouts and restores.
pub async fn directory_jobs(state: Arc<AppState>) {
    loop {
        let now = now_ms();
        let jobs = match state
            .tx(move |tx| directory::claim(tx, now, now + LEASE_MS, 16))
            .await
        {
            Ok(j) => j,
            Err(e) => {
                crate::error!("directory queue: {}", e);
                Vec::new()
            }
        };
        let busy = !jobs.is_empty();
        for job in jobs {
            run_directory_job(&state, job).await;
        }
        if !busy {
            let _ = tokio::time::timeout(
                Duration::from_millis(state.poll_ms.max(250)),
                state.notify_directory.notified(),
            )
            .await;
        }
    }
}

async fn run_directory_job(state: &Arc<AppState>, job: directory::Job) {
    let disable = job.action == "disable";
    let Some(d) = state
        .cfg
        .directories
        .iter()
        .find(|d| d.name == job.directory)
        .cloned()
    else {
        let id = job.id;
        let _ = state
            .tx(move |tx| {
                directory::finish(
                    tx,
                    id,
                    "failed",
                    "directory no longer configured",
                    0,
                    tripvex_common::now(),
                )
            })
            .await;
        return;
    };
    let res = if d.kind == "fleet" {
        fleet_job(state, &job, disable).await
    } else {
        directory::execute(&state.http, &d, &job.login, disable).await
    };
    let now = tripvex_common::now();
    let (status, note, next) = match &res {
        Ok(note) => ("done", note.clone(), 0),
        Err(directory::Fail::Transient(e)) if job.attempts < directory::MAX_ATTEMPTS => (
            "pending",
            e.clone(),
            now_ms() + backoff(state, job.attempts).max(5_000),
        ),
        Err(f) => ("failed", f.text().to_string(), 0),
    };
    if status == "pending" {
        crate::warn!(
            "{} {} in {} failed (attempt {}), will retry: {}",
            job.action,
            job.login,
            d.name,
            job.attempts,
            note
        );
    } else if status == "done" {
        crate::warn!("{}: {} {} ({})", d.name, job.login, note, job.incident_id);
    } else {
        crate::error!(
            "{}: could not {} {}: {}",
            d.name,
            job.action,
            job.login,
            note
        );
    }
    let key = state.audit_key.clone();
    let job2 = job.clone();
    let st = status.to_string();
    let r = state
        .tx(move |tx| {
            directory::finish(tx, job2.id, &st, &note, next, now)?;
            if st != "pending" {
                audit::append(
                    tx,
                    key.as_deref(),
                    &Entry::system(
                        &format!("directory.{}", job2.action),
                        &format!("{}:{}", job2.directory, job2.login),
                    )
                    .outcome(if st == "done" { "ok" } else { "failed" })
                    .details(json!({ "incident_id": job2.incident_id, "result": note, "attempts": job2.attempts })),
                    now,
                )?;
            }
            Ok(())
        })
        .await;
    if let Err(e) = r {
        crate::error!("cannot record directory action: {}", e);
    }
}

/// `fleet` directory: lock (or unlock) the same local account on every
/// other host through agent commands.
async fn fleet_job(
    state: &Arc<AppState>,
    job: &directory::Job,
    disable: bool,
) -> Result<String, directory::Fail> {
    let (inc, login) = (job.incident_id.clone(), job.login.clone());
    let n = state
        .tx(move |tx| {
            let now = tripvex_common::now();
            if disable {
                let source = tx
                    .one(
                        "SELECT agent_id FROM incidents WHERE incident_id = $1",
                        crate::p![&inc],
                    )?
                    .map(|r| r.text(0))
                    .unwrap_or_default();
                crate::commands::fan_out(tx, &inc, &source, crate::commands::LOCK, &login, now)
            } else {
                crate::commands::fan_out_unlock(tx, &inc, &login, now)
            }
        })
        .await
        .map_err(directory::Fail::Transient)?;
    state.refresh_pending_commands().await;
    Ok(format!(
        "{} sent to {} host(s); each reports back in its next heartbeat",
        if disable { "lock" } else { "unlock" },
        n
    ))
}

/// Write coalesced heartbeats in one transaction.
pub async fn flush_heartbeats(state: &Arc<AppState>) {
    let batch: Vec<_> = {
        let mut g = state.heartbeats.lock().unwrap_or_else(|p| p.into_inner());
        if g.is_empty() {
            return;
        }
        g.drain().map(|(_, v)| v).collect()
    };
    let n = batch.len();
    if let Err(e) = state.tx(move |tx| db::heartbeats(tx, &batch)).await {
        crate::error!("could not store {} heartbeat(s): {}", n, e);
    }
}

pub async fn heartbeat_flusher(state: Arc<AppState>) {
    let every = Duration::from_millis(state.cfg.server.heartbeat_flush_ms.max(100));
    loop {
        tokio::time::sleep(every).await;
        flush_heartbeats(&state).await;
    }
}

/// One pass of the dead-man switch: alert on agents that went silent
/// without announcing containment or a clean stop.
pub async fn deadman_pass(state: &Arc<AppState>, now: u64) -> Result<usize, String> {
    let cutoff = now.saturating_sub(state.cfg.server.offline_after_secs);
    let gone = state.tx(move |tx| db::mark_offline(tx, cutoff)).await?;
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
                &tripvex_common::sha256_hex(format!("{}|{}", agent.info.id, now).as_bytes())[..20]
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
        crate::pipeline::raise(state, env).await?;
    }
    Ok(count)
}

/// Spawn every background loop.
pub fn spawn_all(state: Arc<AppState>) {
    tokio::spawn(deliveries(state.clone()));
    tokio::spawn(directory_jobs(state.clone()));
    if state.cfg.server.heartbeat_flush_ms > 0 {
        tokio::spawn(heartbeat_flusher(state.clone()));
    }
    let s = state.clone();
    tokio::spawn(async move {
        let every = Duration::from_secs((s.cfg.server.offline_after_secs / 4).clamp(1, 30));
        loop {
            tokio::time::sleep(every).await;
            if let Err(e) = deadman_pass(&s, tripvex_common::now()).await {
                crate::error!("dead-man check failed: {}", e);
            }
        }
    });
    let s = state.clone();
    tokio::spawn(async move {
        loop {
            let now = tripvex_common::now();
            if s.cfg.server.retention_days > 0 {
                let cutoff = now.saturating_sub(s.cfg.server.retention_days * 86_400);
                match s.tx(move |tx| db::prune(tx, cutoff)).await {
                    Ok(0) => {}
                    Ok(n) => crate::info!("retention: pruned {} incident(s)", n),
                    Err(e) => crate::error!("retention pruning failed: {}", e),
                }
            }
            if s.cfg.server.audit_retention_days > 0 {
                let cutoff = now.saturating_sub(s.cfg.server.audit_retention_days * 86_400);
                match s.tx(move |tx| audit::prune(tx, cutoff)).await {
                    Ok(0) => {}
                    Ok(n) => crate::info!("retention: pruned {} audit entr(ies)", n),
                    Err(e) => crate::error!("audit retention failed: {}", e),
                }
            }
            // Anchor the audit chain in the service log, where it is out of
            // reach of anyone who can only write to the database.
            if let Ok(Some((seq, hash))) = s.tx(audit::head).await {
                crate::info!("audit chain head: seq {} hash {}", seq, hash);
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    if state.reviewer.is_some() {
        // Resume advisory reviews abandoned by a server that stopped mid-call.
        let s = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(crate::ai::STALE_SECS)).await;
                let now = tripvex_common::now();
                match s.tx(move |tx| crate::ai::abandoned(tx, now)).await {
                    Ok(ids) => {
                        for id in ids {
                            crate::info!("resuming the abandoned AI review of {}", id);
                            s.review_incident(id);
                        }
                    }
                    Err(e) => crate::error!("cannot look for abandoned AI reviews: {}", e),
                }
            }
        });
    }
    if !state.cfg.canary.dns_listen.is_empty() {
        let s = state.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::canary::serve_dns(s).await {
                crate::error!("{}", e);
            }
        });
    }
}
