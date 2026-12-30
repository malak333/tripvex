//! Background work. Every loop is safe to run on several servers at once:
//! queue items are leased, state changes are single atomic statements.

use crate::app::AppState;
use crate::audit::{self, Entry};
use crate::clock::{self, now_ms};
use crate::store::Tx;
use crate::util::rfc3339;
use crate::{crowdsec, db, directory, notify, outbox};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tripvex_common::{Envelope, Phase, Severity};

/// How long a worker may hold a queue item before another may retry it.
const LEASE_MS: u64 = 120_000;

fn backoff(state: &AppState, attempts: u32) -> u64 {
    let shift = attempts.saturating_sub(1).min(12);
    (state.backoff_ms << shift).min(15 * 60 * 1000)
}

/// The time to judge other servers' leases by. Asked anew each time: this
/// machine's clock may just have been put right, or the machine have slept, and
/// then what another server is doing would look abandoned.
fn time_to_claim(tx: &mut dyn Tx) -> Result<u64, String> {
    tx.set_clock()?;
    Ok(now_ms())
}

/// The time to judge by what is old enough to be deleted for good, or None while
/// the clocks are too far apart to tell. Asked anew as well: this machine's clock
/// may just have been set months ahead.
fn time_to_delete(tx: &mut dyn Tx) -> Result<Option<u64>, String> {
    tx.set_clock()?;
    Ok(clock::may_delete().then(clock::now))
}

/// Deliver queued notifications until the process exits.
pub async fn deliveries(state: Arc<AppState>) {
    let slots = Arc::new(Semaphore::new(state.cfg.server.delivery_concurrency));
    loop {
        let free = slots.available_permits().max(1) as u32;
        let items = match state
            .tx(move |tx| {
                let now = time_to_claim(tx)?;
                outbox::claim(tx, now, now + LEASE_MS, free.min(256))
            })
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
        // Another server may already have the new config (rolling change):
        // leave it for that one, and only give up after the usual retries.
        let (id, now) = (item.id, now_ms());
        let next = now + backoff(state, item.attempts).max(5_000);
        if item.attempts < notify::MAX_ATTEMPTS {
            let _ = state
                .tx(move |tx| {
                    outbox::retry(tx, id, now, next, "notifier not configured on this server")
                })
                .await;
            return;
        }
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
            let it = item.clone();
            state
                .tx(move |tx| {
                    outbox::taken(tx, &it)?;
                    db::record_delivery(tx, &name, &inc, &phase, true, attempts, "")
                })
                .await
        }
        Err(notify::Failure {
            error,
            kind: notify::FailureKind::Busy(wait),
        }) => busy(state, &item, *wait, error).await,
        Err(notify::Failure { error: e, .. }) if attempts >= notify::MAX_ATTEMPTS => {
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
        Err(notify::Failure { error: e, .. }) => {
            crate::warn!(
                "notifier {} attempt {} for incident {} failed, will retry: {}",
                name,
                attempts,
                inc,
                e
            );
            let now = now_ms();
            let next = now + backoff(state, attempts);
            let e = e.clone();
            let r = state
                .tx(move |tx| outbox::retry(tx, id, now, next, &e))
                .await;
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
    if item.careful {
        // The next one was waiting for this.
        state.notify.notify_one();
    }
}

/// Pause of a notifier that is busy and does not say for how long.
const DEFAULT_PAUSE_STEPS: u64 = 5;

/// The notifier asks for fewer requests: nothing is lost and no attempt is
/// used up, but what it has not taken for a day is given up.
async fn busy(
    state: &Arc<AppState>,
    item: &outbox::Item,
    wait: Option<u64>,
    error: &str,
) -> Result<(), String> {
    let (it, why, default) = (
        item.clone(),
        error.to_string(),
        state.backoff_ms * DEFAULT_PAUSE_STEPS,
    );
    let (pause, gone) = state
        .tx(move |tx| {
            let now = now_ms();
            let d = outbox::defer(tx, &it, wait, default, now, &why)?;
            let cutoff = (now / 1000).saturating_sub(outbox::MAX_AGE_SECS);
            // Whichever item was refused: the oldest are not next in line when
            // new ones keep coming. (Not after an outage of the server itself:
            // then everything is old, and still wanted.)
            let gone = if d.pause.is_some() && d.busy_for / 1000 >= outbox::MAX_AGE_SECS {
                outbox::expire(tx, &it.notifier, cutoff, now)?
            } else {
                Vec::new()
            };
            for g in &gone {
                db::record_delivery(
                    tx,
                    &g.notifier,
                    &g.incident_id,
                    &g.phase,
                    false,
                    g.attempts,
                    &format!("not taken within a day, given up: {}", why),
                )?;
            }
            Ok((d.pause, gone.len()))
        })
        .await?;
    if gone > 0 {
        crate::error!(
            "notifier {} has been refusing requests for a day: {} notification(s) given up ({})",
            item.notifier,
            gone,
            error
        );
    }
    if let Some(ms) = pause {
        crate::warn!(
            "notifier {} asks for fewer requests ({}): waiting {}s, its notifications stay queued",
            item.notifier,
            error,
            ms.div_ceil(1000)
        );
        let st = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            st.wake();
        });
    }
    Ok(())
}

/// Carry out queued directory lockouts and restores.
pub async fn directory_jobs(state: Arc<AppState>) {
    loop {
        let jobs = match state
            .tx(move |tx| {
                let now = time_to_claim(tx)?;
                directory::claim(tx, now, now + LEASE_MS, 1)
            })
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
        // Another server may already have the new config (rolling change):
        // give up only after the usual retries.
        let why = "directory not configured on this server";
        let next = now_ms() + backoff(state, job.attempts).max(5_000);
        let s = match job.attempts < directory::MAX_ATTEMPTS {
            true => directory::Settled {
                status: "pending",
                note: why.into(),
                retry: true,
                prior: job.prior,
            },
            false => directory::given_up(&job, "failed", why),
        };
        let next = if s.retry { next } else { 0 };
        record_directory_job(state, &job, s, next, false).await;
        return;
    };
    // The settings may have changed since this was queued.
    if disable && (!d.enabled || d.dry_run || d.protects(&job.login)) {
        let why = "stopped: the directory's settings changed (disabled, dry run or protected)";
        let s = directory::given_up(&job, "skipped", why);
        record_directory_job(state, &job, s, 0, false).await;
        return;
    }
    let res = if d.kind == "fleet" {
        fleet_job(state, &job, disable).await
    } else {
        directory::execute(&state.http, &d, &job.login, disable).await
    };
    let settled = directory::settle(&job, &res);
    // An account that does not exist there needs no one's attention.
    let no_user = matches!(res, Err(directory::Fail::NoUser(_)));
    let next = if settled.retry {
        now_ms() + backoff(state, job.attempts).max(5_000)
    } else {
        0
    };
    record_directory_job(state, &job, settled, next, no_user).await;
}

/// Record the outcome of an attempt; page someone if a lockout went wrong.
pub(crate) async fn record_directory_job(
    state: &Arc<AppState>,
    job: &directory::Job,
    settled: directory::Settled,
    next: u64,
    no_user: bool,
) {
    let now = clock::now();
    let directory::Settled {
        status,
        note,
        prior,
        ..
    } = settled;
    if status == "pending" {
        crate::warn!(
            "{} {} in {} failed (attempt {}), will retry: {}",
            job.action,
            job.login,
            job.directory,
            job.attempts,
            note
        );
    } else if status != "failed" {
        crate::warn!(
            "{}: {} {} ({})",
            job.directory,
            job.login,
            note,
            job.incident_id
        );
    } else {
        crate::error!(
            "{}: could not {} {}: {}",
            job.directory,
            job.action,
            job.login,
            note
        );
    }
    let key = state.audit_key.clone();
    let cfg = state.clone();
    let job2 = job.clone();
    let st = status.to_string();
    let r = state
        .tx(move |tx| {
            // Another attempt has begun since, or it was restored: what this
            // one found no longer counts.
            let counts = directory::finish(tx, &job2, &st, &note, prior, next, now)?;
            if counts && st != "pending" {
                db::bump(tx, &["directory", &job2.directory, &job2.action, &st])?;
                let bad = matches!(st.as_str(), "failed" | "interrupted") || note.contains("could NOT");
                if job2.action == "disable" && bad && !no_user {
                    lockout_alarm(tx, &cfg, &job2, &note, now)?;
                }
                audit::append(
                    tx,
                    key.as_deref(),
                    &Entry::system(
                        &format!("directory.{}", job2.action),
                        &format!("{}:{}", job2.directory, job2.login),
                    )
                    .outcome(if st != "failed" && st != "interrupted" && !note.contains("could NOT") { "ok" } else { "failed" })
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
    state.wake();
}

/// Page someone: an account that was to be locked is not (or not fully).
fn lockout_alarm(
    tx: &mut dyn crate::store::Tx,
    state: &AppState,
    job: &directory::Job,
    note: &str,
    now: u64,
) -> Result<(), String> {
    let Some(r) = tx.one(
        "SELECT a.id, a.hostname FROM incidents i JOIN agents a ON a.id = i.agent_id WHERE i.incident_id = $1",
        crate::p![&job.incident_id],
    )?
    else {
        return Ok(());
    };
    let agent = tripvex_common::AgentInfo {
        id: r.text(0),
        hostname: r.text(1),
        ..Default::default()
    };
    let mut env = directory::alarm(
        agent,
        &format!("failed|{}", job.id),
        format!(
            "Account lockout failed: {} in {}: {}",
            job.login,
            job.directory,
            crate::util::trunc(note, 200)
        ),
        now,
    );
    env.findings[0]
        .evidence
        .insert("incident".into(), job.incident_id.clone());
    let raw = serde_json::to_string(&env).map_err(|e| e.to_string())?;
    crate::pipeline::ingest(tx, &state.cfg, &env, &raw, now, false)?;
    Ok(())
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
            let now = clock::now();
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

/// Carry out queued CrowdSec bans and unbans.
pub async fn crowdsec_jobs(state: Arc<AppState>) {
    let client = match crowdsec::Client::new(&state.cfg.crowdsec) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            crate::error!("no address will be banned: {}", e);
            return;
        }
    };
    loop {
        let claimed = Instant::now();
        let jobs = match state
            .tx(move |tx| {
                let now = time_to_claim(tx)?;
                crowdsec::claim(tx, now, now + LEASE_MS, 1)
            })
            .await
        {
            Ok(j) => j,
            Err(e) => {
                crate::error!("CrowdSec queue: {}", e);
                Vec::new()
            }
        };
        let busy = !jobs.is_empty();
        for job in jobs {
            let (st, client, job2) = (state.clone(), client.clone(), job.clone());
            let settled = tokio::task::spawn_blocking(move || {
                let left = Duration::from_millis(LEASE_MS).saturating_sub(claimed.elapsed());
                crowdsec::execute(&client, &st.cfg, &st.store, &job2, left)
            })
            .await;
            match settled {
                Ok(s) => record_crowdsec_job(&state, job, s).await,
                // (Its lease ends, and it is tried again.)
                Err(e) => crate::error!("CrowdSec task failed: {}", e),
            }
        }
        if !busy {
            let _ = tokio::time::timeout(
                Duration::from_millis(state.poll_ms.max(250)),
                state.notify_crowdsec.notified(),
            )
            .await;
        }
    }
}

/// Record the outcome of an attempt; page someone if it failed for good.
async fn record_crowdsec_job(state: &Arc<AppState>, job: crowdsec::Job, s: crowdsec::Settled) {
    let line = format!(
        "crowdsec: {} {}: {} ({}, attempt {}, {})",
        job.action, job.address, s.status, s.note, job.attempts, job.incident_id
    );
    match s.status {
        "failed" => crate::error!("{}", line),
        _ => crate::warn!("{}", line),
    }
    let next = match s.status {
        "pending" => now_ms() + backoff(state, job.attempts).max(5_000),
        _ => 0,
    };
    let (st, now) = (state.clone(), clock::now());
    let r = state
        .tx(move |tx| {
            if !crowdsec::finish(tx, &job, &s, next, now)? || s.status == "pending" {
                return Ok(());
            }
            db::bump(tx, &["crowdsec", &job.action, s.status])?;
            if s.status == "failed" {
                ban_alarm(tx, &st, &job, &s.note, now)?;
            }
            audit::append(
                tx,
                st.audit_key.as_deref(),
                &Entry::system(&format!("crowdsec.{}", job.action), &job.address)
                    .outcome(if s.status == "done" { "ok" } else { s.status })
                    .details(json!({ "incident_id": job.incident_id, "result": s.note, "attempts": job.attempts })),
                now,
            )?;
            Ok(())
        })
        .await;
    if let Err(e) = r {
        crate::error!("cannot record a CrowdSec action: {}", e);
    }
    state.wake();
}

/// Page someone: an address that was to be banned, or freed, is not.
fn ban_alarm(
    tx: &mut dyn crate::store::Tx,
    state: &AppState,
    job: &crowdsec::Job,
    note: &str,
    now: u64,
) -> Result<(), String> {
    let Some(r) = tx.one(
        "SELECT a.id, a.hostname FROM incidents i JOIN agents a ON a.id = i.agent_id WHERE i.incident_id = $1",
        crate::p![&job.incident_id],
    )?
    else {
        return Ok(());
    };
    let agent = tripvex_common::AgentInfo {
        id: r.text(0),
        hostname: r.text(1),
        ..Default::default()
    };
    let env = crowdsec::alarm(
        agent,
        &format!("failed|{}", job.id),
        &job.incident_id,
        format!(
            "{} failed: {}: {}",
            if job.action == "ban" {
                "Address ban"
            } else {
                "Taking back an address ban"
            },
            job.address,
            crate::util::trunc(note, 200)
        ),
        &job.action,
        now,
    );
    let raw = serde_json::to_string(&env).map_err(|e| e.to_string())?;
    crate::pipeline::ingest(tx, &state.cfg, &env, &raw, now, false)?;
    Ok(())
}

/// Agents per heartbeat transaction. Their rows stay locked until it commits,
/// and an incident from any of them waits that long.
const FLUSH_CHUNK: usize = 100;

/// Coalesced heartbeats in small transactions, always in the same order (so
/// two servers flushing the same agents cannot deadlock).
fn flush_chunks<T>(batch: std::collections::HashMap<String, T>) -> impl Iterator<Item = Vec<T>> {
    let mut all: Vec<(String, T)> = batch.into_iter().collect();
    all.sort_by(|a, b| a.0.cmp(&b.0));
    let mut rest = all.into_iter().map(|(_, v)| v);
    std::iter::from_fn(move || {
        let c: Vec<T> = rest.by_ref().take(FLUSH_CHUNK).collect();
        (!c.is_empty()).then_some(c)
    })
}

/// Heartbeats kept through a database outage are worth nothing once they are
/// old: the agent has sent newer ones, perhaps to another server.
fn without_stale(
    mut batch: std::collections::HashMap<String, (tripvex_common::Heartbeat, u64)>,
    now: u64,
) -> std::collections::HashMap<String, (tripvex_common::Heartbeat, u64)> {
    batch.retain(|_, (_, at)| now.saturating_sub(*at) <= STALE_HEARTBEAT_SECS);
    batch
}

/// Well under the ten minutes at which `db` takes a stored time for wrong.
const STALE_HEARTBEAT_SECS: u64 = 120;

/// Put heartbeats that could not be written back, unless the agent has sent
/// a newer one since.
fn keep_for_retry(
    waiting: &std::sync::Mutex<std::collections::HashMap<String, (tripvex_common::Heartbeat, u64)>>,
    failed: Vec<(tripvex_common::Heartbeat, u64)>,
) {
    let mut g = waiting.lock().unwrap_or_else(|p| p.into_inner());
    for hb in failed {
        g.entry(hb.0.agent.id.clone()).or_insert(hb);
    }
}

/// Write coalesced heartbeats.
pub async fn flush_heartbeats(state: &Arc<AppState>) {
    let batch = {
        let mut g = state.heartbeats.lock().unwrap_or_else(|p| p.into_inner());
        std::mem::take(&mut *g)
    };
    let now = clock::now();
    for chunk in flush_chunks(without_stale(batch, now)) {
        let copy = chunk.clone();
        if let Err(e) = state.tx(move |tx| db::heartbeats(tx, &chunk)).await {
            crate::error!(
                "could not store {} heartbeat(s), will retry: {}",
                copy.len(),
                e
            );
            keep_for_retry(&state.heartbeats, copy);
        }
    }
}

pub async fn heartbeat_flusher(state: Arc<AppState>) {
    let every = Duration::from_millis(state.cfg.server.heartbeat_flush_ms.max(100));
    loop {
        tokio::time::sleep(every).await;
        flush_heartbeats(&state).await;
    }
}

/// What the database's clock said, and when it did.
#[derive(Clone, Copy, Debug)]
pub struct Clock {
    time: u64,
    asked: Instant,
    /// When this server last noticed that it was set ahead, and by how much.
    set_ahead: Option<(Instant, u64)>,
}

/// The database's clock may gain this much from one question to the next
/// without having been set.
const CLOCK_JUMP: u64 = 10;

impl Clock {
    fn new(time: u64, asked: Instant) -> Clock {
        Clock {
            time,
            asked,
            set_ahead: None,
        }
    }

    /// Whoever asked for `last`: what it knew, and what has happened since.
    fn after(mut self, last: Option<Clock>) -> Clock {
        if let Some(last) = last {
            self.set_ahead = match self.jumped(&last) {
                Some(by) if self.asked > last.asked => Some((self.asked, by)),
                _ => last.set_ahead,
            };
        }
        self
    }

    /// By how many seconds the clock was set ahead since `last`, if it was: by
    /// hand or by a time server, or because another database server took over
    /// whose clock is ahead of the old one's; or this server was suspended.
    /// Also if it was set back before that, and is now where it would have been:
    /// what was stored in between is as old as it was wrong.
    fn jumped(&self, last: &Clock) -> Option<u64> {
        let passed = self.asked.saturating_duration_since(last.asked).as_secs();
        let gained = self.time.saturating_sub(last.time.saturating_add(passed));
        if gained > CLOCK_JUMP {
            return Some(gained);
        }
        let (when, by) = self.set_ahead?;
        (when > last.asked).then_some(by)
    }

    /// By how many seconds it was set back.
    fn fell(&self, last: &Clock) -> Option<u64> {
        let passed = self.asked.saturating_duration_since(last.asked).as_secs();
        let lost = last.time.saturating_add(passed).saturating_sub(self.time);
        (lost > CLOCK_JUMP).then_some(lost)
    }
}

/// Ask the database for its time.
async fn ask_clock(state: &Arc<AppState>) -> Result<Clock, String> {
    let clock = state
        .tx(|tx| {
            tx.set_clock()?;
            Ok(Clock::new(clock::now(), Instant::now()))
        })
        .await?;
    let mut read = state.clock_read.lock().unwrap_or_else(|p| p.into_inner());
    let clock = clock.after(*read);
    // (Two may ask at once.)
    if read.is_none_or(|r| r.asked <= clock.asked) {
        *read = Some(clock);
    }
    Ok(clock)
}

/// `silent_agents`, as if it were `now`.
#[cfg(test)]
pub async fn deadman_pass(state: &Arc<AppState>, now: u64) -> Result<usize, String> {
    silent_agents(state, now, false).await
}

/// One pass of the dead-man switch: alert on agents that went silent
/// without announcing containment or a clean stop. With `ask`, `now` counts
/// only as far as the database's clock has got.
async fn silent_agents(state: &Arc<AppState>, now: u64, ask: bool) -> Result<usize, String> {
    let mut total = 0;
    // In portions: a network split can take thousands at once, and each
    // transaction holds up others that count and notify.
    loop {
        let n = deadman_portion(state, now, ask).await?;
        total += n;
        if n < DEADMAN_PORTION as usize {
            return Ok(total);
        }
    }
}

/// What came of a look for silent agents.
#[derive(Debug, PartialEq)]
pub enum Looked {
    /// So many were found.
    Found(usize),
    /// This server is not ready. A load balancer then sends it no agent, so
    /// all of them look silent; and a database on a full disk may still take
    /// these alarms.
    NotReady,
    /// The clock was set ahead by so many seconds, and with it all agents look
    /// silent for that much longer than they are.
    ClockSet(u64),
}

/// `silent_agents`, if its result would mean something. `last`: the clock at
/// the look before this one.
pub async fn deadman_check(
    state: &Arc<AppState>,
    now: u64,
    last: &mut Option<Clock>,
) -> Result<Looked, String> {
    if !state.ready_in_time().await {
        return Ok(Looked::NotReady);
    }
    let clock = ask_clock(state).await?;
    if let Some(by) = last.and_then(|l| clock.jumped(&l)) {
        return Ok(Looked::ClockSet(by));
    }
    let steady = last.is_none_or(|l| clock.fell(&l).is_none());
    *last = Some(clock);
    state
        .tx(move |tx| db::not_seen_yet(tx, clock.time, steady))
        .await?;
    // `now` is from before this look: should another database server take over
    // in between, nobody looks silent by the new one's time. But this server's
    // own clock may just have been set ahead, and `now` with it. And should the
    // new one's clock be behind, it is asked again when the agents are judged.
    let now = now.min(clock.time);
    let found = silent_agents(state, now, true).await?;
    quiet_hosts(state, now, true).await?;
    Ok(Looked::Found(found))
}

const DEADMAN_PORTION: u32 = 100;

async fn deadman_portion(state: &Arc<AppState>, now: u64, ask: bool) -> Result<usize, String> {
    // One transaction: an agent is marked offline exactly when its alarm is
    // stored, so a failure in between cannot lose the alarm.
    let st = state.clone();
    let raised = state.tx(move |tx| {
    let mut now = now;
    if ask {
        tx.set_clock()?;
        now = now.min(clock::now());
    }
    let cutoff = now.saturating_sub(st.cfg.server.offline_after_secs);
    let gone = db::mark_offline(tx, cutoff, DEADMAN_PORTION)?;
    let mut raised = Vec::new();
    for agent in gone {
        let silent = now.saturating_sub(agent.last_seen);
        let host = if agent.info.hostname.is_empty() {
            agent.info.id.clone()
        } else {
            agent.info.hostname.clone()
        };
        let finding = crate::clock::finding("agent.offline", Severity::High, format!("Agent on {} stopped reporting", host))
            .detail(
                "The agent stopped sending heartbeats without announcing a shutdown, network isolation or a clean stop. \
                 The host may be down, off the network, or the agent may have been killed or tampered with.",
            )
            .key(&agent.info.id)
            .ev("last_seen", rfc3339(agent.last_seen))
            .ev("silent_for_secs", silent)
            .ev("offline_after_secs", st.cfg.server.offline_after_secs);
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
        let raw = serde_json::to_string(&env).map_err(|e| e.to_string())?;
        if crate::pipeline::ingest(tx, &st.cfg, &env, &raw, now, false)?.fresh {
                raised.push(env);
            }
    }
    Ok(raised)
    }).await?;
    if !raised.is_empty() {
        state.wake();
    }
    for env in &raised {
        state.review_in_background(env);
    }
    Ok(raised.len())
}

/// Hosts in one alarm, and how many of them it names.
const QUIET_PORTION: u32 = 1000;
const QUIET_NAMED: usize = 50;
/// Hosts that a power cut takes away are last heard within this time.
const AT_ONCE: u64 = 120;

/// Tell of hosts that nobody watches any more: however their agents came to
/// be silent, also by a clean stop, which an intruder with root can do too.
/// (An upgrade or a restart takes less time than `quiet_after`.) Returns how
/// many alarms that made.
pub async fn quiet_hosts(state: &Arc<AppState>, now: u64, ask: bool) -> Result<usize, String> {
    let Some(after) = state.cfg.server.quiet_after() else {
        return Ok(0);
    };
    let mut total = 0;
    loop {
        let st = state.clone();
        // One transaction, as for the silent ones.
        let (found, raised) = state
            .tx(move |tx| {
                let mut now = now;
                if ask {
                    tx.set_clock()?;
                    now = now.min(clock::now());
                }
                let cutoff = now.saturating_sub(after);
                // What takes many hosts away at once, a power cut or a broken
                // link, does so within the time between two heartbeats.
                let soon = cutoff + (after / 10).min(90);
                let gone = db::mark_quiet(tx, now, cutoff, soon, QUIET_PORTION)?;
                let found = gone.len();
                // Made-up hosts must not hide a real one among them.
                let mut together: std::collections::BTreeMap<_, Vec<_>> = Default::default();
                for a in gone {
                    let made_up = !crate::intake::vouched(tx, &st.cfg, &a.info.id, now)?;
                    together.entry(made_up).or_default().push(a);
                }
                let mut raised = Vec::new();
                for hosts in together.into_values() {
                    let env = quiet_alarm(&hosts, now);
                    let about = |a: &db::QuietAgent| (a.info.id.clone(), a.info.hostname.clone());
                    let about: Vec<_> = hosts.iter().map(about).collect();
                    let names: Vec<_> = hosts.iter().map(|a| a.info.id.as_str()).collect();
                    crate::warn!("quiet for more than {} s: {}", after, names.join(", "));
                    let raw = serde_json::to_string(&env).map_err(|e| e.to_string())?;
                    let whom = crate::routing::About::Hosts(&about);
                    if crate::pipeline::ingest_about(tx, &st.cfg, &env, whom, &raw, now)?.fresh {
                        raised.push(env);
                    }
                }
                Ok((found, raised))
            })
            .await?;
        if !raised.is_empty() {
            state.wake();
        }
        for env in &raised {
            state.review_in_background(env);
        }
        total += raised.len();
        if found < QUIET_PORTION as usize {
            return Ok(total);
        }
    }
}

/// One alarm about these hosts (at least one). The one that has been quiet for
/// longest comes first.
fn quiet_alarm(hosts: &[db::QuietAgent], now: u64) -> Envelope {
    let first = &hosts[0];
    // (Written by whoever is on the host: one line, and not too long.)
    let name = |a: &db::QuietAgent| {
        let n = match a.info.hostname.as_str() {
            "" => a.info.id.as_str(),
            h => h,
        };
        crate::util::trunc(&crate::util::printable(n), 80)
    };
    let how = |a: &db::QuietAgent| match a.status.as_str() {
        "stopped" => "its agent was stopped and has not been started again",
        "contained" => "Tripvex isolated it, and since then its agent has gone silent too",
        _ => "its agent went silent without a word",
    };
    let words = |a: &db::QuietAgent| tripvex_common::span::words(now.saturating_sub(a.last_seen));
    let stopped = hosts.iter().filter(|a| a.status == "stopped").count();
    let (title, detail) = match hosts {
        [one] => (
            format!("Nobody is watching {}: {}", name(one), how(one)),
            format!(
                "Nothing has been heard from this host for {}. Until its agent runs again, nothing that happens there is noticed. It may be down or off the network. Stopping the agent is also one of the first things an intruder does.",
                words(one)
            ),
        ),
        _ => {
            let last = &hosts[hosts.len() - 1];
            let at_once = last.last_seen.saturating_sub(first.last_seen) <= AT_ONCE;
            let what = match stopped {
                0 if at_once => "They vanished at about the same time: that looks like a power cut or a broken network link.".to_string(),
                0 => "Their agents went silent without a word: the hosts may be down or off the network.".into(),
                n => format!(
                    "{} stopped, which no power cut or broken network link does: somebody did that, or something such as an update. Stopping the agents is also one of the first things an intruder does.",
                    match n == hosts.len() {
                        true => "Their agents were all".to_string(),
                        false if n == 1 => "The agent of one of them was".into(),
                        false => format!("The agents of {} of them were", n),
                    }
                ),
            };
            let named: Vec<_> = hosts.iter().take(5).map(name).collect();
            (
                format!(
                    "Nobody is watching {} hosts{}: {}{}",
                    hosts.len(),
                    match stopped {
                        0 => String::new(),
                        n if n == hosts.len() => " whose agents were stopped".into(),
                        n => format!(" ({} of the agents were stopped)", n),
                    },
                    named.join(", "),
                    if hosts.len() > 5 { ", ..." } else { "" }
                ),
                format!(
                    "Nothing has been heard from these {} hosts for {}. {} Until their agents run again, nothing that happens there is noticed.",
                    hosts.len(),
                    match words(first) == words(last) {
                        true => words(first),
                        false => format!("{} to {}", words(last), words(first)),
                    },
                    what
                ),
            )
        }
    };
    let mut finding =
        crate::clock::finding("agent.quiet", Severity::Critical, title).detail(detail);
    finding = finding
        .key(&first.info.id)
        .ev("last_seen", rfc3339(first.last_seen))
        .ev("silent_for_secs", now.saturating_sub(first.last_seen));
    if hosts.len() == 1 {
        finding = finding.ev("why", how(first));
    } else {
        let mut list: Vec<_> = hosts
            .iter()
            .take(QUIET_NAMED)
            .map(|a| {
                format!(
                    "{} ({}, last heard {})",
                    name(a),
                    a.status,
                    rfc3339(a.last_seen)
                )
            })
            .collect();
        if hosts.len() > QUIET_NAMED {
            list.push(format!("and {} more", hosts.len() - QUIET_NAMED));
        }
        finding = finding
            .ev("host_count", hosts.len())
            .ev("stopped", stopped)
            .ev("hosts", list.join(", "));
    }
    if first.work_until > 0 {
        finding = finding.ev("planned_work_until", rfc3339(first.work_until));
    }
    finding.next_steps = vec![
        "Is the host up, and does its agent run? On Linux: `systemctl status tripvex-agent`. Start it again if it was stopped on purpose and the work is done.".into(),
        "If nobody on your team stopped it, someone else is root on this host: treat it as compromised.".into(),
        format!(
            "If the host is not always on, or is no longer used, say so on the dashboard (under Agents) or with `tripvex-server agent quiet {} --allow always`: then there is no such alarm for it.",
            match hosts {
                [one] => crate::util::shell_word(&one.info.id),
                _ => "<agent id>".into(),
            }
        ),
    ];
    Envelope {
        incident_id: format!(
            "quiet-{}",
            &tripvex_common::sha256_hex(
                format!("{}|{}|{}", first.info.id, first.last_seen, now).as_bytes()
            )[..20]
        ),
        phase: Phase::Detected,
        seq: 1,
        ts: now,
        agent: first.info.clone(),
        severity: Severity::Critical,
        summary: finding.title.clone(),
        findings: vec![finding],
        context: None,
        action: None,
        test: false,
    }
}

/// Wait until `works`, asked every `every`, has answered for as long as
/// `settle`, and return its last answer. A no (None) in between that is over by
/// the next question does not count: the agents' reports are not old enough by
/// then to matter, and a database that hiccups now and then must not keep the
/// check off. But when the clock was set ahead, they all are too old.
async fn works_for<F: std::future::Future<Output = Option<Clock>>>(
    settle: Duration,
    every: Duration,
    works: impl Fn() -> F,
) -> Clock {
    let gap = every * 5 / 2;
    // The first and the last yes of those without a gap. The time of the
    // answer counts: a question can hang for most of a minute.
    let mut yes: Option<(Instant, Instant, Clock)> = None;
    loop {
        if let Some(clock) = works().await {
            let now = Instant::now();
            let first = match yes {
                Some((first, last, before))
                    if now - last <= gap && clock.jumped(&before).is_none() =>
                {
                    first
                }
                _ => now,
            };
            if now - first >= settle {
                return clock;
            }
            yes = Some((first, now, clock));
        }
        tokio::time::sleep(every).await;
    }
}

/// Look for silent agents, for good.
async fn dead_man(s: Arc<AppState>) {
    let every = Duration::from_secs((s.cfg.server.offline_after_secs / 4).clamp(1, 30));
    // After a server outage every agent looks silent: give them time to
    // report before judging, or each one would raise a false alarm. The same
    // goes for an outage of the database, also one from before the start.
    let settle = Duration::from_secs(s.cfg.server.offline_after_secs);
    let works = || async {
        match s.ready_in_time().await {
            true => ask_clock(&s).await.ok(),
            false => None,
        }
    };
    let mut clock = Some(works_for(settle, every, works).await);
    loop {
        tokio::time::sleep(every).await;
        let why = match deadman_check(&s, clock::now(), &mut clock).await {
            Ok(Looked::Found(_)) => continue,
            Ok(Looked::NotReady) => {
                // As in `works_for`: over by the next question, it does not
                // count. Only this check is left out.
                tokio::time::sleep(every).await;
                if s.ready_in_time().await {
                    continue;
                }
                "the database takes no writes, or takes more than 5 s to answer".to_string()
            }
            Ok(Looked::ClockSet(by)) => {
                crate::warn!(
                    "the database's clock is {} s further ahead than a moment ago (it was set, another database server took over, or this server was suspended). Every agent looks silent for that much longer than it is: looking for silent agents again in {} s, when they have reported. Check that the servers' clocks agree",
                    by,
                    settle.as_secs()
                );
                clock = Some(works_for(settle, every, works).await);
                continue;
            }
            Err(e) => e,
        };
        crate::error!(
            "dead-man check failed; the next one is {} s after the database works again: {}",
            settle.as_secs(),
            why
        );
        clock = Some(works_for(settle, every, works).await);
        crate::info!("the database works again: looking for silent agents as before");
    }
}

/// Give up the releases whose host does not come back, so that it shows.
async fn give_up_releases(s: Arc<AppState>) {
    loop {
        if let Err(e) = give_up_waiting(&s, clock::now()).await {
            crate::error!("cannot look for releases to give up: {}", e);
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

async fn give_up_waiting(s: &Arc<AppState>, now: u64) -> Result<(), String> {
    for agent in s
        .tx(move |tx| crate::commands::waited_too_long(tx, now))
        .await?
    {
        let (key, id) = (s.audit_key.clone(), agent.clone());
        let reasons = s
            .tx(move |tx| crate::commands::drop_stale(tx, key.as_deref(), &id, now))
            .await?;
        for r in reasons {
            crate::warn!("a release of {} was given up: {}", agent, r);
        }
    }
    Ok(())
}

/// The clock was set back, or another database server took over whose clock is
/// behind the old one's. What was to be done at some time by the old clock
/// would wait until the new one gets there: nothing may be further ahead than
/// it can be when it is written now. (More than one server may do this.)
///
/// At the `start` nobody knows whether that has happened. Usually not, and then
/// this changes nothing.
async fn mend_times(state: &Arc<AppState>, start: bool) -> Result<(), String> {
    // How long a job that was tried once, twice... waits at most.
    let waits: Vec<u64> = (1..=13).map(|n| backoff(state, n).max(5_000)).collect();
    state
        .tx(move |tx| {
            let now = now_ms();
            db::not_seen_yet(tx, now / 1000, false)?;
            outbox::end_pauses(tx, now, start)?;
            // One not tried yet is due at once; to undo a lockout or a ban may
            // have to wait for the end of one that is running.
            for (table, untried) in [
                ("outbox", 0),
                ("directory_actions", LEASE_MS),
                ("ip_bans", LEASE_MS),
            ] {
                tx.exec(
                    &format!("UPDATE {table} SET lease_ms = $1 WHERE lease_ms > $1"),
                    crate::p![now + LEASE_MS],
                )?;
                for (n, wait) in std::iter::once(&untried).chain(&waits).enumerate() {
                    let is = if n == waits.len() { ">=" } else { "=" };
                    tx.exec(
                        &format!(
                            "UPDATE {table} SET next_ms = $1 WHERE next_ms > $1 AND attempts {is} $2"
                        ),
                        crate::p![now + wait, n as u64],
                    )?;
                }
            }
            Ok(())
        })
        .await?;
    state.wake();
    Ok(())
}

/// Follow the database's clock (see `clock`), and say so when it and this
/// machine's are apart: at once, every hour, and when it is over. With SQLite
/// there is nothing to follow, but its times may be from before the clock was
/// set back.
async fn keep_clock(state: Arc<AppState>) {
    let mut told: Option<Instant> = None;
    let mut last: Option<Clock> = None;
    loop {
        // (Not reported here: whoever needs the database says that it fails.)
        if let Ok(clock) = ask_clock(&state).await {
            let fell = last.and_then(|l| clock.fell(&l));
            let mended = match last.is_none() || fell.is_some() {
                true => mend_times(&state, last.is_none()).await,
                false => Ok(()),
            };
            if let (Some(by), Ok(())) = (fell, &mended) {
                crate::warn!(
                    "the database's clock is {} s further back than a moment ago (it was set, or another database server took over). Notifications and account lockouts that were waiting for a time by the old clock no longer do. Check that the servers' clocks agree",
                    by
                );
            }
            // (Else again at the next look.)
            if mended.is_ok() {
                last = Some(clock);
                if state.store.dialect() == crate::store::Dialect::Sqlite {
                    return;
                }
            }
        }
        match clock::trouble() {
            Some(why) if told.is_none_or(|t| t.elapsed() >= Duration::from_secs(3600)) => {
                crate::warn!("{}", why);
                told = Some(Instant::now());
            }
            None if told.take().is_some() => {
                crate::info!("the database's clock and this machine's agree again");
            }
            _ => {}
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// Spawn every background loop.
pub fn spawn_all(state: Arc<AppState>) {
    tokio::spawn(keep_clock(state.clone()));
    tokio::spawn(deliveries(state.clone()));
    tokio::spawn(directory_jobs(state.clone()));
    if state.cfg.crowdsec.enabled {
        tokio::spawn(crowdsec_jobs(state.clone()));
    }
    if state.cfg.server.heartbeat_flush_ms > 0 {
        tokio::spawn(heartbeat_flusher(state.clone()));
    }
    tokio::spawn(dead_man(state.clone()));
    let s = state.clone();
    tokio::spawn(async move {
        loop {
            let now = clock::now();
            if s.cfg.server.retention_days > 0 {
                let keep = s.cfg.server.retention_days * 86_400;
                let pruned = s.tx(move |tx| match time_to_delete(tx)? {
                    Some(now) => db::prune(tx, now.saturating_sub(keep)),
                    None => Ok(0),
                });
                match pruned.await {
                    Ok(0) => {}
                    Ok(n) => crate::info!("retention: pruned {} incident(s)", n),
                    Err(e) => crate::error!("retention pruning failed: {}", e),
                }
            }
            if let Err(e) = s.tx(move |tx| crate::intake::prune(tx, now)).await {
                crate::error!("cannot clean up the hourly limits: {}", e);
            }
            // (These are the addresses that are never banned.)
            let forgotten = s.tx(|tx| match time_to_delete(tx)? {
                Some(now) => crowdsec::forget_old(tx, now),
                None => Ok(0),
            });
            if let Err(e) = forgotten.await {
                crate::error!("cannot clean up the known addresses: {}", e);
            }
            if s.cfg.server.audit_retention_days > 0 {
                let keep = s.cfg.server.audit_retention_days * 86_400;
                let mut total = 0;
                loop {
                    let akey = s.audit_key.clone();
                    match s
                        .tx(move |tx| match time_to_delete(tx)? {
                            Some(now) => {
                                audit::prune(tx, akey.as_deref(), now.saturating_sub(keep))
                            }
                            None => Ok(0),
                        })
                        .await
                    {
                        Ok(0) => break,
                        Ok(n) => total += n,
                        Err(e) => {
                            crate::error!("audit retention failed: {}", e);
                            break;
                        }
                    }
                }
                if total > 0 {
                    crate::info!("retention: pruned {} audit entr(ies)", total);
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
    tokio::spawn(give_up_releases(state.clone()));
    {
        // AI settings saved from the dashboard on another server.
        let s = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                if let Err(e) = s.refresh_ai().await {
                    crate::error!("cannot apply the saved AI settings: {}", e);
                }
            }
        });
    }
    {
        // Resume advisory reviews abandoned by a server that stopped mid-call.
        let s = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(crate::ai::STALE_SECS)).await;
                if s.reviewer().is_none() {
                    continue;
                }
                let now = clock::now();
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
            // The port may be taken for a moment (a restart, another name
            // server): decoys must not stay deaf because of that.
            loop {
                if let Err(e) = crate::canary::serve_dns(s.clone()).await {
                    crate::error!("{}; trying again in 30s", e);
                }
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How long `works_for` waits, with the default times, when the question
    /// asked at a second takes so long and is answered so.
    async fn waited(answer: impl Fn(u64) -> (u64, bool)) -> u64 {
        waited_with_clock(|t| {
            let (takes, yes) = answer(t);
            (takes, yes.then_some(0))
        })
        .await
    }

    /// The same; the answer is how far the database's clock is ahead.
    async fn waited_with_clock(answer: impl Fn(u64) -> (u64, Option<u64>)) -> u64 {
        let began = Instant::now();
        let secs = Duration::from_secs;
        let asked = || {
            let (takes, ahead) = answer(began.elapsed().as_secs());
            async move {
                tokio::time::sleep(secs(takes)).await;
                ahead.map(|a| Clock::new(1_000_000 + began.elapsed().as_secs() + a, Instant::now()))
            }
        };
        let wait = works_for(secs(180), secs(30), asked);
        tokio::time::timeout(secs(3600), wait)
            .await
            .expect("it ends");
        began.elapsed().as_secs()
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_begins_when_the_database_works() {
        assert_eq!(waited(|_| (0, true)).await, 180);
        // Away for 5 minutes, back for one, and away again until 600.
        let twice = |t| (0, t >= 600 || (300..360).contains(&t));
        assert_eq!(waited(twice).await, 780);
        // A short hiccup now and then does not keep the check off.
        assert_eq!(waited(|t| (0, t % 150 != 120)).await, 180);
        // But one no that took a minute was a real outage...
        let slow = |t| if t == 120 { (60, false) } else { (0, true) };
        assert_eq!(waited(slow).await, 210 + 180);
        // ...and the time a yes took is not time that it worked.
        let hung = |t| (if t == 0 { 100 } else { 0 }, true);
        assert_eq!(waited(hung).await, 280);
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_begins_again_when_the_clock_is_set_ahead() {
        // Another database server takes over at 100, between two questions.
        let ahead = |by| move |t| (0, Some(if t < 100 { 1000 } else { by }));
        assert_eq!(waited_with_clock(ahead(1240)).await, 120 + 180);
        // A little is no more than a clock being kept right; and a clock that
        // is set back makes nobody look silent.
        assert_eq!(waited_with_clock(ahead(1008)).await, 180);
        assert_eq!(waited_with_clock(ahead(760)).await, 180);
        // During an outage, which counts by itself.
        let outage = |t| match t {
            0..60 => (0, Some(0)),
            60..180 => (0, None),
            _ => (0, Some(240)),
        };
        assert_eq!(waited_with_clock(outage).await, 180 + 180);
    }

    /// The clock was set ahead since the last look: nobody is reported, until
    /// the agents had time to report by the new time.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_clock_that_is_set_ahead_makes_nobody_silent() {
        let state = with_a_silent_agent(180).await;
        let now = clock::now();
        let clock = |time| Clock::new(time, Instant::now());
        let mut last = Some(clock(now - 240));
        for _ in 0..2 {
            let looked = deadman_check(&state, now, &mut last).await.unwrap();
            assert!(
                matches!(looked, Looked::ClockSet(239..=250)),
                "{:?}",
                looked
            );
        }
        assert!(!noticed(&state).await);
        for usual in [now, now + 240] {
            last = Some(clock(usual));
            let looked = deadman_check(&state, now, &mut last).await.unwrap();
            assert!(matches!(looked, Looked::Found(_)), "{:?}", looked);
        }
        assert!(noticed(&state).await);
    }

    #[test]
    fn a_clock_that_is_set_back_is_noticed() {
        let start = Instant::now();
        let at = |time, secs| Clock::new(time, start + Duration::from_secs(secs));
        let first = at(1000, 0);
        assert_eq!(at(765, 5).fell(&first), Some(240));
        // Kept right, or set ahead.
        for time in [1000, 1005, 1300] {
            assert_eq!(at(time, 5).fell(&first), None);
        }
    }

    /// Set back, and right again before the next look for silent agents: what
    /// was put right by the wrong clock in between looks too old by now.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_clock_that_was_wrong_between_two_looks_makes_nobody_silent() {
        let start = Instant::now();
        let at = |time, secs| Clock::new(time, start + Duration::from_secs(secs));
        let look = at(1000, 0).after(None);
        let wrong = at(765, 5).after(Some(look));
        assert_eq!(wrong.jumped(&look), None);
        let right = at(1015, 15).after(Some(wrong));
        let next = at(1030, 30).after(Some(right));
        assert_eq!(next.jumped(&look), Some(240));
        // It is known by then, and over.
        assert_eq!(at(1060, 60).after(Some(next)).jumped(&next), None);
        // An answer that comes late says nothing about what was before.
        assert_eq!(at(1004, 4).after(Some(wrong)).set_ahead, None);

        // The same with a server: its last look was 30 s ago.
        let state = with_a_silent_agent(180).await;
        let now = clock::now();
        let ago = |secs| Instant::now() - Duration::from_secs(secs);
        let read = |c| *state.clock_read.lock().unwrap() = Some(c);
        let look = Clock::new(now - 30, ago(30));
        read(Clock::new(now - 20 - 240, ago(20)).after(Some(look)));
        let mut last = Some(look);
        let looked = deadman_check(&state, now, &mut last).await.unwrap();
        assert!(matches!(looked, Looked::ClockSet(239..=250)), "{looked:?}");
        assert!(!noticed(&state).await);
        // Without that, the agent is reported.
        read(Clock::new(now - 20, ago(20)).after(Some(look)));
        let looked = deadman_check(&state, now, &mut last).await.unwrap();
        assert_eq!(looked, Looked::Found(1));
    }

    /// Set back by far a moment ago, perhaps by mistake: when an agent was last
    /// seen is put right only once the clock has stayed there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_clock_far_behind_is_believed_at_the_second_look() {
        let state = with_a_silent_agent(180).await;
        let now = clock::now();
        let seen = || async {
            let seen = "SELECT last_seen FROM agents";
            let r = state.tx(move |tx| tx.one(seen, crate::p![])).await;
            r.unwrap().unwrap().uint(0)
        };
        let far = now + 1_000_000;
        state
            .tx(move |tx| tx.exec("UPDATE agents SET last_seen = $1", crate::p![far]))
            .await
            .unwrap();
        let mut last = Some(Clock::new(far, Instant::now()));
        for believed in [false, true] {
            let looked = deadman_check(&state, now, &mut last).await;
            assert_eq!(looked, Ok(Looked::Found(0)));
            assert_eq!(seen().await < far, believed);
        }
    }

    /// Nobody saw the clock being set back: the servers were restarted for it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_start_puts_right_what_a_clock_that_was_ahead_has_left() {
        let state = with_a_silent_agent(180).await;
        let now = now_ms();
        let then = now + 3_600_000;
        state
            .tx(move |tx| {
                tx.exec(
                    "UPDATE agents SET last_seen = $1",
                    crate::p![now / 1000 + 240],
                )?;
                tx.exec(
                    "INSERT INTO outbox(notifier, incident_id, phase, payload, next_ms, created_ts)
                     VALUES('n', 'i', 'detected', '{}', $1, 1)",
                    crate::p![then],
                )?;
                // The first began by the wrong clock. The others say what the
                // notifier asked for, or cannot be right.
                for (name, since, until) in [
                    ("ahead", then, then),
                    ("busy", now - 5_000, now + 600_000),
                    ("odd", now - 5_000, then),
                ] {
                    tx.exec(
                        "INSERT INTO notifier_pauses(notifier, until_ms, careful_ms, since_ms, strikes) VALUES($1, $2, $2, $3, 3)",
                        crate::p![name, until, since],
                    )?;
                }
                Ok(())
            })
            .await
            .unwrap();
        // (With SQLite that is all it does.)
        let done = tokio::time::timeout(Duration::from_secs(20), keep_clock(state.clone()));
        done.await.expect("it ends");
        let (seen, next, paused) = state
            .tx(|tx| {
                let mut n = |sql: &str| Ok::<_, String>(tx.one(sql, crate::p![])?.unwrap().uint(0));
                let seen = n("SELECT last_seen FROM agents")?;
                let next = n("SELECT next_ms FROM outbox")?;
                let paused = tx.query(
                    "SELECT notifier FROM notifier_pauses WHERE until_ms > $1",
                    crate::p![now_ms()],
                )?;
                let paused: Vec<String> = paused.iter().map(|r| r.text(0)).collect();
                Ok((seen, next, paused))
            })
            .await
            .unwrap();
        assert!(seen <= clock::now(), "{seen}");
        assert!(next <= now_ms(), "{next}");
        assert_eq!(paused, ["busy"]);
    }

    /// Another database server took over, whose clock is an hour behind.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn what_waits_does_not_wait_for_a_clock_that_was_set_back() {
        let state = with_a_silent_agent(180).await;
        let now = now_ms();
        let then = now + 3_600_000;
        state
            .tx(move |tx| {
                // Not tried yet; sent by a server that died; failed twice; not
                // affected.
                for (id, attempts, next, lease) in [
                    (1, 0, then, 0),
                    (2, 1, then, then + LEASE_MS),
                    (3, 2, then + 20, 0),
                    (4, 2, now + 10, now + 5),
                ] {
                    tx.exec(
                        "INSERT INTO outbox(id, notifier, incident_id, phase, payload, next_ms, lease_ms, attempts, created_ts)
                         VALUES($1, 'n', 'i', 'detected', '{}', $2, $3, $4, 1)",
                        crate::p![id, next, lease, attempts],
                    )?;
                }
                for (action, attempts) in [("disable", 1), ("enable", 0)] {
                    tx.exec(
                        "INSERT INTO directory_actions(incident_id, directory, account, login, action, status, next_ms, lease_ms, attempts, created_ts, updated_ts)
                         VALUES('i', 'd', 'eve', 'eve', $1, 'pending', $2, $2, $3, 1, 1)",
                        crate::p![action, then, attempts],
                    )?;
                }
                tx.exec(
                    "INSERT INTO notifier_pauses(notifier, until_ms, careful_ms, since_ms, strikes) VALUES('n', $1, $1, $1, 3)",
                    crate::p![then],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        // (Two servers notice it.)
        mend_times(&state, false).await.unwrap();
        mend_times(&state, false).await.unwrap();
        // Seconds from now, at the latest.
        let rows = |sql: &'static str| {
            let state = state.clone();
            async move {
                let rows = state.tx(move |tx| tx.query(sql, crate::p![])).await;
                let secs = |at: i64| (at - now as i64).max(0) / 1000;
                let row = |r: &crate::store::Row| (secs(r.int(0)), secs(r.int(1)));
                rows.unwrap().iter().map(row).collect::<Vec<_>>()
            }
        };
        let lease = LEASE_MS as i64 / 1000;
        assert_eq!(
            rows("SELECT next_ms, lease_ms FROM outbox ORDER BY id").await,
            [(0, 0), (5, lease), (5, 0), (0, 0)]
        );
        assert_eq!(
            rows("SELECT next_ms, lease_ms FROM directory_actions ORDER BY id").await,
            [(5, lease), (lease, lease)]
        );
        assert_eq!(
            rows("SELECT until_ms, careful_ms FROM notifier_pauses").await,
            [(0, 60)]
        );
    }

    /// This server's own clock was set ahead since it last asked the database.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_server_whose_clock_was_just_set_ahead_reports_nobody() {
        let state = with_a_silent_agent(180).await;
        let now = clock::now();
        for (seen, reported) in [(now - 5, false), (now - 200, true)] {
            state
                .tx(move |tx| tx.exec("UPDATE agents SET last_seen = $1", crate::p![seen]))
                .await
                .unwrap();
            let looked = deadman_check(&state, now + 240, &mut None).await;
            assert_eq!(looked, Ok(Looked::Found(usize::from(reported))));
            assert_eq!(noticed(&state).await, reported);
        }
    }

    /// The database's clock was set back after it was asked for the time, and
    /// another server has put right by it when the agents were last seen.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn agents_are_judged_by_the_time_when_they_are_judged() {
        let state = with_a_silent_agent(180).await;
        let now = clock::now();
        for (seen, reported) in [(now, 0), (now - 200, 1)] {
            state
                .tx(move |tx| tx.exec("UPDATE agents SET last_seen = $1", crate::p![seen]))
                .await
                .unwrap();
            assert_eq!(silent_agents(&state, now + 240, true).await, Ok(reported));
        }
    }

    /// A server with one agent, which has been silent for ages.
    async fn with_a_silent_agent(offline_after_secs: u64) -> Arc<AppState> {
        let cfg = crate::config::Config::parse(
            "[server]\nagent_tokens = [\"agent-token-0123456789-0123456789\"]\nadmin_token = \"admin-token-0123456789-0123456789\"\ndatabase_url = \"sqlite::memory:\"\n",
        );
        let mut cfg = cfg.unwrap();
        cfg.server.offline_after_secs = offline_after_secs;
        let state = AppState::build(cfg, 10, 20).unwrap();
        let silent = "INSERT INTO agents(id, hostname, status, first_seen, last_seen) VALUES('web-01', 'web-01', 'online', 1, 1)";
        state
            .tx(move |tx| tx.exec(silent, crate::p![]))
            .await
            .unwrap();
        state
    }

    /// Each host is told apart: one that isolated itself again before it went
    /// away, one that just stays away, and one that still has time.
    #[tokio::test]
    async fn releases_of_hosts_that_stay_away_are_given_up() {
        let state = with_a_silent_agent(180).await;
        state
            .tx(|tx| {
                tx.exec(
                    "INSERT INTO agent_commands(agent_id, kind, arg, incident_id, status, created_ts)
                     VALUES('web-01', 'release_host', 'unlock_accounts', 'inc-1', 'pending', 1000),
                           ('web-02', 'release_host', 'unlock_accounts', 'inc-2', 'pending', 1000),
                           ('web-03', 'release_host', 'unlock_accounts', 'inc-3', 'pending', 4000)",
                    crate::p![],
                )?;
                tx.exec(
                    "INSERT INTO incidents(incident_id, agent_id, first_ts, last_ts, severity, sev_rank, response)
                     VALUES('inc-9', 'web-02', 1010, 1010, 'critical', 4, 'shutdown')",
                    crate::p![],
                )?;
                tx.exec(
                    "INSERT INTO events(incident_id, seq, phase, ts, received_ts, body) VALUES('inc-9', 3, 'action', 1010, 1010, '')",
                    crate::p![],
                )
            })
            .await
            .unwrap();
        for _ in 0..2 {
            give_up_waiting(&state, 4600).await.unwrap();
        }
        let got = state
            .tx(|tx| {
                tx.query(
                    "SELECT status, COALESCE(result, '') FROM agent_commands ORDER BY agent_id",
                    crate::p![],
                )
            })
            .await
            .unwrap();
        let got: Vec<_> = got.iter().map(|r| (r.text(0), r.text(1))).collect();
        assert!(
            got[0].0 == "skipped" && got[0].1.contains("within an hour"),
            "{got:?}"
        );
        assert!(
            got[1].0 == "skipped" && got[1].1.contains("(incident inc-9)"),
            "{got:?}"
        );
        assert_eq!(got[2].0, "pending");
        let noted = state
            .tx(|tx| {
                tx.one(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'host.release'",
                    crate::p![],
                )
            })
            .await;
        assert_eq!(noted.unwrap().unwrap().int(0), 2, "noted once each");
    }

    async fn noticed(state: &Arc<AppState>) -> bool {
        let offline = "SELECT COUNT(*) FROM agents WHERE status = 'offline'";
        let n = state.tx(move |tx| tx.one(offline, crate::p![])).await;
        n.unwrap().is_some_and(|r| r.int(0) == 1)
    }

    /// Started while the database takes no writes: the agents get their time
    /// from when it does, not from the start.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_start_during_an_outage_raises_no_early_alarm() {
        let state = with_a_silent_agent(3).await;
        state.store.set_read_only(true);
        tokio::spawn(dead_man(state.clone()));
        tokio::time::sleep(Duration::from_millis(3500)).await;
        let works = Instant::now();
        state.store.set_read_only(false);
        while !noticed(&state).await {
            assert!(works.elapsed() < Duration::from_secs(60), "never noticed");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(works.elapsed() >= Duration::from_secs(3));
    }

    /// A database that is slow for a moment delays the search for silent
    /// agents by a moment, not by all of `offline_after_secs`.
    #[tokio::test(start_paused = true)]
    async fn one_slow_answer_does_not_put_off_the_search() {
        let state = with_a_silent_agent(180).await;
        let began = Instant::now();
        let at = |t| tokio::time::sleep_until(began + Duration::from_secs(t));
        tokio::spawn(dead_man(state.clone()));
        // It asks every 30 s, and may judge from 180 s on.
        at(200).await;
        let slow = state.ready.clone().lock_owned().await;
        at(220).await;
        drop(slow);
        at(240).await;
        assert!(!noticed(&state).await, "judged without an answer");
        at(290).await;
        assert!(noticed(&state).await, "put off for longer than needed");
    }

    #[test]
    fn heartbeats_that_could_not_be_written_are_kept() {
        let hb = |id: &str, ts| tripvex_common::Heartbeat {
            agent: tripvex_common::AgentInfo {
                id: id.into(),
                ..Default::default()
            },
            ts,
            uptime_secs: 1,
            response: Default::default(),
            findings_total: 0,
            alert_only_until: 0,
            stopping: false,
            isolated: None,
            armed: None,
            partly_watched: None,
            work_until: None,
        };
        let waiting = std::sync::Mutex::new(std::collections::HashMap::from([(
            "a".to_string(),
            (hb("a", 20), 20),
        )]));
        keep_for_retry(&waiting, vec![(hb("a", 10), 10), (hb("b", 10), 10)]);
        let g = waiting.into_inner().unwrap();
        assert_eq!((g["a"].1, g["b"].1), (20, 10));
        // After a long outage they are dropped, not written over newer ones.
        let left = without_stale(g, 10 + STALE_HEARTBEAT_SECS + 1);
        assert_eq!(left.keys().collect::<Vec<_>>(), ["a"]);
    }

    #[test]
    fn heartbeats_are_written_in_small_ordered_transactions() {
        let batch: std::collections::HashMap<String, u32> =
            (0..1050).map(|i| (format!("a{:05}", i), i)).collect();
        let chunks: Vec<Vec<u32>> = flush_chunks(batch).collect();
        assert!(chunks.iter().all(|c| c.len() <= FLUSH_CHUNK));
        let flat: Vec<u32> = chunks.concat();
        assert_eq!(flat, (0..1050).collect::<Vec<_>>());
    }
}
