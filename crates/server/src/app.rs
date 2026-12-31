//! HTTP server: shared state, middleware, agent intake, canary callbacks,
//! health and metrics. Admin API handlers are in `admin.rs`.

use crate::audit::{self, Entry};
use crate::auth::{self, Perm, Principal, Role, Throttle};
use crate::config::Config;
use crate::store::{Options, Store, Tx};
use crate::util::ct_eq;
use crate::{admin, brake, canary, clip, db, intake};
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use tripvex_common::http::HttpClient;
use tripvex_common::sign;
use tripvex_common::{
    DecoyRegistration, Envelope, Heartbeat, API_DECOYS, API_EVENTS, API_HEARTBEAT,
};

pub const BODY_LIMIT: usize = 2 * 1024 * 1024;
const DASHBOARD: &str = include_str!("dashboard.html");

/// Addresses in use kept in memory; then it starts over (and stores them again).
const ADDRESSES_SEEN_MAX: usize = 20_000;

const AI_REVIEWS_PER_AGENT_HOUR: u32 = 10;
const AI_MANUAL_PER_HOUR: u32 = 30;

/// Which agents have commands waiting, as this server last read it.
#[derive(Default)]
struct PendingCommands {
    agents: std::collections::HashSet<String>,
    /// `commands_version` when `agents` was loaded.
    version: String,
    /// When the version was last checked, and when `agents` was last loaded.
    checked: u64,
    loaded: u64,
}

#[derive(Default)]
struct RefusedEnrollments {
    taken: AtomicU64,
    full: AtomicU64,
    no_proof: AtomicU64,
    /// When refusals for lack of room were last logged.
    full_logged: AtomicU64,
}

/// (key generation and enrollment state, or none; when it was read).
type CachedKey = (Option<(i64, bool)>, u64);

pub struct AppState {
    pub cfg: Config,
    pub store: Store,
    pub http: HttpClient,
    /// First retry delay for notifier deliveries (doubles each attempt).
    pub backoff_ms: u64,
    /// How often idle queue workers look for work queued by other servers.
    pub poll_ms: u64,
    pub notify: Notify,
    pub notify_directory: Notify,
    pub notify_crowdsec: Notify,
    /// Latest heartbeat per agent, waiting to be written.
    pub heartbeats: Mutex<HashMap<String, (Heartbeat, u64)>>,
    pub admin_throttle: Throttle,
    pub agent_failures: Throttle,
    pub canary_throttle: Throttle,
    pub audit_key: Option<Vec<u8>>,
    /// Last time break-glass use was audited, per address.
    break_glass_seen: Mutex<HashMap<IpAddr, u64>>,
    /// (address, who) -> when it was last stored as in use, so that it is
    /// never banned in CrowdSec.
    addresses_seen: Mutex<HashMap<(IpAddr, String), u64>>,
    /// Agents with commands waiting, and when that was last read.
    pending_commands: Mutex<PendingCommands>,
    /// AI reviewer (Claude or ChatGPT), when one is set up in `[ai]` or
    /// from the dashboard. Replaced when the saved settings change.
    reviewer: std::sync::RwLock<Option<Arc<crate::ai::Reviewer>>>,
    /// The saved AI settings the reviewer was built from.
    ai_saved: Mutex<Option<crate::ai::Saved>>,
    /// Advisory reviews running at once, and double-checks running at once.
    ai_slots: Arc<tokio::sync::Semaphore>,
    gate_slots: Arc<tokio::sync::Semaphore>,
    /// agent id -> (hour, advisory reviews started).
    ai_per_agent: Mutex<HashMap<String, (u64, u32)>>,
    /// Secret per-agent keys are derived from (loaded on first use).
    agent_secret: tokio::sync::OnceCell<Vec<u8>>,
    /// agent id -> (key generation and enrollment state, fetched at).
    key_cache: Mutex<HashMap<String, CachedKey>>,
    /// (`agent_keys_version` the cache belongs to, when last checked).
    keys_version: Mutex<(String, u64)>,
    /// Counts everything that makes cached keys stale; an answer read before
    /// it moved must not be cached after.
    keys_epoch: std::sync::atomic::AtomicU64,
    /// agent id -> when a refused enrollment was last put in the audit log.
    denied_enroll: Mutex<HashMap<String, u64>>,
    /// The metrics page as last rendered, and when.
    metrics_page: Mutex<Option<(u64, String)>>,
    /// The last readiness check. Held while checking: one at a time.
    pub ready: Arc<tokio::sync::Mutex<Option<(std::time::Instant, bool)>>>,
    /// The fleet brake decides one at a time. Those that wait do so here, not
    /// each with a database connection: a change that reaches a thousand hosts
    /// at once would leave none for their incidents.
    brake_turn: tokio::sync::Mutex<()>,
    /// The database's clock as last read (see `worker::ask_clock`).
    pub clock_read: Mutex<Option<crate::worker::Clock>>,
    /// Client connections of this process, and their limits.
    pub connections: Arc<crate::listener::Connections>,
    /// Enrollments refused by this process, by reason.
    refused_enrollments: RefusedEnrollments,
    /// (sender, agent id) -> window start, re-checks after a refused signature.
    rechecked: Mutex<HashMap<(IpAddr, String), (u64, u32)>>,
    /// One per request being handled (`max_concurrent_requests`).
    slots: Arc<tokio::sync::Semaphore>,
    /// Request bodies that have no slot yet.
    uploads: Mutex<Uploads>,
}

impl AppState {
    pub fn new(cfg: Config) -> Result<Arc<AppState>, String> {
        AppState::build(cfg, 1000, 1000)
    }

    pub fn build(cfg: Config, backoff_ms: u64, poll_ms: u64) -> Result<Arc<AppState>, String> {
        let store = Store::open_with(
            &cfg.location(),
            &Options {
                pool_size: cfg.server.db_pool_size,
                ca_file: cfg.server.db_ca_file.clone(),
            },
            cfg.server.copy_before_migration,
        )?;
        let http = HttpClient::new(None, Duration::from_secs(10))?;
        let audit_key = cfg.server.audit_key.as_ref().map(|k| k.as_bytes().to_vec());
        // On a plain thread: the synchronous PostgreSQL driver must not run
        // on an async worker thread (tests build the state on one).
        let s2 = store.clone();
        let saved = std::thread::spawn(move || s2.tx(crate::ai::load_saved))
            .join()
            .unwrap_or_else(|_| Err("thread panicked".into()))
            .unwrap_or_else(|e| {
                crate::error!("cannot read the saved AI settings: {}", e);
                None
            });
        let ai = crate::ai::effective(&cfg.ai, saved.as_ref(), cfg.server.request_timeout_secs);
        let reviewer = if ai.enabled {
            Some(Arc::new(crate::ai::Reviewer::new(&ai)?))
        } else {
            None
        };
        let slots = Arc::new(tokio::sync::Semaphore::new(
            cfg.server.max_concurrent_requests,
        ));
        let connections = crate::listener::Connections::new(&cfg.server);
        Ok(Arc::new(AppState {
            connections,
            brake_turn: Default::default(),
            refused_enrollments: Default::default(),
            cfg,
            store,
            http,
            backoff_ms,
            poll_ms,
            notify: Notify::new(),
            notify_directory: Notify::new(),
            notify_crowdsec: Notify::new(),
            heartbeats: Mutex::new(HashMap::new()),
            admin_throttle: Throttle::new(20),
            agent_failures: Throttle::new(u32::MAX),
            canary_throttle: Throttle::new(600),
            audit_key,
            break_glass_seen: Mutex::new(HashMap::new()),
            addresses_seen: Mutex::new(HashMap::new()),
            reviewer: std::sync::RwLock::new(reviewer),
            ai_saved: Mutex::new(saved),
            ai_slots: Arc::new(tokio::sync::Semaphore::new(4)),
            gate_slots: Arc::new(tokio::sync::Semaphore::new(32)),
            ai_per_agent: Mutex::new(HashMap::new()),
            pending_commands: Mutex::new(PendingCommands::default()),
            agent_secret: tokio::sync::OnceCell::new(),
            key_cache: Mutex::new(HashMap::new()),
            keys_version: Mutex::new((String::new(), 0)),
            rechecked: Mutex::new(HashMap::new()),
            keys_epoch: Default::default(),
            denied_enroll: Mutex::new(HashMap::new()),
            metrics_page: Mutex::new(None),
            ready: Default::default(),
            clock_read: Mutex::new(None),
            slots,
            uploads: Mutex::new(Uploads {
                budget: UPLOAD_BUDGET,
                ..Default::default()
            }),
        }))
    }

    /// Run a transaction on the blocking pool.
    pub async fn tx<T, F>(&self, f: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnMut(&mut dyn Tx) -> Result<T, String> + Send + 'static,
    {
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || store.tx(f))
            .await
            .map_err(|e| format!("database task failed: {}", e))?
    }

    pub async fn agent_secret(&self) -> Result<Vec<u8>, String> {
        let configured = self.cfg.server.agent_key_secret.clone();
        self.agent_secret
            .get_or_try_init(|| async move {
                self.tx(move |tx| crate::agentkeys::load_secret(tx, configured.as_deref()))
                    .await
            })
            .await
            .cloned()
    }

    /// Key generation of an enrolled agent, cached. A reset by any server
    /// changes `agent_keys_version`, which is checked every five seconds.
    pub async fn agent_generation(&self, id: &str) -> Result<Option<(i64, bool)>, String> {
        let now = crate::clock::now();
        let check = {
            let mut g = self.keys_version.lock().unwrap_or_else(|p| p.into_inner());
            // (`abs_diff`, here and below: a clock that was set back must not
            // hold this up until it is the old time again.)
            let due = now.abs_diff(g.1) >= 5;
            if due {
                g.1 = now;
            }
            due
        };
        if check {
            let v = self.tx(crate::agentkeys::version).await?;
            let mut g = self.keys_version.lock().unwrap_or_else(|p| p.into_inner());
            if g.0 != v {
                g.0 = v;
                self.keys_epoch
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.key_cache
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clear();
            }
        }
        if let Some((g, at)) = self
            .key_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
        {
            // "Enrolled" is safe to keep (resets bump a version, below);
            // "not enrolled" goes stale the moment the agent enrolls.
            let ttl = if g.is_some() { 600 } else { 30 };
            if now.abs_diff(*at) < ttl {
                return Ok(*g);
            }
        }
        let epoch = self.keys_epoch.load(std::sync::atomic::Ordering::SeqCst);
        let key = id.to_string();
        let g = self
            .tx(move |tx| crate::agentkeys::generation(tx, &key))
            .await?;
        self.cache_generation(id, g, now, epoch);
        Ok(g)
    }

    /// Cache what was read at `epoch`, unless a reset happened meanwhile: the
    /// old generation would then be believed until it expires.
    fn cache_generation(&self, id: &str, g: Option<(i64, bool)>, now: u64, epoch: u64) {
        let mut cache = self.key_cache.lock().unwrap_or_else(|p| p.into_inner());
        if self.keys_epoch.load(std::sync::atomic::Ordering::SeqCst) != epoch {
            return;
        }
        if cache.len() > 500_000 {
            cache.clear();
        }
        cache.insert(id.to_string(), (g, now));
    }

    /// Re-read which agents have commands waiting.
    pub async fn refresh_pending_commands(&self) {
        let now = crate::clock::now();
        match self
            .tx(move |tx| {
                let v = crate::commands::version(tx)?;
                Ok((v, crate::commands::agents_with_work(tx, now)?))
            })
            .await
        {
            Ok((version, ids)) => {
                let mut g = self
                    .pending_commands
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                *g = PendingCommands {
                    agents: ids.into_iter().collect(),
                    version,
                    checked: now,
                    loaded: now,
                };
            }
            Err(e) => crate::error!("cannot read pending agent commands: {}", e),
        }
    }

    /// Signed commands waiting for this agent. Cheap on the heartbeat path:
    /// one small row (`commands_version`) is read at most every five
    /// seconds, and the full waiting set only when it changed, or every ten
    /// minutes so unacknowledged commands are sent again.
    async fn commands_for(&self, agent: &str) -> Vec<tripvex_common::Command> {
        let now = crate::clock::now();
        let (check, reload_due, known) = {
            let g = self
                .pending_commands
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            (
                // (`abs_diff`: a clock that was set back must not hold
                // commands until it is the old time again.)
                now.abs_diff(g.checked) >= 5,
                // (Also at once after it was set back: see `mend_times`.
                // `checked` tells, because it is never older than the last
                // heartbeat by more than those five seconds.)
                g.loaded == 0 || g.checked > now + 5 || now.abs_diff(g.loaded) >= 600,
                g.version.clone(),
            )
        };
        if reload_due {
            self.refresh_pending_commands().await;
        } else if check {
            match self.tx(crate::commands::version).await {
                Ok(v) if v != known => self.refresh_pending_commands().await,
                Ok(_) => {
                    self.pending_commands
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .checked = now;
                }
                Err(e) => crate::error!("cannot read the commands version: {}", e),
            }
        }
        let has = self
            .pending_commands
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .agents
            .contains(agent);
        if !has {
            return Vec::new();
        }
        let (Ok(secret), Ok(Some((generation, _)))) = (
            self.agent_secret().await,
            self.agent_generation(agent).await,
        ) else {
            return Vec::new();
        };
        let key = crate::agentkeys::derive(&secret, agent, generation);
        let id = agent.to_string();
        let audit_key = self.audit_key.clone();
        let taken = self.tx(move |tx| {
            crate::commands::drop_stale(tx, audit_key.as_deref(), &id, now)?;
            let list = crate::commands::take(tx, &id, now)?;
            // (As many as fit in one answer: there may be more.)
            let more = list.len() >= crate::commands::AT_ONCE
                || crate::commands::release_on_its_way(tx, &id, now)?;
            Ok((list, more))
        });
        match taken.await {
            Ok((list, more)) => {
                // Delivered (or nothing left): not asked again until the
                // next change or the periodic reload. A release is, until it
                // is answered or given up.
                if !more {
                    self.pending_commands
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .agents
                        .remove(agent);
                }
                list.iter()
                    .map(|(id, kind, arg, inc)| crate::commands::sign(&key, *id, kind, arg, inc))
                    .collect()
            }
            Err(e) => {
                crate::error!("cannot hand out commands for {}: {}", agent, e);
                Vec::new()
            }
        }
    }

    /// Counted per sender as well as per agent: junk sent in an agent's name
    /// from elsewhere must not use up the agent's own re-checks.
    fn may_recheck(&self, ip: IpAddr, id: &str, now: u64) -> bool {
        let mut g = self.rechecked.lock().unwrap_or_else(|p| p.into_inner());
        if g.len() > 100_000 {
            g.retain(|_, (t, _)| now.abs_diff(*t) < RECHECK_WINDOW_SECS);
        }
        let e = g.entry((ip, id.to_string())).or_insert((now, 0));
        if now.abs_diff(e.0) >= RECHECK_WINDOW_SECS {
            *e = (now, 0);
        }
        e.1 += 1;
        e.1 <= RECHECKS_PER_WINDOW
    }

    pub fn forget_agent_key(&self, id: &str) {
        let mut cache = self.key_cache.lock().unwrap_or_else(|p| p.into_inner());
        self.keys_epoch
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        cache.remove(id);
    }

    /// Read this agent's key generation afresh next time. Anyone can cause
    /// this, so (unlike a reset) it does not concern other agents' entries.
    fn drop_cached_key(&self, id: &str) {
        self.key_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(id);
    }

    /// Should this refused enrollment be logged and audited? Once per agent
    /// and ten minutes: an agent that keeps asking must not fill the logs.
    fn audit_denied(&self, id: &str, now: u64) -> bool {
        let mut g = self.denied_enroll.lock().unwrap_or_else(|p| p.into_inner());
        if g.len() > 100_000 {
            g.retain(|_, t| now.abs_diff(*t) < 600);
        }
        let due = g.get(id).is_none_or(|t| now.abs_diff(*t) >= 600);
        if due {
            g.insert(id.to_string(), now);
        }
        due
    }

    /// What `/readyz` says, and so whether a load balancer sends agents here:
    /// `check_ready`, where no answer within five seconds is a no.
    pub async fn ready_in_time(&self) -> bool {
        tokio::time::timeout(Duration::from_secs(5), self.check_ready())
            .await
            .unwrap_or(false)
    }

    /// Does the database answer and take writes? Waits as long as that takes.
    ///
    /// `/readyz` is open to anyone and not limited: the database is asked at
    /// most once a second, however many ask. The check runs to its end even
    /// if the client goes away, and holds the lock until then: a hung
    /// database gets one question, not one per client.
    pub async fn check_ready(&self) -> bool {
        let (ready, store) = (self.ready.clone(), self.store.clone());
        let mut last = ready.lock_owned().await;
        if let Some((at, ok)) = *last {
            if at.elapsed() < Duration::from_secs(1) {
                return ok;
            }
        }
        tokio::spawn(async move {
            let r = tokio::task::spawn_blocking(move || store.ping())
                .await
                .unwrap_or_else(|e| Err(e.to_string()));
            // Told when it changes, not at every question.
            match (&r, last.is_none_or(|(_, ok)| ok)) {
                (Err(e), true) => crate::error!(
                    "not ready: the database does not take writes, so incidents cannot be stored (agents keep them and send them later). Check that it is up, its disk is not full and it is not read-only: {}",
                    e
                ),
                (Ok(()), false) => crate::info!("ready again: the database takes writes"),
                _ => {}
            }
            *last = Some((std::time::Instant::now(), r.is_ok()));
            r.is_ok()
        })
        .await
        .unwrap_or(false)
    }

    /// Metrics of this process alone (the rest comes from the database).
    fn own_metrics(&self) -> String {
        let r = &self.refused_enrollments;
        let n = |c: &AtomicU64| c.load(Ordering::Relaxed);
        format!(
            "{}# HELP tripvex_clock_difference_seconds How far the database's clock is ahead of this server's (negative: behind).\n# TYPE tripvex_clock_difference_seconds gauge\ntripvex_clock_difference_seconds {}\n\
             # HELP tripvex_enrollments_refused_total Enrollments refused since this server started: the id has a key already (taken), too many are waiting (full), or the agent is too old to be approved (no_proof).\n# TYPE tripvex_enrollments_refused_total counter\n\
             tripvex_enrollments_refused_total{{reason=\"taken\"}} {}\ntripvex_enrollments_refused_total{{reason=\"full\"}} {}\ntripvex_enrollments_refused_total{{reason=\"no_proof\"}} {}\n",
            self.connections.metrics(),
            crate::clock::ahead_ms() / 1000,
            n(&r.taken),
            n(&r.full),
            n(&r.no_proof)
        )
    }

    /// The AI reviewer in force, if any.
    pub fn reviewer(&self) -> Option<Arc<crate::ai::Reviewer>> {
        self.reviewer
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Put saved AI settings (or none: the file's `[ai]` alone) in force.
    pub fn apply_ai(&self, saved: Option<crate::ai::Saved>) -> Result<(), String> {
        let ai = crate::ai::effective(
            &self.cfg.ai,
            saved.as_ref(),
            self.cfg.server.request_timeout_secs,
        );
        let r = if ai.enabled {
            Some(Arc::new(crate::ai::Reviewer::new(&ai)?))
        } else {
            None
        };
        *self.reviewer.write().unwrap_or_else(|p| p.into_inner()) = r;
        *self.ai_saved.lock().unwrap_or_else(|p| p.into_inner()) = saved;
        Ok(())
    }

    /// Pick up AI settings saved by another server.
    pub async fn refresh_ai(&self) -> Result<(), String> {
        let saved = self.tx(crate::ai::load_saved).await?;
        let same = *self.ai_saved.lock().unwrap_or_else(|p| p.into_inner()) == saved;
        if !same {
            crate::info!("AI settings changed; applying them");
            self.apply_ai(saved)?;
        }
        Ok(())
    }

    /// Advisory AI review of an incident, in the background. One server
    /// claims each incident; failures are recorded, never retried in a loop.
    pub fn review_in_background(self: &Arc<Self>, env: &Envelope) {
        let Some(r) = self.reviewer() else {
            return;
        };
        if !r.cfg.review_incidents
            || env.test
            || env.severity < r.cfg.severity.unwrap_or(tripvex_common::Severity::High)
        {
            return;
        }
        if !self.may_review(&env.agent.id, crate::clock::now() / 3600) {
            crate::warn!(
                "AI review of {} skipped: too many from {} this hour",
                env.incident_id,
                env.agent.id
            );
            return;
        }
        self.review_incident(env.incident_id.clone());
    }

    /// One agent must not be able to run up the bill or starve the rest.
    fn may_review(&self, agent: &str, hour: u64) -> bool {
        let mut g = self.ai_per_agent.lock().unwrap_or_else(|p| p.into_inner());
        g.retain(|_, (h, _)| *h == hour);
        let e = g.entry(agent.to_string()).or_insert((hour, 0));
        e.1 += 1;
        e.1 <= AI_REVIEWS_PER_AGENT_HOUR
    }

    /// Analyses people ask for: up to `AI_MANUAL_PER_HOUR` per person.
    pub fn may_analyze(&self, actor: &str, hour: u64) -> bool {
        let mut g = self.ai_per_agent.lock().unwrap_or_else(|p| p.into_inner());
        g.retain(|_, (h, _)| *h == hour);
        let e = g
            .entry(format!("person\u{0}{}", actor))
            .or_insert((hour, 0));
        e.1 += 1;
        e.1 <= AI_MANUAL_PER_HOUR
    }

    /// Run (or resume) the advisory review of one incident in the background.
    pub fn review_incident(self: &Arc<Self>, id: String) {
        if let Some(r) = self.reviewer() {
            self.run_review(r, id, false);
        }
    }

    /// Run the advisory review of one incident in the background. `claimed`:
    /// the caller already marked it pending (a person asked for it).
    pub fn run_review(self: &Arc<Self>, r: Arc<crate::ai::Reviewer>, id: String, claimed: bool) {
        let st = self.clone();
        tokio::spawn(async move {
            let Ok(_slot) = st.ai_slots.clone().acquire_owned().await else {
                return;
            };
            let now = crate::clock::now();
            let iid = id.clone();
            let (events, group) = match st
                .tx(move |tx| {
                    if !claimed && !crate::ai::claim(tx, &iid, now)? {
                        return Ok(None);
                    }
                    let g = crate::ai::group_of(tx, &iid)?;
                    crate::ai::load_events(tx, &iid).map(|e| Some((e, g)))
                })
                .await
            {
                Ok(Some((e, g))) if !e.is_empty() => (e, g),
                Ok(_) => return,
                Err(e) => {
                    crate::error!("AI review of {} not started: {}", id, e);
                    return;
                }
            };
            let doc = crate::ai::incident_document(
                &events,
                None,
                group.as_ref(),
                st.cfg.ai.send_file_lines,
            );
            let r2 = r.clone();
            let Ok((out, ms)) = tokio::task::spawn_blocking(move || r2.assess(&doc, false)).await
            else {
                return;
            };
            match &out {
                crate::ai::Outcome::Ok(a) => crate::info!(
                    "AI review of {}: {} ({:.0}% confident) in {} ms",
                    id,
                    a.verdict,
                    a.confidence * 100.0,
                    ms
                ),
                other => crate::warn!("AI review of {}: {} ({:?})", id, other.status(), other),
            }
            let model = r.cfg.model.clone();
            let iid = id.clone();
            if let Err(e) = st
                .tx(move |tx| {
                    crate::ai::store(tx, &iid, "advisory", &model, &out, ms, crate::clock::now())
                })
                .await
            {
                crate::error!("AI review of {} not stored: {}", id, e);
            }
        });
    }

    /// Wake the queue workers (new work was committed).
    pub fn wake(&self) {
        self.notify.notify_one();
        self.notify_directory.notify_one();
        self.notify_crowdsec.notify_one();
    }

    /// Remember where an operator or agent connects from, at most every ten
    /// minutes and without keeping the caller waiting. An `agent` counts once
    /// it is vouched for; the caller has checked that it used its own key.
    fn saw_address(self: &Arc<Self>, ip: IpAddr, kind: &'static str, who: &str) {
        if !self.cfg.crowdsec.enabled {
            return;
        }
        let now = crate::clock::now();
        {
            let mut g = self
                .addresses_seen
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if g.len() >= ADDRESSES_SEEN_MAX {
                g.clear();
            }
            let key = (ip, format!("{}:{}", kind, who));
            if g.get(&key).is_some_and(|at| now.abs_diff(*at) < 600) {
                return;
            }
            g.insert(key, now);
        }
        let (state, who) = (self.clone(), who.to_string());
        tokio::spawn(async move {
            let (st, id) = (state.clone(), who.clone());
            let r = state
                .tx(move |tx| {
                    if kind == "agent" && !intake::vouched(tx, &st.cfg, &id, now)? {
                        return Ok(());
                    }
                    crate::crowdsec::saw(tx, ip, kind, &id, now)
                })
                .await;
            if let Err(e) = r {
                crate::error!("cannot store the address of {} {}: {}", kind, who, e);
            }
        });
    }

    /// Append to the audit log; failures are logged, never fatal to the caller.
    pub async fn audit(&self, e: Entry) {
        let key = self.audit_key.clone();
        let now = crate::clock::now();
        let action = e.action.clone();
        if let Err(err) = self
            .tx(move |tx| audit::append(tx, key.as_deref(), &e, now).map(|_| ()))
            .await
        {
            crate::error!("audit log write failed for {}: {}", action, err);
        }
    }
}

pub type ApiError = (StatusCode, Json<Value>);
pub type ApiResult = Result<Response, ApiError>;

pub fn fail(code: StatusCode, msg: &str) -> ApiError {
    (code, Json(json!({ "ok": false, "error": msg })))
}

pub fn internal(e: String) -> ApiError {
    crate::error!("{}", e);
    fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

pub fn bearer(headers: &HeaderMap) -> Option<&str> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        Some(token.trim())
    } else {
        None
    }
}

/// The client's address (see `auth::client_ip` for proxies).
pub struct Caller(pub IpAddr);

impl FromRequestParts<Arc<AppState>> for Caller {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        // Some proxies add a second header line instead of extending the
        // first: only all of them together can be trusted.
        let xff: Vec<&str> = parts
            .headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        let xff = (!xff.is_empty()).then(|| xff.join(","));
        let xff = xff.as_deref();
        Ok(Caller(auth::client_ip(
            peer,
            xff,
            &state.cfg.server.proxies,
        )))
    }
}

/// Authenticate an admin API request and check its role allows `perm`.
pub async fn authorize(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    ip: IpAddr,
    perm: Perm,
) -> Result<Principal, ApiError> {
    let now = crate::clock::now();
    // A valid credential always gets in: otherwise anyone behind the same
    // address could lock every responder out with twenty bad requests.
    let blocked = state.admin_throttle.blocked(ip, now);
    let presented = bearer(headers).map(str::to_string);
    let admin = &state.cfg.server.admin_token;
    let found = match presented.as_deref() {
        Some(t) if !admin.is_empty() && ct_eq(t, admin) => {
            let p = Principal {
                actor: "admin_token (break-glass)".into(),
                key_id: String::new(),
                role: Role::Admin,
                ip: ip.to_string(),
            };
            let first_in_a_while = {
                let mut g = state
                    .break_glass_seen
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                let last = g.insert(ip, now).unwrap_or(0);
                now.abs_diff(last) >= 600
            };
            if first_in_a_while {
                state
                    .audit(Entry::by(&p, "auth.break_glass", "admin_token"))
                    .await;
            }
            Some(p)
        }
        Some(t) if t.starts_with(auth::KEY_PREFIX) => {
            let t = t.to_string();
            state
                .tx(move |tx| auth::lookup(tx, &t, now))
                .await
                .map_err(internal)?
                .map(|(id, name, role)| Principal {
                    actor: format!("{} ({})", name, id),
                    key_id: id,
                    role,
                    ip: ip.to_string(),
                })
        }
        _ => None,
    };
    if found.is_none() && blocked {
        return Err(fail(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed sign-ins from this address; try again in a minute",
        ));
    }
    let Some(p) = found else {
        let n = state.admin_throttle.fail(ip, now);
        // Record the first few per minute; a flood is summarised by the 429s.
        if n <= 5 {
            let reason = if presented.is_some() {
                "invalid, expired or revoked credential"
            } else {
                "no credential"
            };
            state
                .audit(
                    Entry::new("anonymous", "", "auth.failure", "")
                        .ip(&ip.to_string())
                        .outcome("denied")
                        .details(json!({ "reason": reason })),
                )
                .await;
        }
        return Err(fail(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    if !p.role.allows(perm) {
        state
            .audit(
                Entry::by(&p, "auth.forbidden", "")
                    .outcome("denied")
                    .details(json!({ "needs": format!("{:?}", perm).to_lowercase() })),
            )
            .await;
        return Err(fail(StatusCode::FORBIDDEN, "your role does not allow this"));
    }
    state.saw_address(ip, "operator", &p.actor);
    Ok(p)
}

/// When an agent signed its request, by the agent's clock.
fn timestamp(headers: &HeaderMap) -> Option<u64> {
    let v = headers.get(sign::HDR_TIMESTAMP)?.to_str().ok()?;
    v.trim().parse().ok()
}

/// The time to judge an agent's `timestamp` by.
fn time_for(headers: &HeaderMap) -> u64 {
    crate::clock::closest_to(timestamp(headers).unwrap_or(0))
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
    let ts = timestamp(headers).ok_or("missing or invalid timestamp")?;
    if now.abs_diff(ts) > sign::MAX_SKEW_SECS {
        return Err("timestamp outside the allowed clock skew");
    }
    let sig = get(sign::HDR_SIGNATURE).ok_or("missing signature")?;
    if !sign::verify(token, ts, body, sig.trim()) {
        return Err("bad signature");
    }
    Ok(())
}

const RECHECK_WINDOW_SECS: u64 = 5;
const RECHECKS_PER_WINDOW: u32 = 3;

/// Who signed an agent request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentIdentity {
    /// Signed with this agent's own key.
    Key(String),
    /// Signed with a shared token.
    Shared,
}

fn reject(state: &AppState, ip: IpAddr, why: &str) -> ApiError {
    // Agent credentials are long and random: no lockout (it would also lock
    // out healthy agents behind the same NAT), but keep the log readable.
    if state.agent_failures.fail(ip, crate::clock::now()) <= 10 {
        crate::warn!("rejected agent request from {}: {}", ip, why);
    }
    fail(StatusCode::UNAUTHORIZED, "unauthorized")
}

/// Verify an agent request's signature: per-agent key (X-Tripvex-Agent) or
/// shared token.
pub async fn agent_auth(
    state: &AppState,
    ip: IpAddr,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<AgentIdentity, ApiError> {
    let now = crate::clock::now();
    let Some(id) = headers.get(sign::HDR_AGENT).and_then(|v| v.to_str().ok()) else {
        check_agent_auth(
            &state.cfg.server.agent_tokens,
            headers,
            body,
            time_for(headers),
        )
        .map_err(|why| reject(state, ip, why))?;
        return Ok(AgentIdentity::Shared);
    };
    let id = id.trim().to_string();
    if !valid_id(&id) {
        return Err(reject(state, ip, "invalid agent id header"));
    }
    let secret = state.agent_secret().await.map_err(internal)?;
    let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let ts = timestamp(headers).ok_or_else(|| reject(state, ip, "missing or invalid timestamp"))?;
    if time_for(headers).abs_diff(ts) > sign::MAX_SKEW_SECS {
        return Err(reject(
            state,
            ip,
            "timestamp outside the allowed clock skew",
        ));
    }
    let sig = get(sign::HDR_SIGNATURE).ok_or_else(|| reject(state, ip, "missing signature"))?;
    let matches = |g: Option<(i64, bool)>| {
        g.is_some_and(|(generation, open)| {
            if open {
                return false;
            }
            let key = crate::agentkeys::derive(&secret, &id, generation);
            sign::verify(&key, ts, body, sig.trim())
        })
    };
    if !matches(state.agent_generation(&id).await.map_err(internal)?) {
        // The cached answer may predate an enrollment or reset handled by
        // another server: look once more before refusing.
        // (A few times per sender and agent, so junk cannot load the database.)
        if !state.may_recheck(ip, &id, now) {
            return Err(reject(
                state,
                ip,
                "unknown agent or bad signature for its key",
            ));
        }
        state.drop_cached_key(&id);
        if !matches(state.agent_generation(&id).await.map_err(internal)?) {
            return Err(reject(
                state,
                ip,
                "unknown agent or bad signature for its key",
            ));
        }
    }
    Ok(AgentIdentity::Key(id))
}

/// The body names `claimed`: make sure the signer may speak for it.
pub async fn bind_agent(
    state: &AppState,
    ip: IpAddr,
    who: &AgentIdentity,
    claimed: &str,
) -> Result<(), ApiError> {
    // Checked here so that no handler can skip it: the id is looked up and
    // kept in the key cache below, and a body may name one of any length.
    if !valid_id(claimed) {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid agent id"));
    }
    match who {
        AgentIdentity::Key(id) if id == claimed => Ok(()),
        AgentIdentity::Key(id) => {
            crate::warn!("agent {} ({}) tried to speak for agent {}", id, ip, claimed);
            Err(fail(
                StatusCode::FORBIDDEN,
                "the agent id does not match the key",
            ))
        }
        AgentIdentity::Shared => match state.cfg.server.agent_auth.as_str() {
            "shared" => Ok(()),
            "per_agent" => Err(reject(
                state,
                ip,
                "per-agent keys are required (agent_auth = per_agent)",
            )),
            _ if state.cfg.server.enrollment == "approval" => Err(reject(
                state,
                ip,
                "agents need an approved key (enrollment = approval)",
            )),
            _ => match state.agent_generation(claimed).await.map_err(internal)? {
                // This agent has its own key: the shared token must not be
                // able to speak for it (that is the whole point of the key).
                Some(_) => Err(reject(
                    state,
                    ip,
                    "this agent has its own key; the shared token cannot speak for it",
                )),
                None => Ok(()),
            },
        },
    }
}

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && !s.chars().any(|c| c.is_control())
}

async fn ingest_event(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    let who = agent_auth(&state, ip, &headers, &body).await?;
    let mut env: Envelope = serde_json::from_slice(&body)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid envelope"))?;
    if !valid_id(&env.incident_id) || !valid_id(&env.agent.id) || !(1..=3).contains(&env.seq) {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid envelope"));
    }
    bind_agent(&state, ip, &who, &env.agent.id).await?;
    // What is stored and passed on is this, not what was sent.
    clip::envelope(&mut env);
    let raw = serde_json::to_string(&env).map_err(|e| internal(e.to_string()))?;
    let (st, stored) = (state.clone(), env.clone());
    let from = intake::Sender {
        ip,
        own_key: matches!(who, AgentIdentity::Key(_)),
        signed: timestamp(&headers).unwrap_or(0),
    };
    let accepted = state
        .tx(move |tx| {
            let now = crate::clock::now();
            intake::accept(tx, &st.cfg, &stored, &raw, &from, now)
        })
        .await
        .map_err(|e| {
            if e == db::FOREIGN_INCIDENT {
                crate::warn!(
                    "agent {} reported on an incident that is not its own",
                    env.agent.id
                );
                fail(StatusCode::FORBIDDEN, &e)
            } else {
                internal(e)
            }
        })?;
    let out = match accepted {
        intake::Accepted::Stored(out) => out,
        intake::Accepted::Refused { retry_after, alarm } => {
            // The agent keeps the call and sends it again.
            if let Some(alarm) = alarm {
                crate::warn!("{} (agent {})", alarm.summary, env.agent.id);
                state.wake();
                state.review_in_background(&alarm);
            }
            let mut r = fail(
                StatusCode::TOO_MANY_REQUESTS,
                "over the hourly limit; keep this call and send it again later",
            )
            .into_response();
            r.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(retry_after));
            return Ok(r);
        }
    };
    if out.fresh {
        crate::info!(
            "incident {} {} ({}/3) from {} severity {}{}{}: {}",
            env.incident_id,
            env.phase.as_str(),
            env.seq,
            env.agent.id,
            env.severity,
            if env.test { " [test]" } else { "" },
            match &out.group {
                Some(g) if !g.first =>
                    format!(" [grouped into {}, {} hosts]", g.group_id, g.host_count),
                _ => String::new(),
            },
            env.summary
        );
        state.wake();
        if env.phase == tripvex_common::Phase::Evidence {
            state.review_in_background(&env);
        }
    }
    Ok(Json(json!({ "ok": true, "duplicate": !out.fresh })).into_response())
}

async fn ingest_heartbeat(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    let who = agent_auth(&state, ip, &headers, &body).await?;
    let mut hb: Heartbeat = serde_json::from_slice(&body)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid heartbeat"))?;
    if !valid_id(&hb.agent.id) {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid heartbeat"));
    }
    bind_agent(&state, ip, &who, &hb.agent.id).await?;
    clip::heartbeat(&mut hb);
    let now = crate::clock::now();
    let stopping = hb.stopping;
    if stopping {
        crate::info!("agent {} announced a clean stop", hb.agent.id);
    }
    if state.cfg.server.heartbeat_flush_ms == 0 || stopping {
        // A clean stop is written at once so the dead-man switch sees it.
        {
            let mut g = state.heartbeats.lock().unwrap_or_else(|p| p.into_inner());
            g.remove(&hb.agent.id);
        }
        state
            .tx(move |tx| db::heartbeats(tx, &[(hb.clone(), now)]))
            .await
            .map_err(internal)?;
    } else {
        let mut g = state.heartbeats.lock().unwrap_or_else(|p| p.into_inner());
        g.insert(hb.agent.id.clone(), (hb, now));
    }
    // Commands only for agents that prove who they are with their own key:
    // the shared token could otherwise fetch (and the commands could be
    // forged for) any host. Not for one that is stopping: it no longer acts
    // on them. They wait until it is back.
    let commands = match &who {
        AgentIdentity::Key(_) if stopping => Vec::new(),
        AgentIdentity::Key(id) => {
            state.saw_address(ip, "agent", id);
            state.commands_for(id).await
        }
        AgentIdentity::Shared => Vec::new(),
    };
    if commands.is_empty() {
        return Ok(Json(json!({ "ok": true })).into_response());
    }
    Ok(Json(json!({ "ok": true, "commands": commands })).into_response())
}

async fn register_decoys(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    let who = agent_auth(&state, ip, &headers, &body).await?;
    let mut reg: DecoyRegistration = serde_json::from_slice(&body)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid registration"))?;
    if !valid_id(&reg.agent.id) {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid registration"));
    }
    bind_agent(&state, ip, &who, &reg.agent.id).await?;
    clip::agent(&mut reg.agent);
    let st = state.clone();
    let (agent, decoys) = (reg.agent.clone(), reg.decoys.clone());
    let n = state
        .tx(move |tx| canary::register(tx, &st.cfg.canary, &agent, &decoys, crate::clock::now()))
        .await
        .map_err(|e| {
            if e.starts_with("invalid decoy") || e.starts_with("too many") {
                fail(StatusCode::BAD_REQUEST, &e)
            } else {
                internal(e)
            }
        })?;
    if n > 0 {
        crate::info!("agent {} registered {} decoy(s)", reg.agent.id, n);
    }
    let cfg = canary::decoy_config(&state.cfg.canary, &reg.agent.id);
    Ok(Json(json!({ "ok": true, "registered": n, "config": cfg })).into_response())
}

/// An agent reports what it did with a command.
async fn command_result(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    let who = agent_auth(&state, ip, &headers, &body).await?;
    let r: tripvex_common::CommandResult = serde_json::from_slice(&body)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid command result"))?;
    bind_agent(&state, ip, &who, &r.agent.id).await?;
    if !matches!(r.status.as_str(), "done" | "failed" | "skipped") {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "status must be done, failed or skipped",
        ));
    }
    let key = state.audit_key.clone();
    let rr = r.clone();
    let found = state
        .tx(move |tx| {
            let now = crate::clock::now();
            let kind =
                crate::commands::finish(tx, &rr.agent.id, rr.id, &rr.status, &rr.result, now)?;
            // (Answered already: sent again before its first answer was in.)
            let found = kind.is_some() || crate::commands::answered(tx, &rr.agent.id, rr.id)?;
            // A release is recorded whatever came of it, skipped included.
            let release = kind.as_deref() == Some(crate::commands::RELEASE);
            if kind.is_some() && (rr.status != "skipped" || release) {
                audit::append(
                    tx,
                    key.as_deref(),
                    &Entry::new(
                        &format!("agent:{}", rr.agent.id),
                        "agent",
                        if release {
                            "host.release"
                        } else {
                            "fleet.command"
                        },
                        &rr.id.to_string(),
                    )
                    .outcome(if rr.status == "done" { "ok" } else { "failed" })
                    .details(json!({ "result": rr.result })),
                    now,
                )?;
            }
            Ok(found)
        })
        .await
        .map_err(internal)?;
    if !found {
        return Err(fail(
            StatusCode::NOT_FOUND,
            "no such command for this agent",
        ));
    }
    if r.status != "skipped" {
        crate::info!(
            "agent {} command {}: {} ({})",
            r.agent.id,
            r.id,
            r.status,
            r.result
        );
    }
    Ok(Json(json!({ "ok": true })).into_response())
}

/// The containment double-check: an agent about to isolate or shut down a
/// host asks for a second opinion on the incident it already reported. The
/// fleet brake answers first, then the AI review if there is one.
async fn review(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    let who = agent_auth(&state, ip, &headers, &body).await?;
    let req: tripvex_common::ReviewRequest = serde_json::from_slice(&body)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid review request"))?;
    bind_agent(&state, ip, &who, &req.agent.id).await?;
    let disabled = |why: &str| {
        Json(tripvex_common::ReviewDecision {
            proceed: true,
            reason: String::new(),
            status: why.into(),
            ..Default::default()
        })
        .into_response()
    };
    if crate::ai::wants_containment(&req.action) && state.cfg.fleet_brake.enabled {
        let (iid, agent) = (req.incident_id.clone(), req.agent.clone());
        // An attack does not wait in the brake's line.
        let (st, id, a) = (state.clone(), iid.clone(), agent.clone());
        let concerned = state
            .tx(move |tx| Ok(brake::concerned(tx, &st.cfg, &a, &id)?.is_some()))
            .await
            .map_err(internal)?;
        let held = if concerned {
            let _turn = state.brake_turn.lock().await;
            let st = state.clone();
            state
                .tx(move |tx| {
                    let now = crate::clock::now();
                    brake::check(tx, &st.cfg, st.audit_key.as_deref(), &agent, &iid, now)
                })
                .await
                .map_err(internal)?
        } else {
            None
        };
        if let Some(held) = held {
            crate::warn!(
                "containment of {} HELD ({}): {}",
                req.agent.id,
                req.incident_id,
                held.reason
            );
            state.wake();
            if let Some(report) = &held.report {
                state.review_in_background(report);
            }
            return Ok(Json(tripvex_common::ReviewDecision {
                proceed: false,
                reason: held.reason,
                status: "fleet_brake".into(),
                ..Default::default()
            })
            .into_response());
        }
    }
    let Some(r) = state.reviewer() else {
        return Ok(disabled("disabled"));
    };
    if r.cfg.gate == "off" || !crate::ai::wants_containment(&req.action) {
        return Ok(disabled("disabled"));
    }
    let (iid, aid) = (req.incident_id.clone(), req.agent.id.clone());
    let events = state
        .tx(move |tx| crate::ai::load_events(tx, &iid))
        .await
        .map_err(internal)?;
    // Only the agent that reported an incident may ask about it.
    if events.is_empty() || events.iter().any(|e| e.agent.id != aid) {
        return Err(fail(
            StatusCode::NOT_FOUND,
            "no such incident for this agent",
        ));
    }
    let rules: Vec<String> = events[0].findings.iter().map(|f| f.rule.clone()).collect();
    let doc = crate::ai::incident_document(
        &events,
        Some(&req.action),
        None,
        state.cfg.ai.send_file_lines,
    );
    let r2 = r.clone();
    // The client's own timeout does not cover name resolution; this does.
    let limit = Duration::from_secs(r.cfg.gate_timeout_secs);
    let Ok(_slot) = state.gate_slots.clone().try_acquire_owned() else {
        let out = crate::ai::Outcome::Skipped("too many double-checks at once".into());
        let (proceed, reason) = r.decide(&out, &rules);
        if !proceed {
            let iid = req.incident_id.clone();
            state
                .tx(move |tx| brake::not_contained(tx, &iid))
                .await
                .map_err(internal)?;
        }
        state
            .audit(
                Entry::system("ai.gate", &req.incident_id)
                    .outcome(if proceed { "proceed" } else { "held" })
                    .details(
                        json!({ "agent": req.agent.id, "status": out.status(), "reason": reason }),
                    ),
            )
            .await;
        return Ok(Json(tripvex_common::ReviewDecision {
            proceed,
            reason,
            status: out.status().into(),
            ..Default::default()
        })
        .into_response());
    };
    let call = tokio::task::spawn_blocking(move || r2.assess(&doc, true));
    let (out, ms) = match tokio::time::timeout(limit, call).await {
        Ok(v) => v.map_err(|e| internal(e.to_string()))?,
        Err(_) => {
            r.trip();
            (
                crate::ai::Outcome::Unavailable(format!("no answer within {}s", limit.as_secs())),
                limit.as_millis() as u64,
            )
        }
    };
    let (proceed, reason) = r.decide(&out, &rules);
    let decision = tripvex_common::ReviewDecision {
        proceed,
        reason: reason.clone(),
        status: out.status().into(),
        verdict: match &out {
            crate::ai::Outcome::Ok(a) => a.verdict.clone(),
            _ => String::new(),
        },
        confidence: match &out {
            crate::ai::Outcome::Ok(a) => a.confidence,
            _ => 0.0,
        },
        summary: match &out {
            crate::ai::Outcome::Ok(a) => a.summary.clone(),
            _ => String::new(),
        },
    };
    let key = state.audit_key.clone();
    let model = r.cfg.model.clone();
    let (iid, aid, st) = (
        req.incident_id.clone(),
        req.agent.id.clone(),
        out.status().to_string(),
    );
    let res = state
        .tx(move |tx| {
            let now = crate::clock::now();
            crate::ai::store(tx, &iid, "gate", &model, &out, ms, now)?;
            if !proceed {
                brake::not_contained(tx, &iid)?;
            }
            audit::append(
                tx,
                key.as_deref(),
                &Entry::system("ai.gate", &iid)
                    .outcome(if proceed { "proceed" } else { "held" })
                    .details(
                        json!({ "agent": aid, "status": st, "reason": reason, "latency_ms": ms }),
                    ),
                now,
            )?;
            Ok(())
        })
        .await;
    if let Err(e) = res {
        crate::error!("AI gate decision not stored: {}", e);
    }
    crate::warn!(
        "AI double-check for {} on {}: {} ({})",
        req.incident_id,
        req.agent.id,
        if decision.proceed { "proceed" } else { "HOLD" },
        decision.reason
    );
    Ok(Json(decision).into_response())
}

/// Trade the shared token for the agent's own key (once per agent id).
async fn enroll(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    if state.cfg.server.agent_auth == "shared" {
        return Err(fail(
            StatusCode::NOT_FOUND,
            "per-agent keys are disabled (agent_auth = shared)",
        ));
    }
    check_agent_auth(
        &state.cfg.server.agent_tokens,
        &headers,
        &body,
        time_for(&headers),
    )
    .map_err(|why| reject(&state, ip, why))?;
    let req: tripvex_common::EnrollRequest = serde_json::from_slice(&body)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid enrollment"))?;
    let id = req.agent.id.clone();
    if !valid_id(&id) {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid enrollment"));
    }
    let secret = state.agent_secret().await.map_err(internal)?;
    let key = state.audit_key.clone();
    let (aid, ipstr, host) = (
        id.clone(),
        ip.to_string(),
        crate::util::trunc(&req.agent.hostname, 255),
    );
    let proof = req.proof.clone();
    let os = crate::util::trunc(&req.agent.os, 128);
    let approval = state.cfg.server.enrollment == "approval";
    let (aid2, host2) = (aid.clone(), host.clone());
    let outcome = state
        .tx(move |tx| {
            use crate::agentkeys::Enrollment;
            let now = crate::clock::now();
            let who = crate::agentkeys::Asker {
                ip: &ipstr,
                hostname: &host,
                os: &os,
            };
            let r = crate::agentkeys::enroll(tx, &aid, &who, &proof, approval, now)?;
            let entry = match &r {
                Enrollment::Issued(_) => {
                    Entry::new(&format!("agent:{}", aid), "agent", "agent.enroll", &aid)
                        .ip(&ipstr)
                        .details(json!({ "hostname": host }))
                }
                Enrollment::Pending {
                    request,
                    first: true,
                } => Entry::new(
                    &format!("agent:{}", aid),
                    "agent",
                    "agent.enroll_requested",
                    &aid,
                )
                .ip(&ipstr)
                .outcome("pending")
                .details(json!({ "hostname": host, "os": os, "request": request })),
                _ => return Ok(r),
            };
            // A repeat by the installation that already has its key is not
            // news (its first answer was lost).
            if approval && matches!(r, Enrollment::Issued(_)) {
                return Ok(r);
            }
            audit::append(tx, key.as_deref(), &entry, now)?;
            Ok(r)
        })
        .await
        .map_err(internal)?;
    let denied = matches!(outcome, crate::agentkeys::Enrollment::Taken);
    if denied && state.audit_denied(&aid2, crate::clock::now()) {
        let word = crate::util::shell_word(&id);
        crate::warn!(
            "refused to enroll {} ({}, from {}): that agent id already has a key. If this host was rebuilt or lost its key, run `tripvex-server agent-key reset {}`, then `tripvex-server agent approve {}`. If not, another machine uses its name",
            crate::util::printable(&id),
            crate::util::printable(&host2),
            ip,
            word,
            word
        );
        state
            .audit(
                Entry::new(&format!("agent:{}", aid2), "agent", "agent.enroll", &aid2)
                    .ip(&ip.to_string())
                    .outcome("denied")
                    .details(json!({ "hostname": host2 })),
            )
            .await;
    }
    state.forget_agent_key(&id);
    match outcome {
        crate::agentkeys::Enrollment::Issued(generation) => {
            crate::info!(
                "agent {} enrolled from {} (key generation {})",
                id,
                ip,
                generation
            );
            let k = tripvex_common::AgentKey {
                agent_id: id.clone(),
                key: crate::agentkeys::derive(&secret, &id, generation),
            };
            Ok(Json(k).into_response())
        }
        crate::agentkeys::Enrollment::Taken => {
            state
                .refused_enrollments
                .taken
                .fetch_add(1, Ordering::Relaxed);
            Err(fail(
                StatusCode::CONFLICT,
                "this agent id already has a key; an admin must reset it first (tripvex-server agent-key reset <id>) and then approve it (tripvex-server agent approve <id>)",
            ))
        }
        crate::agentkeys::Enrollment::Pending { request, first } => {
            if first {
                crate::warn!(
                    "agent {} ({}, from {}) asks to enroll: approve it with `tripvex-server agent approve {} --request {}`",
                    crate::util::printable(&id),
                    crate::util::printable(&host2),
                    ip,
                    crate::util::shell_word(&id),
                    request
                );
            }
            Ok((
                StatusCode::ACCEPTED,
                Json(json!({
                    "ok": true,
                    "pending": true,
                    "agent_id": id,
                    "request": request,
                    "message": "waiting for an administrator to approve this agent",
                })),
            )
                .into_response())
        }
        crate::agentkeys::Enrollment::NoProof => {
            state
                .refused_enrollments
                .no_proof
                .fetch_add(1, Ordering::Relaxed);
            Err(fail(
                StatusCode::BAD_REQUEST,
                "enrollment needs approval, and this agent sends no enrollment proof: upgrade it",
            ))
        }
        crate::agentkeys::Enrollment::Full(why) => {
            let (r, now) = (&state.refused_enrollments, crate::clock::now());
            r.full.fetch_add(1, Ordering::Relaxed);
            if now.abs_diff(r.full_logged.load(Ordering::Relaxed)) >= 60 {
                r.full_logged.store(now, Ordering::Relaxed);
                crate::warn!(
                    "refused to enroll {} from {}: {}. Look through `tripvex-server agent pending`: approve or reject what is there, and change agent_tokens if you do not know these hosts",
                    crate::util::printable(&id),
                    ip,
                    why
                );
            }
            Err(fail(StatusCode::SERVICE_UNAVAILABLE, &why))
        }
    }
}

/// CloudTrail events for the decoy AWS keys (EventBridge API destination,
/// or any forwarder). Authenticated with `canary.aws_ingest_token`.
async fn canary_aws(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    let expected = &state.cfg.canary.aws_ingest_token;
    if expected.is_empty() {
        return Err(fail(StatusCode::NOT_FOUND, "not found"));
    }
    let now = crate::clock::now();
    let presented = bearer(&headers)
        .or_else(|| {
            headers
                .get("x-tripvex-canary-token")
                .and_then(|v| v.to_str().ok())
        })
        .unwrap_or("");
    // The right token always gets in, whatever others at that address do.
    if !ct_eq(presented, expected) {
        if state.admin_throttle.blocked(ip, now) {
            return Err(fail(
                StatusCode::TOO_MANY_REQUESTS,
                "too many failed attempts",
            ));
        }
        state.admin_throttle.fail(ip, now);
        return Err(fail(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let v: Value =
        serde_json::from_slice(&body).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid JSON"))?;
    let hits = canary::aws_hits(&v, &state.cfg.canary);
    let mut raised = 0;
    for h in hits {
        match canary::record(&state, h).await {
            Ok(true) => raised += 1,
            Ok(false) => {}
            // Not stored: make the sender retry.
            Err(e) => return Err(internal(e)),
        }
    }
    Ok(Json(json!({ "ok": true, "hits": raised })).into_response())
}

/// What every network may reach when `admin_networks` is set: the agents'
/// calls, health checks, the decoy key feed and the published rate.
fn open_to_all(path: &str) -> bool {
    matches!(
        path,
        API_EVENTS
            | API_HEARTBEAT
            | API_DECOYS
            | tripvex_common::API_ENROLL
            | tripvex_common::API_REVIEW
            | tripvex_common::API_COMMAND_RESULT
            | "/api/v1/canary/aws"
            | "/api/v1/public/false-alarm-rate"
            | "/healthz"
            | "/readyz"
    )
}

/// Requests for canary hostnames never reach the API or the dashboard: they
/// are recorded as decoy use and answered with a dull 404. Every other
/// response gets baseline security headers.
async fn edge(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    req: Request,
    next: Next,
) -> Response {
    let domain = &state.cfg.canary.domain;
    if !domain.is_empty() {
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .or_else(|| req.uri().host().map(str::to_string))
            .unwrap_or_default();
        if canary::is_canary_host(&host, domain) {
            if let Some(token) = canary::token_from_host(&host, domain) {
                let now = crate::clock::now();
                if state.canary_throttle.fail(ip, now) <= 600 {
                    let mut detail = BTreeMap::new();
                    detail.insert("http_method".to_string(), req.method().to_string());
                    detail.insert(
                        "http_path".to_string(),
                        crate::util::trunc(req.uri().path(), 300),
                    );
                    if let Some(ua) = req
                        .headers()
                        .get(header::USER_AGENT)
                        .and_then(|v| v.to_str().ok())
                    {
                        detail.insert("user_agent".to_string(), ua.to_string());
                    }
                    let hit = canary::Hit {
                        token,
                        via: "http".into(),
                        source: ip.to_string(),
                        detail,
                    };
                    let st = state.clone();
                    tokio::spawn(async move {
                        if let Err(e) = canary::record(&st, hit).await {
                            crate::error!("decoy hit not recorded: {}", e);
                        }
                    });
                }
            }
            return (StatusCode::NOT_FOUND, "Not Found").into_response();
        }
    }
    let nets = &state.cfg.server.admin_nets;
    if !nets.is_empty() && !open_to_all(req.uri().path()) {
        let ip = ip.to_canonical();
        if !nets.iter().any(|n| crate::config::cidr_contains(n, &ip)) {
            return (StatusCode::NOT_FOUND, "Not Found").into_response();
        }
    }
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert(HeaderValue::from_static("nosniff"));
    h.entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    h.entry(header::REFERRER_POLICY)
        .or_insert(HeaderValue::from_static("no-referrer"));
    resp
}

async fn healthz() -> Json<Value> {
    Json(json!({ "ok": true, "version": env!("CARGO_PKG_VERSION") }))
}

/// Ready = the database answers and takes writes. Load balancers should
/// route on this.
async fn readyz(State(state): State<Arc<AppState>>) -> Response {
    match state.ready_in_time().await {
        true => Json(json!({ "ok": true })).into_response(),
        false => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "ok": false, "error": "the database is unavailable or takes no writes (see the server log)" })),
        )
            .into_response(),
    }
}

async fn dashboard() -> Response {
    (
        [
            (header::CONTENT_SECURITY_POLICY, "default-src 'none'; img-src data:; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
            (header::X_FRAME_OPTIONS, "DENY"),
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
pub fn render_metrics(snap: &db::MetricsSnapshot, fa: Option<&Value>) -> String {
    let mut incidents = String::new();
    let mut findings = String::new();
    let mut notifications = String::new();
    let mut directory = String::new();
    let mut crowdsec = String::new();
    let mut events = 0;
    for (key, value) in &snap.counters {
        let k: Vec<&str> = key.iter().map(String::as_str).collect();
        match k.as_slice() {
            ["events"] => events = *value,
            ["incidents", sev] => incidents.push_str(&format!(
                "tripvex_incidents_total{{severity=\"{}\"}} {}\n",
                label(sev),
                value
            )),
            ["findings", rule, sev] => findings.push_str(&format!(
                "tripvex_findings_total{{rule=\"{}\",severity=\"{}\"}} {}\n",
                label(rule),
                label(sev),
                value
            )),
            ["notifications", name, status] => notifications.push_str(&format!(
                "tripvex_notifications_total{{notifier=\"{}\",status=\"{}\"}} {}\n",
                label(name),
                label(status),
                value
            )),
            ["directory", name, action, status] => directory.push_str(&format!(
                "tripvex_directory_actions_total{{directory=\"{}\",action=\"{}\",status=\"{}\"}} {}\n",
                label(name),
                label(action),
                label(status),
                value
            )),
            ["crowdsec", action, status] => crowdsec.push_str(&format!(
                "tripvex_crowdsec_actions_total{{action=\"{}\",status=\"{}\"}} {}\n",
                label(action),
                label(status),
                value
            )),
            _ => {}
        }
    }
    let mut out = String::new();
    out.push_str(&format!(
        "# HELP tripvex_build_info Server version.\n# TYPE tripvex_build_info gauge\ntripvex_build_info{{version=\"{}\"}} 1\n",
        env!("CARGO_PKG_VERSION")
    ));
    out.push_str("# HELP tripvex_incidents_total Incidents received, by highest severity at first report.\n# TYPE tripvex_incidents_total counter\n");
    out.push_str(&incidents);
    out.push_str("# HELP tripvex_findings_total Findings reported by agents, by rule and severity.\n# TYPE tripvex_findings_total counter\n");
    out.push_str(&findings);
    out.push_str("# HELP tripvex_notifications_total Notifier deliveries, by notifier and final status.\n# TYPE tripvex_notifications_total counter\n");
    out.push_str(&notifications);
    out.push_str("# HELP tripvex_events_received_total Agent API calls stored (three per incident).\n# TYPE tripvex_events_received_total counter\n");
    out.push_str(&format!("tripvex_events_received_total {}\n", events));
    out.push_str("# HELP tripvex_outbox_pending Notifications queued and not yet delivered.\n# TYPE tripvex_outbox_pending gauge\n");
    out.push_str(&format!("tripvex_outbox_pending {}\n", snap.outbox_pending));
    out.push_str("# HELP tripvex_enrollments_pending Agent enrollments waiting for an administrator.\n# TYPE tripvex_enrollments_pending gauge\n");
    out.push_str(&format!(
        "tripvex_enrollments_pending {}\n",
        snap.enrollments_pending
    ));
    out.push_str("# HELP tripvex_directory_actions_total Directory lockouts and restores, by directory, action and result.\n# TYPE tripvex_directory_actions_total counter\n");
    out.push_str(&directory);
    out.push_str("# HELP tripvex_directory_actions_pending Directory lockouts or restores waiting to run.\n# TYPE tripvex_directory_actions_pending gauge\n");
    out.push_str(&format!(
        "tripvex_directory_actions_pending {}\n",
        snap.directory_pending
    ));
    out.push_str("# HELP tripvex_crowdsec_actions_total Address bans and unbans in CrowdSec, by action and result.\n# TYPE tripvex_crowdsec_actions_total counter\n");
    out.push_str(&crowdsec);
    out.push_str("# HELP tripvex_crowdsec_actions_pending Address bans or unbans waiting to run.\n# TYPE tripvex_crowdsec_actions_pending gauge\n");
    out.push_str(&format!(
        "tripvex_crowdsec_actions_pending {}\n",
        snap.crowdsec_pending
    ));
    out.push_str(
        "# HELP tripvex_agents Number of known agents, by status.\n# TYPE tripvex_agents gauge\n",
    );
    for status in ["online", "offline", "contained", "stopped", "blocked"] {
        let n = snap
            .agents_by_status
            .iter()
            .find(|(s, _)| s == status)
            .map_or(0, |(_, n)| *n);
        out.push_str(&format!("tripvex_agents{{status=\"{}\"}} {}\n", status, n));
    }
    if !snap.agents.is_empty() {
        out.push_str("# HELP tripvex_agent_last_seen_timestamp_seconds Unix time each agent last reported.\n# TYPE tripvex_agent_last_seen_timestamp_seconds gauge\n");
        for (id, _, seen) in &snap.agents {
            out.push_str(&format!(
                "tripvex_agent_last_seen_timestamp_seconds{{agent=\"{}\"}} {}\n",
                label(id),
                seen
            ));
        }
    }
    if let Some(fa) = fa {
        out.push_str("# HELP tripvex_false_alarm_ratio False positives / reviewed incidents over the last 30 days, by rule (\"all\" = every rule).\n# TYPE tripvex_false_alarm_ratio gauge\n");
        out.push_str("# HELP tripvex_review_coverage_ratio Share of incidents of the last 30 days with a verdict.\n# TYPE tripvex_review_coverage_ratio gauge\n");
        if let Some(r) = fa["overall"]["false_alarm_rate"].as_f64() {
            out.push_str(&format!(
                "tripvex_false_alarm_ratio{{rule=\"all\"}} {}\n",
                r
            ));
        }
        for rule in fa["rules"].as_array().into_iter().flatten() {
            if let (Some(name), Some(r)) =
                (rule["rule"].as_str(), rule["false_alarm_rate"].as_f64())
            {
                out.push_str(&format!(
                    "tripvex_false_alarm_ratio{{rule=\"{}\"}} {}\n",
                    label(name),
                    r
                ));
            }
        }
        if let Some(c) = fa["overall"]["coverage"].as_f64() {
            out.push_str(&format!("tripvex_review_coverage_ratio {}\n", c));
        }
    }
    out
}

async fn metrics(
    State(state): State<Arc<AppState>>,
    Caller(ip): Caller,
    headers: HeaderMap,
) -> ApiResult {
    let now = crate::clock::now();
    if let Some(expected) = &state.cfg.server.metrics_token {
        // The right token always gets in, whatever others at that address do.
        if !bearer(&headers).is_some_and(|t| ct_eq(t, expected)) {
            if state.admin_throttle.blocked(ip, now) {
                return Err(fail(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many failed attempts",
                ));
            }
            state.admin_throttle.fail(ip, now);
            return Err(fail(StatusCode::UNAUTHORIZED, "unauthorized"));
        }
    } else if state.cfg.server.admin_nets.is_empty() {
        // Never open to every network: with no metrics token and no
        // `admin_networks` to keep strangers out (see `edge`), the page takes
        // an API key (any role) or the admin token, like the admin API.
        authorize(&state, &headers, ip, Perm::Read).await?;
    }
    let limit = state.cfg.server.metrics_agent_series_limit;
    // Rendered at most every few seconds: the page is expensive.
    let cached = state
        .metrics_page
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
        .filter(|(at, _)| now.abs_diff(*at) < METRICS_CACHE_SECS)
        .map(|(_, t)| t.clone());
    let text = match cached {
        Some(t) => t,
        None => {
            let (mut snap, fa) = state
                .tx(move |tx| Ok((db::metrics(tx, limit)?, crate::stats::report(tx, now, 30)?)))
                .await
                .map_err(internal)?;
            if !state.cfg.crowdsec.enabled {
                // Left from before it was turned off: this server waits for
                // nothing.
                snap.crowdsec_pending = 0;
            }
            let t = render_metrics(&snap, Some(&fa)) + &state.own_metrics();
            *state.metrics_page.lock().unwrap_or_else(|p| p.into_inner()) = Some((now, t.clone()));
            t
        }
    };
    Ok((
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        text,
    )
        .into_response())
}

const METRICS_CACHE_SECS: u64 = if cfg!(test) { 2 } else { 5 };

/// How long a request waits for a free slot before it is turned away.
const SLOT_WAIT: Duration = Duration::from_secs(5);

/// Memory for the request bodies that have no slot yet, all clients together
/// (the largest body, 32 times). Nobody has proved who they are by then.
const UPLOAD_BUDGET: usize = 32 * BODY_LIMIT;

/// The request bodies that have no slot yet: arriving, or waiting for one.
#[derive(Default)]
struct Uploads {
    budget: usize,
    bytes: usize,
    next: u64,
    /// Oldest first: (bytes buffered, how the request learns it was dropped).
    held: BTreeMap<u64, (usize, Arc<Notify>)>,
}

/// One request's share of `Uploads`, given back when this goes away.
struct Upload<'a> {
    all: &'a Mutex<Uploads>,
    id: Option<u64>,
    dropped: Arc<Notify>,
}

impl Upload<'_> {
    /// Count `n` more bytes for this request. Over the budget, the requests
    /// that have been here longest are dropped until the rest fits: whoever
    /// sends a body slowly makes room for those who do not. False when this
    /// request is not (or no longer) among those kept.
    fn grow(&mut self, n: usize) -> bool {
        let mut g = self.all.lock().unwrap_or_else(|p| p.into_inner());
        let id = match self.id {
            Some(id) => id,
            None => {
                g.next += 1;
                let id = g.next;
                g.held.insert(id, (0, self.dropped.clone()));
                self.id = Some(id);
                id
            }
        };
        let Some(mine) = g.held.get_mut(&id) else {
            return false;
        };
        mine.0 += n;
        g.bytes += n;
        while g.bytes > g.budget {
            let Some((_, (held, dropped))) = g.held.pop_first() else {
                break;
            };
            g.bytes -= held;
            dropped.notify_one();
        }
        g.held.contains_key(&id)
    }
}

impl Drop for Upload<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            let mut g = self.all.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((held, _)) = g.held.remove(&id) {
                g.bytes -= held;
            }
        }
    }
}

/// At most `max_concurrent_requests` at once; the rest wait a little and are
/// then told to come back, instead of queueing without end.
///
/// A request gets its slot when its body is here, not before: a client that
/// sends one slowly, or never finishes, holds no slot, only a share of
/// `UPLOAD_BUDGET`.
async fn limit_concurrency(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let busy = || fail(StatusCode::SERVICE_UNAVAILABLE, "busy, try again").into_response();
    let mut upload = Upload {
        all: &state.uploads,
        id: None,
        dropped: Arc::new(Notify::new()),
    };
    let (parts, mut body) = req.into_parts();
    let mut buf = Vec::new();
    loop {
        let arrived = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx));
        let frame = tokio::select! {
            biased;
            f = arrived => f,
            _ = upload.dropped.notified() => return busy(),
        };
        let data = match frame {
            None => break,
            // (Trailers are not data.)
            Some(Ok(f)) => f.into_data().unwrap_or_default(),
            Some(Err(_)) => {
                return fail(StatusCode::BAD_REQUEST, "incomplete request body").into_response()
            }
        };
        if data.is_empty() {
            continue;
        }
        if buf.len() + data.len() > BODY_LIMIT {
            return fail(StatusCode::PAYLOAD_TOO_LARGE, "request body too large").into_response();
        }
        buf.extend_from_slice(&data);
        if !upload.grow(data.len()) {
            return busy();
        }
    }
    let req = Request::from_parts(parts, Body::from(buf));
    let slot = tokio::select! {
        biased;
        s = tokio::time::timeout(SLOT_WAIT, state.slots.clone().acquire_owned()) => s,
        _ = upload.dropped.notified() => return busy(),
    };
    drop(upload);
    match slot {
        Ok(Ok(_slot)) => next.run(req).await,
        _ => busy(),
    }
}

pub fn router(state: Arc<AppState>) -> Router {
    let timeout = Duration::from_secs(state.cfg.server.request_timeout_secs);
    let limited = Router::new()
        .route(API_EVENTS, post(ingest_event))
        .route(API_HEARTBEAT, post(ingest_heartbeat))
        .route(API_DECOYS, post(register_decoys))
        .route(tripvex_common::API_ENROLL, post(enroll))
        .route(tripvex_common::API_REVIEW, post(review))
        .route(tripvex_common::API_COMMAND_RESULT, post(command_result))
        .route("/api/v1/agents/{id}/block", post(admin::block_agent))
        .route("/api/v1/agents/{id}/quiet", post(admin::allow_quiet))
        .route(
            "/api/v1/agents/{id}/reset-key",
            post(admin::reset_agent_key),
        )
        .route("/api/v1/enrollments", get(admin::list_enrollments))
        .route(
            "/api/v1/enrollments/{id}/approve",
            post(admin::approve_enrollment),
        )
        .route(
            "/api/v1/enrollments/{id}/reject",
            post(admin::reject_enrollment),
        )
        .route("/api/v1/canary/aws", post(canary_aws))
        .route("/api/v1/whoami", get(admin::whoami))
        .route("/api/v1/incidents", get(admin::list_incidents))
        .route("/api/v1/incidents/{id}", get(admin::get_incident))
        .route("/api/v1/incidents/{id}/verdict", post(admin::set_verdict))
        .route(
            "/api/v1/incidents/{id}/analyze",
            post(admin::analyze_incident),
        )
        .route(
            "/api/v1/ai",
            get(admin::ai_get)
                .put(admin::ai_put)
                .delete(admin::ai_delete),
        )
        .route("/api/v1/ai/test", post(admin::ai_test))
        .route(
            "/api/v1/incidents/{id}/restore-accounts",
            post(admin::restore_accounts),
        )
        .route(
            "/api/v1/incidents/{id}/unban-addresses",
            post(admin::unban_addresses),
        )
        .route(
            "/api/v1/incidents/{id}/release-host",
            post(admin::release_host),
        )
        .route("/api/v1/groups", get(admin::list_groups))
        .route("/api/v1/groups/{id}", get(admin::get_group))
        .route("/api/v1/agents", get(admin::list_agents))
        .route("/api/v1/agents/{id}/release", post(admin::release_agent))
        .route("/api/v1/decoys", get(admin::list_decoys))
        .route("/api/v1/stats/false-alarms", get(admin::false_alarms))
        .route(
            "/api/v1/public/false-alarm-rate",
            get(admin::public_false_alarms),
        )
        .route("/api/v1/audit", get(admin::audit_list))
        .route("/api/v1/audit/verify", get(admin::audit_verify))
        .route(
            "/api/v1/keys",
            get(admin::keys_list).post(admin::keys_create),
        )
        .route("/api/v1/keys/{id}", delete(admin::keys_revoke))
        .route("/metrics", get(metrics))
        .route("/", get(dashboard))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            limit_concurrency,
        ));
    Router::new()
        // Never behind the limit: a flood of requests must not make the
        // server look dead to its load balancer or service manager.
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .merge(limited)
        .layer(middleware::from_fn_with_state(state.clone(), edge))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            timeout,
        ))
        .with_state(state)
}

#[cfg(test)]
mod tests;
