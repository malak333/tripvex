//! Alert delivery: the three API calls per incident, heartbeats, and an
//! on-disk spool so nothing is lost when the server is unreachable or the
//! host goes down mid-incident.

use crate::config::Config;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tripvex_common::http::{HttpClient, REACH};
use tripvex_common::{
    sign, AgentInfo, AgentKey, EnrollRequest, Envelope, Finding, Heartbeat, Severity, API_ENROLL,
    API_EVENTS, API_HEARTBEAT, API_REVIEW,
};

const SPOOL_MAX_FILES: usize = 500;

/// How often a refused agent asks for a new key.
const REASK_SECS: u64 = 600;

/// Is this the server saying it issues no keys (its own answer, or that of an
/// older one without the route), rather than a proxy's error page?
fn says_no_keys(body: &str, has_key: bool) -> bool {
    let b = body.trim();
    // An older server answers nothing at all; but it never issued a key.
    (b.is_empty() && !has_key)
        || serde_json::from_str::<serde_json::Value>(b).is_ok_and(|v| v["ok"] == false)
}

/// How long a 404 for enrollment is believed.
const KEYS_OFF_SECS: u64 = 600;

/// Dropped calls that the server has not been told about.
#[derive(Default)]
struct Dropping {
    total: Dropped,
    last: Option<Instant>,
    reported: Option<Instant>,
}

/// Kept beside the spool, so that a restart does not forget them.
fn dropped_file(spool: &std::path::Path) -> PathBuf {
    spool.with_file_name("alerts-dropped.json")
}

#[derive(Clone)]
pub struct Dispatcher {
    urls: Vec<String>,
    token: String,
    client: HttpClient,
    /// The client's timeout (`server.timeout_secs`).
    timeout: Duration,
    spool: PathBuf,
    pub agent: AgentInfo,
    /// This agent's own key, once enrolled (see `enroll`).
    key: Arc<Mutex<Option<AgentKey>>>,
    key_path: PathBuf,
    /// The server answered that it has no per-agent keys.
    /// Until then the server is taken not to issue keys (it said 404).
    keys_off_until: Arc<AtomicU64>,
    flushing: Arc<AtomicBool>,
    asked_at: Arc<AtomicU64>,
    /// Where the servers have answered from in this run.
    answers: Arc<Mutex<HashMap<String, Answers>>>,
    /// The servers that were waited for in vain when they were last asked.
    absent: Arc<Mutex<HashMap<String, Absent>>>,
    /// How long that counts: longer than from one heartbeat to the next.
    absent_for: Duration,
    waits: Arc<Mutex<Waits>>,
    dropped: Arc<Mutex<Dropping>>,
    /// The incidents this host contained itself for whose call about that no
    /// server has taken yet, the newest last. Also those whose call could
    /// not be kept in the spool.
    untold: Arc<Mutex<Vec<String>>>,
}

/// Whether this call says that the host contained itself.
fn tells_of_containment(env: &Envelope) -> bool {
    env.seq == 3 && !env.test && env.action.as_ref().is_some_and(crate::commands::contains)
}

/// The containments that an earlier run could not tell a server about.
fn untold_in(spool: &Path) -> Vec<String> {
    let mut all: Vec<(u64, String)> = std::fs::read_dir(spool)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| SpooledCall::read(e.path()))
        .filter(|c| c.seq == 3)
        .filter_map(|c| serde_json::from_slice::<Envelope>(&std::fs::read(c.path).ok()?).ok())
        .filter(tells_of_containment)
        .map(|e| (e.ts, e.incident_id))
        .collect();
    all.sort();
    all.into_iter().map(|(_, id)| id).collect()
}

/// Where one server has answered from.
#[derive(Clone, Copy, Debug, Default)]
struct Answers {
    /// When it last answered from this machine, if that was its last answer.
    here: Option<Instant>,
    elsewhere: bool,
}

/// A server that was waited for in vain.
#[derive(Clone, Copy, Debug)]
struct Absent {
    /// When it was last asked in vain.
    at: Instant,
    /// Only a heartbeat went unanswered so far.
    heartbeat: bool,
}

/// How long a server that did not answer comes after the others, at least.
const ABSENT_FOR: Duration = Duration::from_secs(600);

/// A server that fails sooner than this has cost nothing: it keeps its place.
const WAITED: Duration = Duration::from_secs(1);

/// A server to ask next.
#[derive(Clone, Copy, Debug)]
struct Turn<'a> {
    base: &'a str,
    /// It must be there within `REACH`: there are others to turn to first.
    quick: bool,
}

enum SendError {
    /// No server could be asked, or none knows this agent: the next call
    /// would fare no better.
    Unreachable(String),
    /// A server answered that it cannot take this call now (5xx, 404, 408).
    Transient(String),
    /// Come back after this long. True: this host is over the server's limit
    /// (429). False: whoever answered takes nothing from anybody now, such as
    /// a proxy with a maintenance page (503).
    Refused(Duration, String, bool),
    /// The server understood and refused; retrying cannot help.
    Rejected(String),
    /// The same, but another server could not be asked, or not take it now: it
    /// may take the call later.
    Undecided(String),
}

impl SendError {
    fn why(self) -> String {
        match self {
            SendError::Unreachable(s)
            | SendError::Transient(s)
            | SendError::Refused(_, s, _)
            | SendError::Rejected(s)
            | SendError::Undecided(s) => s,
        }
    }
}

/// What became of one call of an incident.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    Delivered,
    /// The server answers, but this agent is over its limit. The call waits
    /// in the spool.
    Refused,
    /// Not delivered, or not known to be (yet).
    Failed,
}

/// The longest a refused call waits, whatever the server (or a proxy) says.
/// The Tripvex server never asks for more.
const RETRY_AFTER_MAX: u64 = 3600;
/// When it does not say, or gives a date.
const RETRY_AFTER_DEFAULT: u64 = 60;

fn retry_after(header: Option<&str>) -> Duration {
    let secs = header
        .and_then(|h| h.trim().parse::<u64>().ok())
        .unwrap_or(RETRY_AFTER_DEFAULT);
    Duration::from_secs(secs.clamp(1, RETRY_AFTER_MAX))
}

/// After this many calls in a row that the server answered but could not
/// take, a flush gives up until the next one.
const FLUSH_FAILURES: usize = 5;
/// A server that took anything this recently works: when it fails on a call,
/// that is the call's fault.
const SERVER_WORKS: Duration = Duration::from_secs(150);
/// A server that has not answered from this machine for so long may be gone
/// from it. (`serverhost` remembers it for a while longer.)
const HERE_FOR: Duration = Duration::from_secs(600);
/// The least time between two reports of dropped calls.
const DROPPED_REPORT: Duration = Duration::from_secs(3600);

/// Until when something waits, and why.
#[derive(Clone, Copy, Debug)]
struct Wait {
    until: Instant,
    /// This host is over the server's limit until then. (None: nobody is
    /// served now.)
    limit: Option<Instant>,
}

impl Wait {
    fn new(wait: Duration, over_limit: bool, now: Instant) -> Wait {
        let until = now + wait;
        Wait {
            until,
            limit: over_limit.then_some(until),
        }
    }

    /// What a call that has to wait counts as. Only the server's own limit is
    /// `Refused`: anything else is a server that cannot be asked.
    fn sent(self, now: Instant) -> Sent {
        if self.limit.is_some_and(|t| t > now) {
            Sent::Refused
        } else {
            Sent::Failed
        }
    }
}

/// What the servers' answers mean for the calls still to be sent.
#[derive(Default)]
struct Waits {
    /// Refused incidents, until when each waits.
    incidents: HashMap<String, Wait>,
    /// Until when new incidents up to this severity would be refused.
    new: [Option<Wait>; 5],
    /// Incidents a working server failed on: they go last, so that one it
    /// can never take does not hold up the others.
    faulty: HashSet<String>,
    /// When a server last accepted anything.
    accepted: Option<Instant>,
}

impl Waits {
    /// The server refused a call of this incident. It keeps more room for the
    /// more severe, so nothing of this severity or below would do better.
    fn refused(&mut self, id: &str, severity: Severity, wait: Wait, now: Instant) {
        self.incidents.retain(|_, w| w.until > now);
        self.incidents.insert(id.to_string(), wait);
        for w in self.new.iter_mut().take(severity as usize + 1) {
            *w = Some(match *w {
                // The limit still holds when a proxy has a break as well.
                Some(old) if old.until > now => Wait {
                    until: old.until.max(wait.until),
                    limit: old.limit.max(wait.limit),
                },
                _ => wait,
            });
        }
    }

    /// The wait that makes it pointless to send this yet, if any. `first`: its
    /// first call has not been delivered, so to the server it is a new
    /// incident. (What follows an incident the server has is not held to that
    /// limit.)
    fn waiting(&self, id: &str, severity: Severity, first: bool, now: Instant) -> Option<Wait> {
        let new = self.new[severity as usize].filter(|_| first);
        [self.incidents.get(id).copied(), new]
            .into_iter()
            .flatten()
            .find(|w| w.until > now)
    }

    /// A new incident was not even tried: its other calls wait with it, or
    /// they could arrive before the first.
    fn held_back(&mut self, id: &str, severity: Severity) {
        if let Some(w) = self.new[severity as usize] {
            self.incidents.entry(id.to_string()).or_insert(w);
        }
    }

    fn server_works(&self, now: Instant) -> bool {
        self.accepted
            .is_some_and(|t| now.duration_since(t) < SERVER_WORKS)
    }
}

/// One call in the spool, as told by its file name.
#[derive(Clone, Debug)]
struct SpooledCall {
    path: PathBuf,
    incident: String,
    ts: u64,
    seq: u8,
    severity: Severity,
}

fn spool_name(ts: u64, incident: &str, seq: u8, severity: Severity) -> String {
    format!("{:012}-{}-{}-{}.json", ts, incident, seq, severity)
}

impl SpooledCall {
    fn read(path: PathBuf) -> Option<SpooledCall> {
        let name = path.file_name()?.to_str()?.strip_suffix(".json")?;
        let (rest, severity) = match name.rsplit_once('-') {
            Some((rest, s)) if s.parse::<Severity>().is_ok() => (rest, s.parse().ok()),
            _ => (name, None),
        };
        let parts = rest
            .rsplit_once('-')
            .and_then(|(rest, seq)| Some((rest.split_once('-')?, seq.parse::<u8>().ok()?)));
        // (A name of nobody's making still belongs to a call.)
        let (ts, incident, seq) = match parts {
            Some(((ts, id), seq)) => (ts.parse().unwrap_or(0), id, seq),
            None => (0, name, 1),
        };
        let mut c = SpooledCall {
            incident: incident.to_string(),
            ts,
            seq,
            severity: severity.unwrap_or(Severity::Info),
            path: path.clone(),
        };
        if severity.is_none() && parts.is_some() {
            // Written by a version before 0.5: the severity is only inside.
            // Put in the name, so that it is read once.
            #[derive(Deserialize)]
            struct Inside {
                severity: Severity,
            }
            let inside = std::fs::read(&path)
                .ok()
                .and_then(|b| serde_json::from_slice::<Inside>(&b).ok());
            if let Some(i) = inside {
                c.severity = i.severity;
                let to = path.with_file_name(spool_name(ts, incident, seq, i.severity));
                if std::fs::rename(&path, &to).is_ok() {
                    c.path = to;
                }
            }
        }
        Some(c)
    }
}

/// The calls of one incident that are still in the spool, in their order.
#[derive(Debug)]
struct SpooledIncident {
    id: String,
    severity: Severity,
    ts: u64,
    calls: Vec<SpooledCall>,
}

fn by_incident(calls: Vec<SpooledCall>) -> Vec<SpooledIncident> {
    let mut all: HashMap<String, Vec<SpooledCall>> = HashMap::new();
    for c in calls {
        all.entry(c.incident.clone()).or_default().push(c);
    }
    all.into_iter()
        .map(|(id, mut calls)| {
            // By number, not by time: the clock may have been set meanwhile.
            calls.sort_by_key(|c| c.seq);
            SpooledIncident {
                id,
                severity: calls
                    .iter()
                    .map(|c| c.severity)
                    .max()
                    .unwrap_or(Severity::Info),
                ts: calls.iter().map(|c| c.ts).min().unwrap_or(0),
                calls,
            }
        })
        .collect()
}

/// Take out what does not fit: whole incidents, the least severe first, of
/// those the oldest.
fn over_limit(all: &mut Vec<SpooledIncident>, max: usize) -> Vec<SpooledIncident> {
    let mut n: usize = all.iter().map(|i| i.calls.len()).sum();
    if n <= max {
        return Vec::new();
    }
    all.sort_by(|a, b| (a.severity, a.ts, &a.id).cmp(&(b.severity, b.ts, &b.id)));
    let mut end = 0;
    while n > max && end < all.len() {
        n -= all[end].calls.len();
        end += 1;
    }
    all.drain(..end).collect()
}

/// Calls that did not fit in the spool and were never delivered.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Dropped {
    pub calls: u64,
    /// Incidents they belong to, by severity.
    pub incidents: BTreeMap<String, u64>,
    pub first_ts: u64,
    pub last_ts: u64,
}

impl Dropped {
    fn add(&mut self, i: &SpooledIncident) {
        let last = i.calls.iter().map(|c| c.ts).max().unwrap_or(i.ts);
        self.first_ts = if self.calls == 0 {
            i.ts
        } else {
            self.first_ts.min(i.ts)
        };
        self.last_ts = self.last_ts.max(last);
        self.calls += i.calls.len() as u64;
        *self.incidents.entry(i.severity.to_string()).or_default() += 1;
    }
}

/// Tell the server that it will never get some calls.
pub fn dropped_report(d: &Dropped) -> Finding {
    let incidents = ["critical", "high", "medium", "low", "info"]
        .iter()
        .filter_map(|s| Some(format!("{} {}", d.incidents.get(*s)?, s)))
        .collect::<Vec<_>>()
        .join(", ");
    let mut f = Finding::new(
        "agent.alerts_dropped",
        Severity::High,
        "Alerts from this host were lost: too many were waiting to be sent",
    )
    .detail(format!(
        "The agent keeps at most {} calls for a server that is unreachable or refuses them ([limits] in the server's config). There were more, so it dropped the least severe, oldest first. The server never got them, or got only a part.",
        SPOOL_MAX_FILES
    ))
    .ev("calls", d.calls)
    .ev("incidents", incidents)
    .ev("from", crate::util::timestamp(d.first_ts))
    .ev("to", crate::util::timestamp(d.last_ts));
    f.next_steps = vec![
        "Look at agent.log in the agent's state directory on this host: it names every finding, also those whose alerts were lost.".into(),
        "Find out why so many alerts were waiting: was the server down, or does one rule fire again and again on this host?".into(),
        "If you cannot explain it, treat the host as suspicious: someone may have wanted alerts to be lost.".into(),
    ];
    f
}

/// Ends a flush, however it ends.
struct Flushing(Arc<AtomicBool>);

impl Drop for Flushing {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl Dispatcher {
    pub fn new(cfg: &Config) -> Result<Dispatcher, String> {
        let client = HttpClient::new(
            cfg.server.ca_file.as_deref(),
            Duration::from_secs(cfg.server.timeout_secs),
        )?;
        let spool = cfg.agent.state_dir.join("spool");
        std::fs::create_dir_all(&spool)
            .map_err(|e| format!("cannot create {}: {}", spool.display(), e))?;
        crate::util::restrict_permissions(&spool);
        let key_path = cfg.agent.state_dir.join("agent.key");
        let id = cfg.agent_id();
        // A key for a different agent id (the config changed) is useless.
        let key = std::fs::read(&key_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<AgentKey>(&b).ok())
            .filter(|k| k.agent_id == id && !k.key.is_empty());
        Ok(Dispatcher {
            key: Arc::new(Mutex::new(key)),
            key_path,
            keys_off_until: Arc::new(AtomicU64::new(0)),
            flushing: Arc::new(AtomicBool::new(false)),
            asked_at: Arc::new(AtomicU64::new(0)),
            answers: Arc::default(),
            absent: Arc::default(),
            absent_for: ABSENT_FOR.max(Duration::from_secs(2 * cfg.server.heartbeat_secs)),
            waits: Arc::default(),
            untold: Arc::new(Mutex::new(untold_in(&spool))),
            dropped: Arc::new(Mutex::new(Dropping {
                total: std::fs::read(dropped_file(&spool))
                    .ok()
                    .and_then(|b| serde_json::from_slice(&b).ok())
                    .unwrap_or_default(),
                ..Dropping::default()
            })),
            urls: cfg
                .server
                .urls
                .iter()
                .map(|u| u.trim_end_matches('/').to_string())
                .collect(),
            token: cfg.server.token.clone(),
            client,
            timeout: Duration::from_secs(cfg.server.timeout_secs),
            spool,
            agent: AgentInfo {
                id: cfg.agent_id(),
                hostname: crate::util::hostname(),
                os: std::env::consts::OS.to_string(),
                os_version: crate::util::os_version(),
                arch: std::env::consts::ARCH.to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            },
        })
    }

    fn post(&self, api: &str, body: &[u8]) -> Result<(), SendError> {
        self.post_for_body(api, body).map(|_| ())
    }

    /// Remember whether the server at `base` answered from this machine.
    fn note_answer(&self, base: &str, peer: Option<IpAddr>, own: impl Fn(IpAddr) -> bool) {
        let (Some(peer), Ok(u)) = (peer, tripvex_common::http::parse_url(base)) else {
            return;
        };
        let here = own(peer);
        // Anyone can answer a plain http call. (But if one to an address is
        // answered from another machine, this machine does not have it.)
        if !u.https && (here || u.host.parse::<IpAddr>().is_err()) {
            return;
        }
        let mut g = self.answers.lock().unwrap_or_else(|p| p.into_inner());
        let a = g.entry(u.host).or_default();
        a.here = here.then(Instant::now);
        a.elsewhere |= !here;
    }

    /// Where the servers answer from, for `serverhost::sign`.
    pub fn heard(&self) -> crate::serverhost::Heard {
        self.heard_within(HERE_FOR)
    }

    fn heard_within(&self, time: Duration) -> crate::serverhost::Heard {
        let mut g = self.answers.lock().unwrap_or_else(|p| p.into_inner());
        let mut out = crate::serverhost::Heard::default();
        for (host, a) in g.iter_mut() {
            if a.here.is_some_and(|t| t.elapsed() < time) {
                out.here.insert(host.clone());
            }
            if std::mem::take(&mut a.elsewhere) {
                out.elsewhere.insert(host.clone());
            }
        }
        out
    }

    fn absent(&self) -> std::sync::MutexGuard<'_, HashMap<String, Absent>> {
        self.absent.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The servers in the order to ask them.
    ///
    /// One that swallows what it is sent must not hold up a containment, which
    /// waits for four calls: whoever was waited for in vain the last time comes
    /// last, and everybody has to be quick at first, unless it is the only one
    /// that may be there. Heartbeats keep to the order of the configuration.
    /// They have the time, and this is how the agent learns that a server is
    /// gone before it matters, and that it is back.
    fn servers(&self, api: &str) -> VecDeque<Turn<'_>> {
        let known = self.absent();
        let is_absent = |u: &&str| {
            known
                .get(*u)
                .is_some_and(|a| a.at.elapsed() < self.absent_for)
        };
        let mut urls: Vec<&str> = self.urls.iter().map(String::as_str).collect();
        let has_time = api == API_HEARTBEAT;
        if !has_time {
            urls.sort_by_key(is_absent);
        }
        let present = urls.iter().filter(|u| !is_absent(u)).count();
        let turn = |i: usize| Turn {
            base: urls[i],
            quick: !has_time && urls.len() > 1 && (present != 1 || is_absent(&urls[i])),
        };
        (0..urls.len()).map(turn).collect()
    }

    /// Ask one server. If it has to be quick, it must be there within `REACH`;
    /// only then does it get the whole timeout. One that was not has another
    /// turn, with all the time, after the others (`turns`): it may only be slow
    /// to reach.
    fn ask<'a>(
        &self,
        turn: Turn<'a>,
        turns: &mut VecDeque<Turn<'a>>,
        api: &str,
        timeout: Option<Duration>,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<tripvex_common::http::Response, String> {
        let mut client = self.client.clone();
        if let Some(t) = timeout {
            client = client.with_timeout(t);
            // More than the usual timeout is for the answer alone, as long as
            // there is somebody else to ask.
            if !turns.is_empty() {
                client = client.with_reach(self.timeout.max(REACH));
            }
        }
        if turn.quick {
            client = client.with_reach(REACH);
        }
        // One that is there and does not answer in time had all the time: with
        // its database gone, both servers do that, and to ask them again would
        // only double the wait.
        let reached = Arc::new(AtomicBool::new(false));
        let client = client.note_reached(&reached);
        let start = Instant::now();
        let r = client.post_json(&format!("{}{}", turn.base, api), headers, body);
        let took = start.elapsed();
        self.note_presence(turn.base, api, r.as_ref().ok().map(|r| r.status), took);
        if r.is_err() && turn.quick && took >= REACH && !reached.load(Ordering::Relaxed) {
            turns.push_back(Turn {
                quick: false,
                ..turn
            });
        }
        r
    }

    /// Remember whether this server was waited for in vain. (`status`: None if
    /// it did not answer at all.)
    fn note_presence(&self, base: &str, api: &str, status: Option<u16>, took: Duration) {
        let heartbeat = api == API_HEARTBEAT;
        let mut g = self.absent();
        // (What is too old to count must not colour what happens now.)
        let before = g
            .get(base)
            .copied()
            .filter(|a| a.at.elapsed() < self.absent_for);
        if took < WAITED || status.is_some_and(|s| s < 500 && s != 408) {
            // A server that has lost its database still takes heartbeats.
            if before.is_none_or(|a| a.heartbeat || !heartbeat) {
                g.remove(base);
            }
            return;
        }
        let now = Absent {
            at: Instant::now(),
            heartbeat: heartbeat && before.is_none_or(|a| a.heartbeat),
        };
        g.insert(base.to_string(), now);
    }

    fn waits(&self) -> std::sync::MutexGuard<'_, Waits> {
        self.waits.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn dropping(&self) -> std::sync::MutexGuard<'_, Dropping> {
        self.dropped.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn current_key(&self) -> Option<AgentKey> {
        self.key.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn keys_off(&self) -> bool {
        // (Further ahead than it was ever set: the clock was put back.)
        let (now, until) = (
            tripvex_common::now(),
            self.keys_off_until.load(Ordering::Relaxed),
        );
        now < until && until - now <= KEYS_OFF_SECS
    }

    pub fn has_key(&self) -> bool {
        self.current_key().is_some()
    }

    /// Signed headers: with the agent's own key when it has one, otherwise
    /// with the shared token.
    fn auth_headers(&self, body: &[u8], shared: bool) -> Vec<(String, String)> {
        let ts = tripvex_common::now();
        match self.current_key().filter(|_| !shared && !self.keys_off()) {
            Some(k) => vec![
                (sign::HDR_AGENT.to_string(), k.agent_id.clone()),
                (sign::HDR_TIMESTAMP.to_string(), ts.to_string()),
                (
                    sign::HDR_SIGNATURE.to_string(),
                    sign::sign(&k.key, ts, body),
                ),
            ],
            None => vec![
                (
                    "Authorization".to_string(),
                    format!("Bearer {}", self.token),
                ),
                (sign::HDR_TIMESTAMP.to_string(), ts.to_string()),
                (
                    sign::HDR_SIGNATURE.to_string(),
                    sign::sign(&self.token, ts, body),
                ),
            ],
        }
    }

    /// Trade the shared token for this agent's own key. Ok(true) once the
    /// agent has a key, Ok(false) when the server does not issue them.
    pub fn enroll(&self) -> Result<bool, String> {
        if self.has_key() {
            return Ok(true);
        }
        self.request_key()
    }

    /// A secret only this installation knows, sent with every enrollment.
    /// If the answer is lost, asking again with it returns the same key
    /// instead of "already taken".
    fn enroll_proof(&self) -> String {
        let path = self.key_path.with_file_name("enroll.proof");
        if let Some(p) = crate::util::read_lossy(&path).filter(|p| p.len() == 64) {
            return p;
        }
        let mut b = [0u8; 32];
        if getrandom::getrandom(&mut b).is_err() {
            return String::new();
        }
        let p = tripvex_common::hex(&b);
        match crate::util::write_private(&path, p.as_bytes()) {
            Ok(()) => p,
            Err(_) => String::new(),
        }
    }

    /// Ask for a key and, only on success, replace the current one.
    fn request_key(&self) -> Result<bool, String> {
        if self.keys_off() {
            return Ok(false);
        }
        let body = serde_json::to_vec(&EnrollRequest {
            agent: self.agent.clone(),
            proof: self.enroll_proof(),
        })
        .map_err(|e| e.to_string())?;
        let mut last = "no server urls configured".to_string();
        let mut turns = self.servers(API_ENROLL);
        while let Some(turn) = turns.pop_front() {
            let base = turn.base;
            let headers = self.auth_headers(&body, true);
            match self.ask(turn, &mut turns, API_ENROLL, None, &headers, &body) {
                Ok(r) if r.status == 202 => {
                    // enrollment = "approval": recorded, waiting for an
                    // administrator. Asked again on the next try.
                    let request = serde_json::from_str::<serde_json::Value>(&r.body)
                        .ok()
                        .and_then(|v| v["request"].as_str().map(str::to_string))
                        .unwrap_or_default();
                    return Err(format!(
                        "{} is waiting for an administrator to approve this agent (request {}): tripvex-server agent approve {}",
                        base, request, self.agent.id
                    ));
                }
                Ok(r) if r.ok() => {
                    let k: AgentKey = serde_json::from_str(&r.body)
                        .map_err(|_| "unreadable enrollment answer".to_string())?;
                    if k.agent_id != self.agent.id || k.key.is_empty() {
                        return Err("the server issued a key for a different agent id".into());
                    }
                    let bytes = serde_json::to_vec(&k).map_err(|e| e.to_string())?;
                    crate::util::write_private(&self.key_path, &bytes)
                        .map_err(|e| format!("cannot save {}: {}", self.key_path.display(), e))?;
                    *self.key.lock().unwrap_or_else(|p| p.into_inner()) = Some(k);
                    crate::info!(
                        "enrolled with {}: this agent now signs with its own key",
                        base
                    );
                    return Ok(true);
                }
                Ok(r) if r.status == 404 && says_no_keys(&r.body, self.has_key()) => {
                    // Believed for a while, not for good.
                    self.keys_off_until
                        .store(tripvex_common::now() + KEYS_OFF_SECS, Ordering::Relaxed);
                    return Ok(false);
                }
                Ok(r) if r.status == 409 => {
                    // Another process of this agent (test-alert) may have
                    // enrolled: its key is on disk.
                    let disk = std::fs::read(&self.key_path)
                        .ok()
                        .and_then(|b| serde_json::from_slice::<AgentKey>(&b).ok())
                        .filter(|k| k.agent_id == self.agent.id && !k.key.is_empty());
                    if let Some(k) = disk {
                        let mut cur = self.key.lock().unwrap_or_else(|p| p.into_inner());
                        if cur.as_ref() != Some(&k) {
                            *cur = Some(k);
                            return Ok(true);
                        }
                    }
                    return Err(format!(
                        "the server already has a key for agent id '{}' (another host with the same id, or this host's key file was lost): an admin must run `tripvex-server agent-key reset {}`",
                        self.agent.id, self.agent.id
                    ));
                }
                Ok(r) => last = format!("{} answered HTTP {}", base, r.status),
                Err(e) => last = format!("{}: {}", base, e),
            }
        }
        Err(last)
    }

    /// Ten minutes since the last time it was *asked*; refusals in between
    /// do not put it off, or it would never be asked again.
    fn may_ask(&self, now: u64) -> bool {
        let last = self.asked_at.load(Ordering::SeqCst);
        now.abs_diff(last) >= REASK_SECS
            && self
                .asked_at
                .compare_exchange(last, now, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
    }

    /// A call signed with `used` was refused. Perhaps an admin reset the key,
    /// but a wrong clock or a server that has not seen the enrollment yet
    /// answers the same way, so the current key is kept until the server has
    /// really issued another. True when there is now a different key to try.
    fn reenroll(&self, used: &AgentKey) -> bool {
        // At most every ten minutes: a blocked agent must not flood the server.
        let now = tripvex_common::now();
        if !self.may_ask(now) {
            return self.current_key().is_some_and(|k| k != *used);
        }
        crate::warn!("the server refused this agent's key; asking for a new one");
        if let Err(e) = self.request_key() {
            crate::warn!("no new key issued, keeping the current one: {}", e);
        }
        // Another thread may have replaced it in the meantime; or the server
        // was switched to the shared token (the key is kept, unused).
        self.keys_off() || self.current_key().is_some_and(|k| k != *used)
    }

    /// POST to the first server that accepts it; returns the response body.
    fn post_for_body(&self, api: &str, body: &[u8]) -> Result<String, SendError> {
        let mut last = SendError::Unreachable("no server urls configured".into());
        let mut refused = None;
        let mut reenrolled = false;
        let mut rejected = None;
        // Those that could not be asked, or not take it now.
        let mut undecided: Vec<&str> = Vec::new();
        let mut turns = self.servers(api);
        while let Some(turn) = turns.pop_front() {
            let base = turn.base;
            undecided.retain(|b| *b != base);
            undecided.push(base);
            let mut attempt = 0;
            loop {
                attempt += 1;
                let used = self.current_key();
                let headers = self.auth_headers(body, false);
                match self.ask(turn, &mut turns, api, None, &headers, body) {
                    Ok(r) if r.ok() => {
                        self.note_answer(base, r.peer, crate::serverhost::is_own_address);
                        self.waits().accepted = Some(Instant::now());
                        return Ok(r.body);
                    }
                    Ok(r) if r.status == 401 && used.is_some() && !reenrolled && attempt == 1 => {
                        reenrolled = true;
                        if used.as_ref().is_some_and(|k| self.reenroll(k)) {
                            continue;
                        }
                        last = SendError::Unreachable(format!("{} refused this agent's key", base));
                    }
                    Ok(r) if r.status == 429 || (r.status == 503 && r.retry_after.is_some()) => {
                        let mut wait = retry_after(r.retry_after.as_deref());
                        let mut over_limit = r.status == 429;
                        let mut why = format!(
                            "{} takes no more from this host for now (HTTP {}), try again in {}s",
                            base,
                            r.status,
                            wait.as_secs()
                        );
                        // Each is asked again after the shortest wait. One
                        // that knows this host to be over its limit counts for
                        // more than a proxy in front of another.
                        if let Some((w, limit, before)) = refused {
                            wait = wait.min(w);
                            over_limit |= limit;
                            why = format!("{}; {}", before, why);
                        }
                        refused = Some((wait, over_limit, why));
                    }
                    // 404 too: a load balancer in the middle of a deploy.
                    Ok(r) if r.status >= 500 || matches!(r.status, 404 | 408) => {
                        last = SendError::Transient(format!("{} answered HTTP {}", base, r.status));
                    }
                    // An auth failure keeps the call spooled: credentials
                    // can be fixed, an incident must not be lost over them.
                    Ok(r) if r.status == 401 => {
                        last = SendError::Unreachable(format!(
                            "{} refused the credentials (HTTP 401)",
                            base
                        ));
                    }
                    Ok(r) => {
                        undecided.pop();
                        rejected = Some(format!(
                            "{} rejected the call: HTTP {} {}",
                            base,
                            r.status,
                            crate::util::clip(r.body.trim(), 200)
                        ));
                    }
                    Err(e) => {
                        let e = format!("{}: {}", base, e);
                        last = match last {
                            SendError::Unreachable(_) => SendError::Unreachable(e),
                            // Another server did answer.
                            _ => SendError::Transient(e),
                        };
                    }
                }
                break;
            }
        }
        if let Some(e) = rejected {
            last = match undecided.is_empty() {
                true => SendError::Rejected(e),
                false => SendError::Undecided(format!("{} (kept for {})", e, undecided.join(", "))),
            };
        }
        // One that is only full for now will take it later.
        Err(refused.map_or(last, |(wait, over_limit, why)| {
            SendError::Refused(wait, why, over_limit)
        }))
    }

    /// Deliver one incident call. It is written to the spool first, so a
    /// failed or interrupted delivery is retried later (also after a reboot).
    pub fn send_envelope(&self, env: &Envelope) -> Sent {
        let body = match serde_json::to_vec(env) {
            Ok(b) => b,
            Err(e) => {
                crate::error!("cannot serialise alert: {}", e);
                return Sent::Failed;
            }
        };
        if tells_of_containment(env) {
            let mut untold = self.untold();
            if !untold.contains(&env.incident_id) {
                untold.push(env.incident_id.clone());
            }
        }
        let file = self
            .spool
            .join(spool_name(env.ts, &env.incident_id, env.seq, env.severity));
        let spooled = match crate::util::write_private(&file, &body) {
            Ok(()) => true,
            Err(e) => {
                crate::error!("cannot keep an alert in {}: {}", self.spool.display(), e);
                false
            }
        };
        // What the server has just refused, it would refuse again. A new
        // critical or high incident is always worth a try.
        let first = env.seq == 1 && env.severity < Severity::High;
        let now = Instant::now();
        let wait = self
            .waits()
            .waiting(&env.incident_id, env.severity, first, now);
        if let Some(wait) = wait.filter(|_| spooled) {
            self.waits().held_back(&env.incident_id, env.severity);
            crate::warn!(
                "alert call {}/3 for incident {} waits in the spool: the server takes no more from this host for now",
                env.seq,
                env.incident_id
            );
            return wait.sent(now);
        }
        for attempt in 1..=2 {
            match self.post(API_EVENTS, &body) {
                Ok(()) => {
                    self.told(&env.incident_id, env.seq);
                    let _ = std::fs::remove_file(&file);
                    crate::info!(
                        "alert call {}/3 ({}) delivered for incident {}",
                        env.seq,
                        env.phase.as_str(),
                        env.incident_id
                    );
                    return Sent::Delivered;
                }
                Err(SendError::Rejected(e)) => {
                    crate::error!(
                        "alert call {}/3 for incident {} rejected: {}",
                        env.seq,
                        env.incident_id,
                        e
                    );
                    let _ = std::fs::remove_file(&file);
                    return Sent::Failed;
                }
                Err(SendError::Refused(wait, e, over_limit)) => {
                    crate::warn!(
                        "alert call {}/3 for incident {} refused, {}: {}",
                        env.seq,
                        env.incident_id,
                        if spooled {
                            "kept for later"
                        } else {
                            "and LOST"
                        },
                        e
                    );
                    let now = Instant::now();
                    let wait = Wait::new(wait, over_limit, now);
                    self.waits()
                        .refused(&env.incident_id, env.severity, wait, now);
                    return wait.sent(now);
                }
                Err(
                    SendError::Transient(e) | SendError::Unreachable(e) | SendError::Undecided(e),
                ) => {
                    crate::warn!(
                        "alert call {}/3 for incident {} failed (attempt {}): {}",
                        env.seq,
                        env.incident_id,
                        attempt,
                        e
                    );
                }
            }
        }
        if spooled {
            crate::warn!(
                "alert call {}/3 for incident {} spooled for retry",
                env.seq,
                env.incident_id
            );
        }
        Sent::Failed
    }

    fn untold(&self) -> std::sync::MutexGuard<'_, Vec<String>> {
        self.untold.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The incidents this host contained itself for that no server has heard
    /// of yet, the newest last.
    pub fn untold_containments(&self) -> Vec<String> {
        self.untold().clone()
    }

    /// A server has taken this call.
    fn told(&self, incident: &str, seq: u8) {
        if seq == 3 {
            self.untold().retain(|i| i != incident);
        }
    }

    fn spooled(&self) -> Vec<SpooledCall> {
        std::fs::read_dir(&self.spool)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .filter_map(SpooledCall::read)
            .collect()
    }

    /// Deliver what the spool has of these incidents before anything else, as
    /// far as no server has heard of them: somebody is about to look for them.
    pub fn deliver_first(&self, incidents: &[String]) {
        let untold = self.untold_containments();
        let wanted: Vec<_> = incidents.iter().filter(|i| untold.contains(i)).collect();
        if wanted.is_empty() {
            return;
        }
        let since = Instant::now();
        while self.flushing.swap(true, Ordering::SeqCst) {
            if since.elapsed() > Duration::from_secs(20) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _until_done = Flushing(self.flushing.clone());
        let mut calls = self.spooled();
        calls.retain(|c| wanted.contains(&&c.incident));
        for i in by_incident(calls) {
            match self.flush_incident(&i) {
                Ok(_) | Err(SendError::Undecided(_)) => {}
                Err(_) => return,
            }
        }
    }

    /// `send_envelope`, but wait at most `limit` for it. The call is spooled
    /// first, so one that does not make it in time is delivered later.
    pub fn send_within(&self, env: &Envelope, limit: Duration) -> Sent {
        let (me, env) = (self.clone(), env.clone());
        crate::util::within(limit, move || me.send_envelope(&env)).unwrap_or_else(|| {
            crate::warn!("the server is slow: not waiting for it any longer");
            Sent::Failed
        })
    }

    /// `server_ips`, waiting at most `limit` for name resolution.
    pub fn server_ips_within(&self, limit: Duration) -> Vec<IpAddr> {
        let me = self.clone();
        crate::util::within(limit, move || me.server_ips()).unwrap_or_default()
    }

    /// `flush_spool` in the background (never two at once): a slow server
    /// must not hold up detection.
    pub fn flush_spool_in_background(&self) {
        if self.flushing.swap(true, Ordering::SeqCst) {
            return;
        }
        let me = self.clone();
        let flushing = Flushing(self.flushing.clone());
        std::thread::spawn(move || {
            let _until_done = flushing;
            me.flush_spool();
        });
    }

    /// Retry spooled calls: the most severe incidents first, of those the
    /// oldest, the calls of each in their order. An incident the server
    /// refuses for now is passed over; a server that cannot be reached ends
    /// it.
    pub fn flush_spool(&self) {
        let mut all = by_incident(self.spooled());
        let gone = over_limit(&mut all, SPOOL_MAX_FILES);
        self.drop_calls(gone);
        {
            let w = self.waits();
            all.sort_by_key(|i| {
                (
                    w.faulty.contains(&i.id),
                    std::cmp::Reverse(i.severity),
                    i.ts,
                )
            });
        }
        let mut failures = 0;
        for i in all {
            match self.flush_incident(&i) {
                Ok(true) => failures = 0,
                Ok(false) => {}
                Err(SendError::Transient(e) | SendError::Undecided(e)) => {
                    crate::warn!("spooled incident {} not taken: {}", i.id, e);
                    let mut w = self.waits();
                    if w.server_works(Instant::now()) {
                        w.faulty.insert(i.id);
                    }
                    failures += 1;
                    if failures >= FLUSH_FAILURES {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }

    /// Send what the spool has of one incident. Ok(true): all of it is
    /// settled. Ok(false): it has to wait.
    fn flush_incident(&self, i: &SpooledIncident) -> Result<bool, SendError> {
        let mut undecided = None;
        for c in &i.calls {
            let first = c.seq == 1;
            if self
                .waits()
                .waiting(&i.id, i.severity, first, Instant::now())
                .is_some()
            {
                return Ok(false);
            }
            let body = match std::fs::read(&c.path) {
                Ok(b) => b,
                // Delivered in the meantime.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    crate::error!("cannot read {}: {}", c.path.display(), e);
                    return Ok(false);
                }
            };
            match self.post(API_EVENTS, &body) {
                Ok(()) => {
                    self.told(&c.incident, c.seq);
                    crate::info!(
                        "delivered spooled alert call {}/3 of incident {}",
                        c.seq,
                        i.id
                    );
                    let _ = std::fs::remove_file(&c.path);
                }
                Err(SendError::Rejected(e)) => {
                    crate::error!("spooled alert rejected, dropping: {}", e);
                    let _ = std::fs::remove_file(&c.path);
                }
                Err(SendError::Refused(wait, e, over_limit)) => {
                    crate::warn!("spooled incident {} ({}) waits: {}", i.id, i.severity, e);
                    let now = Instant::now();
                    let wait = Wait::new(wait, over_limit, now);
                    self.waits().refused(&i.id, i.severity, wait, now);
                    return Ok(false);
                }
                // It waits for a server that is away. The one that refused
                // it may well take the others, above all the last: what
                // became of the host.
                Err(SendError::Undecided(e)) => undecided = Some(e),
                Err(e) => return Err(e),
            }
        }
        if let Some(e) = undecided {
            return Err(SendError::Undecided(e));
        }
        self.waits().faulty.remove(&i.id);
        Ok(true)
    }

    /// Give up on these, and note it for `take_dropped`.
    fn drop_calls(&self, gone: Vec<SpooledIncident>) {
        if gone.is_empty() {
            return;
        }
        let mut now = Dropped::default();
        let mut g = self.dropping();
        for i in &gone {
            for c in &i.calls {
                let _ = std::fs::remove_file(&c.path);
            }
            now.add(i);
            g.total.add(i);
        }
        g.last = Some(Instant::now());
        crate::error!(
            "more than {} alert calls are waiting: dropped {} of the least severe ({:?})",
            SPOOL_MAX_FILES,
            now.calls,
            now.incidents
        );
        self.keep_dropped(&g.total);
        let mut w = self.waits();
        for i in &gone {
            w.faulty.remove(&i.id);
        }
    }

    fn keep_dropped(&self, d: &Dropped) {
        let file = dropped_file(&self.spool);
        if d.calls == 0 {
            let _ = std::fs::remove_file(file);
        } else if let Ok(b) = serde_json::to_vec(d) {
            let _ = crate::util::write_private(&file, &b);
        }
    }

    /// Dropped calls to report now: once a server takes calls again, all
    /// that were dropped until then together, and at most once an hour.
    pub fn take_dropped(&self) -> Option<Dropped> {
        let accepted = self.waits().accepted?;
        let mut g = self.dropping();
        if g.total.calls == 0
            || g.last.is_some_and(|t| t >= accepted)
            || g.reported.is_some_and(|t| t.elapsed() < DROPPED_REPORT)
        {
            return None;
        }
        g.reported = Some(Instant::now());
        Some(std::mem::take(&mut g.total))
    }

    /// The report is on its way, or in the spool.
    pub fn dropped_reported(&self) {
        let g = self.dropping();
        self.keep_dropped(&g.total);
    }

    /// Send a heartbeat; returns the commands in the server's answer whose
    /// signature checks out under this agent's own key (others are dropped).
    pub fn heartbeat(&self, hb: &Heartbeat) -> Result<Vec<tripvex_common::Command>, String> {
        let body = serde_json::to_vec(hb).map_err(|e| e.to_string())?;
        let text = self
            .post_for_body(API_HEARTBEAT, &body)
            .map_err(SendError::why)?;
        let Some(key) = self.current_key() else {
            return Ok(Vec::new());
        };
        let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
        let list: Vec<tripvex_common::Command> =
            serde_json::from_value(v["commands"].clone()).unwrap_or_default();
        Ok(list
            .into_iter()
            .filter(|c| {
                let ok = sign::hmac_hex(key.key.as_bytes(), c.payload().as_bytes()) == c.sig;
                if !ok {
                    crate::error!("dropped a command with a bad signature (id {})", c.id);
                }
                ok
            })
            .collect())
    }

    pub fn command_result(&self, id: i64, status: &str, result: &str) -> Result<(), String> {
        let body = serde_json::to_vec(&tripvex_common::CommandResult {
            agent: self.agent.clone(),
            id,
            status: status.to_string(),
            result: result.to_string(),
        })
        .map_err(|e| e.to_string())?;
        self.post(tripvex_common::API_COMMAND_RESULT, &body)
            .map_err(SendError::why)
    }

    /// Register planted canary decoys (possibly none yet) and learn which
    /// kinds the server can catch being used.
    pub fn register_decoys(
        &self,
        decoys: &[tripvex_common::Decoy],
    ) -> Result<tripvex_common::DecoyConfig, String> {
        let reg = tripvex_common::DecoyRegistration {
            agent: self.agent.clone(),
            decoys: decoys.to_vec(),
        };
        let body = serde_json::to_vec(&reg).map_err(|e| e.to_string())?;
        let text = self
            .post_for_body(tripvex_common::API_DECOYS, &body)
            .map_err(SendError::why)?;
        let v: serde_json::Value = serde_json::from_str(&text)
            .map_err(|_| "unreadable decoy registration answer".to_string())?;
        serde_json::from_value(v["config"].clone())
            .map_err(|_| "unreadable decoy configuration".to_string())
    }

    /// Ask the server for its second opinion before containment. `timeout`
    /// bounds the whole attempt (name resolution, every address and every
    /// configured server): containment must never wait longer than that.
    pub fn review(
        &self,
        incident_id: &str,
        action: &tripvex_common::Action,
        timeout: Duration,
    ) -> Result<tripvex_common::ReviewDecision, String> {
        let (tx, rx) = std::sync::mpsc::channel();
        let (me, id, action) = (self.clone(), incident_id.to_string(), action.clone());
        std::thread::spawn(move || {
            let _ = tx.send(me.review_blocking(&id, &action, timeout));
        });
        rx.recv_timeout(timeout)
            .unwrap_or_else(|_| Err(format!("no answer within {}s", timeout.as_secs())))
    }

    fn review_blocking(
        &self,
        incident_id: &str,
        action: &tripvex_common::Action,
        timeout: Duration,
    ) -> Result<tripvex_common::ReviewDecision, String> {
        let req = tripvex_common::ReviewRequest {
            agent: self.agent.clone(),
            incident_id: incident_id.to_string(),
            action: action.clone(),
        };
        let body = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
        let until = Instant::now() + timeout;
        let mut last = "no server urls configured".to_string();
        let mut turns = self.servers(API_REVIEW);
        while let Some(turn) = turns.pop_front() {
            let left = until.saturating_duration_since(Instant::now());
            // (Too late for an answer: nobody would be waiting for it.)
            if left < Duration::from_millis(500) {
                break;
            }
            let headers = self.auth_headers(&body, false);
            match self.ask(turn, &mut turns, API_REVIEW, Some(left), &headers, &body) {
                Ok(r) if r.ok() => {
                    return serde_json::from_str(&r.body)
                        .map_err(|_| "unreadable review answer".to_string())
                }
                // An older server without the endpoint: no review to wait for.
                Ok(r) if r.status == 404 && !r.body.contains("no such incident") => {
                    return Ok(tripvex_common::ReviewDecision {
                        proceed: true,
                        status: "disabled".into(),
                        ..Default::default()
                    })
                }
                Ok(r) => last = format!("{} answered HTTP {}", turn.base, r.status),
                Err(e) => last = format!("{}: {}", turn.base, e),
            }
        }
        Err(last)
    }

    /// Addresses of the configured servers, kept reachable during isolation.
    /// Use these addresses for the servers while their names do not resolve
    /// (an isolated host has no DNS, also after a restart).
    pub fn remember_servers(&self, ips: &[IpAddr]) {
        for u in &self.urls {
            if let Ok(p) = tripvex_common::http::parse_url(u) {
                tripvex_common::http::remember(&p.host, p.port, ips);
            }
        }
    }

    pub fn server_ips(&self) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for u in &self.urls {
            if let Ok(p) = tripvex_common::http::parse_url(u) {
                if let Ok(addrs) = tripvex_common::http::resolve(&p.host, p.port) {
                    for a in addrs {
                        if !out.contains(&a.ip()) {
                            out.push(a.ip());
                        }
                    }
                }
            }
        }
        out
    }
}

/// A fresh incident id: 24 hex characters, unique per agent.
pub fn new_incident_id(agent_id: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seed = format!(
        "{}|{}|{}|{}",
        agent_id,
        nanos,
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    tripvex_common::sha256_hex(seed.as_bytes())[..24].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incident_ids_are_unique() {
        let a = new_incident_id("h");
        let b = new_incident_id("h");
        assert_eq!(a.len(), 24);
        assert_ne!(a, b);
    }

    #[test]
    fn where_servers_answer_from_is_noted_only_when_it_proves_something() {
        let own = |ip: IpAddr| ip.is_loopback();
        let (here, there): (IpAddr, IpAddr) =
            ("127.0.0.1".parse().unwrap(), "192.0.2.1".parse().unwrap());
        let d = std::env::temp_dir().join(format!("tripvex-here-{}", std::process::id()));
        let mut cfg = Config::default();
        cfg.agent.state_dir = d.clone();
        let after = |calls: &[(&str, Option<IpAddr>)]| {
            let disp = Dispatcher::new(&cfg).unwrap();
            for (base, peer) in calls {
                disp.note_answer(base, *peer, own);
            }
            let h = disp.heard();
            assert!(disp.heard().elsewhere.is_empty(), "told once");
            assert!(disp.heard_within(Duration::ZERO).here.is_empty(), "gone");
            (h.here.len(), h.elsewhere.len())
        };
        let name = "https://tripvex.example.com:8443";
        assert_eq!(after(&[]), (0, 0));
        assert_eq!(after(&[(name, Some(here)), (name, Some(here))]), (1, 0));
        // The name suddenly leads here: that it did not before is kept.
        assert_eq!(after(&[(name, Some(there)), (name, Some(here))]), (1, 1));
        assert_eq!(after(&[(name, Some(here)), (name, Some(there))]), (0, 1));
        assert_eq!(after(&[(name, None)]), (0, 0));
        // Plain http proves nothing about who answered...
        let plain = "http://tripvex.example.com";
        assert_eq!(after(&[(plain, Some(here)), (plain, Some(there))]), (0, 0));
        // ...but an address that answers from outside is not this machine's.
        assert_eq!(after(&[("http://192.0.2.1", Some(there))]), (0, 1));
        assert_eq!(after(&[("http://192.0.2.1", Some(here))]), (0, 0));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn retry_after_is_honoured_within_bounds() {
        let secs = |h: Option<&str>| retry_after(h).as_secs();
        assert_eq!(secs(Some("1800")), 1800);
        assert_eq!(secs(Some(" 3600 ")), 3600);
        assert_eq!(secs(Some("999999999")), RETRY_AFTER_MAX);
        assert_eq!(secs(Some("0")), 1);
        for h in [
            None,
            Some("Fri, 31 Dec 2027 23:59:59 GMT"),
            Some("-5"),
            Some(""),
        ] {
            assert_eq!(secs(h), RETRY_AFTER_DEFAULT, "{:?}", h);
        }
    }

    #[test]
    fn a_refusal_holds_back_what_would_be_refused_too_and_only_that() {
        let mut w = Waits::default();
        let t = Instant::now();
        let secs = Duration::from_secs;
        let wait = |n| Wait::new(secs(n), true, t);
        w.refused("m", Severity::Medium, wait(100), t);
        for (id, sev, first, waits) in [
            ("m", Severity::Medium, true, true),
            ("m", Severity::Medium, false, true),
            ("n", Severity::Medium, true, true),
            ("n", Severity::Low, true, true),
            ("n", Severity::High, true, false),
            ("n", Severity::Critical, true, false),
            // The rest of an incident that the server has.
            ("n", Severity::Low, false, false),
        ] {
            assert_eq!(
                w.waiting(id, sev, first, t).is_some(),
                waits,
                "{} {} {}",
                id,
                sev,
                first
            );
        }
        assert!(w
            .waiting("m", Severity::Medium, true, t + secs(100))
            .is_none());
        // A shorter wait does not end a longer one.
        w.refused("l", Severity::Low, wait(5), t);
        assert!(w.waiting("n", Severity::Low, true, t + secs(50)).is_some());
    }

    fn incident(id: &str, ts: u64, severity: Severity, calls: u8) -> SpooledIncident {
        let calls = (1..=calls)
            .map(|seq| SpooledCall {
                path: PathBuf::from("/nonexistent"),
                incident: id.into(),
                ts,
                seq,
                severity,
            })
            .collect();
        SpooledIncident {
            id: id.into(),
            severity,
            ts,
            calls,
        }
    }

    #[test]
    fn a_full_spool_gives_up_the_least_severe_then_the_oldest() {
        use Severity::{Critical, High, Low, Medium};
        let mut all = vec![
            incident("c-old", 1, Critical, 3),
            incident("h", 2, High, 3),
            incident("m-new", 9, Medium, 3),
            incident("m-old", 3, Medium, 1),
            incident("l", 8, Low, 3),
            incident("c-new", 10, Critical, 3),
        ];
        let ids = |v: &[SpooledIncident]| v.iter().map(|i| i.id.clone()).collect::<Vec<_>>();
        assert!(over_limit(&mut all, 16).is_empty());
        assert_eq!(ids(&over_limit(&mut all, 13)), ["l"]);
        // Whole incidents, even if that is one call more than needed.
        assert_eq!(ids(&over_limit(&mut all, 11)), ["m-old", "m-new"]);
        assert_eq!(ids(&over_limit(&mut all, 6)), ["h"]);
        assert_eq!(ids(&over_limit(&mut all, 5)), ["c-old"]);
        assert_eq!(ids(&all), ["c-new"]);
    }
}

#[cfg(test)]
mod key_tests {
    use super::*;
    use std::io::{Read, Write};

    fn fake_server(status: u16, enroll_status: u16) -> String {
        counting_server(status, enroll_status).0
    }

    /// Answers every request with `status` for normal calls and
    /// `enroll_status` for enrollment. Also returns the enrollment bodies.
    fn counting_server(status: u16, enroll_status: u16) -> (String, Arc<Mutex<Vec<String>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let enrollments = seen.clone();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { break };
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let code = if head.contains(API_ENROLL) {
                    enrollments.lock().unwrap().push(head.clone());
                    enroll_status
                } else {
                    status
                };
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 {} X\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{{\"ok\":false}}",
                        code
                    )
                    .as_bytes(),
                );
            }
        });
        (format!("http://{}", addr), seen)
    }

    fn agent(name: &str, url: &str, with_key: bool) -> (Dispatcher, PathBuf) {
        let d = std::env::temp_dir().join(format!("tripvex-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut cfg = Config::default();
        cfg.agent.id = "host-1".into();
        cfg.agent.state_dir = d.clone();
        cfg.server.token = "t".repeat(32);
        cfg.server.urls = vec![url.to_string()];
        if with_key {
            let key = AgentKey {
                agent_id: "host-1".into(),
                key: "k".repeat(64),
            };
            std::fs::write(d.join("agent.key"), serde_json::to_vec(&key).unwrap()).unwrap();
        }
        (Dispatcher::new(&cfg).unwrap(), d)
    }

    #[test]
    fn a_refused_agent_does_not_flood_the_server_with_enrollments() {
        let (url, seen) = counting_server(401, 409);
        let (disp, d) = agent("flood", &url, true);
        for _ in 0..4 {
            assert!(disp.post(API_HEARTBEAT, b"{}").is_err());
        }
        assert_eq!(seen.lock().unwrap().len(), 1);
        // ...but it does ask again, however often it was refused meanwhile.
        let t = disp.asked_at.load(Ordering::SeqCst);
        let asked = (0..1500).filter(|s| disp.may_ask(t + s)).count();
        assert_eq!(asked, 2, "after 600 and 1200 seconds");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A proxy's error page is not the server's word that it has no keys.
    #[test]
    fn a_proxys_404_does_not_switch_keys_off() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut s = s;
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let enroll = String::from_utf8_lossy(&buf[..n]).contains(API_ENROLL);
                let (code, body) = if enroll {
                    (404, "<html>Not Found</html>")
                } else {
                    (401, "{}")
                };
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        code,
                        body.len(),
                        body
                    )
                    .as_bytes(),
                );
            }
        });
        let (disp, d) = agent("proxy404", &url, true);
        assert!(disp.post(API_HEARTBEAT, b"{}").is_err());
        assert!(!disp.keys_off());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A server switched to `agent_auth = "shared"` refuses keys and issues
    /// none: the agent falls back to the token, without losing its key.
    #[test]
    fn a_server_without_keys_gets_the_shared_token_for_a_while() {
        assert!(says_no_keys(r#"{"ok":false,"error":"x"}"#, true));
        assert!(says_no_keys("", false) && !says_no_keys("", true));
        for b in ["<html>404 Not Found</html>", "{}"] {
            assert!(!says_no_keys(b, true) && !says_no_keys(b, false));
        }
        let (url, seen) = counting_server(401, 404);
        let (disp, d) = agent("shared", &url, true);
        assert!(disp.post(API_HEARTBEAT, b"{}").is_err());
        assert_eq!(seen.lock().unwrap().len(), 1);
        let auth = |d: &Dispatcher| d.auth_headers(b"x", false)[0].0.clone();
        assert_eq!(auth(&disp), "Authorization");
        assert!(disp.has_key() && d.join("agent.key").exists());
        let until = disp.keys_off_until.load(Ordering::Relaxed);
        assert!(
            until <= tripvex_common::now() + KEYS_OFF_SECS,
            "not for good"
        );
        // Later it tries its own key again.
        disp.keys_off_until.store(1, Ordering::Relaxed);
        assert_eq!(auth(&disp), sign::HDR_AGENT);
        // ...also when the clock was years ahead at that moment.
        let ahead = tripvex_common::now() + 100_000_000;
        disp.keys_off_until.store(ahead, Ordering::Relaxed);
        assert_eq!(auth(&disp), sign::HDR_AGENT);
        disp.asked_at.store(ahead, Ordering::SeqCst);
        assert!(disp.may_ask(tripvex_common::now()));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The proof is what lets this installation, and only it, ask again
    /// after a lost answer: it must survive a restart.
    #[test]
    fn the_enrollment_proof_is_kept() {
        let url = fake_server(401, 500);
        let (disp, d) = agent("proof", &url, false);
        let p = disp.enroll_proof();
        assert_eq!(p.len(), 64);
        assert_eq!(disp.enroll_proof(), p);
        let mut cfg = Config::default();
        cfg.agent.id = "host-1".into();
        cfg.agent.state_dir = d.clone();
        cfg.server.urls = vec![url];
        assert_eq!(Dispatcher::new(&cfg).unwrap().enroll_proof(), p);
        let _ = std::fs::remove_dir_all(&d);
    }

    fn spooled(d: &std::path::Path) -> usize {
        std::fs::read_dir(d)
            .unwrap()
            .flatten()
            .map(|e| {
                if e.path().is_dir() {
                    spooled(&e.path())
                } else {
                    usize::from(e.path().extension().is_some_and(|x| x == "json"))
                }
            })
            .sum()
    }

    /// enrollment = "approval": the server answers 202 until an administrator
    /// approves; the agent keeps asking and keeps any key it has.
    #[test]
    fn waiting_for_approval_is_not_a_key() {
        let (url, seen) = counting_server(401, 202);
        let (disp, d) = agent("approval", &url, false);
        let e = disp.enroll().unwrap_err();
        assert!(e.contains("approve"), "{}", e);
        assert!(!disp.has_key());
        assert!(disp.enroll().is_err());
        assert_eq!(seen.lock().unwrap().len(), 2, "asks again each time");
        let _ = std::fs::remove_dir_all(d);

        let (disp, d) = agent("approval-key", &url, true);
        assert!(disp.post(API_HEARTBEAT, b"{}").is_err());
        assert!(disp.has_key(), "the key is kept while waiting");
        let _ = std::fs::remove_dir_all(d);
    }

    /// A load balancer without a backend answers 404 for a while: an alert
    /// must be kept, not dropped as refused.
    #[test]
    fn a_404_keeps_the_alert_for_later() {
        let url = fake_server(404, 409);
        let (disp, d) = agent("404", &url, true);
        let e = Envelope {
            incident_id: "inc-0123456789abcdef".into(),
            phase: tripvex_common::Phase::Detected,
            seq: 1,
            ts: 1,
            agent: disp.agent.clone(),
            severity: Severity::High,
            summary: "s".into(),
            findings: vec![],
            context: None,
            action: None,
            test: false,
        };
        assert_eq!(disp.send_envelope(&e), Sent::Failed);
        assert_eq!(spooled(&d), 1);
        // Never two flushes at once...
        let (ok, _) = counting_server(200, 409);
        let mut good = disp.clone();
        good.urls = vec![ok];
        good.flushing.store(true, Ordering::SeqCst);
        good.flush_spool_in_background();
        std::thread::sleep(std::time::Duration::from_millis(400));
        assert_eq!(spooled(&d), 1);
        // ...and the next one delivers.
        good.flushing.store(false, Ordering::SeqCst);
        good.flush_spool_in_background();
        for _ in 0..50 {
            if spooled(&d) == 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert_eq!(spooled(&d), 0);
        for _ in 0..50 {
            if !good.flushing.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(
            !good.flushing.load(Ordering::SeqCst),
            "ready for the next flush"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    fn call(d: &Dispatcher, id: &str, ts: u64, seq: u8, sev: Severity) -> Envelope {
        Envelope {
            incident_id: id.into(),
            phase: tripvex_common::Phase::Detected,
            seq,
            ts,
            agent: d.agent.clone(),
            severity: sev,
            summary: "s".into(),
            findings: vec![],
            context: None,
            action: None,
            test: false,
        }
    }

    #[test]
    fn a_containment_is_untold_until_its_call_is_delivered() {
        use tripvex_common::ResponseKind;
        let (down, d) = agent("untold", "http://127.0.0.1:1", true);
        let mut e = call(&down, "contained", 1, 3, Severity::Critical);
        e.phase = tripvex_common::Phase::Action;
        let mut a = tripvex_common::Action {
            response: tripvex_common::ResponseKind::Isolate,
            ..Default::default()
        };
        e.action = Some(a.clone());
        down.send_envelope(&e);
        // Its other calls, an alert and a dry run do not count.
        down.send_envelope(&call(&down, "contained", 1, 2, Severity::Critical));
        a.dry_run = true;
        e.incident_id = "dry".into();
        e.action = Some(a.clone());
        down.send_envelope(&e);
        a.dry_run = false;
        a.response = tripvex_common::ResponseKind::Alert;
        e.incident_id = "alerted".into();
        e.action = Some(a);
        down.send_envelope(&e);
        a = e.action.clone().unwrap();
        a.response = ResponseKind::Isolate;
        e.incident_id = "exercise".into();
        e.test = true;
        e.action = Some(a);
        down.send_envelope(&e);
        e.test = false;
        assert_eq!(down.untold_containments(), ["contained"]);

        // One that the spool cannot keep is remembered all the same.
        let mut full = down.clone();
        full.spool = d.join("missing");
        e.incident_id = "unkept".into();
        e.action.as_mut().unwrap().response = ResponseKind::Shutdown;
        full.send_envelope(&e);
        assert_eq!(down.untold_containments(), ["contained", "unkept"]);

        // After a restart: what the spool has, in its order.
        e.incident_id = "before".into();
        e.ts = 0;
        down.send_envelope(&e);
        let mut cfg = Config::default();
        cfg.agent.id = "host-1".into();
        cfg.agent.state_dir = d.clone();
        cfg.server.token = "t".repeat(32);
        cfg.server.urls = vec!["http://127.0.0.1:1".into()];
        let again = Dispatcher::new(&cfg).unwrap();
        assert_eq!(again.untold_containments(), ["before", "contained"]);

        // The ones somebody is about to look for go first, and only those.
        let (url, seen) = judging_server(|_, _| (200, None));
        let up = on(&again, url);
        up.deliver_first(&["contained".into(), "never heard of".into()]);
        assert_eq!(up.untold_containments(), ["before"]);
        let calls = |seen: &Calls| seen.lock().unwrap().clone();
        assert_eq!(
            calls(&seen),
            [("contained".into(), 2), ("contained".into(), 3)]
        );
        up.deliver_first(&["contained".into()]);
        assert_eq!(calls(&seen).len(), 2, "already told");
        up.send_envelope(&call(&up, "before", 1, 2, Severity::Critical));
        assert_eq!(up.untold_containments(), ["before"], "only its evidence");
        up.flush_spool();
        assert!(up.untold_containments().is_empty());
        e.incident_id = "at once".into();
        assert!(matches!(up.send_envelope(&e), Sent::Delivered));
        assert!(up.untold_containments().is_empty());
        let _ = std::fs::remove_dir_all(d);
    }

    type Calls = Arc<Mutex<Vec<(String, u64)>>>;

    /// A server that answers each incident call by `answer(incident, seq)`
    /// (status, Retry-After), and notes the calls it was sent.
    fn judging_server(
        answer: impl Fn(&str, u64) -> (u16, Option<u32>) + Send + 'static,
    ) -> (String, Calls) {
        let seen: Calls = Arc::default();
        let calls = seen.clone();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let mut text = String::new();
                let mut buf = [0u8; 8192];
                // The head and the body may come apart.
                let v: serde_json::Value = loop {
                    let n = s.read(&mut buf).unwrap_or(0);
                    text.push_str(&String::from_utf8_lossy(&buf[..n]));
                    let body = text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                    match serde_json::from_str(body) {
                        Ok(v) => break v,
                        Err(_) if n == 0 => break Default::default(),
                        Err(_) => {}
                    }
                };
                let id = v["incident_id"].as_str().unwrap_or_default().to_string();
                let seq = v["seq"].as_u64().unwrap_or(0);
                let (status, after) = answer(&id, seq);
                calls.lock().unwrap().push((id, seq));
                let after = after.map_or(String::new(), |a| format!("Retry-After: {}\r\n", a));
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 {} X\r\n{}Content-Length: 0\r\n\r\n",
                        status, after
                    )
                    .as_bytes(),
                );
            }
        });
        (url, seen)
    }

    fn taken(c: &Calls) -> Vec<String> {
        std::mem::take(&mut *c.lock().unwrap())
            .into_iter()
            .map(|(id, seq)| format!("{}{}", id, seq))
            .collect()
    }

    /// Spool these (incident, ts, seq, severity) while the server is down.
    fn spool(down: &Dispatcher, calls: &[(&str, u64, u8, Severity)]) {
        for (id, ts, seq, sev) in calls {
            assert_eq!(
                down.send_envelope(&call(down, id, *ts, *seq, *sev)),
                Sent::Failed
            );
        }
    }

    fn on(down: &Dispatcher, url: String) -> Dispatcher {
        let mut up = down.clone();
        up.urls = vec![url];
        up
    }

    /// A server whose machine takes connections, but where nobody is: a frozen
    /// one, or one behind a firewall that swallows packets. Counts them.
    fn frozen_server() -> (String, Arc<AtomicU64>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}", l.local_addr().unwrap());
        let count = Arc::new(AtomicU64::new(0));
        let asked = count.clone();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for s in l.incoming() {
                held.push(s);
                asked.fetch_add(1, Ordering::SeqCst);
            }
        });
        (url, count)
    }

    #[test]
    fn a_server_that_does_not_answer_is_waited_for_once() {
        let (frozen, asked) = frozen_server();
        let (up, seen) = judging_server(|_, _| (200, None));
        let (mut disp, d) = agent("absent", &frozen, true);
        disp.urls.push(up);
        let start = Instant::now();
        for seq in 1..=3 {
            let c = call(&disp, "crit", 1, seq, Severity::Critical);
            assert_eq!(disp.send_envelope(&c), Sent::Delivered);
        }
        let took = start.elapsed();
        assert_eq!(taken(&seen), ["crit1", "crit2", "crit3"]);
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert!(took >= REACH && took < REACH * 2, "took {:?}", took);
        // A heartbeat looks whether it is back, whatever that takes.
        assert!(disp.post(API_HEARTBEAT, b"{}").is_ok());
        assert_eq!(asked.load(Ordering::SeqCst), 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Takes connections at once, but is ready for the first one only after
    /// `after`; answers 200.
    fn slow_server(after: Duration) -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                std::thread::sleep(after);
                let _ = s.read(&mut [0u8; 65536]);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
            }
        });
        url
    }

    /// The second server says that the call is no good (a proxy's limit, say),
    /// the first one cannot be asked: it may take it, so the call is kept.
    #[test]
    fn a_call_is_not_dropped_while_a_server_has_not_seen_it() {
        for refused in [400, 403, 413] {
            let (picky, seen) = judging_server(move |_, _| (refused, None));
            let gone = "http://127.0.0.1:1".to_string();
            let (mut disp, d) = agent(&format!("unseen-{}", refused), &gone, true);
            let c = call(&disp, "crit", 1, 1, Severity::Critical);
            for urls in [[gone.clone(), picky.clone()], [picky.clone(), gone.clone()]] {
                disp.urls = urls.to_vec();
                assert_eq!(disp.send_envelope(&c), Sent::Failed);
                assert_eq!(spooled(&d), 1);
            }
            // Everybody has seen it: it will never be taken.
            disp.urls = vec![picky.clone(), picky];
            assert_eq!(disp.send_envelope(&c), Sent::Failed);
            assert_eq!(spooled(&d), 0);
            assert!(!taken(&seen).is_empty());
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// The server that is there refuses one call for good. It still gets the
    /// others, above all the last: what became of the host.
    #[test]
    fn a_refused_call_does_not_hold_up_the_rest_of_its_incident() {
        let (picky, seen) = judging_server(|_, seq| (if seq == 2 { 413 } else { 200 }, None));
        let gone = "http://127.0.0.1:1".to_string();
        let (mut disp, d) = agent("rest", &gone, true);
        for id in ["one", "two"] {
            for seq in 1..=3 {
                let mut c = call(&disp, id, 1, seq, Severity::Critical);
                c.action = Some(tripvex_common::Action {
                    response: tripvex_common::ResponseKind::Isolate,
                    ..Default::default()
                });
                assert_eq!(disp.send_envelope(&c), Sent::Failed);
            }
        }
        disp.urls = vec![gone.clone(), picky.clone()];
        disp.deliver_first(&["one".into(), "two".into()]);
        // (Which incident comes first is not settled.)
        let mut seen = taken(&seen);
        seen.sort_by_key(|c| c.starts_with("two"));
        assert_eq!(seen, ["one1", "one2", "one3", "two1", "two2", "two3"]);
        assert!(disp.untold_containments().is_empty());
        assert_eq!(spooled(&d), 2);
        // Nobody is left who may take them.
        disp.urls = vec![picky];
        disp.flush_spool();
        assert_eq!(spooled(&d), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An answer may take longer than it takes to see that somebody is there.
    #[test]
    fn a_server_that_is_slow_to_answer_is_heard_out() {
        let (mut disp, d) = agent("slow", &slow_server(REACH + WAITED), true);
        let (up, seen) = judging_server(|_, _| (200, None));
        disp.urls.push(up);
        let c = call(&disp, "crit", 1, 1, Severity::Critical);
        assert_eq!(disp.send_envelope(&c), Sent::Delivered);
        assert!(taken(&seen).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Somebody is there, but behind a slow way: once nobody else took the
    /// call, there is all the time for it.
    #[test]
    fn a_server_that_is_slow_to_reach_gets_the_call_all_the_same() {
        let (slow, asked) = frozen_server();
        let (gone, _) = judging_server(|_, _| (500, None));
        let (mut disp, d) = agent("slow-to-reach", &slow, true);
        disp.urls.push(gone);
        let start = Instant::now();
        assert!(disp
            .post(tripvex_common::API_COMMAND_RESULT, b"{}")
            .is_err());
        assert_eq!(asked.load(Ordering::SeqCst), 2);
        assert!(start.elapsed() >= REACH + disp.timeout);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Both are there and neither answers in time, as when their database takes
    /// no writes for a while. Neither is slow to reach: no second turn.
    #[test]
    fn servers_that_are_there_and_do_not_answer_are_asked_once() {
        let stalled = || {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", l.local_addr().unwrap());
            let count = Arc::new(AtomicU64::new(0));
            let asked = count.clone();
            std::thread::spawn(move || {
                let mut held = Vec::new();
                for mut s in l.incoming().flatten() {
                    let _ = s.read(&mut [0u8; 65536]);
                    held.push(s);
                    asked.fetch_add(1, Ordering::SeqCst);
                }
            });
            (url, count)
        };
        let ((a, asked_a), (b, asked_b)) = (stalled(), stalled());
        let (mut disp, d) = agent("stalled", &a, true);
        disp.urls.push(b);
        disp.client = disp.client.clone().with_timeout(REACH + WAITED);
        let start = Instant::now();
        assert!(disp.post(API_EVENTS, b"{}").is_err());
        assert!(start.elapsed() < (REACH + WAITED) * 3);
        let asked = [&asked_a, &asked_b].map(|n| n.load(Ordering::SeqCst));
        assert_eq!(asked, [1, 1]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A call that went unanswered long ago does not make more of a heartbeat
    /// that does now.
    #[test]
    fn what_a_server_did_long_ago_does_not_count() {
        let (a, b) = ("http://127.0.0.1:1", "http://127.0.0.1:2");
        let (mut disp, d) = agent("long-ago", a, true);
        disp.urls.push(b.to_string());
        disp.absent_for = Duration::from_secs(1);
        let first = |disp: &Dispatcher| disp.servers(API_EVENTS)[0].base.to_string();
        disp.note_presence(a, API_EVENTS, None, WAITED);
        assert_eq!(first(&disp), b);
        // An answered heartbeat is not enough after that...
        disp.note_presence(a, API_HEARTBEAT, Some(200), Duration::ZERO);
        assert_eq!(first(&disp), b);
        std::thread::sleep(disp.absent_for + Duration::from_millis(50));
        assert_eq!(first(&disp), a);
        // ... but it is when only a heartbeat went unanswered since.
        disp.note_presence(a, API_HEARTBEAT, None, WAITED);
        assert_eq!(first(&disp), b);
        disp.note_presence(a, API_HEARTBEAT, Some(200), Duration::ZERO);
        assert_eq!(first(&disp), a);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The first server may be slow to reach and the second one gone. The first
    /// has its second turn soon enough for a call that has ten seconds.
    #[test]
    fn nobody_has_all_the_time_before_everybody_was_asked() {
        let ((a, asked_a), (b, asked_b)) = (frozen_server(), frozen_server());
        let (mut disp, d) = agent("round", &a, true);
        disp.urls.push(b);
        let asking = std::thread::spawn(move || disp.post(API_EVENTS, b"{}").is_err());
        std::thread::sleep(REACH * 2 + WAITED);
        let asked = [&asked_a, &asked_b].map(|n| n.load(Ordering::SeqCst));
        assert_eq!(asked, [2, 1]);
        assert!(asking.join().unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }

    fn ask_for_review(
        disp: &Dispatcher,
        secs: u64,
    ) -> (Result<tripvex_common::ReviewDecision, String>, Duration) {
        let start = Instant::now();
        let r = disp.review("crit", &Default::default(), Duration::from_secs(secs));
        (r, start.elapsed())
    }

    #[test]
    fn the_second_server_is_asked_for_the_review_in_time() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let up = format!("http://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let _ = s.read(&mut [0u8; 8192]);
                let body = r#"{"proceed":false,"reason":"held","status":"fleet_brake"}"#;
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    )
                    .as_bytes(),
                );
            }
        });
        let (frozen, asked) = frozen_server();
        let (mut disp, d) = agent("review-second", &frozen, true);
        disp.urls.push(up);
        let (r, took) = ask_for_review(&disp, 20);
        assert_eq!(r.unwrap().reason, "held");
        assert!(took < REACH * 3, "took {:?}", took);
        // Known by now: not asked first again.
        assert_eq!(ask_for_review(&disp, 20).0.unwrap().reason, "held");
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A server that is slow to reach is not given up for one that is gone:
    /// it gets the rest of the time. But nobody is asked again and again.
    #[test]
    fn a_review_uses_the_time_there_is() {
        let (slow, asked) = frozen_server();
        let (mut disp, d) = agent("review-slow", &slow, true);
        disp.urls.push("http://127.0.0.1:1".into());
        // Two seconds, then all the rest: there is nobody else.
        let nearly = |secs| Duration::from_secs(secs) - Duration::from_millis(600);
        let (r, took) = ask_for_review(&disp, 9);
        assert!(r.is_err());
        assert_eq!(asked.load(Ordering::SeqCst), 2);
        assert!(took >= nearly(9), "gave up after {:?}", took);
        // The only server is waited for all along.
        disp.urls.truncate(1);
        let (r, took) = ask_for_review(&disp, 7);
        assert!(r.is_err());
        assert_eq!(asked.load(Ordering::SeqCst), 3);
        assert!(took >= nearly(7), "gave up after {:?}", took);

        let (refusing, seen) = judging_server(|_, _| (403, None));
        disp.urls = vec![refusing.clone(), refusing];
        assert!(ask_for_review(&disp, 7).0.is_err());
        assert_eq!(taken(&seen).len(), 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn whoever_did_not_answer_comes_last() {
        let (mut disp, d) = agent("order", "a", true);
        disp.urls = ["a", "b", "c"].map(String::from).to_vec();
        let order = |api: &str| {
            let servers = disp.servers(api).into_iter();
            // An exclamation mark: has the whole timeout.
            servers
                .map(|t| format!("{}{}", t.base, if t.quick { "" } else { "!" }))
                .collect::<Vec<_>>()
                .join(" ")
        };
        // (Each time after a wait.)
        let note = |u: &str, api: &str, status| disp.note_presence(u, api, status, WAITED);
        assert_eq!(order(API_EVENTS), "a b c");
        note("a", API_HEARTBEAT, None);
        assert_eq!(order(API_EVENTS), "b c a");
        assert_eq!(order(API_REVIEW), "b c a");
        // Looks whether it is back, and has the time to.
        assert_eq!(order(API_HEARTBEAT), "a! b! c!");
        note("a", API_HEARTBEAT, Some(200));
        assert_eq!(order(API_EVENTS), "a b c");
        // A server without its database takes a heartbeat, but no incident.
        for lost in [None, Some(500), Some(408)] {
            note("a", API_EVENTS, lost);
            note("a", API_HEARTBEAT, None);
            note("a", API_HEARTBEAT, Some(200));
            assert_eq!(order(API_EVENTS), "b c a");
            note("a", API_EVENTS, Some(200));
            assert_eq!(order(API_EVENTS), "a b c");
        }
        // A refusal is an answer too.
        for s in [401, 404, 429] {
            note("b", API_EVENTS, Some(s));
        }
        // Who says no at once keeps its place: this may be the machine of that
        // server, which must hear its answer to know (`note_answer`); or one
        // call it fails on.
        for s in [None, Some(500)] {
            disp.note_presence("a", API_EVENTS, s, Duration::from_millis(10));
        }
        assert_eq!(order(API_EVENTS), "a b c");
        // Only one may be there: nobody to hurry for.
        note("c", API_EVENTS, None);
        note("a", API_EVENTS, None);
        assert_eq!(order(API_EVENTS), "b! a c");
        // Nobody answers: as if nothing were known.
        note("b", API_EVENTS, None);
        assert_eq!(order(API_EVENTS), "a b c");
        // Not for good: nothing else would clear it.
        if let Some(long_ago) = Instant::now().checked_sub(ABSENT_FOR) {
            note("b", API_EVENTS, Some(200));
            assert_eq!(order(API_EVENTS), "b! a c");
            for a in disp.absent().values_mut() {
                a.at = long_ago;
            }
            assert_eq!(order(API_EVENTS), "a b c");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_refused_low_call_does_not_hold_up_a_critical_one() {
        use Severity::{Critical, High, Low};
        let (url, seen) = judging_server(|id, _| match id {
            "low" | "low2" => (429, Some(1800)),
            _ => (200, None),
        });
        let (down, d) = agent("behind", "http://127.0.0.1:1", true);
        spool(
            &down,
            &[
                ("low", 1, 1, Low),
                ("low", 1, 2, Low),
                ("low2", 2, 1, Low),
                // Its first call was delivered before.
                ("begun", 3, 2, Low),
                ("high", 4, 1, High),
                // The clock was put back in the middle of it.
                ("crit", 9, 1, Critical),
                ("crit", 5, 2, Critical),
                ("crit", 5, 3, Critical),
            ],
        );
        let up = on(&down, url);
        up.flush_spool();
        // One refusal is enough to know about the other low one.
        assert_eq!(
            taken(&seen),
            ["crit1", "crit2", "crit3", "high1", "low1", "begun2"]
        );
        assert_eq!(spooled(&d), 3);
        up.flush_spool();
        assert!(taken(&seen).is_empty(), "not before Retry-After");
        // Nor a new one of that kind, nor the rest of a refused one; but a
        // new critical one is always tried.
        assert_eq!(
            up.send_envelope(&call(&up, "low3", 6, 1, Low)),
            Sent::Refused
        );
        assert_eq!(
            up.send_envelope(&call(&up, "low3", 6, 2, Low)),
            Sent::Refused
        );
        assert_eq!(
            up.send_envelope(&call(&up, "crit4", 7, 1, Critical)),
            Sent::Delivered
        );
        assert_eq!(taken(&seen), ["crit41"]);
        // The time is up: in order, and nothing is lost.
        *up.waits() = Waits::default();
        let (url, seen) = judging_server(|_, _| (200, None));
        on(&up, url).flush_spool();
        assert_eq!(taken(&seen), ["low1", "low2", "low21", "low31", "low32"]);
        assert_eq!(spooled(&d), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_refused_critical_incident_is_kept_whole() {
        let (url, seen) = judging_server(|_, _| (429, Some(60)));
        let (disp, d) = agent("refused", &url, true);
        for seq in 1..=3 {
            let c = call(&disp, "crit", 1, seq, Severity::Critical);
            assert_eq!(disp.send_envelope(&c), Sent::Refused);
        }
        assert_eq!(taken(&seen), ["crit1"], "asked once, not twice for each");
        assert_eq!(spooled(&d), 3);
        // A server that is only full counts for more than one that is down.
        let mut two = disp.clone();
        two.urls.push("http://127.0.0.1:1".into());
        *two.waits() = Waits::default();
        let c = call(&two, "other", 2, 1, Severity::Critical);
        assert_eq!(two.send_envelope(&c), Sent::Refused);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn each_wait_keeps_its_reason() {
        let (mut w, now) = (Waits::default(), Instant::now());
        let wait = |secs, limit| Wait::new(Duration::from_secs(secs), limit, now);
        w.refused("full", Severity::Medium, wait(100, true), now);
        w.refused("proxy", Severity::Low, wait(60, false), now);
        let at = |id: &str, s, t| w.waiting(id, s, true, t).map(|w| w.sent(t));
        let why = |id: &str, s| at(id, s, now);
        assert_eq!(why("full", Severity::Medium), Some(Sent::Refused));
        assert_eq!(why("proxy", Severity::Low), Some(Sent::Failed));
        assert_eq!(why("another", Severity::Low), Some(Sent::Refused));
        assert_eq!(why("another", Severity::High), None);
        // The proxy is away for longer than the limit holds.
        w.refused("long", Severity::High, wait(3600, false), now);
        let at = |t: u64| {
            let t = now + Duration::from_secs(t);
            w.waiting("another", Severity::Medium, true, t)
                .map(|w| w.sent(t))
        };
        assert_eq!(at(50), Some(Sent::Refused));
        assert_eq!(at(200), Some(Sent::Failed));
        assert_eq!(at(3600), None);
    }

    /// A proxy's maintenance page is a server that cannot be reached, which
    /// `review_unreachable` is about, not one that this host has overrun.
    #[test]
    fn a_maintenance_page_is_not_the_hourly_limit() {
        let (url, seen) = judging_server(|_, _| (503, Some(60)));
        let (disp, d) = agent("maintenance", &url, true);
        for seq in 1..=2 {
            let c = call(&disp, "crit", 1, seq, Severity::Critical);
            assert_eq!(disp.send_envelope(&c), Sent::Failed);
        }
        assert_eq!(taken(&seen), ["crit1"], "it still waits as long as asked");
        assert_eq!(spooled(&d), 2);
        // With another server that does know this host to be over its limit,
        // the order does not matter.
        let (full, _seen) = judging_server(|_, _| (429, Some(60)));
        for urls in [[url.clone(), full.clone()], [full, url.clone()]] {
            let mut two = disp.clone();
            two.urls = urls.to_vec();
            *two.waits() = Waits::default();
            let c = call(&two, "both", 2, 1, Severity::Critical);
            assert_eq!(two.send_envelope(&c), Sent::Refused);
        }
        // The shortest wait counts: the other may be back by then.
        let (long, _seen) = judging_server(|_, _| (503, Some(3600)));
        for urls in [[url.clone(), long.clone()], [long, url]] {
            let mut two = disp.clone();
            two.urls = urls.to_vec();
            let Err(SendError::Refused(wait, _, false)) = two.post(API_EVENTS, b"{}") else {
                panic!("not refused");
            };
            assert_eq!(wait.as_secs(), 60);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A call that breaks the server must not keep the others waiting.
    #[test]
    fn a_call_the_server_fails_on_goes_last() {
        let (url, seen) = judging_server(|id, _| match id {
            "ok" => (200, None),
            _ => (500, None),
        });
        let (down, d) = agent("faulty", "http://127.0.0.1:1", true);
        let bad: Vec<String> = (0..FLUSH_FAILURES).map(|i| format!("bad{}", i)).collect();
        for b in &bad {
            spool(&down, &[(b, 1, 1, Severity::Critical)]);
        }
        spool(&down, &[("ok", 2, 1, Severity::Low)]);
        let up = on(&down, url);
        up.flush_spool();
        assert_eq!(taken(&seen).len(), FLUSH_FAILURES, "gives up for now");
        // Nothing says yet that it is not the server; a heartbeat does.
        up.waits().accepted = Some(Instant::now());
        up.flush_spool();
        up.flush_spool();
        assert!(taken(&seen).contains(&"ok1".to_string()));
        assert_eq!(spooled(&d), FLUSH_FAILURES);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The spool of a 0.4 agent has no severity in its file names.
    #[test]
    fn calls_spooled_before_the_upgrade_are_sent_by_severity_too() {
        let (url, seen) = judging_server(|_, _| (200, None));
        let (down, d) = agent("oldspool", "http://127.0.0.1:1", true);
        for (id, ts, sev) in [("aa", 1, Severity::Low), ("bb", 2, Severity::Critical)] {
            let e = call(&down, id, ts, 1, sev);
            let f = d.join("spool").join(format!("{:012}-{}-1.json", ts, id));
            std::fs::write(f, serde_json::to_vec(&e).unwrap()).unwrap();
        }
        down.flush_spool();
        assert!(d.join("spool/000000000002-bb-1-critical.json").exists());
        on(&down, url).flush_spool();
        assert_eq!(taken(&seen), ["bb1", "aa1"]);
        assert_eq!(spooled(&d), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_full_spool_keeps_the_critical_calls() {
        use Severity::{Critical, Low};
        let (mut down, d) = agent("full", "http://127.0.0.1:1", true);
        // Nobody to ask: Windows takes two seconds to refuse a connection.
        down.urls.clear();
        for i in 0..(SPOOL_MAX_FILES as u64 + 20) {
            let sev = if i < 10 { Critical } else { Low };
            down.send_envelope(&call(&down, &format!("{:04x}", i), i, 1, sev));
        }
        down.flush_spool();
        let left: Vec<String> = std::fs::read_dir(d.join("spool"))
            .unwrap()
            .flatten()
            .map(|e| std::fs::read_to_string(e.path()).unwrap())
            .collect();
        assert_eq!(left.len(), SPOOL_MAX_FILES);
        let critical = left.iter().filter(|t| t.contains("\"critical\"")).count();
        assert_eq!(critical, 10);
        // Reported once a server takes calls again, and only once; a restart
        // in between does not lose it.
        assert_eq!(down.take_dropped(), None, "nobody to tell");
        let mut cfg = Config::default();
        cfg.agent.state_dir = d.clone();
        let again = Dispatcher::new(&cfg).unwrap();
        again.waits().accepted = Some(Instant::now());
        let got = again.take_dropped().unwrap();
        assert_eq!((got.calls, got.first_ts, got.last_ts), (20, 10, 29));
        assert_eq!(got.incidents["low"], 20);
        assert_eq!(again.take_dropped(), None);
        again.dropped_reported();
        let after = Dispatcher::new(&cfg).unwrap();
        after.waits().accepted = Some(Instant::now());
        assert_eq!(after.take_dropped(), None);
        let f = crate::detect::apply_rule_overrides(&cfg, vec![dropped_report(&got)]);
        assert_eq!(f[0].severity, Severity::High, "not filtered out");
        assert_eq!(f[0].evidence["incidents"], "20 low");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A 401 is not proof the key is dead (clock skew, a server that has not
    /// seen the enrollment yet). When re-enrolling is refused, the key must
    /// survive, or the agent is locked out until an admin resets it.
    #[test]
    fn a_refused_call_does_not_destroy_the_key() {
        let d = std::env::temp_dir().join(format!("tripvex-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut cfg = Config::default();
        cfg.agent.id = "host-1".into();
        cfg.agent.state_dir = d.clone();
        cfg.server.token = "t".repeat(32);
        cfg.server.urls = vec![fake_server(401, 409)];
        let key = AgentKey {
            agent_id: "host-1".into(),
            key: "k".repeat(64),
        };
        std::fs::write(d.join("agent.key"), serde_json::to_vec(&key).unwrap()).unwrap();
        let disp = Dispatcher::new(&cfg).unwrap();
        assert!(disp.has_key());
        assert!(disp.post(API_HEARTBEAT, b"{}").is_err());
        assert!(disp.has_key(), "the key was thrown away after one 401");
        assert!(
            d.join("agent.key").exists(),
            "the key file was deleted after one 401"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
