//! Alert delivery: the three API calls per incident, heartbeats, and an
//! on-disk spool so nothing is lost when the server is unreachable or the
//! host goes down mid-incident.

use crate::config::Config;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tripvex_common::http::HttpClient;
use tripvex_common::{
    sign, AgentInfo, AgentKey, EnrollRequest, Envelope, Heartbeat, API_ENROLL, API_EVENTS,
    API_HEARTBEAT,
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

#[derive(Clone)]
pub struct Dispatcher {
    urls: Vec<String>,
    token: String,
    client: HttpClient,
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
    /// Where the servers with a host name have answered from in this run.
    answers: Arc<Mutex<HashMap<String, Answers>>>,
}

/// Where one server name has answered from, over TLS (so with the server's
/// certificate).
#[derive(Clone, Copy, Debug, Default)]
struct Answers {
    here: bool,
    elsewhere: bool,
}

impl Answers {
    /// Only ever from this machine. A name that also answered from elsewhere
    /// proves nothing: whoever answers for DNS can point it back here.
    fn only_here(self) -> bool {
        self.here && !self.elsewhere
    }
}

enum SendError {
    /// Worth retrying later (network trouble, 5xx, 429).
    Transient(String),
    /// The server understood and refused; retrying cannot help.
    Rejected(String),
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
            urls: cfg
                .server
                .urls
                .iter()
                .map(|u| u.trim_end_matches('/').to_string())
                .collect(),
            token: cfg.server.token.clone(),
            client,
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
        if !u.https {
            // Anyone can answer a plain http call.
            return;
        }
        let mut g = self.answers.lock().unwrap_or_else(|p| p.into_inner());
        let a = g.entry(u.host).or_default();
        if own(peer) {
            a.here = true;
        } else {
            a.elsewhere = true;
        }
    }

    /// Does one of the servers answer from this very machine?
    pub fn answered_here(&self) -> bool {
        let g = self.answers.lock().unwrap_or_else(|p| p.into_inner());
        g.values().any(|a| a.only_here())
    }

    fn current_key(&self) -> Option<AgentKey> {
        self.key.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn keys_off(&self) -> bool {
        tripvex_common::now() < self.keys_off_until.load(Ordering::Relaxed)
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
        for base in &self.urls {
            let headers = self.auth_headers(&body, true);
            match self
                .client
                .post_json(&format!("{}{}", base, API_ENROLL), &headers, &body)
            {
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
        now.saturating_sub(last) >= REASK_SECS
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
        let mut last = SendError::Transient("no server urls configured".into());
        let mut reenrolled = false;
        for base in &self.urls {
            let mut attempt = 0;
            loop {
                attempt += 1;
                let used = self.current_key();
                let headers = self.auth_headers(body, false);
                match self
                    .client
                    .post_json(&format!("{}{}", base, api), &headers, body)
                {
                    Ok(r) if r.ok() => {
                        self.note_answer(base, r.peer, crate::serverhost::is_own_address);
                        return Ok(r.body);
                    }
                    Ok(r) if r.status == 401 && used.is_some() && !reenrolled && attempt == 1 => {
                        reenrolled = true;
                        if used.as_ref().is_some_and(|k| self.reenroll(k)) {
                            continue;
                        }
                        last = SendError::Transient(format!("{} refused this agent's key", base));
                    }
                    // 404 too: a load balancer in the middle of a deploy.
                    Ok(r) if r.status >= 500 || matches!(r.status, 404 | 408 | 429) => {
                        last = SendError::Transient(format!("{} answered HTTP {}", base, r.status));
                    }
                    // An auth failure keeps the call spooled: credentials
                    // can be fixed, an incident must not be lost over them.
                    Ok(r) if r.status == 401 => {
                        last = SendError::Transient(format!(
                            "{} refused the credentials (HTTP 401)",
                            base
                        ));
                    }
                    Ok(r) => {
                        last = SendError::Rejected(format!(
                            "{} rejected the call: HTTP {} {}",
                            base,
                            r.status,
                            crate::util::clip(r.body.trim(), 200)
                        ));
                    }
                    Err(e) => last = SendError::Transient(format!("{}: {}", base, e)),
                }
                break;
            }
        }
        Err(last)
    }

    /// Deliver one incident call. It is written to the spool first, so a
    /// failed or interrupted delivery is retried later (also after a reboot).
    pub fn send_envelope(&self, env: &Envelope) -> bool {
        let body = match serde_json::to_vec(env) {
            Ok(b) => b,
            Err(e) => {
                crate::error!("cannot serialise alert: {}", e);
                return false;
            }
        };
        let file = self.spool.join(format!(
            "{:012}-{}-{}.json",
            env.ts, env.incident_id, env.seq
        ));
        let spooled = crate::util::write_private(&file, &body).is_ok();
        for attempt in 1..=2 {
            match self.post(API_EVENTS, &body) {
                Ok(()) => {
                    let _ = std::fs::remove_file(&file);
                    crate::info!(
                        "alert call {}/3 ({}) delivered for incident {}",
                        env.seq,
                        env.phase.as_str(),
                        env.incident_id
                    );
                    return true;
                }
                Err(SendError::Rejected(e)) => {
                    crate::error!(
                        "alert call {}/3 for incident {} rejected: {}",
                        env.seq,
                        env.incident_id,
                        e
                    );
                    let _ = std::fs::remove_file(&file);
                    return false;
                }
                Err(SendError::Transient(e)) => {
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
        false
    }

    /// `send_envelope`, but wait at most `limit` for it. The call is spooled
    /// first, so one that does not make it in time is delivered later.
    pub fn send_within(&self, env: &Envelope, limit: Duration) -> bool {
        let (me, env) = (self.clone(), env.clone());
        crate::util::within(limit, move || me.send_envelope(&env)).unwrap_or_else(|| {
            crate::warn!("the server is slow: not waiting for it any longer");
            false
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
        std::thread::spawn(move || {
            me.flush_spool();
            me.flushing.store(false, Ordering::SeqCst);
        });
    }

    /// Retry spooled calls, oldest first. Stops at the first transient failure.
    pub fn flush_spool(&self) {
        let Ok(rd) = std::fs::read_dir(&self.spool) else {
            return;
        };
        let mut files: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .collect();
        files.sort();
        if files.len() > SPOOL_MAX_FILES {
            for old in files.drain(..files.len() - SPOOL_MAX_FILES) {
                let _ = std::fs::remove_file(old);
            }
        }
        for f in files {
            let Ok(body) = std::fs::read(&f) else {
                continue;
            };
            match self.post(API_EVENTS, &body) {
                Ok(()) => {
                    crate::info!(
                        "delivered spooled alert {}",
                        f.file_name().unwrap_or_default().to_string_lossy()
                    );
                    let _ = std::fs::remove_file(&f);
                }
                Err(SendError::Rejected(e)) => {
                    crate::error!("spooled alert rejected, dropping: {}", e);
                    let _ = std::fs::remove_file(&f);
                }
                Err(SendError::Transient(_)) => break,
            }
        }
    }

    /// Send a heartbeat; returns the commands in the server's answer whose
    /// signature checks out under this agent's own key (others are dropped).
    pub fn heartbeat(&self, hb: &Heartbeat) -> Result<Vec<tripvex_common::Command>, String> {
        let body = serde_json::to_vec(hb).map_err(|e| e.to_string())?;
        let text = self
            .post_for_body(API_HEARTBEAT, &body)
            .map_err(|e| match e {
                SendError::Transient(s) | SendError::Rejected(s) => s,
            })?;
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
            .map_err(|e| match e {
                SendError::Transient(s) | SendError::Rejected(s) => s,
            })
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
            .map_err(|e| match e {
                SendError::Transient(s) | SendError::Rejected(s) => s,
            })?;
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
        let client = self.client.clone().with_timeout(timeout);
        let mut last = "no server urls configured".to_string();
        for base in &self.urls {
            let headers = self.auth_headers(&body, false);
            match client.post_json(
                &format!("{}{}", base, tripvex_common::API_REVIEW),
                &headers,
                &body,
            ) {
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
                Ok(r) => last = format!("{} answered HTTP {}", base, r.status),
                Err(e) => last = format!("{}: {}", base, e),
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
    fn a_server_is_here_only_if_it_never_answered_from_elsewhere() {
        let own = |ip: IpAddr| ip.is_loopback();
        let (here, there): (IpAddr, IpAddr) =
            ("127.0.0.1".parse().unwrap(), "192.0.2.1".parse().unwrap());
        let after = |calls: &[(&str, Option<IpAddr>)]| {
            let d = std::env::temp_dir().join(format!("tripvex-here-{}", std::process::id()));
            let mut cfg = Config::default();
            cfg.agent.state_dir = d;
            let disp = Dispatcher::new(&cfg).unwrap();
            for (base, peer) in calls {
                disp.note_answer(base, *peer, own);
            }
            disp.answered_here()
        };
        let name = "https://tripvex.example.com:8443";
        assert!(!after(&[]));
        assert!(after(&[(name, Some(here)), (name, Some(here))]));
        // The name suddenly leads here: not to be believed.
        assert!(!after(&[(name, Some(there)), (name, Some(here))]));
        assert!(!after(&[(name, Some(here)), (name, Some(there))]));
        // Plain http proves nothing about who answered.
        assert!(!after(&[("http://tripvex.example.com", Some(here))]));
        assert!(!after(&[(name, None)]));
        // One of several servers.
        assert!(after(&[
            ("https://b.example.com", Some(there)),
            (name, Some(here))
        ]));
        let _ = std::fs::remove_dir_all(
            std::env::temp_dir().join(format!("tripvex-here-{}", std::process::id())),
        );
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
            severity: tripvex_common::Severity::High,
            summary: "s".into(),
            findings: vec![],
            context: None,
            action: None,
            test: false,
        };
        assert!(!disp.send_envelope(&e));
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
