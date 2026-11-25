//! Alert delivery: the three API calls per incident, heartbeats, and an
//! on-disk spool so nothing is lost when the server is unreachable or the
//! host goes down mid-incident.

use crate::config::Config;
use std::net::{IpAddr, ToSocketAddrs};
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
    keys_unsupported: Arc<AtomicBool>,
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
            keys_unsupported: Arc::new(AtomicBool::new(false)),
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

    fn current_key(&self) -> Option<AgentKey> {
        self.key.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn has_key(&self) -> bool {
        self.current_key().is_some()
    }

    /// Signed headers: with the agent's own key when it has one, otherwise
    /// with the shared token.
    fn auth_headers(&self, body: &[u8], shared: bool) -> Vec<(String, String)> {
        let ts = tripvex_common::now();
        match self.current_key().filter(|_| !shared) {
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
        if self.keys_unsupported.load(Ordering::Relaxed) {
            return Ok(false);
        }
        let body = serde_json::to_vec(&EnrollRequest {
            agent: self.agent.clone(),
        })
        .map_err(|e| e.to_string())?;
        let mut last = "no server urls configured".to_string();
        for base in &self.urls {
            let headers = self.auth_headers(&body, true);
            match self.client.post_json(&format!("{}{}", base, API_ENROLL), &headers, &body) {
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
                    crate::info!("enrolled with {}: this agent now signs with its own key", base);
                    return Ok(true);
                }
                Ok(r) if r.status == 404 => {
                    self.keys_unsupported.store(true, Ordering::Relaxed);
                    return Ok(false);
                }
                Ok(r) if r.status == 409 => {
                    return Err(format!(
                        "the server already has a key for agent id '{}' (another host with the same id, or this host's key file was lost): an admin must run `tripvex-server agent-key reset {}`",
                        self.agent.id, self.agent.id
                    ))
                }
                Ok(r) => last = format!("{} answered HTTP {}", base, r.status),
                Err(e) => last = format!("{}: {}", base, e),
            }
        }
        Err(last)
    }

    /// The key was refused (an admin reset it): forget it and enroll again.
    fn reenroll(&self) -> bool {
        crate::warn!("the server no longer accepts this agent's key; enrolling again");
        *self.key.lock().unwrap_or_else(|p| p.into_inner()) = None;
        let _ = std::fs::remove_file(&self.key_path);
        matches!(self.enroll(), Ok(true))
    }

    /// POST to the first server that accepts it; returns the response body.
    fn post_for_body(&self, api: &str, body: &[u8]) -> Result<String, SendError> {
        let mut last = SendError::Transient("no server urls configured".into());
        let mut reenrolled = false;
        for base in &self.urls {
            let mut attempt = 0;
            loop {
                attempt += 1;
                let had_key = self.has_key();
                let headers = self.auth_headers(body, false);
                match self
                    .client
                    .post_json(&format!("{}{}", base, api), &headers, body)
                {
                    Ok(r) if r.ok() => return Ok(r.body),
                    Ok(r) if r.status == 401 && had_key && !reenrolled && attempt == 1 => {
                        reenrolled = true;
                        if self.reenroll() {
                            continue;
                        }
                        last = SendError::Transient(format!("{} refused this agent's key", base));
                    }
                    Ok(r) if r.status >= 500 || r.status == 429 || r.status == 408 => {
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

    /// Ask the server for its second opinion before containment. Uses its
    /// own timeout: the server may wait on the Claude API.
    pub fn review(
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
                Ok(r) if r.status == 404 => {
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
    pub fn server_ips(&self) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for u in &self.urls {
            if let Ok(p) = tripvex_common::http::parse_url(u) {
                if let Ok(addrs) = (p.host.as_str(), p.port).to_socket_addrs() {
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
}
