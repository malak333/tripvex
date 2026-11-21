//! Alert delivery: the three API calls per incident, heartbeats, and an
//! on-disk spool so nothing is lost when the server is unreachable or the
//! host goes down mid-incident.

use crate::config::Config;
use excubitor_common::http::HttpClient;
use excubitor_common::{sign, AgentInfo, Envelope, Heartbeat, API_EVENTS, API_HEARTBEAT};
use std::net::{IpAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const SPOOL_MAX_FILES: usize = 500;

#[derive(Clone)]
pub struct Dispatcher {
    urls: Vec<String>,
    token: String,
    client: HttpClient,
    spool: PathBuf,
    pub agent: AgentInfo,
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
        Ok(Dispatcher {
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
        let mut last = SendError::Transient("no server urls configured".into());
        for base in &self.urls {
            let ts = excubitor_common::now();
            let headers = vec![
                (
                    "Authorization".to_string(),
                    format!("Bearer {}", self.token),
                ),
                (sign::HDR_TIMESTAMP.to_string(), ts.to_string()),
                (
                    sign::HDR_SIGNATURE.to_string(),
                    sign::sign(&self.token, ts, body),
                ),
            ];
            match self
                .client
                .post_json(&format!("{}{}", base, api), &headers, body)
            {
                Ok(r) if r.ok() => return Ok(()),
                Ok(r) if r.status >= 500 || r.status == 429 || r.status == 408 => {
                    last = SendError::Transient(format!("{} answered HTTP {}", base, r.status));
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

    pub fn heartbeat(&self, hb: &Heartbeat) -> Result<(), String> {
        let body = serde_json::to_vec(hb).map_err(|e| e.to_string())?;
        self.post(API_HEARTBEAT, &body).map_err(|e| match e {
            SendError::Transient(s) | SendError::Rejected(s) => s,
        })
    }

    /// Addresses of the configured servers, kept reachable during isolation.
    pub fn server_ips(&self) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for u in &self.urls {
            if let Ok(p) = excubitor_common::http::parse_url(u) {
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
    excubitor_common::sha256_hex(seed.as_bytes())[..24].to_string()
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
