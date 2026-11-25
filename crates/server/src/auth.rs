//! Access control for the admin API and dashboard.
//!
//! People and tools sign in with named API keys. Each key has one role:
//!
//! | role        | can                                                        |
//! |-------------|------------------------------------------------------------|
//! | `viewer`    | read incidents, groups, agents, decoys and statistics      |
//! | `responder` | viewer + record verdicts, restore directory accounts       |
//! | `auditor`   | viewer + read, export and verify the audit log             |
//! | `admin`     | everything, including creating and revoking API keys       |
//!
//! Keys look like `tvx_<id>_<secret>`. Only a SHA-256 hash of the secret is
//! stored (the secret is 256 random bits, so a slow hash adds nothing); the
//! prefix lets secret scanners recognise leaked keys. The optional
//! `server.admin_token` is a break-glass admin credential and every use of it
//! is audited like any key.

use crate::p;
use crate::store::Tx;
use crate::util::ct_eq;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Viewer,
    Responder,
    Auditor,
    Admin,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Perm {
    /// Incidents, groups, agents, decoys, statistics.
    Read,
    /// Verdicts and recovery actions.
    Respond,
    /// The audit log.
    Audit,
    /// API keys.
    Manage,
}

impl Role {
    pub fn parse(s: &str) -> Result<Role, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "viewer" => Ok(Role::Viewer),
            "responder" => Ok(Role::Responder),
            "auditor" => Ok(Role::Auditor),
            "admin" => Ok(Role::Admin),
            o => Err(format!(
                "unknown role '{}' (viewer, responder, auditor, admin)",
                o
            )),
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Responder => "responder",
            Role::Auditor => "auditor",
            Role::Admin => "admin",
        }
    }
    pub fn allows(&self, p: Perm) -> bool {
        match self {
            Role::Admin => true,
            Role::Viewer => p == Perm::Read,
            Role::Responder => matches!(p, Perm::Read | Perm::Respond),
            Role::Auditor => matches!(p, Perm::Read | Perm::Audit),
        }
    }
    pub fn permissions(&self) -> Vec<&'static str> {
        [
            (Perm::Read, "read"),
            (Perm::Respond, "respond"),
            (Perm::Audit, "audit"),
            (Perm::Manage, "manage"),
        ]
        .into_iter()
        .filter(|(p, _)| self.allows(*p))
        .map(|(_, n)| n)
        .collect()
    }
}

/// Who is making a request.
#[derive(Clone, Debug)]
pub struct Principal {
    /// For the audit log: "alice (key 3f9a…)" or "admin_token".
    pub actor: String,
    pub key_id: String,
    pub role: Role,
    pub ip: String,
}

pub const KEY_PREFIX: &str = "tvx_";

fn split_key(token: &str) -> Option<(&str, &str)> {
    let rest = token.strip_prefix(KEY_PREFIX)?;
    let (id, secret) = rest.split_once('_')?;
    let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
    (hex(id, 12) && hex(secret, 64)).then_some((id, secret))
}

fn hash_secret(secret: &str) -> String {
    tripvex_common::sha256_hex(secret.as_bytes())
}

pub fn validate_name(name: &str) -> Result<(), String> {
    if name.trim().is_empty() || name.len() > 64 || name.chars().any(|c| c.is_control()) {
        return Err("key name must be 1-64 printable characters".into());
    }
    Ok(())
}

/// Create a key. Returns (id, full token). The token is shown once.
pub fn create_key(
    tx: &mut dyn Tx,
    name: &str,
    role: Role,
    created_by: &str,
    expires_ts: u64,
    now: u64,
) -> Result<(String, String), String> {
    validate_name(name)?;
    let id = crate::util::random_token()?[..12].to_string();
    let secret = crate::util::random_token()?;
    tx.exec(
        "INSERT INTO api_keys(id, name, role, secret_hash, created_ts, created_by, expires_ts) VALUES($1, $2, $3, $4, $5, $6, $7)",
        p![&id, name.trim(), role.as_str(), hash_secret(&secret), now, created_by, expires_ts],
    )?;
    Ok((id.clone(), format!("{}{}_{}", KEY_PREFIX, id, secret)))
}

/// Resolve a presented key. Revoked, expired and malformed keys are `None`.
pub fn lookup(
    tx: &mut dyn Tx,
    token: &str,
    now: u64,
) -> Result<Option<(String, String, Role)>, String> {
    let Some((id, secret)) = split_key(token) else {
        return Ok(None);
    };
    let Some(r) = tx.one(
        "SELECT name, role, secret_hash, expires_ts, revoked_ts, last_used_ts FROM api_keys WHERE id = $1",
        p![id],
    )?
    else {
        // Same work as a hit, so timing does not reveal which ids exist.
        let _ = ct_eq(&hash_secret(secret), "");
        return Ok(None);
    };
    if !ct_eq(&hash_secret(secret), &r.text(2)) {
        return Ok(None);
    }
    let (expires, revoked) = (r.uint(3), r.uint(4));
    if revoked != 0 || (expires != 0 && now >= expires) {
        return Ok(None);
    }
    let Ok(role) = Role::parse(&r.text(1)) else {
        return Ok(None);
    };
    // Record use at most once a minute: no write on every request.
    if now.saturating_sub(r.uint(5)) >= 60 {
        tx.exec(
            "UPDATE api_keys SET last_used_ts = $2 WHERE id = $1",
            p![id, now],
        )?;
    }
    Ok(Some((id.to_string(), r.text(0), role)))
}

pub fn list_keys(tx: &mut dyn Tx) -> Result<Vec<Value>, String> {
    Ok(tx
        .query(
            "SELECT id, name, role, created_ts, created_by, expires_ts, revoked_ts, last_used_ts FROM api_keys ORDER BY created_ts, id",
            p![],
        )?
        .iter()
        .map(|r| {
            json!({
                "id": r.text(0),
                "name": r.text(1),
                "role": r.text(2),
                "created_ts": r.int(3),
                "created_by": r.text(4),
                "expires_ts": r.int(5),
                "revoked_ts": r.int(6),
                "last_used_ts": r.int(7),
                "active": r.int(6) == 0,
            })
        })
        .collect())
}

/// Returns the key's name when it existed and was active.
pub fn revoke(tx: &mut dyn Tx, id: &str, now: u64) -> Result<Option<String>, String> {
    Ok(tx
        .one(
            "UPDATE api_keys SET revoked_ts = $2 WHERE id = $1 AND revoked_ts = 0 RETURNING name",
            p![id, now],
        )?
        .map(|r| r.text(0)))
}

/// Per-address failure counter: after `limit` failed sign-ins in a minute
/// an address is refused until the minute is over.
pub struct Throttle {
    limit: u32,
    seen: Mutex<HashMap<IpAddr, (u64, u32)>>,
}

impl Throttle {
    pub fn new(limit: u32) -> Throttle {
        Throttle {
            limit,
            seen: Mutex::new(HashMap::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, (u64, u32)>> {
        self.seen.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn blocked(&self, ip: IpAddr, now: u64) -> bool {
        let minute = now / 60;
        self.lock()
            .get(&ip)
            .is_some_and(|(m, n)| *m == minute && *n >= self.limit)
    }

    /// Count a failure. Returns how many this address has had this minute.
    pub fn fail(&self, ip: IpAddr, now: u64) -> u32 {
        let minute = now / 60;
        let mut g = self.lock();
        if g.len() > 100_000 {
            g.retain(|_, (m, _)| *m == minute);
        }
        let e = g.entry(ip).or_insert((minute, 0));
        if e.0 != minute {
            *e = (minute, 0);
        }
        e.1 += 1;
        e.1
    }
}

/// The client address: the TCP peer, or, when the peer is a trusted proxy,
/// the right-most address in X-Forwarded-For that is not itself a proxy.
pub fn client_ip(peer: IpAddr, forwarded: Option<&str>, proxies: &[(IpAddr, u8)]) -> IpAddr {
    let trusted = |ip: &IpAddr| proxies.iter().any(|n| crate::config::cidr_contains(n, ip));
    if !trusted(&peer) {
        return peer;
    }
    let Some(xff) = forwarded else {
        return peer;
    };
    for hop in xff.rsplit(',') {
        let Ok(ip) = hop.trim().parse::<IpAddr>() else {
            return peer;
        };
        if !trusted(&ip) {
            return ip;
        }
    }
    peer
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;

    #[test]
    fn roles() {
        assert!(Role::Viewer.allows(Perm::Read));
        assert!(!Role::Viewer.allows(Perm::Respond));
        assert!(Role::Responder.allows(Perm::Respond));
        assert!(!Role::Responder.allows(Perm::Audit));
        assert!(Role::Auditor.allows(Perm::Audit));
        assert!(!Role::Auditor.allows(Perm::Manage));
        assert!(Role::Admin.allows(Perm::Manage));
        assert_eq!(Role::parse("Responder").unwrap(), Role::Responder);
        assert!(Role::parse("root").is_err());
    }

    #[test]
    fn key_lifecycle() {
        let s = Store::memory();
        s.tx(|tx| {
            let (id, token) = create_key(tx, "alice", Role::Responder, "cli", 0, 1000)?;
            assert!(token.starts_with("tvx_"));
            assert_eq!(lookup(tx, &token, 1001)?.unwrap().2, Role::Responder);
            // A wrong secret for a real id, garbage, and other formats fail.
            let mut wrong = token.clone();
            wrong.pop();
            wrong.push(if token.ends_with('0') { '1' } else { '0' });
            assert!(lookup(tx, &wrong, 1001)?.is_none());
            assert!(lookup(tx, "tvx_nothex_x", 1001)?.is_none());
            assert!(lookup(tx, "Bearer something", 1001)?.is_none());
            let stored = tx
                .one("SELECT secret_hash FROM api_keys", p![])?
                .unwrap()
                .text(0);
            assert!(!token.contains(&stored), "only a hash is stored");

            // Expiry and revocation.
            let (_, short) = create_key(tx, "ci", Role::Viewer, "cli", 2000, 1000)?;
            assert!(lookup(tx, &short, 1999)?.is_some());
            assert!(lookup(tx, &short, 2000)?.is_none());
            assert_eq!(revoke(tx, &id, 1500)?.as_deref(), Some("alice"));
            assert!(revoke(tx, &id, 1500)?.is_none());
            assert!(lookup(tx, &token, 1600)?.is_none());
            let keys = list_keys(tx)?;
            assert_eq!(keys.len(), 2);
            assert!(keys.iter().all(|k| k.get("secret_hash").is_none()));
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn throttle_and_forwarded_for() {
        let t = Throttle::new(3);
        let ip: IpAddr = "198.51.100.1".parse().unwrap();
        for _ in 0..3 {
            assert!(!t.blocked(ip, 60));
            t.fail(ip, 60);
        }
        assert!(t.blocked(ip, 61));
        assert!(!t.blocked(ip, 120), "a new minute starts fresh");

        let proxies = vec![crate::config::parse_cidr("10.0.0.0/8").unwrap()];
        let peer: IpAddr = "10.0.0.5".parse().unwrap();
        assert_eq!(
            client_ip(peer, Some("203.0.113.9, 10.1.1.1"), &proxies),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
        // A spoofed header from an untrusted peer is ignored.
        let direct: IpAddr = "192.0.2.4".parse().unwrap();
        assert_eq!(client_ip(direct, Some("203.0.113.9"), &proxies), direct);
        assert_eq!(client_ip(peer, Some("junk"), &proxies), peer);
    }
}
