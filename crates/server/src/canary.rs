//! Decoys that report their own use from anywhere.
//!
//! Local honeytokens only catch someone reading a decoy on the host. These
//! catch the decoy being *used* after it was stolen, from any machine:
//!
//! * **Canary hostnames.** Agents plant decoys (an SSH config, git
//!   credentials, a database URL) that point at `<token>.<canary.domain>`.
//!   Using one makes the attacker's tools look that name up and connect to
//!   it. With the domain delegated to this server's DNS responder, the lookup
//!   alone raises the alarm; with a wildcard record pointing here, the HTTPS
//!   connection does.
//! * **AWS keys.** The operator creates real access keys for an IAM user that
//!   has no permissions and lists them under `[[canary.aws_key]]`; agents
//!   plant them. Any call made with one is logged by CloudTrail, and an
//!   EventBridge rule (or any pipeline) forwards it to
//!   `POST /api/v1/canary/aws`.
//!
//! Each use raises a critical `honeytoken.used_elsewhere` incident on the
//! host the decoy was taken from.

use crate::config::{CanaryCfg, Config};
use crate::p;
use crate::store::Tx;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use tripvex_common::{AgentInfo, AwsDecoyKey, Decoy, DecoyConfig, Envelope, Phase, Severity};

pub fn valid_dns_token(t: &str) -> bool {
    (16..=40).contains(&t.len())
        && t.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

pub fn valid_aws_key_id(t: &str) -> bool {
    t.len() == 20
        && t.starts_with("AKIA")
        && t.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// What an agent may plant: the canary domain, and one AWS key from the
/// pool (the same agent always gets the same key).
pub fn decoy_config(cfg: &CanaryCfg, agent_id: &str) -> DecoyConfig {
    let aws = if cfg.aws_keys.is_empty() {
        None
    } else {
        let h = tripvex_common::sha256_hex(agent_id.as_bytes());
        let n = u64::from_str_radix(&h[..12], 16).unwrap_or(0) as usize % cfg.aws_keys.len();
        let k = &cfg.aws_keys[n];
        Some(AwsDecoyKey {
            access_key_id: k.access_key_id.clone(),
            secret_access_key: k.secret_access_key.clone(),
        })
    };
    DecoyConfig {
        domain: cfg.domain.clone(),
        aws,
    }
}

/// Store the decoys an agent planted. Invalid entries are rejected as a whole.
pub fn register(
    tx: &mut dyn Tx,
    cfg: &CanaryCfg,
    agent: &AgentInfo,
    decoys: &[Decoy],
    now: u64,
) -> Result<usize, String> {
    if decoys.len() > 64 {
        return Err("too many decoys".into());
    }
    for d in decoys {
        let ok = match d.kind.as_str() {
            "dns" => valid_dns_token(&d.token),
            // Only keys from the configured pool: an agent cannot make the
            // server treat some other access key as a decoy.
            "aws" => {
                valid_aws_key_id(&d.token)
                    && cfg.aws_keys.iter().any(|k| k.access_key_id == d.token)
            }
            _ => false,
        };
        if !ok || d.path.len() > 512 || d.path.chars().any(|c| c.is_control()) {
            return Err(format!(
                "invalid decoy ({} {})",
                d.kind,
                crate::util::trunc(&d.token, 40)
            ));
        }
    }
    for d in decoys {
        tx.exec(
            "INSERT INTO decoys(token, kind, agent_id, hostname, path, created_ts) VALUES($1, $2, $3, $4, $5, $6)
             ON CONFLICT(token, agent_id) DO UPDATE SET hostname = excluded.hostname, path = excluded.path",
            p![&d.token, &d.kind, &agent.id, crate::util::trunc(&agent.hostname, 255), &d.path, now],
        )?;
    }
    Ok(decoys.len())
}

#[derive(Debug, Clone)]
pub struct Owner {
    pub agent_id: String,
    pub hostname: String,
    pub kind: String,
    pub path: String,
}

pub fn owners(tx: &mut dyn Tx, token: &str) -> Result<Vec<Owner>, String> {
    Ok(tx
        .query(
            "SELECT agent_id, hostname, kind, path FROM decoys WHERE token = $1 ORDER BY created_ts, agent_id LIMIT 200",
            p![token],
        )?
        .iter()
        .map(|r| Owner {
            agent_id: r.text(0),
            hostname: r.text(1),
            kind: r.text(2),
            path: r.text(3),
        })
        .collect())
}

pub fn list(tx: &mut dyn Tx, agent: Option<&str>, limit: u32) -> Result<Vec<Value>, String> {
    Ok(tx
        .query(
            "SELECT token, kind, agent_id, hostname, path, created_ts, hits, last_hit_ts FROM decoys
             WHERE ($1 IS NULL OR agent_id = $1) ORDER BY agent_id, kind, token LIMIT $2",
            p![agent, limit.clamp(1, 5000)],
        )?
        .iter()
        .map(|r| {
            // The full AWS key id is in CloudTrail anyway; DNS tokens are
            // shortened so the list cannot be used to craft fake hits.
            let token = r.text(0);
            let shown = if r.text(1) == "dns" {
                format!("{}…", &token[..token.len().min(6)])
            } else {
                token.clone()
            };
            json!({
                "token": shown, "kind": r.text(1), "agent_id": r.text(2), "hostname": r.text(3),
                "path": r.text(4), "created_ts": r.int(5), "hits": r.int(6), "last_hit_ts": r.int(7),
            })
        })
        .collect())
}

/// One observed use of a decoy.
#[derive(Debug, Clone)]
pub struct Hit {
    pub token: String,
    /// "dns", "http" or "aws".
    pub via: String,
    pub source: String,
    pub detail: BTreeMap<String, String>,
}

/// Turn a hit into an incident on the host the decoy came from. Returns
/// `None` for tokens nobody planted. Repeated hits of one decoy within ten
/// minutes land in the same incident.
pub fn incident_for(tx: &mut dyn Tx, hit: &Hit, now: u64) -> Result<Option<Envelope>, String> {
    let owners = owners(tx, &hit.token)?;
    let Some(first) = owners.first().cloned() else {
        return Ok(None);
    };
    tx.exec(
        "UPDATE decoys SET hits = hits + 1, last_hit_ts = $2 WHERE token = $1",
        p![&hit.token, now],
    )?;
    let hosts: Vec<String> = owners
        .iter()
        .map(|o| {
            if o.hostname.is_empty() {
                o.agent_id.clone()
            } else {
                o.hostname.clone()
            }
        })
        .collect();
    let (agent, host_text) = if owners.len() == 1 {
        (
            AgentInfo {
                id: first.agent_id.clone(),
                hostname: first.hostname.clone(),
                ..Default::default()
            },
            hosts[0].clone(),
        )
    } else {
        (
            AgentInfo {
                id: "decoy-pool".into(),
                hostname: format!("one of {} hosts", owners.len()),
                ..Default::default()
            },
            format!(
                "one of {} hosts holding this key ({})",
                owners.len(),
                hosts.join(", ")
            ),
        )
    };
    let what = match first.kind.as_str() {
        "aws" => "decoy AWS access key",
        _ => "decoy credential",
    };
    let src_key = if hit.via == "dns" {
        "resolver"
    } else {
        "source"
    };
    let mut f = crate::clock::finding(
        "honeytoken.used_elsewhere",
        Severity::Critical,
        format!("A {} planted on {} was used from {}", what, host_text, if hit.source.is_empty() { "an unknown address" } else { &hit.source }),
    )
    .detail(format!(
        "Tripvex planted this {} at {} on {}. Nothing legitimate knows it. Someone copied it off that host and has now used it ({} callback). The host it came from must be treated as compromised.",
        what, first.path, host_text, hit.via
    ))
    .key(format!("{}|{}", hit.token, hit.source))
    .ev("decoy_kind", &first.kind)
    .ev("decoy_path", &first.path)
    .ev("via", &hit.via)
    .ev(src_key, &hit.source)
    .ev("token", if first.kind == "aws" { hit.token.clone() } else { format!("{}…", &hit.token[..6.min(hit.token.len())]) });
    for (k, v) in &hit.detail {
        f = f.ev(k, crate::util::trunc(v, 300));
    }
    f.next_steps = vec![
        format!("Treat {} as compromised: files readable there have been copied out.", host_text),
        "Find how the attacker got in: review its other Tripvex incidents, recent logins and running processes.".into(),
        format!("Rotate every real credential that was stored on {} (SSH keys, cloud keys, database passwords, tokens).", host_text),
        if hit.via == "dns" {
            "The address shown is the DNS resolver that asked, not necessarily the attacker; resolver logs can narrow it down.".into()
        } else {
            format!("Block and investigate {} at your edge and in other logs.", hit.source)
        },
    ];
    if hit.via == "aws" {
        f.next_steps.push("Look up the CloudTrail event for the full request; the decoy key has no permissions, so the call was refused.".into());
    }
    let bucket = now / 600;
    let id = format!(
        "decoy-{}",
        &tripvex_common::sha256_hex(format!("{}|{}|{}", hit.token, hit.via, bucket).as_bytes())
            [..20]
    );
    Ok(Some(Envelope {
        incident_id: id,
        phase: Phase::Detected,
        seq: 1,
        ts: now,
        agent,
        severity: Severity::Critical,
        summary: f.title.clone(),
        findings: vec![f],
        context: None,
        action: None,
        test: false,
    }))
}

/// The token in a canary hostname: the label directly under the domain.
pub fn token_from_host(host: &str, domain: &str) -> Option<String> {
    if domain.is_empty() {
        return None;
    }
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    // Strip a port, but not from a bare IPv6 address.
    let h = match h.rsplit_once(':') {
        Some((name, port)) if !name.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) => {
            name.to_string()
        }
        _ => h,
    };
    let rest = h.strip_suffix(domain)?.strip_suffix('.')?;
    let label = rest.rsplit('.').next()?;
    valid_dns_token(label).then(|| label.to_string())
}

/// Hostnames that belong to the canary domain must never reach the API or
/// the dashboard.
pub fn is_canary_host(host: &str, domain: &str) -> bool {
    if domain.is_empty() {
        return false;
    }
    let h = host
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    h == domain || h.ends_with(&format!(".{}", domain))
}

/// Decoy AWS key uses in a CloudTrail payload: an EventBridge event, a
/// CloudTrail log file (`Records`), or a single record.
pub fn aws_hits(body: &Value, cfg: &CanaryCfg) -> Vec<Hit> {
    let records: Vec<&Value> = if let Some(r) = body.get("Records").and_then(Value::as_array) {
        r.iter().collect()
    } else if let Some(d) = body.get("detail").filter(|d| d.is_object()) {
        vec![d]
    } else {
        vec![body]
    };
    let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    records
        .into_iter()
        .filter_map(|r| {
            let key = r
                .get("userIdentity")
                .map(|u| s(u, "accessKeyId"))
                .unwrap_or_default();
            if !cfg.aws_keys.iter().any(|k| k.access_key_id == key) {
                return None;
            }
            let mut detail = BTreeMap::new();
            for (field, name) in [
                ("eventName", "aws_event"),
                ("eventSource", "aws_service"),
                ("awsRegion", "aws_region"),
                ("userAgent", "user_agent"),
                ("errorCode", "aws_error"),
                ("eventTime", "aws_event_time"),
                ("eventID", "aws_event_id"),
            ] {
                let v = s(r, field);
                if !v.is_empty() {
                    detail.insert(name.to_string(), v);
                }
            }
            Some(Hit {
                token: key,
                via: "aws".into(),
                source: s(r, "sourceIPAddress"),
                detail,
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Minimal authoritative DNS responder for the canary zone.

#[derive(Debug, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    pub rd: bool,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Bytes of the header plus question section.
    pub question_end: usize,
}

const T_A: u16 = 1;
const T_NS: u16 = 2;
const T_SOA: u16 = 6;

pub fn parse_query(b: &[u8]) -> Option<Query> {
    if b.len() < 12 || b.len() > 512 {
        return None;
    }
    let flags = u16::from_be_bytes([b[2], b[3]]);
    let opcode = (flags >> 11) & 0xf;
    let qr = flags >> 15;
    let qdcount = u16::from_be_bytes([b[4], b[5]]);
    if qr != 0 || opcode != 0 || qdcount != 1 {
        return None;
    }
    let mut i = 12;
    let mut labels = Vec::new();
    loop {
        let len = *b.get(i)? as usize;
        i += 1;
        if len == 0 {
            break;
        }
        // Compression pointers are not valid in a question we accept.
        if len > 63 {
            return None;
        }
        let l = b.get(i..i + len)?;
        labels.push(String::from_utf8_lossy(l).to_ascii_lowercase());
        i += len;
        if labels.len() > 20 {
            return None;
        }
    }
    let qtype = u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]);
    let qclass = u16::from_be_bytes([*b.get(i + 2)?, *b.get(i + 3)?]);
    Some(Query {
        id: u16::from_be_bytes([b[0], b[1]]),
        rd: flags & 0x0100 != 0,
        name: labels.join("."),
        qtype,
        qclass,
        question_end: i + 4,
    })
}

fn encode_name(out: &mut Vec<u8>, name: &str) {
    for l in name.split('.').filter(|l| !l.is_empty()) {
        out.push(l.len().min(63) as u8);
        out.extend_from_slice(&l.as_bytes()[..l.len().min(63)]);
    }
    out.push(0);
}

#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    Refused,
    NxDomain,
    /// NOERROR with this address (or no records).
    Name(Option<Ipv4Addr>),
    Apex,
}

/// Build the response to `q` (whose raw bytes are `raw`).
pub fn respond(raw: &[u8], q: &Query, answer: &Answer, cfg: &CanaryCfg) -> Vec<u8> {
    let rcode: u16 = match answer {
        Answer::Refused => 5,
        Answer::NxDomain => 3,
        _ => 0,
    };
    let aa = !matches!(answer, Answer::Refused);
    let mut flags: u16 = 0x8000 | rcode;
    if aa {
        flags |= 0x0400;
    }
    if q.rd {
        flags |= 0x0100;
    }
    let mut records: Vec<Vec<u8>> = Vec::new();
    let mut authority: Vec<Vec<u8>> = Vec::new();
    let ns = if cfg.dns_ns_name.is_empty() {
        format!("ns.{}", cfg.domain)
    } else {
        cfg.dns_ns_name.clone()
    };
    let rr = |name: Option<&str>, ty: u16, ttl: u32, data: &[u8]| {
        let mut r = Vec::new();
        match name {
            None => r.extend_from_slice(&[0xc0, 0x0c]),
            Some(n) => encode_name(&mut r, n),
        }
        r.extend_from_slice(&ty.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&ttl.to_be_bytes());
        r.extend_from_slice(&(data.len() as u16).to_be_bytes());
        r.extend_from_slice(data);
        r
    };
    let soa = || {
        let mut d = Vec::new();
        encode_name(&mut d, &ns);
        encode_name(&mut d, &format!("hostmaster.{}", cfg.domain));
        for v in [1u32, 3600, 600, 86_400, 0] {
            d.extend_from_slice(&v.to_be_bytes());
        }
        d
    };
    match answer {
        Answer::Name(Some(ip)) if q.qtype == T_A => records.push(rr(None, T_A, 0, &ip.octets())),
        Answer::Apex if q.qtype == T_NS => {
            let mut d = Vec::new();
            encode_name(&mut d, &ns);
            records.push(rr(None, T_NS, 3600, &d));
        }
        Answer::Apex if q.qtype == T_SOA => records.push(rr(None, T_SOA, 3600, &soa())),
        Answer::Refused => {}
        _ => authority.push(rr(Some(&cfg.domain), T_SOA, 0, &soa())),
    }
    let mut out = Vec::with_capacity(q.question_end + 64);
    out.extend_from_slice(&q.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(records.len() as u16).to_be_bytes());
    out.extend_from_slice(&(authority.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&raw[12..q.question_end]);
    for r in records.iter().chain(authority.iter()) {
        out.extend_from_slice(r);
    }
    out
}

/// Classify a query name against the zone. Returns the answer and the
/// token, if the name is a canary.
pub fn classify(name: &str, cfg: &CanaryCfg) -> (Answer, Option<String>) {
    let d = &cfg.domain;
    if name == *d {
        return (Answer::Apex, None);
    }
    // The zone's own name servers (some resolvers insist on finding them).
    if name == cfg.dns_ns_name || ["ns", "ns1"].iter().any(|n| name == format!("{}.{}", n, d)) {
        return (Answer::Name(cfg.answer_ip), None);
    }
    match token_from_host(name, d) {
        Some(t) => (Answer::Name(cfg.answer_ip), Some(t)),
        None if name.ends_with(&format!(".{}", d)) => (Answer::NxDomain, None),
        None => (Answer::Refused, None),
    }
}

/// A canary name without its token: whoever can read the incident could
/// otherwise forge hits.
fn without_token(name: &str, token: &str) -> String {
    let short: String = token.chars().take(6).collect();
    name.replace(token, &format!("{}…", short))
}

/// Serve DNS on `cfg.canary.dns_listen` until the process exits.
pub async fn serve_dns(state: std::sync::Arc<crate::app::AppState>) -> Result<(), String> {
    let cfg: &Config = &state.cfg;
    let addr = &cfg.canary.dns_listen;
    let sock = tokio::net::UdpSocket::bind(addr)
        .await
        .map_err(|e| format!("canary DNS: cannot listen on {}: {}", addr, e))?;
    crate::info!(
        "canary DNS responder listening on udp://{} for {}",
        addr,
        cfg.canary.domain
    );
    let limiter = crate::auth::Throttle::new(200);
    let mut buf = [0u8; 512];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                crate::warn!("canary DNS receive error: {}", e);
                continue;
            }
        };
        let now = crate::clock::now();
        // Answers are small (no amplification), but bound the work anyway.
        if limiter.fail(peer.ip(), now) > 200 {
            continue;
        }
        let Some(q) = parse_query(&buf[..n]) else {
            continue;
        };
        if q.qclass != 1 {
            continue;
        }
        let (answer, token) = classify(&q.name, &cfg.canary);
        // Only registered tokens are answered with an address.
        let answer = match (&answer, &token) {
            (Answer::Name(_), Some(t)) => {
                let t = t.clone();
                let known = state
                    .tx(move |tx| Ok(!owners(tx, &t)?.is_empty()))
                    .await
                    .unwrap_or_else(|e| {
                        // Cannot tell: log it rather than lose it silently.
                        crate::error!("decoy DNS query {} not checked: {}", q.name, e);
                        false
                    });
                if known {
                    let mut detail = BTreeMap::new();
                    let t = token.as_deref().unwrap_or_default();
                    detail.insert("dns_query".to_string(), without_token(&q.name, t));
                    detail.insert("dns_type".to_string(), q.qtype.to_string());
                    let hit = Hit {
                        token: token.clone().unwrap_or_default(),
                        via: "dns".into(),
                        source: peer.ip().to_string(),
                        detail,
                    };
                    let st = state.clone();
                    tokio::spawn(async move {
                        if let Err(e) = record(&st, hit).await {
                            crate::error!("decoy hit not recorded: {}", e);
                        }
                    });
                    answer
                } else {
                    Answer::NxDomain
                }
            }
            _ => answer,
        };
        let out = respond(&buf[..n], &q, &answer, &cfg.canary);
        let _ = sock.send_to(&out, peer).await;
    }
}

/// Raise the incident for a hit (shared by DNS, HTTP and AWS).
pub async fn record(
    state: &std::sync::Arc<crate::app::AppState>,
    hit: Hit,
) -> Result<bool, String> {
    let now = crate::clock::now();
    let h = hit.clone();
    let found = state.tx(move |tx| {
        let env = incident_for(tx, &h, now)?;
        // Several hosts can hold the same key.
        let hosts = owners(tx, &h.token)?;
        let hosts = hosts.into_iter().map(|o| (o.agent_id, o.hostname));
        Ok(env.map(|e| (e, hosts.collect::<Vec<_>>())))
    });
    let (env, hosts) = match found.await {
        Ok(Some(found)) => found,
        Ok(None) => return Ok(false),
        Err(e) => return Err(e),
    };
    crate::warn!(
        "decoy used: {} via {} from {} ({})",
        env.agent.hostname,
        hit.via,
        hit.source,
        env.incident_id
    );
    crate::pipeline::raise(state, env, hosts).await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AwsKeyCfg;
    use crate::store::Store;

    fn cfg() -> CanaryCfg {
        CanaryCfg {
            domain: "canary.example.net".into(),
            answer_ip: Some(Ipv4Addr::new(192, 0, 2, 10)),
            aws_keys: vec![AwsKeyCfg {
                access_key_id: "AKIAABCDEFGHIJKLMNOP".into(),
                secret_access_key: "s".repeat(40),
            }],
            aws_ingest_token: "x".repeat(32),
            ..Default::default()
        }
    }

    fn agent(id: &str) -> AgentInfo {
        AgentInfo {
            id: id.into(),
            hostname: format!("{}.example.com", id),
            ..Default::default()
        }
    }

    const TOKEN: &str = "abcdefghijklmnop2345";

    #[test]
    fn incidents_do_not_show_whole_tokens() {
        let n = without_token(&format!("a.{}.canary.example.net", TOKEN), TOKEN);
        assert_eq!(n, "a.abcdef….canary.example.net");
    }

    #[test]
    fn the_zones_name_servers_resolve() {
        let c = cfg();
        for n in ["ns", "ns1"] {
            let (a, t) = classify(&format!("{}.canary.example.net", n), &c);
            assert!(matches!(a, Answer::Name(Some(_))) && t.is_none(), "{}", n);
        }
        let (a, _) = classify("www.canary.example.net", &c);
        assert_eq!(a, Answer::NxDomain);
    }

    #[test]
    fn hostnames_and_tokens() {
        let d = "canary.example.net";
        assert_eq!(
            token_from_host(&format!("{}.{}", TOKEN, d), d).as_deref(),
            Some(TOKEN)
        );
        assert_eq!(
            token_from_host(&format!("{}.{}:443", TOKEN, d), d).as_deref(),
            Some(TOKEN)
        );
        assert_eq!(
            token_from_host(&format!("deep.{}.{}.", TOKEN, d), d).as_deref(),
            Some(TOKEN)
        );
        assert!(token_from_host("short.canary.example.net", d).is_none());
        assert!(token_from_host(&format!("{}.evil.net", TOKEN), d).is_none());
        assert!(token_from_host(&format!("{}xcanary.example.net", TOKEN), d).is_none());
        assert!(is_canary_host("CANARY.example.net:8443", d));
        assert!(!is_canary_host("tripvex.example.com", d));
        assert!(!is_canary_host("x", ""));
    }

    #[test]
    fn registration_and_incident() {
        let s = Store::memory();
        let c = cfg();
        s.tx(|tx| {
            let dns = Decoy {
                token: TOKEN.into(),
                kind: "dns".into(),
                path: "/root/.ssh/config.bak".into(),
            };
            assert_eq!(
                register(tx, &c, &agent("web-01"), std::slice::from_ref(&dns), 100)?,
                1
            );
            // Re-registering is idempotent.
            assert_eq!(register(tx, &c, &agent("web-01"), &[dns], 100)?, 1);
            // Keys outside the pool and malformed tokens are refused.
            let foreign = Decoy {
                token: "AKIAZZZZZZZZZZZZZZZZ".into(),
                kind: "aws".into(),
                path: "/x".into(),
            };
            assert!(register(tx, &c, &agent("web-01"), &[foreign], 100).is_err());
            let bad = Decoy {
                token: "UPPER".into(),
                kind: "dns".into(),
                path: "/x".into(),
            };
            assert!(register(tx, &c, &agent("web-01"), &[bad], 100).is_err());

            let mut detail = BTreeMap::new();
            detail.insert("http_path".into(), "/repo.git/info/refs".into());
            let hit = Hit {
                token: TOKEN.into(),
                via: "http".into(),
                source: "203.0.113.50".into(),
                detail,
            };
            let env = incident_for(tx, &hit, 1000)?.unwrap();
            assert_eq!(env.agent.id, "web-01");
            assert_eq!(env.severity, Severity::Critical);
            let f = &env.findings[0];
            assert_eq!(f.rule, "honeytoken.used_elsewhere");
            assert_eq!(f.evidence["source"], "203.0.113.50");
            assert_eq!(f.evidence["decoy_path"], "/root/.ssh/config.bak");
            assert!(
                !f.evidence["token"].contains(TOKEN),
                "token is not echoed in full"
            );
            // Same decoy within ten minutes: same incident id.
            assert_eq!(
                incident_for(tx, &hit, 1100)?.unwrap().incident_id,
                env.incident_id
            );
            let unknown = Hit {
                token: "zzzzzzzzzzzzzzzzzzzz".into(),
                ..hit.clone()
            };
            assert!(incident_for(tx, &unknown, 1000)?.is_none());

            // A pooled AWS key held by two hosts.
            let aws = Decoy {
                token: "AKIAABCDEFGHIJKLMNOP".into(),
                kind: "aws".into(),
                path: "/root/.aws/credentials.old".into(),
            };
            register(tx, &c, &agent("db-01"), std::slice::from_ref(&aws), 100)?;
            register(tx, &c, &agent("db-02"), &[aws], 100)?;
            let hit = Hit {
                token: "AKIAABCDEFGHIJKLMNOP".into(),
                via: "aws".into(),
                source: "198.51.100.7".into(),
                detail: BTreeMap::new(),
            };
            let env = incident_for(tx, &hit, 1000)?.unwrap();
            assert_eq!(env.agent.id, "decoy-pool");
            assert!(env.findings[0].title.contains("one of 2 hosts"));
            let listed = list(tx, None, 10)?;
            assert_eq!(listed.len(), 3);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn cloudtrail_parsing() {
        let c = cfg();
        let record = json!({
            "eventName": "GetCallerIdentity", "eventSource": "sts.amazonaws.com", "awsRegion": "us-east-1",
            "sourceIPAddress": "198.51.100.7", "userAgent": "aws-cli/2", "eventID": "e-1",
            "userIdentity": {"accessKeyId": "AKIAABCDEFGHIJKLMNOP"}
        });
        let other =
            json!({"userIdentity": {"accessKeyId": "AKIAREALKEY000000000"}, "eventName": "x"});
        let hits = aws_hits(
            &json!({"detail-type": "AWS API Call via CloudTrail", "detail": record}),
            &c,
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].source, "198.51.100.7");
        assert_eq!(hits[0].detail["aws_event"], "GetCallerIdentity");
        assert_eq!(aws_hits(&json!({"Records": [record, other]}), &c).len(), 1);
        assert!(aws_hits(&other, &c).is_empty());
    }

    #[test]
    fn dns_wire_format() {
        let c = cfg();
        // Query for <token>.canary.example.net, type A, RD set.
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        encode_name(&mut q, &format!("{}.canary.example.net", TOKEN));
        q.extend_from_slice(&[0, 1, 0, 1]);
        let parsed = parse_query(&q).unwrap();
        assert_eq!(parsed.name, format!("{}.canary.example.net", TOKEN));
        assert_eq!((parsed.qtype, parsed.id, parsed.rd), (1, 0x1234, true));
        let (ans, tok) = classify(&parsed.name, &c);
        assert_eq!(tok.as_deref(), Some(TOKEN));
        let r = respond(&q, &parsed, &ans, &c);
        assert_eq!(&r[0..2], &[0x12, 0x34]);
        assert_eq!(r[3] & 0x0f, 0, "NOERROR");
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1, "one answer");
        assert_eq!(&r[r.len() - 4..], &[192, 0, 2, 10]);

        let (ans, _) = classify("www.example.org", &c);
        let r = respond(&q, &parsed, &ans, &c);
        assert_eq!(r[3] & 0x0f, 5, "REFUSED outside the zone");
        let (ans, _) = classify("nope.canary.example.net", &c);
        let r = respond(&q, &parsed, &ans, &c);
        assert_eq!(r[3] & 0x0f, 3, "NXDOMAIN for non-tokens");
        assert_eq!(u16::from_be_bytes([r[8], r[9]]), 1, "SOA in authority");
        // Responses are never queries, and junk is ignored.
        assert!(parse_query(&r).is_none());
        assert!(parse_query(&[0u8; 5]).is_none());
    }
}
