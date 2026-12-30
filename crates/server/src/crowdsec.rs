//! Bans the attacker's address in CrowdSec.
//!
//! When an agent reports an incident that names the address an attacker came
//! from, or that a shell was connected to, the server asks CrowdSec's local
//! API ("LAPI") to ban it. Every firewall that reads that LAPI then drops the
//! address, so one host's incident protects the others.
//!
//! Safety rails, because whoever controls one host can make its agent name
//! any address, and even an unprivileged user can connect a shell to an
//! innocent one:
//!
//! * only the evidence in `BANNABLE` is used, never "whatever looks like an
//!   address", and only in the action call, which says what was decided,
//! * the call must be signed with the key of an agent that is vouched for
//!   (see `intake::vouched`); tests and dry runs never count,
//! * `never_ban`, the networks in the server's own configuration, private and
//!   special ranges, and every address an operator or a vouched agent was
//!   seen at are refused, when planning and again just before sending,
//! * `max_per_hour` caps the addresses, half of it for one host,
//! * every ban ends by itself, and a responder can take all bans of an
//!   incident back with one call.
//!
//! What CrowdSec is told goes to its Central API too, unless the operator
//! turned that off: nothing about hosts, users or incidents may be in it.
//!
//! Work is queued durably in `ip_bans` and retried with backoff, like
//! directory lockouts.

use crate::audit::{self, Entry};
use crate::config::{cidr_contains, Config, CrowdsecCfg};
use crate::directory::{enc, entra, Fail};
use crate::p;
use crate::store::{Dialect, Location, Store, Tx};
use crate::util::{rfc3339, trunc};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tripvex_common::http::{parse_url, HttpClient, Response};
use tripvex_common::{Envelope, Phase, ResponseKind};

pub const ORIGIN: &str = "tripvex";
pub const MAX_ATTEMPTS: u32 = 10;
/// Addresses banned for one incident. More of them raise the alarm.
const MAX_PER_INCIDENT: usize = 5;
/// Taken while addresses are counted against `max_per_hour`.
const LOCK: i64 = 0x7472_6970_0011;

/// Which evidence names an attacker's address. Everything else that looks
/// like one may be innocent: `connections` holds DNS servers, `last_source`
/// may be made up by a local user, `address` is the host's own.
const BANNABLE: &[(&str, &str)] = &[
    ("proc.socket_shell", "remote"),
    (GUESSED_LOGIN, "source"),
    ("auth.bruteforce_success", "source"),
    // Where the login came from that a process belongs to.
    (ANY_RULE, "session_source"),
];
const GUESSED_LOGIN: &str = "auth.guessed_login";
const ANY_RULE: &str = "*";

#[derive(Debug, Clone, PartialEq, Eq)]
struct Candidate {
    /// The address, or what was there instead of one.
    address: Result<IpAddr, String>,
    rule: String,
}

fn parse_address(key: &str, v: &str) -> Result<IpAddr, String> {
    let ip = if key == "remote" {
        v.parse::<SocketAddr>().map(|a| a.ip()).ok()
    } else {
        // ("fe80::1%eth0")
        v.split('%').next().unwrap_or("").parse::<IpAddr>().ok()
    };
    ip.map(|ip| ip.to_canonical()).ok_or_else(|| trunc(v, 100))
}

/// The addresses this call wants banned.
fn candidates(c: &CrowdsecCfg, env: &Envelope) -> Vec<Candidate> {
    let mut out: Vec<Candidate> = Vec::new();
    let (Some(a), Phase::Action, false) = (&env.action, env.phase, env.test) else {
        return out;
    };
    let contained = a.response != ResponseKind::Alert;
    if a.dry_run || !(contained || c.ban_without_containment) {
        return out;
    }
    for f in env.findings.iter().filter(|f| !f.expected) {
        if !(contained || f.severity >= c.min() || f.rule == GUESSED_LOGIN) {
            continue;
        }
        for (rule, key) in BANNABLE {
            if *rule != ANY_RULE && *rule != f.rule {
                continue;
            }
            let Some(v) = f.evidence.get(*key).map(|v| v.trim()) else {
                continue;
            };
            let address = parse_address(key, v);
            if v.is_empty() || out.iter().any(|o| o.address == address) {
                continue;
            }
            // (The name comes from the agent, and is passed on.)
            let rule = if crate::clip::plain_rule(&f.rule) {
                f.rule.clone()
            } else {
                "finding".into()
            };
            out.push(Candidate { address, rule });
        }
    }
    out
}

/// Why this address is never banned, as far as the configuration says.
fn off_limits(cfg: &Config, ip: IpAddr) -> Option<&'static str> {
    // (`cidr_contains` does not match an IPv4 network otherwise.)
    let ip = ip.to_canonical();
    let special = match ip {
        IpAddr::V4(a) => {
            let first = a.octets()[0];
            first == 0 || first >= 240 || a.is_loopback() || a.is_link_local() || a.is_multicast()
        }
        IpAddr::V6(a) => {
            a.is_unspecified()
                || a.is_loopback()
                || a.is_multicast()
                || a.segments()[0] & 0xffc0 == 0xfe80
        }
    };
    if special {
        return Some("not an address of another machine on the network");
    }
    // (64:ff9b::/96 and 64:ff9b:1::/48. The lists below name what is behind
    // it by its IPv4 address, and would not match.)
    if matches!(ip, IpAddr::V6(a) if a.segments()[..2] == [0x64, 0xff9b]) {
        return Some("an IPv4 address seen through a translator (NAT64)");
    }
    let private = match ip {
        IpAddr::V4(a) => a.is_private() || (a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64),
        IpAddr::V6(a) => a.segments()[0] & 0xfe00 == 0xfc00,
    };
    let within = |nets: &[(IpAddr, u8)]| nets.iter().any(|n| cidr_contains(n, &ip));
    if within(&cfg.crowdsec.never_nets) {
        Some("listed in crowdsec.never_ban")
    } else if within(&cfg.server.admin_nets) {
        Some("in server.admin_networks")
    } else if within(&cfg.server.proxies) {
        Some("in server.trusted_proxies")
    } else if cfg.canary.answer_ip.is_some_and(|a| IpAddr::V4(a) == ip) {
        Some("canary.dns_answer_ip")
    } else if private && !cfg.crowdsec.ban_private {
        Some("a private address (crowdsec.ban_private is off)")
    } else {
        None
    }
}

/// How long an operator or agent is remembered at an address.
const KNOWN_SECS: u64 = 30 * 86_400;
/// Addresses remembered for each of them.
const KNOWN_PER_SENDER: u32 = 20;

/// Is an operator or a vouched agent connecting from there?
fn known(tx: &mut dyn Tx, ip: IpAddr, now: u64) -> Result<Option<String>, String> {
    Ok(tx
        .one(
            "SELECT kind, who FROM known_addresses WHERE address = $1 AND last_ts >= $2 ORDER BY kind DESC, who LIMIT 1",
            p![ip.to_canonical().to_string(), now.saturating_sub(KNOWN_SECS)],
        )?
        .map(|r| format!("{} {} connects from there", r.text(0), r.text(1))))
}

/// Remember where an `operator` or `agent` connects from. Only for those that
/// proved who they are: this protects the address.
pub fn saw(tx: &mut dyn Tx, ip: IpAddr, kind: &str, who: &str, now: u64) -> Result<(), String> {
    tx.exec(
        "INSERT INTO known_addresses(address, kind, who, last_ts) VALUES($1, $2, $3, $4)
         ON CONFLICT(address, kind, who) DO UPDATE SET last_ts = excluded.last_ts",
        p![ip.to_canonical().to_string(), kind, who, now],
    )?;
    tx.exec(
        "DELETE FROM known_addresses WHERE kind = $1 AND who = $2 AND address NOT IN (
           SELECT address FROM known_addresses WHERE kind = $1 AND who = $2
           ORDER BY last_ts DESC, address LIMIT $3)",
        p![kind, who, KNOWN_PER_SENDER],
    )?;
    Ok(())
}

pub fn forget_old(tx: &mut dyn Tx, now: u64) -> Result<u64, String> {
    tx.exec(
        "DELETE FROM known_addresses WHERE last_ts < $1",
        p![now.saturating_sub(KNOWN_SECS)],
    )
}

/// One row of `ip_bans` to create.
struct New<'a> {
    incident: &'a str,
    address: &'a str,
    rule: &'a str,
    action: &'a str,
    status: &'a str,
    error: &'a str,
    actor: &'a str,
    next_ms: u64,
}

fn insert(tx: &mut dyn Tx, n: &New<'_>, now: u64) -> Result<(), String> {
    tx.exec(
        "INSERT INTO ip_bans(incident_id, address, rule, action, status, error, actor, next_ms, created_ts, updated_ts)
         VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)",
        p![n.incident, n.address, n.rule, n.action, n.status, n.error, n.actor, n.next_ms, now],
    )?;
    Ok(())
}

/// Taken before anything else is planned for a call that wants bans: one
/// server at a time counts against max_per_hour. (Not in `plan`: two calls
/// that also lock accounts could then wait for each other.)
pub fn take_turn(tx: &mut dyn Tx, cfg: &Config, env: &Envelope) -> Result<(), String> {
    if cfg.crowdsec.enabled && !candidates(&cfg.crowdsec, env).is_empty() {
        tx.lock(LOCK)?;
    }
    Ok(())
}

/// Queue bans for an `action` call. Runs inside the ingest transaction, so
/// the decision is stored together with the incident. `trusted`: the call was
/// signed with the agent's own key and the agent is vouched for. Returns how
/// many were queued, and the addresses a limit kept from it.
pub fn plan(
    tx: &mut dyn Tx,
    cfg: &Config,
    env: &Envelope,
    trusted: bool,
    now: u64,
) -> Result<(usize, Vec<String>), String> {
    let c = &cfg.crowdsec;
    let mut refused = Vec::new();
    if !c.enabled {
        return Ok((0, refused));
    }
    let found = candidates(c, env);
    if found.is_empty() {
        return Ok((0, refused));
    }
    let key = cfg.server.audit_key.as_deref().map(str::as_bytes);
    let hour_ago = now.saturating_sub(3600);
    let mut queued = 0;
    // Counted apart: a local user can connect shells to five addresses that
    // are never banned, and must not hide the attacker's behind them.
    let (mut usable, mut never) = (0, 0);
    for f in found {
        let address = match &f.address {
            Ok(ip) => ip.to_string(),
            Err(text) => text.clone(),
        };
        let refusal = match f.address {
            Err(_) => Some("not an address (a host name is never looked up: whoever owns it chooses the answer)".to_string()),
            Ok(_) if !trusted => Some("this host is not trusted yet: it needs a key of its own that an administrator approved or that is a day old".into()),
            Ok(_) if now.saturating_sub(env.ts) >= c.duration_secs => Some(format!(
                "reported too late ({} after it happened): the address may have another user by now",
                minutes(now.saturating_sub(env.ts))
            )),
            Ok(ip) => match off_limits(cfg, ip) {
                Some(why) => Some(format!("never banned: {}", why)),
                None if usable == MAX_PER_INCIDENT => None,
                None => known(tx, ip, now)?.map(|who| format!("never banned: {}", who)),
            },
        };
        let places = if refusal.is_some() {
            &mut never
        } else {
            &mut usable
        };
        if *places == MAX_PER_INCIDENT {
            if refusal.is_none() {
                refused.push(address);
            }
            continue;
        }
        *places += 1;
        if tx
            .one(
                "SELECT id FROM ip_bans WHERE incident_id = $1 AND address = $2 AND action = 'ban'",
                p![&env.incident_id, &address],
            )?
            .is_some()
        {
            continue;
        }
        // Different addresses: twenty hosts attacked from one are one ban's
        // worth of harm if it is wrong.
        let recent = tx
            .one(
                "SELECT COUNT(DISTINCT address) FROM ip_bans WHERE action = 'ban' AND address <> $1
                 AND status IN ('pending', 'done') AND created_ts >= $2",
                p![&address, hour_ago],
            )?
            .map_or(0, |r| r.int(0));
        // One host may use at most half of it, so a compromised one cannot
        // spend it all and leave real attackers unbanned.
        let own = tx
            .one(
                "SELECT COUNT(DISTINCT b.address) FROM ip_bans b JOIN incidents i ON i.incident_id = b.incident_id
                 WHERE b.action = 'ban' AND b.address <> $1 AND i.agent_id = $2
                 AND b.status IN ('pending', 'done', 'failed') AND b.created_ts >= $3",
                p![&address, &env.agent.id, hour_ago],
            )?
            .map_or(0, |r| r.int(0));
        let (cap, own_cap) = (c.max_per_hour as i64, (c.max_per_hour as i64 / 2).max(1));
        let (status, error) = if let Some(why) = refusal {
            ("skipped", why)
        } else if own >= own_cap {
            refused.push(address.clone());
            (
                "skipped",
                format!("limit: this host already had {} addresses banned this hour (half of crowdsec.max_per_hour)", own),
            )
        } else if recent >= cap {
            refused.push(address.clone());
            (
                "skipped",
                format!(
                    "limit: {} addresses already banned this hour (crowdsec.max_per_hour)",
                    recent
                ),
            )
        } else if c.dry_run {
            ("dry_run", "dry run: CrowdSec was not told".to_string())
        } else {
            queued += 1;
            ("pending", String::new())
        };
        insert(
            tx,
            &New {
                incident: &env.incident_id,
                address: &address,
                rule: &f.rule,
                action: "ban",
                status,
                error: &error,
                actor: "system",
                next_ms: now * 1000,
            },
            now,
        )?;
        audit::append(
            tx,
            key,
            &Entry::system("crowdsec.ban.requested", &address)
                .outcome(status)
                .details(json!({
                    "incident_id": env.incident_id,
                    "host": env.agent.hostname,
                    "rule": f.rule,
                    "reason": error,
                })),
            now,
        )?;
    }
    if refused.len() > MAX_PER_INCIDENT {
        let more = refused.len() - MAX_PER_INCIDENT;
        refused.truncate(MAX_PER_INCIDENT);
        refused.push(format!("and {} more", more));
    }
    Ok((queued, refused))
}

fn minutes(secs: u64) -> String {
    match secs {
        0..=7199 => format!("{} minutes", secs / 60),
        _ => format!("{} hours", secs / 3600),
    }
}

/// The alarm that an address was not banned, or not freed again: someone has
/// to do it by hand. It belongs to the host whose incident it is about.
pub fn alarm(
    agent: tripvex_common::AgentInfo,
    id: &str,
    incident: &str,
    title: String,
    action: &str,
    now: u64,
) -> Envelope {
    let (detail, step) = if action == "ban" {
        (
            "Tripvex was to ban an attacker's address in CrowdSec and did not. Other hosts can still be reached from it.",
            "Ban the address by hand if it is an attacker's: `cscli decisions add --ip <address>` on the CrowdSec machine, or in your firewall.",
        )
    } else {
        (
            "A responder took back a ban and CrowdSec did not carry it out. The address stays blocked until the ban runs out.",
            "Remove the ban by hand: `cscli decisions delete --ip <address>` on the CrowdSec machine. (That removes other bans of the address too.)",
        )
    };
    let mut f = crate::clock::finding("crowdsec.ban_failed", tripvex_common::Severity::High, title)
        .detail(detail)
        .key(id)
        .ev("incident", incident);
    f.next_steps = vec![
        step.into(),
        "Open the incident to see the address and why it failed. `tripvex-server test-crowdsec` checks the connection.".into(),
    ];
    Envelope {
        incident_id: format!("ban-{}", &tripvex_common::sha256_hex(id.as_bytes())[..20]),
        phase: Phase::Detected,
        seq: 1,
        ts: now,
        agent,
        severity: f.severity,
        summary: f.title.clone(),
        findings: vec![f],
        context: None,
        action: None,
        test: false,
    }
}

/// A row of `ip_bans`, as far as undoing it goes.
struct Ban {
    address: String,
    rule: String,
    action: String,
    status: String,
    attempts: u32,
    lease_ms: u64,
    until_ts: u64,
}

const BAN_COLUMNS: &str = "address, rule, action, status, attempts, lease_ms, until_ts";

fn ban_row(r: &crate::store::Row) -> Ban {
    Ban {
        address: r.text(0),
        rule: r.text(1),
        action: r.text(2),
        status: r.text(3),
        attempts: r.int(4).max(0) as u32,
        lease_ms: r.uint(5),
        until_ts: r.uint(6),
    }
}

/// May `b` still be in force in CrowdSec, or come into force? (A ban that
/// failed or was given up may have been stored all the same: the answer got
/// lost.) `all`: the rows of its incident.
fn undoable(b: &Ban, all: &[Ban], now: u64) -> bool {
    b.action == "ban"
        && match b.status.as_str() {
            "pending" => true,
            "done" => b.until_ts > now,
            // (Refused before anything was sent.)
            "skipped" => b.attempts > 1,
            _ => b.attempts > 0,
        }
        && !all.iter().any(|u| {
            u.action == "unban"
                && u.address == b.address
                && matches!(u.status.as_str(), "pending" | "done")
        })
}

/// What became of the bans of an incident that was undone.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Undone {
    /// CrowdSec is asked to end these.
    pub queued: Vec<String>,
    /// These had not been sent yet, and are not now.
    pub cancelled: Vec<String>,
    /// These stay banned for another incident.
    pub kept: Vec<String>,
}

/// Take back every ban this incident brought about.
pub fn plan_unban(
    tx: &mut dyn Tx,
    incident: &str,
    actor: &str,
    now: u64,
) -> Result<Undone, String> {
    tx.lock(LOCK)?;
    let rows: Vec<Ban> = tx
        .query(
            &format!(
                "SELECT {} FROM ip_bans WHERE incident_id = $1 ORDER BY id",
                BAN_COLUMNS
            ),
            p![incident],
        )?
        .iter()
        .map(ban_row)
        .collect();
    // Bans that have not finished must not run after the unban.
    tx.exec(
        "UPDATE ip_bans SET status = 'cancelled', error = 'taken back before it finished', updated_ts = $2
         WHERE incident_id = $1 AND action = 'ban' AND status = 'pending'",
        p![incident, now],
    )?;
    let mut out = Undone::default();
    for b in rows.iter().filter(|b| undoable(b, &rows, now)) {
        if b.status == "pending" && b.attempts == 0 {
            out.cancelled.push(b.address.clone());
            continue;
        }
        // CrowdSec is asked to end all our bans of the address: not while
        // another incident needs one. (An incident that was itself undone
        // meanwhile does not, or two could block each other.)
        let holder = tx.one(
            "SELECT b.incident_id FROM ip_bans b WHERE b.address = $1 AND b.incident_id <> $2 AND b.action = 'ban'
             AND (b.status = 'pending' OR (b.status = 'done' AND b.until_ts > $3)) AND NOT EXISTS (
               SELECT 1 FROM ip_bans u WHERE u.incident_id = b.incident_id AND u.address = b.address
               AND u.action = 'unban' AND u.status IN ('pending', 'done', 'skipped'))
             ORDER BY b.id DESC LIMIT 1",
            p![&b.address, incident, now],
        )?;
        let mut new = New {
            incident,
            address: &b.address,
            rule: &b.rule,
            action: "unban",
            status: "pending",
            error: "",
            actor,
            // Not before an attempt to ban that may still be running ends.
            next_ms: b.lease_ms.max(now * 1000),
        };
        let Some(h) = holder else {
            insert(tx, &new, now)?;
            out.queued.push(b.address.clone());
            continue;
        };
        let why = format!("kept: also banned for incident {}", h.text(0));
        new.status = "skipped";
        new.error = &why;
        if !rows
            .iter()
            .any(|u| u.action == "unban" && u.address == b.address && u.status == "skipped")
        {
            insert(tx, &new, now)?;
        }
        out.kept.push(b.address.clone());
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct Job {
    pub id: i64,
    pub incident_id: String,
    pub address: String,
    pub rule: String,
    pub action: String,
    pub attempts: u32,
    pub created_ts: u64,
}

pub fn claim(
    tx: &mut dyn Tx,
    now_ms: u64,
    lease_until_ms: u64,
    limit: u32,
) -> Result<Vec<Job>, String> {
    let lock = if tx.dialect() == Dialect::Postgres {
        "FOR UPDATE SKIP LOCKED"
    } else {
        ""
    };
    // One address at a time and in order: an unban ends all bans of it, also
    // one that another server stored a moment before.
    let sql = format!(
        "UPDATE ip_bans SET lease_ms = $1, attempts = attempts + 1
         WHERE id IN (SELECT b.id FROM ip_bans b WHERE b.status = 'pending' AND b.next_ms <= $2 AND b.lease_ms <= $2
                      AND NOT EXISTS (SELECT 1 FROM ip_bans o WHERE o.address = b.address AND o.status = 'pending' AND o.id < b.id)
                      ORDER BY b.id LIMIT $3 {})
         RETURNING id, incident_id, address, rule, action, attempts, created_ts",
        lock
    );
    Ok(tx
        .query(&sql, p![lease_until_ms, now_ms, limit])?
        .iter()
        .map(|r| Job {
            id: r.int(0),
            incident_id: r.text(1),
            address: r.text(2),
            rule: r.text(3),
            action: r.text(4),
            attempts: r.int(5).max(0) as u32,
            created_ts: r.uint(6),
        })
        .collect())
}

/// How an attempt ended.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Settled {
    /// "pending": to be tried again.
    pub status: &'static str,
    pub note: String,
    pub remote_id: String,
    /// When the ban runs out.
    pub until_ts: u64,
}

/// Record an attempt. Ignored when another attempt has begun since (this one
/// took longer than its lease), or the job was cancelled.
pub fn finish(
    tx: &mut dyn Tx,
    job: &Job,
    s: &Settled,
    next_ms: u64,
    now: u64,
) -> Result<bool, String> {
    let n = tx.exec(
        "UPDATE ip_bans SET status = $2, error = $3, next_ms = $4, lease_ms = 0, remote_id = $5, until_ts = $6, updated_ts = $7
         WHERE id = $1 AND status = 'pending' AND attempts = $8",
        p![job.id, s.status, trunc(&s.note, 500), next_ms, trunc(&s.remote_id, 64), s.until_ts, now, job.attempts],
    )?;
    if n > 0 && job.action == "unban" && s.status == "done" {
        // All of our bans of the address are over, whatever they were for.
        tx.exec(
            "UPDATE ip_bans SET until_ts = $2 WHERE address = $1 AND action = 'ban' AND status = 'done' AND until_ts > $2",
            p![&job.address, now],
        )?;
    }
    Ok(n > 0)
}

pub fn actions_for(tx: &mut dyn Tx, incident: &str, now: u64) -> Result<Vec<Value>, String> {
    let rows = tx.query(
        &format!(
            "SELECT {}, error, actor, remote_id, created_ts, updated_ts FROM ip_bans WHERE incident_id = $1 ORDER BY id",
            BAN_COLUMNS
        ),
        p![incident],
    )?;
    let bans: Vec<Ban> = rows.iter().map(ban_row).collect();
    Ok(rows
        .iter()
        .zip(&bans)
        .map(|(r, b)| {
            json!({
                "address": b.address, "rule": b.rule, "action": b.action, "status": b.status,
                "attempts": b.attempts, "until_ts": b.until_ts, "can_unban": undoable(b, &bans, now),
                "note": r.text(7), "actor": r.text(8), "alert_id": r.text(9),
                "created_ts": r.int(10), "updated_ts": r.int(11),
            })
        })
        .collect())
}

/// What CrowdSec's allowlists say about an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listed {
    No,
    /// With the reason given there.
    Yes(String),
    /// This LAPI is older than 1.6.6 and has no such lists.
    TooOld,
}

/// Connection to a LAPI. Blocking.
pub struct Client {
    http: HttpClient,
    base: String,
    machine_id: String,
    password: String,
    /// The current token and when to stop using it.
    token: Mutex<Option<(String, Instant)>>,
}

/// Time for one request. A ban makes up to six (each of three may need a new
/// token first), which must fit in the worker's lease.
const TIMEOUT: Duration = Duration::from_secs(10);
/// Tokens are good for an hour.
const TOKEN_FOR: Duration = Duration::from_secs(50 * 60);

impl Client {
    pub fn new(c: &CrowdsecCfg) -> Result<Client, String> {
        Client::with_timeout(c, TIMEOUT)
    }

    fn with_timeout(c: &CrowdsecCfg, timeout: Duration) -> Result<Client, String> {
        Ok(Client {
            http: HttpClient::new(c.ca_file.as_deref(), timeout)
                .map_err(|e| format!("crowdsec: {}", e))?,
            base: c.url.trim_end_matches('/').to_string(),
            machine_id: c.machine_id.clone(),
            password: c.password.clone(),
            token: Mutex::new(None),
        })
    }

    pub fn login(&self) -> Result<String, Fail> {
        let body = json!({
            "machine_id": self.machine_id, "password": self.password, "scenarios": [],
        });
        let r = self
            .http
            .post_json(
                &format!("{}/v1/watchers/login", self.base),
                &[],
                body.to_string().as_bytes(),
            )
            .map_err(|e| Fail::Transient(format!("CrowdSec sign-in: {}", e)))?;
        if r.status == 401 {
            // (Also what it says when its database has a problem: so this is
            // tried again.)
            return Err(Fail::Transient(
                "CrowdSec refused the sign-in: check crowdsec.machine_id and crowdsec.password, and that `cscli machines list` shows the machine as validated".into(),
            ));
        }
        if !r.ok() {
            return Err(Fail::from_status("CrowdSec sign-in", r.status, &r.body));
        }
        let token = serde_json::from_str::<Value>(&r.body)
            .ok()
            .and_then(|v| v["token"].as_str().map(str::to_string))
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                Fail::Transient("CrowdSec sign-in: no token in the answer (is crowdsec.url really its local API?)".into())
            })?;
        *self.token.lock().unwrap_or_else(|p| p.into_inner()) =
            Some((token.clone(), Instant::now() + TOKEN_FOR));
        Ok(token)
    }

    /// Send a request, signing in when needed. A token also stops working
    /// when CrowdSec restarts: then there is one new sign-in.
    fn call(&self, what: &str, method: &str, path: &str, body: &str) -> Result<Response, Fail> {
        let saved = self
            .token
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .filter(|(_, until)| Instant::now() < *until);
        let mut token = match saved {
            Some((t, _)) => t,
            None => self.login()?,
        };
        let mut again = true;
        loop {
            let headers = [
                ("Authorization".to_string(), format!("Bearer {}", token)),
                ("Content-Type".to_string(), "application/json".to_string()),
            ];
            let r = self
                .http
                .request(
                    method,
                    &format!("{}{}", self.base, path),
                    &headers,
                    body.as_bytes(),
                )
                .map_err(|e| Fail::Transient(format!("CrowdSec {}: {}", what, e)))?;
            if r.status != 401 {
                return Ok(r);
            }
            *self.token.lock().unwrap_or_else(|p| p.into_inner()) = None;
            if !again {
                return Err(Fail::Transient(format!(
                    "CrowdSec {}: refused right after signing in (HTTP 401)",
                    what
                )));
            }
            again = false;
            token = self.login()?;
        }
    }

    pub fn allowlisted(&self, ip: IpAddr) -> Result<Listed, Fail> {
        let what = "allowlist check";
        let r = self.call(what, "GET", &format!("/v1/allowlists/check/{}", ip), "")?;
        if r.status == 404 {
            return Ok(Listed::TooOld);
        }
        if !r.ok() {
            return Err(Fail::from_status(
                &format!("CrowdSec {}", what),
                r.status,
                &r.body,
            ));
        }
        // ("{}" means that it is not on any list.)
        let v: Value = serde_json::from_str(&r.body)
            .map_err(|_| Fail::Transient(format!("CrowdSec {}: unreadable answer", what)))?;
        if v["allowlisted"].as_bool() != Some(true) {
            return Ok(Listed::No);
        }
        Ok(Listed::Yes(v["reason"].as_str().unwrap_or("").to_string()))
    }

    /// Our own ban of this address that is in force for at least `secs` more:
    /// its alert's id and the seconds left.
    fn standing(&self, ip: IpAddr, secs: u64) -> Result<Option<(String, u64)>, Fail> {
        let what = "alert list";
        let path = format!(
            "/v1/alerts?origin={}&scope=ip&value={}&has_active_decision=true",
            ORIGIN,
            enc(&ip.to_string())
        );
        let r = self.call(what, "GET", &path, "")?;
        if !r.ok() {
            return Err(Fail::from_status(
                &format!("CrowdSec {}", what),
                r.status,
                &r.body,
            ));
        }
        // ("null" when there are none.)
        let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
        let ours = v.as_array().into_iter().flatten().filter_map(|a| {
            let left = a["decisions"]
                .as_array()?
                .iter()
                .filter(|d| {
                    d["origin"] == ORIGIN && d["type"] == "ban" && d["value"] == ip.to_string()
                })
                .filter_map(|d| go_secs(d["duration"].as_str()?))
                .max()?;
            Some((plain(&a["id"]), left))
        });
        Ok(ours
            .max_by_key(|(_, left)| *left)
            .filter(|(_, left)| *left >= secs))
    }

    /// Ban an address from now on. Returns the alert's id and when it ends.
    fn ban(&self, ip: IpAddr, secs: u64, rule: &str) -> Result<(String, u64), Fail> {
        // The ban ends `duration` after `stop_at`, by CrowdSec's clock.
        let now = crate::clock::now();
        let (at, ip, scenario) = (
            rfc3339(crate::clock::own()),
            ip.to_string(),
            format!("{}/{}", ORIGIN, trunc(rule, 100)),
        );
        // Every field is there because one version or another demands it.
        let alert = json!([{
            "scenario": scenario, "scenario_hash": "", "scenario_version": "",
            "message": "Address reported by Tripvex",
            "events_count": 1, "start_at": at, "stop_at": at,
            "capacity": 0, "leakspeed": "0", "simulated": false, "events": [],
            "remediation": true, "kind": ORIGIN,
            "source": { "scope": "Ip", "value": ip, "ip": ip },
            "decisions": [{
                "origin": ORIGIN, "type": "ban", "scope": "Ip", "value": ip,
                // (Older versions do not know days.)
                "duration": format!("{}s", secs), "scenario": scenario,
            }],
        }]);
        let r = self.call("ban", "POST", "/v1/alerts", &alert.to_string())?;
        if !r.ok() {
            return Err(Fail::from_status("CrowdSec ban", r.status, &r.body));
        }
        // It also says "created" when it dropped what it was sent.
        serde_json::from_str::<Value>(&r.body)
            .ok()
            .and_then(|v| Some(plain(v.as_array()?.first()?)))
            .filter(|id| !id.is_empty())
            .map(|id| (id, now + secs))
            .ok_or_else(|| {
                Fail::Permanent(format!(
                    "CrowdSec ban: HTTP {} but nothing was stored: {}",
                    r.status,
                    trunc(r.body.trim(), 200)
                ))
            })
    }

    /// End every ban of ours on this address. Returns how many there were.
    fn unban(&self, address: &str) -> Result<u64, Fail> {
        // Without a value this would end every ban CrowdSec has.
        let ip: IpAddr = address
            .parse()
            .map_err(|_| Fail::Permanent(format!("'{}' is not an address", address)))?;
        let path = format!(
            "/v1/decisions?origin={}&scopes=Ip&type=ban&value={}",
            ORIGIN,
            enc(&ip.to_string())
        );
        let r = self.call("unban", "DELETE", &path, "")?;
        if !r.ok() {
            return Err(Fail::from_status("CrowdSec unban", r.status, &r.body));
        }
        let v: Value = serde_json::from_str(&r.body)
            .map_err(|_| Fail::Transient("CrowdSec unban: unreadable answer".into()))?;
        Ok(plain(&v["nbDeleted"]).parse().unwrap_or(0))
    }
}

/// A string or number from an answer (LAPI sends ids and counts as either).
fn plain(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

/// A Go duration ("3h59m58.7s") in whole seconds; nothing when it is over.
fn go_secs(s: &str) -> Option<u64> {
    let (mut total, mut num) = (0.0, String::new());
    let mut unit = String::new();
    for c in s.chars().chain(['0']) {
        if c.is_ascii_digit() || c == '.' {
            if !unit.is_empty() {
                let one = match unit.as_str() {
                    "h" => 3600.0,
                    "m" => 60.0,
                    "s" => 1.0,
                    "ms" => 0.001,
                    _ => 0.0,
                };
                total += num.parse::<f64>().ok()? * one;
                num.clear();
                unit.clear();
            }
            num.push(c);
        } else if num.is_empty() {
            return None;
        } else {
            unit.push(c);
        }
    }
    Some(total as u64)
}

/// Names this installation depends on: banning what they stand for would cut
/// it off from its own server, its database or from those it notifies. (The
/// Tripvex server may read the same bans.)
fn own_hosts(cfg: &Config) -> Vec<(String, u16)> {
    let mut urls = vec![cfg.crowdsec.url.clone(), cfg.ai.base_url.clone()];
    urls.extend(cfg.server.public_url.clone());
    if let Location::Postgres(u) = cfg.location() {
        // "postgres://user:password@one:5432,two:5432/name?option=x"
        let u = u.split('?').next().unwrap_or("");
        let u = u.rsplit(['@']).next().unwrap_or("");
        let u = u.rsplit("://").next().unwrap_or("");
        let hosts = u.split('/').next().unwrap_or("").split(',');
        // (Not the path of a socket.)
        urls.extend(
            hosts
                .filter(|h| !h.contains('%'))
                .map(|h| format!("http://{}", h)),
        );
    }
    // Most services have an address of their own when none is configured.
    let call = alarm(Default::default(), "", "", String::new(), "ban", 0);
    for n in cfg.notifiers.iter().filter(|n| n.enabled) {
        urls.extend(crate::notify::build(n, &call, None).map(|o| o.url));
    }
    for d in cfg.directories.iter().filter(|d| d.enabled) {
        urls.extend(d.url.clone());
        if d.kind == "entra" {
            urls.extend([entra::login_base(d), entra::graph_base(d)]);
        }
    }
    let mut out: Vec<(String, u16)> = urls
        .iter()
        .filter_map(|u| {
            // (Active Directory's are ldap:// or ldaps://.)
            let u = match u.strip_prefix("ldap") {
                Some(rest) => format!("http{}", rest),
                None => u.to_string(),
            };
            parse_url(&u).ok().map(|u| (u.host, u.port))
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Why this address must not be banned, asked again just before it is.
fn refused_now(cfg: &Config, store: &Store, ip: IpAddr) -> Result<Option<String>, String> {
    if let Some(why) = off_limits(cfg, ip) {
        return Ok(Some(why.to_string()));
    }
    for (host, port) in own_hosts(cfg) {
        // (When the name cannot be resolved, its last addresses count.)
        match tripvex_common::http::resolve(&host, port) {
            Ok(a) if a.iter().any(|a| a.ip().to_canonical() == ip) => {
                return Ok(Some(format!("the address of {}", host)));
            }
            Ok(_) => {}
            Err(e) => crate::warn!("crowdsec: cannot tell the address of {}: {}", host, e),
        }
    }
    store.tx(|tx| known(tx, ip, crate::clock::now()))
}

/// As far as we know: is this address banned until `until` at least?
fn banned(tx: &mut dyn Tx, address: &str, until: u64) -> Result<bool, String> {
    Ok(tx
        .one(
            "SELECT 1 FROM ip_bans WHERE address = $1 AND action = 'ban' AND status = 'done' AND until_ts >= $2 LIMIT 1",
            p![address, until],
        )?
        .is_some())
}

/// Do one job. Blocking. `budget`: how long until another attempt may begin.
pub fn execute(
    client: &Client,
    cfg: &Config,
    store: &Store,
    job: &Job,
    budget: Duration,
) -> Settled {
    let started = Instant::now();
    let done = if job.action == "unban" {
        client.unban(&job.address).map(|n| Settled {
            status: "done",
            note: match n {
                0 => "there was no ban any more".into(),
                _ => "CrowdSec ended the ban".into(),
            },
            ..Settled::default()
        })
    } else {
        ban(client, cfg, store, job, started + budget)
    };
    done.unwrap_or_else(|f| Settled {
        status: match f {
            Fail::Permanent(_) => "failed",
            _ if job.attempts >= MAX_ATTEMPTS => "failed",
            _ => "pending",
        },
        note: f.text().to_string(),
        ..Settled::default()
    })
}

fn ban(
    client: &Client,
    cfg: &Config,
    store: &Store,
    job: &Job,
    deadline: Instant,
) -> Result<Settled, Fail> {
    let c = &cfg.crowdsec;
    let skipped = |note: String| {
        Ok(Settled {
            status: "skipped",
            note,
            ..Settled::default()
        })
    };
    // The settings may have changed since this was queued.
    if !c.enabled || c.dry_run {
        return skipped("stopped: the settings changed (disabled or dry run)".into());
    }
    let now = crate::clock::now();
    if now.saturating_sub(job.created_ts) >= c.duration_secs {
        return Err(Fail::Permanent(format!(
            "given up: {} have passed since the incident, longer than a ban lasts",
            minutes(now - job.created_ts)
        )));
    }
    let ip: IpAddr = job
        .address
        .parse()
        .map_err(|_| Fail::Permanent("not an address".into()))?;
    if let Some(why) = refused_now(cfg, store, ip).map_err(Fail::Transient)? {
        return skipped(format!("never banned: {}", why));
    }
    if let Listed::Yes(why) = client.allowlisted(ip)? {
        return skipped(format!("on a CrowdSec allowlist: {}", trunc(&why, 200)));
    }
    let as_done = |(id, until_ts): (String, u64)| Settled {
        status: "done",
        note: format!("CrowdSec alert {}", id),
        remote_id: id,
        until_ts,
    };
    let least = if job.attempts > 1 {
        // An earlier attempt may have got through and only its answer lost.
        // (Then the ban lasts at least this long; any other as long will do.
        // If this cannot be told, a second ban does no harm.)
        Some((job.created_ts + c.duration_secs).saturating_sub(now + 5))
    } else {
        // One host can report the same address hundreds of times an hour, and
        // CrowdSec before 1.8 drops its oldest bans when it has too many: a
        // ban that has most of its time left will do.
        let most = c.duration_secs - c.duration_secs / 4;
        store
            .tx(|tx| banned(tx, &job.address, now + most))
            .map_err(Fail::Transient)?
            .then_some(most)
    };
    if let Some(least) = least {
        if let Ok(Some((id, left))) = client.standing(ip, least) {
            return Ok(as_done((id, now + left)));
        }
    }
    // Later than this, a ban could follow the unban that takes it back.
    if Instant::now() + 3 * TIMEOUT > deadline {
        return Err(Fail::Transient(
            "name resolution or CrowdSec took too long".into(),
        ));
    }
    client.ban(ip, c.duration_secs, &job.rule).map(as_done)
}

/// `tripvex-server test-crowdsec`: everything but a ban. Blocking.
pub fn check(cfg: &Config) -> Result<String, String> {
    let c = &cfg.crowdsec;
    let client = Client::new(c)?;
    let text = |f: Fail| f.text().to_string();
    client.login().map_err(text)?;
    // An address no one has: only the answer's form matters.
    let lists = match client
        .allowlisted(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
        .map_err(text)?
    {
        Listed::TooOld => {
            "it has no allowlists (they came with CrowdSec 1.6.6): use crowdsec.never_ban"
        }
        _ => "its allowlists are respected",
    };
    Ok(format!(
        "signed in at {} as {}; {}. Nothing was banned.",
        c.url, c.machine_id, lists
    ))
}

#[cfg(test)]
pub mod tests;
