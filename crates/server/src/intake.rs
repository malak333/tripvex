//! How much one agent may send.
//!
//! Each agent has a budget of new incidents and of stored bytes per hour. A
//! call over it is answered with 429 and `Retry-After`; the agent keeps it in
//! its spool and sends it again, so it is late, not lost.
//!
//! * The calls that follow an incident already stored (evidence, action) are
//!   never refused for the number of incidents.
//! * Noise cannot use up the whole budget: the last quarter is for critical
//!   incidents only, the quarter before for critical and high ones.
//! * Anyone who holds the shared token can make up agent ids. So agents that
//!   nobody vouches for yet (see `vouched`) also share one budget, and one
//!   lane in the notification queue, per source address.
//!
//! The counts are in the database (one small row per agent, written only when
//! a call is stored), so they hold however many servers there are. Two calls
//! at the same moment may both take the last place; that is close enough.

use crate::config::Config;
use crate::crowdsec;
use crate::outbox::Lane;
use crate::p;
use crate::pipeline::{self, Outcome};
use crate::routing::About;
use crate::store::Tx;
use std::net::IpAddr;
use tripvex_common::{AgentInfo, Envelope, Phase, Severity};

/// Agents known for less than this may be made up (unless each enrollment is
/// approved by an administrator).
pub const NEW_AGENT_SECS: u64 = 86_400;

/// Who sent a call.
pub struct Sender {
    pub ip: IpAddr,
    /// Signed with the agent's own key, not the shared token.
    pub own_key: bool,
    /// When it was signed, by the agent's clock.
    pub signed: u64,
}

pub enum Accepted {
    Stored(Outcome),
    /// Over the budget: nothing was stored.
    Refused {
        retry_after: u64,
        /// The alarm about it, if this was the first call refused this hour.
        alarm: Option<Box<Envelope>>,
    },
}

/// Is this agent more than an id someone made up with the shared token? It
/// has a key of its own, for a day at least or by an administrator's approval.
pub fn vouched(tx: &mut dyn Tx, cfg: &Config, agent: &str, now: u64) -> Result<bool, String> {
    Ok(tx
        .one(
            "SELECT enrolled_ts FROM agent_keys WHERE agent_id = $1 AND enroll_open = FALSE AND enrolled_ts > 0",
            p![agent],
        )?
        .is_some_and(|r| {
            cfg.server.enrollment == "approval"
                || r.uint(0).saturating_add(NEW_AGENT_SECS) <= now
        }))
}

/// The address a budget is kept for: whoever has one IPv6 address has the
/// whole /64 it is in.
fn source_of(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V6(a) => {
            let s = a.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        v4 => v4.to_string(),
    }
}

/// One budget a call counts against.
struct Budget {
    scope: String,
    incidents: u64,
    bytes: u64,
}

/// Agents that nobody vouches for: this many times the bytes of one agent.
const NEW_HOSTS_BYTES: u64 = 10;

/// The part of a budget (0 = no limit) this severity may use.
fn part(limit: u64, sev: Severity) -> u64 {
    let quarters = match sev {
        Severity::Critical => 4,
        Severity::High => 3,
        _ => 2,
    };
    match limit {
        0 => u64::MAX,
        n => n.saturating_mul(quarters).div_ceil(4),
    }
}

/// (incidents, bytes) used this hour.
fn used(tx: &mut dyn Tx, scope: &str, hour: u64) -> Result<(u64, u64), String> {
    Ok(tx
        .one(
            "SELECT incidents, bytes FROM intake WHERE scope = $1 AND hour = $2",
            p![scope, hour],
        )?
        .map_or((0, 0), |r| (r.uint(0), r.uint(1))))
}

fn charge(tx: &mut dyn Tx, scope: &str, hour: u64, new: bool, bytes: usize) -> Result<(), String> {
    tx.exec(
        "INSERT INTO intake(scope, hour, incidents, bytes) VALUES($1, $2, $3, $4)
         ON CONFLICT(scope) DO UPDATE SET
           incidents = CASE WHEN intake.hour = excluded.hour THEN intake.incidents ELSE 0 END + excluded.incidents,
           bytes = CASE WHEN intake.hour = excluded.hour THEN intake.bytes ELSE 0 END + excluded.bytes,
           hour = excluded.hour",
        p![scope, hour, new as i64, bytes],
    )?;
    Ok(())
}

/// Forget agents that have sent nothing lately.
pub fn prune(tx: &mut dyn Tx, now: u64) -> Result<u64, String> {
    tx.exec(
        "DELETE FROM intake WHERE hour < $1",
        p![(now / 3600).saturating_sub(24)],
    )
}

/// Store one agent's call, unless it is over its budget. `env` has been
/// clipped, and `raw` is what it reads now.
pub fn accept(
    tx: &mut dyn Tx,
    cfg: &Config,
    env: &Envelope,
    raw: &str,
    from: &Sender,
    now: u64,
) -> Result<Accepted, String> {
    let vouched = from.own_key && vouched(tx, cfg, &env.agent.id, now)?;
    let source = source_of(from.ip);
    // With the shared token anyone can use any agent's name: what is sent
    // from one address must not count against the agent at another.
    let own = match from.own_key {
        true => format!("a:{}", env.agent.id),
        false => format!("t:{}|{}", source, env.agent.id),
    };
    let shared = format!("s:{}", source);
    let l = &cfg.limits;
    let mut budgets = vec![Budget {
        scope: own.clone(),
        incidents: l.incidents_per_hour,
        bytes: l.bytes_per_hour,
    }];
    if !vouched {
        budgets.push(Budget {
            scope: shared.clone(),
            incidents: l.new_hosts_incidents_per_hour,
            bytes: l.bytes_per_hour.saturating_mul(NEW_HOSTS_BYTES),
        });
    }
    budgets.retain(|b| b.incidents > 0 || b.bytes > 0);
    let hour = now / 3600;

    let known = tx
        .one(
            "SELECT (SELECT COUNT(*) FROM events WHERE incident_id = $1 AND seq = $2),
                    (SELECT COUNT(*) FROM incidents WHERE incident_id = $1)",
            p![&env.incident_id, env.seq as i64],
        )?
        .unwrap_or_default();
    let (repeated, new) = (known.int(0) > 0, known.int(1) == 0);
    if !repeated {
        for b in &budgets {
            let (incidents, bytes) = used(tx, &b.scope, hour)?;
            // What follows an incident already stored may use every byte.
            let sev = if new {
                env.severity
            } else {
                Severity::Critical
            };
            if (new && incidents >= part(b.incidents, sev)) || bytes >= part(b.bytes, sev) {
                let about = (b.scope == shared).then_some(source.as_str());
                return Ok(Accepted::Refused {
                    retry_after: (hour + 1) * 3600 - now,
                    alarm: flooding(tx, cfg, env, &b.scope, about, hour, now)?,
                });
            }
        }
    }
    let lane = Lane {
        name: if vouched { own } else { shared },
        server: false,
    };
    if vouched && cfg.crowdsec.enabled {
        crowdsec::saw(tx, from.ip, "agent", &env.agent.id, now)?;
    }
    // (Both are times of the same clock.)
    let late = from.signed.saturating_sub(env.ts);
    let out = pipeline::ingest_in_lane(tx, cfg, env, raw, now, late, Some(&lane), vouched)?;
    if out.fresh {
        // Last, so that agents that share a budget do not wait for each other
        // any longer than they must.
        for b in &budgets {
            charge(tx, &b.scope, hour, new, raw.len())?;
        }
    }
    Ok(Accepted::Stored(out))
}

/// The alarm that calls are being refused, once an hour for each `budget`.
/// `source`: the address, when it is the budget of the agents behind it.
fn flooding(
    tx: &mut dyn Tx,
    cfg: &Config,
    env: &Envelope,
    budget: &str,
    source: Option<&str>,
    hour: u64,
    now: u64,
) -> Result<Option<Box<Envelope>>, String> {
    let scope = source.unwrap_or(&env.agent.id);
    let id = format!(
        "flood-{}",
        &tripvex_common::sha256_hex(format!("{}|{}", budget, hour).as_bytes())[..20]
    );
    if tx
        .one("SELECT 1 FROM incidents WHERE incident_id = $1", p![&id])?
        .is_some()
    {
        return Ok(None);
    }
    let (agent, who) = match source {
        None => {
            let host = if env.agent.hostname.is_empty() {
                &env.agent.id
            } else {
                &env.agent.hostname
            };
            (env.agent.clone(), format!("The agent on {}", host))
        }
        Some(s) => (
            AgentInfo {
                id: format!("new hosts at {}", s),
                hostname: format!("new hosts at {}", s),
                ..Default::default()
            },
            format!("New hosts at {} together", s),
        ),
    };
    let mut f = crate::clock::finding(
        "agent.flooding",
        Severity::High,
        format!("{} sent more incidents than allowed", who),
    )
    .detail(format!(
        "{} went over the hourly limit in [limits]. Further calls are refused until the next full hour. Agents keep refused calls and send them again; other hosts are not affected. Either something on the host sets off the same rule again and again, or someone is trying to bury real alerts.",
        who
    ))
    .key(scope)
    .ev("agent", &env.agent.id)
    .ev("limited_until", crate::util::rfc3339((hour + 1) * 3600))
    .ev("last_summary", &env.summary);
    if let Some(s) = source {
        f = f.ev("source", s);
    }
    f.next_steps = vec![
        "Look at the newest incidents of this host: do they repeat one harmless thing, or hide something in between?".into(),
        match source {
            None => "If the host may be compromised, block its agent (Agents tab or POST /api/v1/agents/<id>/block) and take the host off the network by hand.".into(),
            Some(_) => "If you do not recognise the hosts, change server.agent_tokens and set server.enrollment = \"approval\": someone has the shared token.".into(),
        },
        "If it is harmless, fix the cause or add it to [allow] in the agent's configuration. If the host really has this much to report, raise the limit in [limits].".into(),
    ];
    let alarm = Envelope {
        incident_id: id,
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
    };
    let raw = serde_json::to_string(&alarm).map_err(|e| e.to_string())?;
    // (Which of the new hosts it is, is up to whoever is behind them.)
    let whom = match source {
        None => About::Itself,
        Some(_) => About::Everyone,
    };
    let out = pipeline::ingest_about(tx, cfg, &alarm, whom, &raw, now)?;
    Ok(out.fresh.then(|| Box::new(alarm)))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::config::tests::base;
    use crate::notify::tests::sample;
    use crate::store::Store;

    const NOW: u64 = 1_700_000_000;

    pub fn cfg(limits: &str) -> Config {
        Config::parse(&format!(
            "{}[limits]\n{}\n[[notifier]]\ntype = \"webhook\"\nurl = \"http://127.0.0.1:1/x\"\n",
            base(),
            limits
        ))
        .unwrap()
    }

    /// An agent with a key of its own since `ts`.
    pub fn enrolled(tx: &mut dyn Tx, id: &str, ts: u64) {
        tx.exec(
            "INSERT INTO agent_keys(agent_id, enrolled_ts) VALUES($1, $2)",
            p![id, ts],
        )
        .unwrap();
    }

    fn call(agent: &str, id: &str, sev: Severity, phase: Phase) -> Envelope {
        let mut e = sample(phase);
        e.agent.id = agent.into();
        e.agent.hostname = agent.into();
        e.incident_id = id.into();
        e.severity = sev;
        e.findings[0].severity = sev;
        e
    }

    fn send_from(s: &Store, c: &Config, e: &Envelope, ip: &str, own_key: bool, now: u64) -> bool {
        let from = Sender {
            ip: ip.parse().unwrap(),
            own_key,
            signed: 0,
        };
        let raw = serde_json::to_string(e).unwrap();
        match s.tx(|tx| accept(tx, c, e, &raw, &from, now)).unwrap() {
            Accepted::Stored(_) => true,
            Accepted::Refused { retry_after, .. } => {
                assert!((1..=3600).contains(&retry_after));
                false
            }
        }
    }

    fn send(s: &Store, c: &Config, e: &Envelope, now: u64) -> bool {
        send_from(s, c, e, "192.0.2.1", true, now)
    }

    fn count(s: &Store, sql: &str) -> i64 {
        s.tx(|tx| Ok(tx.one(sql, p![])?.unwrap().int(0))).unwrap()
    }

    #[test]
    fn a_flood_is_refused_and_a_critical_incident_still_gets_through() {
        let s = Store::memory();
        let c = cfg("incidents_per_hour = 8");
        s.tx(|tx| {
            enrolled(tx, "web-01", 1);
            enrolled(tx, "db-01", 1);
            Ok(())
        })
        .unwrap();
        let n = |i: usize, sev| call("web-01", &format!("{}-{}", sev, i), sev, Phase::Detected);
        let took = |sev| (0..20).filter(|i| send(&s, &c, &n(*i, sev), NOW)).count();
        assert_eq!(took(Severity::Medium), 4, "half of it");
        // What follows a stored incident is not refused, nor is a repeat.
        assert!(send(
            &s,
            &c,
            &call("web-01", "medium-0", Severity::Medium, Phase::Evidence),
            NOW
        ));
        assert!(send(&s, &c, &n(0, Severity::Medium), NOW));
        assert_eq!(took(Severity::High), 2);
        assert_eq!(took(Severity::Critical), 2);
        // Another host is not affected.
        assert!(send(
            &s,
            &c,
            &call("db-01", "x", Severity::Low, Phase::Detected),
            NOW
        ));
        // One alarm an hour, whatever the number of refusals, and it notifies.
        let alarms = "SELECT COUNT(*) FROM incidents WHERE incident_id LIKE 'flood-%' AND agent_id = 'web-01' AND severity = 'high'";
        assert_eq!(count(&s, alarms), 1);
        let queued = "SELECT COUNT(*) FROM outbox WHERE incident_id LIKE 'flood-%' AND turn < (SELECT MIN(turn) FROM outbox WHERE lane = 'a:db-01')";
        assert_eq!(count(&s, queued), 1);
        // The next hour everything that was kept back is taken.
        assert!(send(&s, &c, &n(19, Severity::Medium), NOW + 3600));
        assert_eq!(count(&s, alarms), 1);
    }

    #[test]
    fn bytes_are_limited_too() {
        let s = Store::memory();
        let c = cfg("bytes_per_hour = 4000");
        s.tx(|tx| {
            enrolled(tx, "web-01", 1);
            Ok(())
        })
        .unwrap();
        let mut e = call("web-01", "i0", Severity::Medium, Phase::Detected);
        e.findings[0].detail = "x".repeat(2500);
        assert!(send(&s, &c, &e, NOW));
        e.incident_id = "i1".into();
        assert!(!send(&s, &c, &e, NOW));
        e.severity = Severity::Critical;
        assert!(send(&s, &c, &e, NOW));
        e.incident_id = "i2".into();
        assert!(!send(&s, &c, &e, NOW));
    }

    #[test]
    fn made_up_agents_share_one_budget_and_one_lane() {
        let s = Store::memory();
        let c = cfg("incidents_per_hour = 100\nnew_hosts_incidents_per_hour = 4");
        s.tx(|tx| {
            enrolled(tx, "new", NOW - 60);
            enrolled(tx, "old", NOW - NEW_AGENT_SECS);
            Ok(())
        })
        .unwrap();
        let crit = |a: &str, i: usize| {
            call(
                a,
                &format!("{}-{}", a, i),
                Severity::Critical,
                Phase::Detected,
            )
        };
        // Any address in the /64 is the same source.
        for i in 0..4 {
            let ip = format!("2001:db8::{}", i + 1);
            assert!(send_from(
                &s,
                &c,
                &crit(&format!("fake-{}", i), i),
                &ip,
                false,
                NOW
            ));
        }
        assert!(!send_from(
            &s,
            &c,
            &crit("fake-9", 9),
            "2001:db8::99",
            false,
            NOW
        ));
        // Enrolling with the shared token does not get around it on day one...
        assert!(!send_from(
            &s,
            &c,
            &crit("new", 0),
            "2001:db8::99",
            true,
            NOW
        ));
        // ...and does not hold up those known for longer, or elsewhere.
        assert!(send_from(
            &s,
            &c,
            &crit("old", 0),
            "2001:db8::99",
            true,
            NOW
        ));
        assert!(send_from(
            &s,
            &c,
            &crit("new", 0),
            "198.51.100.7",
            true,
            NOW
        ));
        let lanes = |l: &str| {
            count(
                &s,
                &format!(
                    "SELECT COUNT(DISTINCT turn) FROM outbox WHERE phase = 'detected' AND lane = '{}'",
                    l
                ),
            )
        };
        assert_eq!(lanes("s:2001:db8:0:0::/64"), 4);
        assert_eq!(lanes("a:old"), 1);
        assert_eq!(
            count(
                &s,
                "SELECT COUNT(*) FROM incidents WHERE incident_id LIKE 'flood-%'"
            ),
            1
        );
    }

    /// Whoever holds the shared token can name any agent that has no key. That
    /// must not use up what the real one may send from its own address, nor
    /// what it may send once it has a key.
    #[test]
    fn a_borrowed_name_does_not_use_up_the_real_agents_budget() {
        let s = Store::memory();
        let c = cfg("incidents_per_hour = 4");
        let crit = |id: String| call("web-01", &id, Severity::Critical, Phase::Detected);
        let flood = (0..6)
            .filter(|i| send_from(&s, &c, &crit(format!("f{}", i)), "192.0.2.66", false, NOW))
            .count();
        assert_eq!(flood, 4);
        assert!(send_from(
            &s,
            &c,
            &crit("real".into()),
            "192.0.2.1",
            false,
            NOW
        ));
        s.tx(|tx| {
            enrolled(tx, "web-01", NOW);
            Ok(())
        })
        .unwrap();
        assert!(send_from(
            &s,
            &c,
            &crit("keyed".into()),
            "192.0.2.1",
            true,
            NOW
        ));
    }

    #[test]
    fn an_approved_agent_is_vouched_for_at_once() {
        let s = Store::memory();
        let mut c = cfg("");
        s.tx(|tx| {
            enrolled(tx, "new", NOW - 60);
            assert!(!vouched(tx, &c, "new", NOW)?);
            c.server.enrollment = "approval".into();
            assert!(vouched(tx, &c, "new", NOW)?);
            // Reset: whoever enrolls next is someone else.
            crate::agentkeys::reset(tx, "new", NOW)?;
            assert!(!vouched(tx, &c, "new", NOW)?);
            assert!(!vouched(tx, &c, "nobody", NOW)?);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn zero_means_no_limit() {
        let s = Store::memory();
        let c = cfg("incidents_per_hour = 0\nnew_hosts_incidents_per_hour = 0\nbytes_per_hour = 0");
        for i in 0..50 {
            let e = call("a", &format!("i{}", i), Severity::Low, Phase::Detected);
            assert!(send_from(&s, &c, &e, "192.0.2.1", false, NOW));
        }
        assert_eq!(count(&s, "SELECT COUNT(*) FROM intake"), 0);
        s.tx(|tx| prune(tx, NOW)).unwrap();
    }
}
