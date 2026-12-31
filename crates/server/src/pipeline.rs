//! What happens when an incident call arrives, as one transaction:
//!
//! 1. store the call and update the incident (duplicates stop here),
//! 2. on the incident's first call, group it with matching incidents on
//!    other hosts,
//! 3. queue notifications: for the incident itself, as configured per
//!    notifier (`min_severity` does not count when the host is cut off),
//!    whether or not it joined a group; plus a group summary when the group
//!    reaches a host-count threshold,
//! 4. queue directory lockouts for accounts the agent locked,
//! 5. queue bans of the attacker's address in CrowdSec.
//!
//! Because the queueing is part of the same transaction, an acknowledged
//! call can never lose its notification.

use crate::app::AppState;
use crate::config::Config;
use crate::correlate::{self, Assignment};
use crate::outbox::{self, Lane};
use crate::routing::About;
use crate::store::Tx;
use crate::{crowdsec, db, directory, intake};
use std::sync::Arc;
use tripvex_common::Envelope;

#[derive(Debug, Default, Clone)]
pub struct Outcome {
    pub fresh: bool,
    pub group: Option<Assignment>,
    /// Notifications queued (summaries included).
    pub queued: usize,
    pub directory_queued: usize,
    pub bans_queued: usize,
}

/// The lane of an alarm the server raises itself. It goes ahead of the
/// agents' own, but agents can bring such alarms about: hosts that go silent
/// all at once, or that someone made up, wait behind each other.
fn server_lane(tx: &mut dyn Tx, cfg: &Config, env: &Envelope, now: u64) -> Result<Lane, String> {
    let rule = env.findings.first().map_or("", |f| f.rule.as_str());
    let name = if rule.starts_with("fleet.") {
        "!alarm".to_string()
    } else if !intake::vouched(tx, cfg, &env.agent.id, now)? {
        "!new".to_string()
    } else if rule == "agent.offline" {
        "!offline".to_string()
    } else if rule == "agent.quiet" {
        "!quiet".to_string()
    } else {
        format!("!a:{}", env.agent.id)
    };
    Ok(Lane { name, server: true })
}

/// Queue one incident call for every notifier that wants it.
pub fn notify(
    tx: &mut dyn Tx,
    cfg: &Config,
    env: &Envelope,
    whom: About,
    raw: &str,
    lane: Option<&Lane>,
    now: u64,
) -> Result<usize, String> {
    let own;
    let lane = match lane {
        Some(l) => l,
        None => {
            own = server_lane(tx, cfg, env, now)?;
            &own
        }
    };
    queue(tx, cfg, lane, env, whom, env.phase.as_str(), raw)
}

/// `label` is the phase shown for the delivery.
fn queue(
    tx: &mut dyn Tx,
    cfg: &Config,
    lane: &Lane,
    env: &Envelope,
    whom: About,
    label: &str,
    raw: &str,
) -> Result<usize, String> {
    let ms = crate::clock::now_ms();
    let mut queued = 0;
    for n in crate::routing::recipients(&cfg.notifiers, env, whom) {
        let new = outbox::New {
            notifier: &n.name,
            incident_id: &env.incident_id,
            phase: label,
            payload: raw,
        };
        outbox::enqueue(tx, lane, new, ms)?;
        queued += 1;
    }
    Ok(queued)
}

pub fn ingest(
    tx: &mut dyn Tx,
    cfg: &Config,
    env: &Envelope,
    raw: &str,
    now: u64,
    from_agent: bool,
) -> Result<Outcome, String> {
    let lane = from_agent.then(|| Lane {
        name: format!("a:{}", env.agent.id),
        server: false,
    });
    ingest_in_lane(tx, cfg, env, raw, now, 0, lane.as_ref(), false)
}

/// An incident of the server's own that is not about the one host it names.
pub fn ingest_about(
    tx: &mut dyn Tx,
    cfg: &Config,
    env: &Envelope,
    whom: About,
    raw: &str,
    now: u64,
) -> Result<Outcome, String> {
    take_in(tx, cfg, env, whom, raw, now, 0, None, false)
}

/// `lane`: the agent's in the notification queue; none for an incident the
/// server raises itself. `trusted`: the call was signed with the agent's own
/// key, and the agent is vouched for. `late`: as in `store_event`.
#[allow(clippy::too_many_arguments)]
pub fn ingest_in_lane(
    tx: &mut dyn Tx,
    cfg: &Config,
    env: &Envelope,
    raw: &str,
    now: u64,
    late: u64,
    lane: Option<&Lane>,
    trusted: bool,
) -> Result<Outcome, String> {
    take_in(tx, cfg, env, About::Itself, raw, now, late, lane, trusted)
}

#[allow(clippy::too_many_arguments)]
fn take_in(
    tx: &mut dyn Tx,
    cfg: &Config,
    env: &Envelope,
    whom: About,
    raw: &str,
    now: u64,
    late: u64,
    lane: Option<&Lane>,
    trusted: bool,
) -> Result<Outcome, String> {
    let stored = db::store_event(tx, env, raw, now, late, lane.is_some())?;
    if !stored.fresh {
        return Ok(Outcome::default());
    }
    let mut out = Outcome {
        fresh: true,
        ..Outcome::default()
    };
    let mut summary_of = None;
    if stored.new_incident {
        out.group = correlate::assign(tx, &cfg.correlation, env, now)?;
        summary_of = out
            .group
            .as_ref()
            .filter(|a| a.notify_summary)
            .map(|a| a.group_id.clone());
    }
    // Grouped or not: what a group contains is up to the agents, so being in
    // one must never keep an incident quiet.
    out.queued += notify(tx, cfg, env, whom, raw, lane, now)?;
    if let (Some(gid), Some(lane)) = (summary_of, lane) {
        if let Some(senv) = correlate::summary_envelope(tx, &gid, now)? {
            // In the lane of the agent that brought it about.
            let payload = serde_json::to_string(&senv).map_err(|e| e.to_string())?;
            let hosts = correlate::hosts_of(tx, &gid)?;
            out.queued += queue(
                tx,
                cfg,
                lane,
                &senv,
                About::Hosts(&hosts),
                "group",
                &payload,
            )?;
        }
    }
    crowdsec::take_turn(tx, cfg, env)?;
    let (queued, refused) = directory::plan(tx, cfg, env, now)?;
    out.directory_queued = queued;
    if !refused.is_empty() {
        // Over the limit: not locked, and a person must decide.
        let mut a = directory::alarm(
            env.agent.clone(),
            &format!("skipped|{}", env.incident_id),
            format!("Account NOT locked, limit reached: {}", refused.join(", ")),
            now,
        );
        a.findings[0]
            .evidence
            .insert("incident".into(), env.incident_id.clone());
        let raw = serde_json::to_string(&a).map_err(|e| e.to_string())?;
        out.queued += ingest(tx, cfg, &a, &raw, now, false)?.queued;
    }
    let (queued, refused) = crowdsec::plan(tx, cfg, env, trusted, now)?;
    out.bans_queued = queued;
    if !refused.is_empty() {
        let a = crowdsec::alarm(
            env.agent.clone(),
            &format!("skipped|{}", env.incident_id),
            &env.incident_id,
            format!("Address NOT banned, limit reached: {}", refused.join(", ")),
            "ban",
            now,
        );
        let raw = serde_json::to_string(&a).map_err(|e| e.to_string())?;
        out.queued += ingest(tx, cfg, &a, &raw, now, false)?.queued;
    }
    Ok(out)
}

/// Store and route an incident the server raises itself about these hosts
/// (decoy use).
pub async fn raise(
    state: &Arc<AppState>,
    env: Envelope,
    hosts: Vec<(String, String)>,
) -> Result<Outcome, String> {
    let raw = serde_json::to_string(&env).map_err(|e| e.to_string())?;
    let env_copy = env.clone();
    let st = state.clone();
    let now = crate::clock::now();
    let out = state
        .tx(move |tx| ingest_about(tx, &st.cfg, &env, About::Hosts(&hosts), &raw, now))
        .await?;
    state.wake();
    if out.fresh {
        state.review_in_background(&env_copy);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::base;
    use crate::notify::tests::sample;
    use crate::p;
    use crate::store::Store;
    use tripvex_common::{Action, Phase, ResponseKind};

    fn cfg() -> Config {
        Config::parse(&format!(
            "{}[[notifier]]\ntype = \"webhook\"\nurl = \"http://127.0.0.1:1/x\"\n[[notifier]]\ntype = \"pagerduty\"\nrouting_key = \"k\"\n",
            base()
        ))
        .unwrap()
    }

    fn queued(s: &Store) -> Vec<(String, String, String)> {
        s.tx(|tx| {
            Ok(tx
                .query(
                    "SELECT notifier, incident_id, phase FROM outbox ORDER BY id",
                    p![],
                )?
                .iter()
                .map(|r| (r.text(0), r.text(1), r.text(2)))
                .collect())
        })
        .unwrap()
    }

    fn on_host(env: &Envelope, id: &str, host: &str) -> Envelope {
        let mut e = env.clone();
        e.incident_id = id.into();
        e.agent.id = host.into();
        e.agent.hostname = host.into();
        e
    }

    #[test]
    fn every_host_pages_and_a_summary_is_added() {
        let s = Store::memory();
        let c = cfg();
        let run = |e: &Envelope| s.tx(|tx| ingest(tx, &c, e, "{}", 1000, true)).unwrap();

        let det = sample(Phase::Detected);
        let o = run(&det);
        // webhook takes every phase, pagerduty detected + action.
        assert_eq!((o.fresh, o.queued), (true, 2));
        assert!(!run(&det).fresh, "a retried call queues nothing");
        assert_eq!(run(&sample(Phase::Evidence)).queued, 1);
        assert_eq!(run(&sample(Phase::Action)).queued, 2);

        // The same attack on a second host: its own pages and one summary
        // per notifier.
        let o = run(&on_host(&det, "inc-b", "web-02"));
        assert_eq!(o.group.as_ref().unwrap().host_count, 2);
        assert_eq!(o.queued, 4);
        let o = run(&on_host(&sample(Phase::Action), "inc-b", "web-02"));
        assert_eq!(o.queued, 2, "its containment pages too");

        // Again on a host already in the group: no summary, still pages.
        assert_eq!(run(&on_host(&det, "inc-c", "web-02")).queued, 2);

        let q = queued(&s);
        let summaries: Vec<_> = q.iter().filter(|(_, _, p)| p == "group").collect();
        assert_eq!(summaries.len(), 2);
        assert!(summaries
            .iter()
            .all(|(_, id, _)| id == "inc-0123456789abcdef"));
    }

    /// One agent opens the group first, at the top severity, and fills it
    /// with made-up hosts past every summary threshold. The real attack on
    /// another host must still page, containment included.
    #[test]
    fn a_seeded_group_cannot_silence_another_host() {
        let s = Store::memory();
        let c = cfg();
        let run = |e: &Envelope| s.tx(|tx| ingest(tx, &c, e, "{}", 1000, true)).unwrap();
        run(&on_host(&sample(Phase::Detected), "seed", "evil"));
        let mut quiet = sample(Phase::Detected);
        quiet.severity = tripvex_common::Severity::Info;
        quiet.findings[0].severity = tripvex_common::Severity::Info;
        let last = c.correlation.notify_at_hosts.iter().max().copied().unwrap();
        for i in 0..last {
            run(&on_host(&quiet, &format!("f{}", i), &format!("fake-{}", i)));
        }
        let o = run(&on_host(&sample(Phase::Detected), "real", "web-01"));
        let g = o.group.as_ref().unwrap();
        assert_eq!((g.group_id.as_str(), g.notify_summary), ("seed", false));
        assert_eq!(o.queued, 2);
        let o = run(&on_host(&sample(Phase::Action), "real", "web-01"));
        assert_eq!(o.queued, 2);
    }

    /// Notifiers for critical alerts only: that a host was cut off for less
    /// is still told, once per incident, and nothing else about it is.
    #[test]
    fn a_host_that_is_cut_off_is_always_told_of() {
        let s = Store::memory();
        let c = Config::parse(&format!(
            "{}[[notifier]]\ntype = \"pagerduty\"\nrouting_key = \"k\"\nmin_severity = \"critical\"\n\
             [[notifier]]\ntype = \"webhook\"\nurl = \"http://127.0.0.1:1/x\"\nmin_severity = \"critical\"\n\
             [[notifier]]\ntype = \"ntfy\"\nurl = \"http://127.0.0.1:1/z\"\nmin_severity = \"critical\"\nphases = [\"detected\"]\n\
             [[notifier]]\ntype = \"slack\"\nurl = \"http://127.0.0.1:1/y\"\nenabled = false\n",
            base()
        ))
        .unwrap();
        let run = |id: &str, phase, response, dry_run| {
            let mut e = on_host(&sample(phase), id, id);
            e.test = id == "test";
            e.severity = tripvex_common::Severity::High;
            e.findings[0].severity = tripvex_common::Severity::High;
            e.action = Some(Action {
                response,
                dry_run,
                ..Default::default()
            });
            s.tx(|tx| ingest(tx, &c, &e, "{}", 1000, true)).unwrap();
        };
        for (id, response, dry_run) in [
            ("isolated", ResponseKind::Isolate, false),
            ("off", ResponseKind::Shutdown, false),
            ("dry", ResponseKind::Isolate, true),
            ("alert", ResponseKind::Alert, false),
            ("test", ResponseKind::Isolate, false),
        ] {
            // The first two calls say what is about to happen, and may be wrong.
            run(id, Phase::Detected, response, dry_run);
            run(id, Phase::Evidence, response, dry_run);
            run(id, Phase::Action, response, dry_run);
        }
        // The webhook takes all three calls, ntfy here only the first.
        let q = queued(&s);
        let q: Vec<_> = q
            .iter()
            .map(|(n, id, phase)| (n.as_str(), id.as_str(), phase.as_str()))
            .collect();
        assert_eq!(
            q,
            [
                ("pagerduty", "isolated", "action"),
                ("webhook", "isolated", "action"),
                ("pagerduty", "off", "action"),
                ("webhook", "off", "action"),
            ]
        );
    }

    #[test]
    fn agents_and_decoys_are_never_grouped() {
        let s = Store::memory();
        let c = cfg();
        for rule in [
            "agent.offline",
            "agent.quiet",
            "honeytoken.tripped",
            "directory.lockout_failed",
            "crowdsec.ban_failed",
        ] {
            for h in ["a", "b", "c"] {
                let mut e = on_host(&sample(Phase::Detected), &format!("{}-{}", rule, h), h);
                e.findings[0].rule = rule.into();
                let o = s.tx(|tx| ingest(tx, &c, &e, "{}", 1000, true)).unwrap();
                assert!(o.queued > 0 && o.group.is_none(), "{} on {}", rule, h);
            }
        }
    }

    #[test]
    fn harmless_incidents_cannot_swallow_a_critical_one() {
        let s = Store::memory();
        let c = cfg();
        let run = |e: &Envelope| s.tx(|tx| ingest(tx, &c, e, "{}", 1000, true)).unwrap();
        let mut quiet = sample(Phase::Detected);
        quiet.severity = tripvex_common::Severity::Info;
        quiet.findings[0].severity = tripvex_common::Severity::Info;
        assert_eq!(run(&on_host(&quiet, "q1", "h1")).queued, 0);
        assert_eq!(run(&on_host(&quiet, "q2", "h2")).queued, 0);
        let o = run(&on_host(&sample(Phase::Detected), "real", "h3"));
        assert!(o.queued >= 2, "{:?}", o);
        let o = run(&on_host(&sample(Phase::Action), "real", "h3"));
        assert_eq!(o.queued, 2, "its containment pages too");
    }

    #[test]
    fn one_agent_cannot_preempt_another_alarm() {
        let s = Store::memory();
        let c = cfg();
        let mut e = sample(Phase::Detected);
        for id in ["decoy-0123456789abcdef0123", "offline-0123456789abcdef0123"] {
            e.incident_id = id.into();
            let r = s.tx(|tx| ingest(tx, &c, &e, "{}", 1, true));
            assert_eq!(r.unwrap_err(), db::FOREIGN_INCIDENT);
            // The server's own alarm still goes through.
            assert!(
                s.tx(|tx| ingest(tx, &c, &e, "{}", 2, false))
                    .unwrap()
                    .queued
                    > 0
            );
        }
        // Nor can it write into another agent's incident.
        let mine = on_host(&sample(Phase::Detected), "mine", "a");
        s.tx(|tx| ingest(tx, &c, &mine, "{}", 3, true)).unwrap();
        let theirs = on_host(&sample(Phase::Action), "mine", "b");
        assert!(s.tx(|tx| ingest(tx, &c, &theirs, "{}", 4, true)).is_err());
    }

    #[test]
    fn directory_lockout_is_queued_with_the_action() {
        let s = Store::memory();
        let c = Config::parse(&format!(
            "{}[[directory]]\ntype = \"entra\"\ntenant_id = \"t\"\nclient_id = \"c\"\nclient_secret = \"s\"\nlogin_format = \"{{user}}@example.com\"\n",
            base()
        ))
        .unwrap();
        let mut act = sample(Phase::Action);
        act.action = Some(Action {
            response: ResponseKind::Isolate,
            accounts: vec!["mallory".into()],
            ..Action::default()
        });
        let o = s.tx(|tx| ingest(tx, &c, &act, "{}", 1000, true)).unwrap();
        assert_eq!(o.directory_queued, 1);
    }

    /// Accounts beyond the limit are not locked: someone must be told.
    #[test]
    fn a_lockout_over_the_limit_pages() {
        let s = Store::memory();
        let c = Config::parse(&format!(
            "{}[[notifier]]\ntype = \"webhook\"\nurl = \"http://127.0.0.1:1/x\"\nphases = [\"detected\"]\n[[directory]]\ntype = \"entra\"\ntenant_id = \"t\"\nclient_id = \"c\"\nclient_secret = \"s\"\nmax_per_hour = 2\n",
            base()
        ))
        .unwrap();
        let mut act = sample(Phase::Action);
        act.action = Some(Action {
            response: ResponseKind::Isolate,
            accounts: vec!["mallory".into(), "eve".into()],
            ..Action::default()
        });
        let o = s.tx(|tx| ingest(tx, &c, &act, "{}", 1000, true)).unwrap();
        assert_eq!(o.directory_queued, 1);
        let q = queued(&s);
        assert_eq!(q.len(), 1, "{:?}", q);
        assert!(q[0].1.starts_with("lockout-"));
        // The agent cannot post under that id itself.
        let mut e = sample(Phase::Detected);
        e.incident_id = q[0].1.clone();
        assert!(s.tx(|tx| ingest(tx, &c, &e, "{}", 1001, true)).is_err());
        e.incident_id = "lockout-0123456789abcdef0123".into(); // nor beforehand
        assert!(s.tx(|tx| ingest(tx, &c, &e, "{}", 1001, true)).is_err());
    }
}
