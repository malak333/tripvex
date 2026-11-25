//! What happens when an incident call arrives, as one transaction:
//!
//! 1. store the call and update the incident (duplicates stop here),
//! 2. on the incident's first call, group it with matching incidents on
//!    other hosts,
//! 3. queue notifications: for the incident that opened its group, as
//!    configured per notifier; for later members, only a group summary when
//!    the group reaches a host-count threshold,
//! 4. queue directory lockouts for accounts the agent locked.
//!
//! Because the queueing is part of the same transaction, an acknowledged
//! call can never lose its notification.

use crate::app::AppState;
use crate::config::Config;
use crate::correlate::{self, Assignment};
use crate::store::Tx;
use crate::{db, directory, outbox};
use std::sync::Arc;
use tripvex_common::{Envelope, Phase};

#[derive(Debug, Default, Clone)]
pub struct Outcome {
    pub fresh: bool,
    pub group: Option<Assignment>,
    /// Notifications queued (summaries included).
    pub queued: usize,
    /// True when this call's own notifications were folded into its group.
    pub suppressed: bool,
    pub directory_queued: usize,
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn ingest(
    tx: &mut dyn Tx,
    cfg: &Config,
    env: &Envelope,
    raw: &str,
    now: u64,
    from_agent: bool,
) -> Result<Outcome, String> {
    let stored = db::store_event(tx, env, raw, now, from_agent)?;
    if !stored.fresh {
        return Ok(Outcome::default());
    }
    let mut out = Outcome {
        fresh: true,
        ..Outcome::default()
    };
    let mut summary_of = None;
    let lead = if stored.new_incident {
        match correlate::assign(tx, &cfg.correlation, env, now)? {
            Some(a) => {
                if a.notify_summary {
                    summary_of = Some(a.group_id.clone());
                }
                let notify = a.notify_self;
                if !notify {
                    db::set_notify_self(tx, &env.incident_id, false)?;
                }
                out.group = Some(a);
                notify
            }
            None => true,
        }
    } else {
        stored.notify_self
    };
    let ms = now_ms();
    if lead {
        for n in cfg
            .notifiers
            .iter()
            .filter(|n| n.wants(env.severity, env.phase))
        {
            outbox::enqueue(tx, &n.name, &env.incident_id, env.phase.as_str(), raw, ms)?;
            out.queued += 1;
        }
    } else {
        out.suppressed = true;
        db::bump(tx, &["notifications_grouped", env.phase.as_str()])?;
    }
    // Whichever call it was that paged (a notifier may want only "action").
    let gid = out
        .group
        .as_ref()
        .map_or(stored.group_id.as_str(), |g| g.group_id.as_str());
    if out.queued > 0 && !gid.is_empty() {
        correlate::paged(tx, gid, db::sev_rank(env.severity))?;
    }
    if let Some(gid) = summary_of {
        if let Some(senv) = correlate::summary_envelope(tx, &gid, now)? {
            let payload = serde_json::to_string(&senv).map_err(|e| e.to_string())?;
            for n in cfg
                .notifiers
                .iter()
                .filter(|n| n.wants(senv.severity, Phase::Detected))
            {
                outbox::enqueue(tx, &n.name, &gid, "group", &payload, ms)?;
                out.queued += 1;
            }
        }
    }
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
    Ok(out)
}

/// Store and route an incident the server raises itself (dead-man switch,
/// decoy use).
pub async fn raise(state: &Arc<AppState>, env: Envelope) -> Result<Outcome, String> {
    let raw = serde_json::to_string(&env).map_err(|e| e.to_string())?;
    let env_copy = env.clone();
    let st = state.clone();
    let now = tripvex_common::now();
    let out = state
        .tx(move |tx| ingest(tx, &st.cfg, &env, &raw, now, false))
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
    use tripvex_common::{Action, ResponseKind};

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
    fn first_incident_pages_and_later_hosts_fold_into_the_group() {
        let s = Store::memory();
        let c = cfg();
        let run = |e: &Envelope| s.tx(|tx| ingest(tx, &c, e, "{}", 1000, true)).unwrap();

        let det = sample(Phase::Detected);
        let o = run(&det);
        // webhook takes every phase, pagerduty detected + action.
        assert_eq!((o.fresh, o.queued, o.suppressed), (true, 2, false));
        assert!(!run(&det).fresh, "a retried call queues nothing");
        assert_eq!(run(&sample(Phase::Evidence)).queued, 1);
        assert_eq!(run(&sample(Phase::Action)).queued, 2);

        // The same attack on a second host: grouped, summary only.
        let o = run(&on_host(&det, "inc-b", "web-02"));
        assert!(o.suppressed);
        assert_eq!(o.group.as_ref().unwrap().host_count, 2);
        assert_eq!(o.queued, 2, "one summary per notifier");
        let o = run(&on_host(&sample(Phase::Action), "inc-b", "web-02"));
        assert_eq!((o.queued, o.suppressed), (0, true));

        // A later incident on a host already in the group is news: it pages,
        // and so do its later calls.
        let o = run(&on_host(&det, "inc-c", "web-02"));
        assert_eq!((o.suppressed, o.queued), (false, 2));
        let o = run(&on_host(&sample(Phase::Action), "inc-c", "web-02"));
        assert_eq!((o.suppressed, o.queued), (false, 2));

        let q = queued(&s);
        let summaries: Vec<_> = q.iter().filter(|(_, _, p)| p == "group").collect();
        assert_eq!(summaries.len(), 2);
        assert!(summaries
            .iter()
            .all(|(_, id, _)| id == "inc-0123456789abcdef"));
        assert_eq!(
            q.len(),
            11,
            "7 before, plus inc-c's own detected and action pages"
        );
    }

    /// Paged by its third call only: that still counts as having paged.
    #[test]
    fn a_group_paged_by_a_later_call_is_not_paged_again() {
        let s = Store::memory();
        let c = Config::parse(&format!(
            "{}[[notifier]]\ntype = \"webhook\"\nurl = \"http://127.0.0.1:1/x\"\nphases = [\"action\"]\n",
            base()
        ))
        .unwrap();
        let rank = || {
            s.tx(|tx| {
                Ok(tx
                    .one("SELECT MAX(notified_rank) FROM incident_groups", p![])?
                    .map(|r| r.int(0)))
            })
            .unwrap()
        };
        let run = |e: &Envelope| s.tx(|tx| ingest(tx, &c, e, "{}", 1000, true)).unwrap();
        assert_eq!(run(&sample(Phase::Detected)).queued, 0);
        assert_eq!(rank(), Some(-1), "nobody paged yet");
        assert_eq!(run(&sample(Phase::Action)).queued, 1);
        assert_eq!(rank(), Some(db::sev_rank(sample(Phase::Action).severity)));
    }

    #[test]
    fn agents_and_decoys_are_never_folded_together() {
        let s = Store::memory();
        let c = cfg();
        for rule in [
            "agent.offline",
            "honeytoken.tripped",
            "directory.lockout_failed",
        ] {
            for h in ["a", "b", "c"] {
                let mut e = on_host(&sample(Phase::Detected), &format!("{}-{}", rule, h), h);
                e.findings[0].rule = rule.into();
                let o = s.tx(|tx| ingest(tx, &c, &e, "{}", 1000, true)).unwrap();
                assert!(o.queued > 0 && !o.suppressed, "{} on {}", rule, h);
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
        assert!(!o.suppressed && o.queued >= 2, "{:?}", o);
        let o = run(&on_host(&sample(Phase::Action), "real", "h3"));
        assert!(!o.suppressed, "its containment pages too");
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
