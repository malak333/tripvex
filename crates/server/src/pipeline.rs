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
    out.directory_queued = directory::plan(tx, cfg, env, now)?;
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
}
