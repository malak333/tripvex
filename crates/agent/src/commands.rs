//! Commands from the server: fleet-wide local account lockout, and a
//! release sent from the dashboard.
//!
//! Commands arrive in heartbeat answers, signed with this agent's own key
//! (checked in `alert::Dispatcher::heartbeat`). Whatever the server asks,
//! the agent applies its own rules: it never locks root, uid 0 accounts,
//! Administrator or anything in `response.never_lock`, only locks accounts
//! that exist here, and only unlocks accounts that it locked itself. A
//! release does what `tripvex-agent release` does on the console, unless
//! `response.remote_release` is off.

use crate::config::Config;
use crate::state::State;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use tripvex_common::Command;

pub const RELEASE: &str = "release_host";
/// The answer to a release that was carried out before, on a host that is
/// isolated now.
const DONE_BEFORE: &str = "not carried out: this host carried out this release before, and has been isolated again since. Release the host again";
/// The server gives a release up after this long without an answer. Whoever
/// asked for it has seen that, and may have decided otherwise since.
const RELEASE_FRESH: Duration = Duration::from_secs(90);

/// What the agent does with a command: (status, plain-language result).
pub fn decide(
    cfg: &Config,
    state: &State,
    accounts: Option<&BTreeMap<String, u32>>,
    c: &Command,
) -> Result<(), (&'static str, String)> {
    if c.kind == RELEASE {
        if !cfg.response.remote_release {
            return Err((
                "skipped",
                "release from the server is disabled on this host (response.remote_release): run `tripvex-agent release` on its console".into(),
            ));
        }
        return match c.arg.as_str() {
            "unlock_accounts" | "keep_accounts" => Ok(()),
            _ => Err(("failed", "refused: unknown release option".into())),
        };
    }
    // Undoing a lock is always allowed; only locking needs permission.
    if c.kind == "lock_account" && cfg.response.action == tripvex_common::ResponseKind::Alert {
        return Err((
            "skipped",
            "this host only alerts (response.action = alert)".into(),
        ));
    }
    if c.kind == "lock_account" && !cfg.response.fleet_lockout {
        return Err((
            "skipped",
            "fleet lockout is disabled on this host (response.fleet_lockout)".into(),
        ));
    }
    // A host changes nothing before it is armed, whoever asks.
    if c.kind == "lock_account" {
        if cfg.response.dry_run {
            return Err((
                "skipped",
                "dry run on this host: would have locked it".into(),
            ));
        }
        // (The server's own machine is not exempt here: a locked account
        // cuts nobody else off.)
        let hold = crate::respond::arming_hold(cfg, state, tripvex_common::now());
        if hold != crate::respond::Hold::None {
            return Err((
                "skipped",
                format!("this host only alerts: {}", hold.reason()),
            ));
        }
    }

    let u = c.arg.as_str();
    let safe_name = !u.is_empty()
        && u.len() <= 64
        && !u.starts_with('-')
        && u.chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '$'));
    if !safe_name {
        return Err(("failed", "refused: not a valid account name".into()));
    }
    match c.kind.as_str() {
        "lock_account" => {
            if ["root", "administrator", "system"].contains(&u.to_ascii_lowercase().as_str())
                || cfg
                    .response
                    .never_lock
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(u))
            {
                return Err((
                    "skipped",
                    "protected account: never locked on this host".into(),
                ));
            }
            match accounts.and_then(|m| m.get(u)) {
                None if accounts.is_some() => {
                    Err(("skipped", "no such account on this host".into()))
                }
                Some(0) => Err(("skipped", "uid 0 account: never locked".into())),
                Some(uid) if !crate::detect::accounts::lockable_uid(*uid) => {
                    Err(("skipped", "system or service account: never locked".into()))
                }
                // Asked again because the first answer was lost.
                // (Locked for another incident: noted for this one as well.)
                _ => Ok(()),
            }
        }
        "unlock_account" => {
            // (Or it was being locked when the agent was killed.)
            if state.locked_accounts.iter().any(|a| a == u) || state.lock_prior.contains_key(u) {
                Ok(())
            } else {
                Err(("skipped", "not locked by Tripvex on this host".into()))
            }
        }
        _ => Err(("failed", format!("unknown command '{}'", c.kind))),
    }
}

/// Whether this response cuts the host off.
pub fn contains(a: &tripvex_common::Action) -> bool {
    a.response != tripvex_common::ResponseKind::Alert && !a.dry_run
}

/// What was known when a command was fetched.
#[derive(Clone)]
pub struct Fetched {
    /// Before the heartbeat was sent that brought it.
    pub asked: Instant,
    /// The containments the server had not heard of at that time.
    pub untold: Vec<String>,
}

/// A release that was not carried out, and what the server was told.
struct Refusal {
    release: String,
    why: String,
    /// The incidents whoever asked did not know of.
    incidents: Vec<String>,
}

/// Holds back a release that is not meant for how the host is isolated now:
/// whoever asked for it did not know of the newest incident.
#[derive(Default)]
pub struct Guard {
    refused: Vec<Refusal>,
    /// Incidents that a refusal told the server of. Whoever asks for another
    /// release knows them, also while their own calls cannot be delivered.
    told: Vec<String>,
}

impl Guard {
    /// Why this command is not to be carried out, if it is not. `contained`:
    /// when the host last contained itself, and for which incident.
    fn refuses(
        &mut self,
        c: &Command,
        f: &Fetched,
        contained: Option<&(Instant, String)>,
    ) -> Option<String> {
        if c.kind != RELEASE {
            return None;
        }
        // The same answer again: the server keeps whichever arrives first.
        let release = c.payload();
        if let Some(r) = self.refused.iter().find(|r| r.release == release) {
            return Some(r.why.clone());
        }
        let mut incidents: Vec<String> = Vec::new();
        let last = contained.filter(|(t, _)| f.asked < *t).map(|(_, id)| id);
        for id in last.into_iter().chain(f.untold.iter().rev()) {
            if *id != c.incident_id && !self.told.contains(id) && !incidents.contains(id) {
                incidents.push(id.clone());
            }
        }
        let why = match incidents.as_slice() {
            [] if f.asked.elapsed() < RELEASE_FRESH => return None,
            [] => "not carried out: the agent was busy and got to this release too late. Release the host again".to_string(),
            [id, more @ ..] => {
                let more = match more.len() {
                    0 => String::new(),
                    n => format!(" and {n} more"),
                };
                format!("not carried out: the host isolated itself again (incident {id}{more}), which was not known yet when this release was asked for. Look at that incident, then release the host again")
            }
        };
        self.refused.push(Refusal {
            release,
            why: why.clone(),
            incidents,
        });
        Some(why)
    }

    /// The incidents that the refusal of this command names.
    pub fn named(&self, c: &Command) -> Vec<String> {
        let release = c.payload();
        self.refused
            .iter()
            .find(|r| r.release == release)
            .map(|r| r.incidents.clone())
            .unwrap_or_default()
    }

    /// The server has the answer to this command.
    pub fn answered(&mut self, c: &Command) {
        for id in self.named(c) {
            if !self.told.contains(&id) {
                self.told.push(id);
            }
        }
    }
}

/// Carry out one command and return (status, result) for the server. A
/// release only if the guard lets it pass.
pub fn run(
    cfg: &Config,
    state: &mut State,
    guard: &std::sync::Mutex<Guard>,
    c: &Command,
    fetched: &Fetched,
    contained: Option<&(Instant, String)>,
) -> (&'static str, String) {
    // A command acts once, however often it arrives (resent, or replayed).
    let key = c.payload();
    if let Some((_, r)) = state.done_commands.iter().find(|(k, _)| *k == key) {
        // (Whoever reads "done" takes the host for connected.)
        if c.kind == RELEASE && !state.isolation.is_empty() {
            return ("skipped", DONE_BEFORE.into());
        }
        return ("done", r.clone());
    }
    if let Some((_, r)) = state.failed_releases.iter().find(|(k, _)| *k == key) {
        return ("failed", r.clone());
    }
    let refused = guard
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .refuses(c, fetched, contained);
    if let Some(why) = refused {
        return ("skipped", why);
    }
    let accounts = crate::detect::accounts::current();
    let (status, result) = run_once(cfg, state, accounts.as_ref(), c);
    if remember(state, c, status, &result) {
        state.touch();
        state.save();
    }
    (status, result)
}

/// The account is locked here already: this incident wants it locked too.
fn also_for(state: &mut State, user: &str, incident: &str) -> Option<(&'static str, String)> {
    if !state.locked_accounts.iter().any(|a| a == user) {
        return None;
    }
    let p = state
        .lock_prior
        .entry(user.to_string())
        // Locked by an older version, for whom is not known: from here on it
        // is for this incident, so that restoring that ends it.
        .or_insert_with(|| crate::state::LockPrior {
            incident: incident.to_string(),
            ..Default::default()
        });
    if p.incident == incident || p.also.contains(incident) {
        return Some(("done", "locked (reported again)".into()));
    }
    p.also.insert(incident.to_string());
    state.touch();
    state.save();
    Some(("done", "locked already; kept for this incident too".into()))
}

/// One incident no longer wants the account locked. Who still does, if anyone.
/// An incident that never had it locked here changes nothing.
fn still_wanted(state: &mut State, user: &str, incident: &str) -> Option<String> {
    // (No record: locked by an older version, for whom is not known.)
    let p = state.lock_prior.get_mut(user)?;
    if !p.also.remove(incident) && p.incident == incident {
        p.incident = p.also.pop_first()?;
    }
    let other = match p.incident.as_str() {
        "" => "this host's own response".to_string(),
        i => i.to_string(),
    };
    state.touch();
    state.save();
    Some(other)
}

/// Note what came of a command, if it is to act only once.
fn remember(state: &mut State, c: &Command, status: &str, result: &str) -> bool {
    match status {
        "done" => remember_done(state, c.payload(), result),
        "failed" if c.kind == RELEASE => {
            while state.failed_releases.len() >= 20 {
                state.failed_releases.remove(0);
            }
            state.failed_releases.push((c.payload(), result.into()));
        }
        // (Locking an account that failed is worth another try.)
        _ => return false,
    }
    true
}

/// Remember the last 500 commands carried out.
fn remember_done(state: &mut State, key: String, result: &str) {
    while state.done_commands.len() >= 500 {
        state.done_commands.remove(0);
    }
    state.done_commands.push((key, result.to_string()));
}

fn run_once(
    cfg: &Config,
    state: &mut State,
    accounts: Option<&BTreeMap<String, u32>>,
    c: &Command,
) -> (&'static str, String) {
    if let Err(out) = decide(cfg, state, accounts, c) {
        return out;
    }
    if c.kind == RELEASE {
        return release(cfg, state, c);
    }
    let u = c.arg.clone();
    if c.kind == "lock_account" {
        if let Some(out) = also_for(state, &u, &c.incident_id) {
            return out;
        }
        if crate::respond::lock_account(state, &u, &c.incident_id) {
            crate::warn!(
                "account '{}' locked on request of the server: it was compromised on another host (incident {})",
                u, c.incident_id
            );
            ("done", "locked and its sessions ended".into())
        } else {
            ("failed", "the lock command failed on this host".into())
        }
    } else if let Some(other) = still_wanted(state, &u, &c.incident_id) {
        (
            "done",
            format!("stays locked: still wanted for incident {}", other),
        )
    } else if crate::respond::unlock_account(state, &u) {
        crate::info!(
            "account '{}' unlocked on request of the server (incident {})",
            u,
            c.incident_id
        );
        (
            "done",
            "unlocked (set a new password before handing it back)".into(),
        )
    } else {
        ("failed", "the unlock command failed on this host".into())
    }
}

/// Undo isolation as `tripvex-agent release` would (`keep_accounts`: as
/// with `--keep-accounts`).
fn release(cfg: &Config, state: &mut State, c: &Command) -> (&'static str, String) {
    let keep = c.arg == "keep_accounts";
    let notes = crate::respond::release(state, &cfg.agent.state_dir, keep);
    crate::warn!(
        "released on request of the server (incident {}): {}",
        c.incident_id,
        notes.join("; ")
    );
    let status = if crate::respond::release_incomplete(&notes) {
        "failed"
    } else {
        "done"
    };
    (status, notes.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Arming;

    fn cmd(kind: &str, arg: &str) -> Command {
        Command {
            id: 1,
            kind: kind.into(),
            arg: arg.into(),
            incident_id: "i".into(),
            sig: String::new(),
        }
    }

    /// A host set to act, whatever the default is on this system.
    fn acting() -> Config {
        let mut cfg = Config::default();
        cfg.response.action = tripvex_common::ResponseKind::Isolate;
        cfg
    }

    #[test]
    fn safety_rules() {
        let mut cfg = acting();
        cfg.response.never_lock = vec!["svc-backup".into()];
        let mut st = State::default();
        let mut acc = BTreeMap::new();
        acc.insert("deploy".to_string(), 1001);
        acc.insert("toor".to_string(), 0);
        acc.insert("svc-backup".to_string(), 1002);
        assert!(decide(&cfg, &st, Some(&acc), &cmd("lock_account", "deploy")).is_ok());
        for (who, why) in [
            ("root", "protected"),
            ("toor", "uid 0"),
            ("svc-backup", "protected"),
            ("ghost", "no such account"),
        ] {
            let e = decide(&cfg, &st, Some(&acc), &cmd("lock_account", who)).unwrap_err();
            assert!(e.1.contains(why), "{}: {}", who, e.1);
        }
        assert_eq!(
            decide(&cfg, &st, Some(&acc), &cmd("lock_account", "-rf"))
                .unwrap_err()
                .0,
            "failed"
        );
        assert_eq!(
            decide(&cfg, &st, Some(&acc), &cmd("rm", "deploy"))
                .unwrap_err()
                .0,
            "failed"
        );
        // Unlock only what Tripvex locked.
        assert!(decide(&cfg, &st, Some(&acc), &cmd("unlock_account", "deploy")).is_err());
        st.locked_accounts.push("deploy".into());
        assert!(decide(&cfg, &st, Some(&acc), &cmd("unlock_account", "deploy")).is_ok());
        assert!(
            decide(&cfg, &st, Some(&acc), &cmd("lock_account", "deploy")).is_ok(),
            "already locked: noted for this incident too"
        );
        cfg.response.fleet_lockout = false;
        assert_eq!(
            decide(&cfg, &st, Some(&acc), &cmd("lock_account", "deploy"))
                .unwrap_err()
                .0,
            "skipped"
        );
    }

    /// Two incidents want the account locked: undoing one keeps it locked.
    #[test]
    fn an_account_is_unlocked_after_the_last_incident() {
        let mut st = State::default();
        assert!(
            also_for(&mut st, "alice", "inc-a").is_none(),
            "not locked yet"
        );
        st.locked_accounts = vec!["alice".into()];
        st.lock_prior.entry("alice".into()).or_default().incident = "inc-a".into();
        assert_eq!(still_wanted(&mut st, "alice", "inc-a"), None, "only one");
        let again = also_for(&mut st, "alice", "inc-a").unwrap();
        assert!(again.1.contains("again"));
        for _ in 0..2 {
            assert_eq!(also_for(&mut st, "alice", "inc-b").unwrap().0, "done");
        }
        assert_eq!(st.lock_prior["alice"].also.len(), 1);
        // Either way round.
        let mut other = State::default();
        other.locked_accounts = st.locked_accounts.clone();
        other.lock_prior = st.lock_prior.clone();
        assert_eq!(
            still_wanted(&mut st, "alice", "inc-a").as_deref(),
            Some("inc-b")
        );
        assert_eq!(still_wanted(&mut st, "alice", "inc-b"), None);
        assert_eq!(
            still_wanted(&mut other, "alice", "inc-b").as_deref(),
            Some("inc-a")
        );
        assert_eq!(still_wanted(&mut other, "alice", "inc-a"), None);
        // An incident that never locked it here does not unlock it, however
        // often it asks.
        let mut st = State::default();
        st.locked_accounts = vec!["eve".into()];
        st.lock_prior.entry("eve".into()).or_default().incident = "inc-b".into();
        for _ in 0..2 {
            assert_eq!(
                still_wanted(&mut st, "eve", "inc-a").as_deref(),
                Some("inc-b")
            );
        }
        also_for(&mut st, "eve", "inc-a");
        for _ in 0..2 {
            assert_eq!(
                still_wanted(&mut st, "eve", "inc-a").as_deref(),
                Some("inc-b")
            );
        }
        assert_eq!(still_wanted(&mut st, "eve", "inc-b"), None);
        // Nor does it undo the host's own lock.
        let mut st = State::default();
        st.lock_prior.entry("eve".into()).or_default();
        assert!(still_wanted(&mut st, "eve", "inc-a").is_some());
        // Locked by an older agent: the first known incident ends it.
        let mut st = State::default();
        st.locked_accounts = vec!["old".into()];
        assert_eq!(still_wanted(&mut st, "old", "inc-x"), None);
        also_for(&mut st, "old", "inc-b");
        assert_eq!(still_wanted(&mut st, "old", "inc-b"), None);
        // Killed while locking it: undone by the restore, not kept for ever.
        let mut st = State::default();
        st.lock_prior.entry("mid".into()).or_default().incident = "inc-a".into();
        let un = Command {
            incident_id: "inc-a".into(),
            ..cmd("unlock_account", "mid")
        };
        assert!(decide(&Config::default(), &st, None, &un).is_ok());
        assert_eq!(still_wanted(&mut st, "mid", "inc-a"), None);
        // The same through the commands. (An account that does not exist:
        // nothing real could be locked by this.)
        let mut cfg = acting();
        cfg.response.alert_only_days = 0;
        let u = "tvx-no-such-user";
        let acc = BTreeMap::from([(u.to_string(), 1001u32)]);
        let mut st = State::default();
        st.locked_accounts = vec![u.into()];
        st.lock_prior.entry(u.into()).or_default().incident = "inc-a".into();
        let c = |kind: &str, inc: &str| Command {
            incident_id: inc.into(),
            ..cmd(kind, u)
        };
        let r = run_once(&cfg, &mut st, Some(&acc), &c("lock_account", "inc-b"));
        assert_eq!(r.0, "done", "{}", r.1);
        let r = run_once(&cfg, &mut st, Some(&acc), &c("unlock_account", "inc-a"));
        assert!(r.0 == "done" && r.1.contains("inc-b"), "{}", r.1);
        assert_eq!(st.locked_accounts, [u], "still locked");
        // Locked by the host's own response: a fleet restore does not undo it.
        let mut own = State::default();
        own.locked_accounts = vec!["bob".into()];
        own.lock_prior.entry("bob".into()).or_default();
        also_for(&mut own, "bob", "inc-c");
        assert!(still_wanted(&mut own, "bob", "inc-c")
            .unwrap()
            .contains("this host"));
    }

    #[test]
    fn a_command_acts_once_and_the_newest_are_remembered() {
        let cfg = Config::default();
        let mut st = State::default();
        let (guard, now) = (Default::default(), fetched(0, &[]));
        let c = cmd("unlock_account", "ghost-user");
        st.done_commands.push((c.payload(), "unlocked".into()));
        assert_eq!(
            run(&cfg, &mut st, &guard, &c, &now, None),
            ("done", "unlocked".to_string())
        );
        let other = cmd("unlock_account", "someone-else");
        assert_eq!(
            run(&cfg, &mut st, &guard, &other, &now, None).0,
            "skipped",
            "not a replay"
        );
        for i in 0..600 {
            remember_done(&mut st, format!("k{}", i), "r");
        }
        assert_eq!(st.done_commands.len(), 500);
        assert_eq!(st.done_commands[0].0, "k100");
        assert_eq!(st.done_commands[499].0, "k599");
    }

    /// Fetched so many seconds ago.
    fn fetched(ago: u64, untold: &[&str]) -> Fetched {
        Fetched {
            asked: Instant::now() - Duration::from_secs(ago),
            untold: untold.iter().map(|i| i.to_string()).collect(),
        }
    }

    fn release(id: i64, incident: &str) -> Command {
        Command {
            id,
            incident_id: incident.into(),
            ..cmd(RELEASE, "unlock_accounts")
        }
    }

    #[test]
    fn a_release_for_an_older_isolation_is_refused() {
        let contained = |ago, id: &str| Some((fetched(ago, &[]).asked, id.to_string()));
        let mut g = Guard::default();

        // Fetched after the host was isolated, or while it was being isolated
        // for the very incident that the release is for.
        assert_eq!(g.refuses(&release(1, "i1"), &fetched(5, &[]), None), None);
        let c = contained(10, "i2");
        assert_eq!(
            g.refuses(&release(2, "i1"), &fetched(5, &[]), c.as_ref()),
            None
        );
        assert_eq!(
            g.refuses(&release(3, "i2"), &fetched(15, &["i2"]), c.as_ref()),
            None
        );

        // Fetched before the host isolated itself for something else.
        let why = g
            .refuses(&release(4, "i1"), &fetched(15, &[]), c.as_ref())
            .unwrap();
        assert!(why.contains("(incident i2)"), "{why}");
        assert_eq!(g.named(&release(4, "i1")), ["i2"]);

        // Given up by the server long ago.
        let late = g
            .refuses(&release(5, "i1"), &fetched(90, &[]), None)
            .unwrap();
        assert!(late.contains("too late"), "{late}");
        assert!(g.named(&release(5, "i1")).is_empty());
        // Locks and unlocks are for one account, not for whatever isolates
        // the host.
        let c = contained(10, "i9");
        assert_eq!(
            g.refuses(
                &cmd("lock_account", "x"),
                &fetched(100, &["i8"]),
                c.as_ref()
            ),
            None
        );
    }

    /// The host could not reach the server and isolated itself again. The
    /// server has a release that was asked for before that.
    #[test]
    fn a_release_passes_once_the_server_was_told_of_the_newest_isolation() {
        let mut g = Guard::default();
        let untold = fetched(5, &["i2", "i3", "i4"]);
        // All of them at once, the newest first.
        let why = g.refuses(&release(1, "i1"), &untold, None).unwrap();
        assert!(why.contains("(incident i4 and 2 more)"), "{why}");
        // That answer did not get through: neither the same release, which
        // gets the same answer, nor another one passes.
        assert_eq!(
            g.refuses(&release(1, "i1"), &fetched(1, &[]), None),
            Some(why.clone())
        );
        assert_eq!(g.refuses(&release(2, "i1"), &untold, None), Some(why));
        // It did: whoever asks again knows, though the incidents themselves
        // are still in the spool.
        g.answered(&release(2, "i1"));
        assert!(g.refuses(&release(2, "i1"), &untold, None).is_some());
        assert_eq!(g.refuses(&release(3, "i1"), &untold, None), None);
        // But not of the next one.
        let why = g
            .refuses(&release(4, "i1"), &fetched(5, &["i2", "i5"]), None)
            .unwrap();
        assert!(why.contains("(incident i5)"), "{why}");
    }

    #[test]
    fn a_release_acts_and_answers_only_once() {
        let mut cfg = Config::default();
        // (A release that passes ends there: no test touches the network.)
        cfg.response.remote_release = false;
        let mut st = State::default();
        let guard = std::sync::Mutex::new(Guard::default());
        let untold = fetched(1, &["i2"]);
        let c = release(1, "i1");
        let (status, why) = run(&cfg, &mut st, &guard, &c, &untold, None);
        assert!(
            status == "skipped" && why.contains("(incident i2)"),
            "{status} {why}"
        );
        // Nothing was done, so nothing is remembered as done.
        assert!(st.done_commands.is_empty() && st.failed_releases.is_empty());

        // One that was carried out, but whose answer was lost, comes again:
        // the same answer, also a bad one. It tells nobody of i2.
        let (ok, bad) = (release(2, "i1"), release(3, "i1"));
        assert!(remember(&mut st, &ok, "done", "reconnected"));
        assert!(remember(&mut st, &bad, "failed", "eth1 is down"));
        assert!(!remember(&mut st, &release(4, "i1"), "skipped", "x"));
        assert!(!remember(&mut st, &cmd("lock_account", "x"), "failed", "x"));
        for (c, answer) in [
            (ok, ("done", "reconnected")),
            (bad, ("failed", "eth1 is down")),
        ] {
            let (status, result) = run(&cfg, &mut st, &guard, &c, &untold, None);
            assert_eq!((status, result.as_str()), answer);
            guard.lock().unwrap().answered(&c);
        }
        // Nor does it say that the host is connected when it is not.
        st.isolation = vec!["test-only".into()];
        let (status, why) = run(&cfg, &mut st, &guard, &release(2, "i1"), &untold, None);
        assert!(
            status == "skipped" && why.contains("isolated again"),
            "{status} {why}"
        );
        assert_eq!(st.isolation, ["test-only"]);
        st.isolation.clear();
        let again = run(&cfg, &mut st, &guard, &release(5, "i1"), &untold, None).1;
        assert!(again.contains("(incident i2)"), "{again}");

        guard.lock().unwrap().answered(&c);
        let passed = run(&cfg, &mut st, &guard, &release(6, "i1"), &untold, None).1;
        assert!(passed.contains("remote_release"), "{passed}");
    }

    #[test]
    fn service_accounts_and_alert_only_hosts_are_left_alone() {
        let mut acc = BTreeMap::new();
        acc.insert("www-data".to_string(), 33);
        acc.insert("deploy".to_string(), 1001);
        let mut cfg = acting();
        let st = State::default();
        if cfg!(target_os = "linux") || cfg!(target_os = "macos") {
            let e = decide(&cfg, &st, Some(&acc), &cmd("lock_account", "www-data")).unwrap_err();
            assert!(e.1.contains("service account"), "{}", e.1);
        }
        cfg.response.action = tripvex_common::ResponseKind::Alert;
        let e = decide(&cfg, &st, Some(&acc), &cmd("lock_account", "deploy")).unwrap_err();
        assert!(e.1.contains("only alerts"), "{}", e.1);
    }

    #[test]
    fn a_release_needs_a_known_option_and_can_be_turned_off() {
        let mut cfg = Config::default();
        let st = State::default();
        // Allowed whatever the host's response settings: it only undoes.
        cfg.response.action = tripvex_common::ResponseKind::Alert;
        cfg.response.dry_run = true;
        for arg in ["unlock_accounts", "keep_accounts"] {
            assert!(
                decide(&cfg, &st, None, &cmd(RELEASE, arg)).is_ok(),
                "{}",
                arg
            );
        }
        for arg in ["", "everything", "deploy"] {
            let e = decide(&cfg, &st, None, &cmd(RELEASE, arg)).unwrap_err();
            assert_eq!(e.0, "failed", "{}", arg);
        }
        cfg.response.remote_release = false;
        let e = decide(&cfg, &st, None, &cmd(RELEASE, "keep_accounts")).unwrap_err();
        assert!(
            e.0 == "skipped" && e.1.contains("remote_release"),
            "{:?}",
            e
        );
        let mut st = State::default();
        st.locked_accounts = vec!["tvx-no-such-user".into()];
        assert_eq!(
            run_once(&cfg, &mut st, None, &cmd(RELEASE, "unlock_accounts")).0,
            "skipped"
        );
        assert_eq!(st.locked_accounts, ["tvx-no-such-user"], "nothing undone");
    }

    #[test]
    fn unarmed_hosts_change_nothing() {
        let mut acc = BTreeMap::new();
        acc.insert("deploy".to_string(), 1001);
        let mut st = State::default();
        st.first_seen_ts = tripvex_common::now();
        let mut cfg = acting();
        let lock =
            |cfg: &Config, st: &State| decide(cfg, st, Some(&acc), &cmd("lock_account", "deploy"));
        // A new host: until someone arms it.
        st.arming = Some(Arming::Waiting);
        let e = lock(&cfg, &st).unwrap_err();
        assert!(e.1.contains("tripvex-agent arm"), "{}", e.1);
        // `arming = "auto"`: until its alert-only period is over.
        cfg.response.arming = crate::config::ArmingMode::Auto;
        let e = lock(&cfg, &st).unwrap_err();
        assert!(e.1.contains("alert-only period"), "{}", e.1);
        cfg.response.arming = crate::config::ArmingMode::Manual;
        st.arming = Some(Arming::Armed);
        assert!(lock(&cfg, &st).is_ok());
        st.arming = Some(Arming::Disarmed);
        cfg.response.alert_only_days = 0;
        assert!(lock(&cfg, &st).unwrap_err().1.contains("disarmed"));
        st.arming = Some(Arming::Waiting);
        assert!(lock(&cfg, &st).is_ok());
        cfg.response.dry_run = true;
        let e = decide(&cfg, &st, Some(&acc), &cmd("lock_account", "deploy")).unwrap_err();
        assert!(e.1.contains("dry run"));
    }
}
