//! Commands from the server (fleet-wide local account lockout).
//!
//! Commands arrive in heartbeat answers, signed with this agent's own key
//! (checked in `alert::Dispatcher::heartbeat`). Whatever the server asks,
//! the agent applies its own rules: it never locks root, uid 0 accounts,
//! Administrator or anything in `response.never_lock`, only locks accounts
//! that exist here, and only unlocks accounts that it locked itself.

use crate::config::Config;
use crate::state::State;
use std::collections::BTreeMap;
use tripvex_common::Command;

/// What the agent does with a command: (status, plain-language result).
pub fn decide(
    cfg: &Config,
    state: &State,
    accounts: Option<&BTreeMap<String, u32>>,
    c: &Command,
) -> Result<(), (&'static str, String)> {
    if !cfg.response.fleet_lockout {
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
        let until = crate::respond::alert_only_until(cfg, state.first_seen_ts);
        if tripvex_common::now() < until {
            return Err((
                "skipped",
                format!(
                    "this host is still in its alert-only period (until {})",
                    crate::util::timestamp(until)
                ),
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
                _ if state.locked_accounts.iter().any(|a| a == u) => {
                    Err(("skipped", "already locked by Tripvex".into()))
                }
                _ => Ok(()),
            }
        }
        "unlock_account" => {
            if state.locked_accounts.iter().any(|a| a == u) {
                Ok(())
            } else {
                Err(("skipped", "not locked by Tripvex on this host".into()))
            }
        }
        _ => Err(("failed", format!("unknown command '{}'", c.kind))),
    }
}

/// Carry out one command and return (status, result) for the server.
pub fn run(cfg: &Config, state: &mut State, c: &Command) -> (&'static str, String) {
    let accounts = crate::detect::accounts::current();
    if let Err(out) = decide(cfg, state, accounts.as_ref(), c) {
        return out;
    }
    let u = c.arg.clone();
    if c.kind == "lock_account" {
        if crate::respond::lock_account(&u) {
            crate::warn!(
                "account '{}' locked on request of the server: it was compromised on another host (incident {})",
                u, c.incident_id
            );
            state.locked_accounts.push(u);
            state.touch();
            state.save();
            ("done", "locked and its sessions ended".into())
        } else {
            ("failed", "the lock command failed on this host".into())
        }
    } else if crate::respond::unlock_account(&u) {
        crate::info!(
            "account '{}' unlocked on request of the server (incident {})",
            u,
            c.incident_id
        );
        state.locked_accounts.retain(|a| a != &u);
        state.touch();
        state.save();
        (
            "done",
            "unlocked (set a new password before handing it back)".into(),
        )
    } else {
        ("failed", "the unlock command failed on this host".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(kind: &str, arg: &str) -> Command {
        Command {
            id: 1,
            kind: kind.into(),
            arg: arg.into(),
            incident_id: "i".into(),
            sig: String::new(),
        }
    }

    #[test]
    fn safety_rules() {
        let mut cfg = Config::default();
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
            decide(&cfg, &st, Some(&acc), &cmd("lock_account", "deploy")).is_err(),
            "already locked"
        );
        cfg.response.fleet_lockout = false;
        assert_eq!(
            decide(&cfg, &st, Some(&acc), &cmd("lock_account", "deploy"))
                .unwrap_err()
                .0,
            "skipped"
        );
    }

    #[test]
    fn unarmed_hosts_change_nothing() {
        let mut acc = BTreeMap::new();
        acc.insert("deploy".to_string(), 1001);
        let mut st = State::default();
        st.first_seen_ts = tripvex_common::now();
        let mut cfg = Config::default();
        // Default: 14-day alert-only period from the first run.
        let e = decide(&cfg, &st, Some(&acc), &cmd("lock_account", "deploy")).unwrap_err();
        assert!(e.1.contains("alert-only"), "{}", e.1);
        cfg.response.alert_only_days = 0;
        assert!(decide(&cfg, &st, Some(&acc), &cmd("lock_account", "deploy")).is_ok());
        cfg.response.dry_run = true;
        let e = decide(&cfg, &st, Some(&acc), &cmd("lock_account", "deploy")).unwrap_err();
        assert!(e.1.contains("dry run"));
    }
}
