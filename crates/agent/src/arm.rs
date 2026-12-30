//! `tripvex-agent arm` and `disarm` (for planned work, see `work.rs` too).
//!
//! The running agent owns the state, so the command asks it through a file in
//! the state directory (root only), as `release` does. With no agent running
//! the command changes the state itself.

use crate::config::Config;
use crate::respond::{self, Hold};
use crate::state::{plain, State};
use crate::util;
use crate::work;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tripvex_common::{Finding, ResponseKind, Severity};

/// How long a request is good for. The command waits a little over a minute.
const REQUEST_SECS: u64 = 300;

/// Planned work. A word of its own: an agent from before it must not take it
/// for a plain `disarm`, which has no end.
const FOR_A_WHILE: &str = "disarm-for-a-while";

fn request_file(cfg: &Config) -> PathBuf {
    cfg.agent.state_dir.join("arm.request")
}

fn answer_file(cfg: &Config) -> PathBuf {
    cfg.agent.state_dir.join("arm.done")
}

/// Is an `arm` or `disarm` waiting for the running agent?
pub fn requested(cfg: &Config) -> bool {
    request_file(cfg).exists()
}

/// Carry out what was asked for on the console, in the running agent. True
/// when there was something to do.
pub fn serve(cfg: &Config, state: &mut State) -> bool {
    let file = request_file(cfg);
    if !file.exists() {
        return false;
    }
    let text = util::read_lossy(&file).unwrap_or_default();
    // Taken before it is acted on: whoever asked gives up by removing it.
    if std::fs::remove_file(&file).is_err() && file.exists() {
        crate::error!("cannot remove {}", file.display());
    }
    let mut lines = text.lines();
    let what = lines.next().unwrap_or_default();
    let by = lines.next().unwrap_or_default();
    let now = tripvex_common::now();
    // Left by a command that was killed: whoever ran it has long given up.
    let old = lines
        .next()
        .and_then(|t| t.parse::<u64>().ok())
        .is_some_and(|t| now.abs_diff(t) > REQUEST_SECS);
    let secs = lines.next().and_then(|t| t.parse::<u64>().ok());
    let done = match what {
        _ if old => {
            Err("nothing changed: the request was an old one. Run the command again".into())
        }
        "arm" => respond::set_arming(cfg, state, true, by, now),
        "disarm" => respond::set_arming(cfg, state, false, by, now),
        FOR_A_WHILE => work::start(cfg, state, secs.unwrap_or(0), by, now),
        _ => Err("nothing changed: the request could not be read".into()),
    };
    let (word, said) = match &done {
        Ok(s) => ("ok", s),
        Err(e) => ("refused", e),
    };
    crate::warn!("asked on the console to {}: {}", plain(what, 20), said);
    if let Err(e) = util::write_private(&answer_file(cfg), format!("{}\n{}", word, said).as_bytes())
    {
        crate::error!("cannot answer in {}: {}", answer_file(cfg).display(), e);
    }
    true
}

/// `arm` and `disarm` still to be told to the server, as findings. Being
/// disarmed is worth a look; being armed is only put on record (low: it does
/// not reach the notifiers unless they ask for low).
pub fn reports(state: &State) -> Vec<Finding> {
    state
        .arming_reports
        .iter()
        .map(|r| {
            if r.over {
                return over(r);
            }
            let f = if r.until > 0 {
                let until = util::timestamp(r.until);
                let mut f = disarmed(
                    &format!("Containment is off on this host until {} for planned work", until),
                    "An administrator ran `tripvex-agent disarm --for`: until then this host only alerts, and then it arms itself again.",
                );
                f.next_steps[2] =
                    "To end it now, run `tripvex-agent arm` on its console.".into();
                f.ev("until", until)
            } else if r.armed {
                Finding::new(
                    "agent.armed",
                    Severity::Low,
                    "Containment was armed on this host",
                )
                .detail("An administrator ran `tripvex-agent arm`: from now on a finding that reaches response.min_severity contains this host.")
            } else {
                disarmed("Containment was switched off on this host", "An administrator ran `tripvex-agent disarm`: this host only alerts until someone runs `tripvex-agent arm` on it.")
            };
            f.ev("requested_by", &r.by)
                .ev("at", util::timestamp(r.ts))
        })
        .collect()
}

/// Planned work has ended.
fn over(r: &crate::state::ArmingReport) -> Finding {
    let sev = if r.found.is_empty() {
        Severity::Low
    } else {
        Severity::Medium
    };
    let mut f = if r.armed {
        Finding::new(
            "agent.armed",
            sev,
            "The planned work is over: this host is armed again",
        )
    } else {
        Finding::new(
            "agent.armed",
            sev,
            "The planned work is over, but this host still only alerts",
        )
    }
    .ev("planned_until", util::timestamp(r.until))
    .ev("at", util::timestamp(r.ts));
    if r.found.is_empty() {
        return f.detail("It was disarmed with `tripvex-agent disarm --for`. Nothing happened in that time that would have contained it.");
    }
    f = f
        .detail("It was disarmed with `tripvex-agent disarm --for`. In that time there were findings that would have contained it, had it been armed. They are not judged again: a program from then that still runs, or a file that stays changed, does not contain the host by itself. Only something new does.")
        .ev("would_have_contained", plain(&r.found.join("; "), 2000));
    f.next_steps = vec![
        "Compare these findings with the work that was planned: anything that does not belong to it needs a closer look.".into(),
        "Does something still run that does not belong to the work? Then somebody is on the host: take it off the network by hand.".into(),
        "Does something from the work go on that Tripvex objects to? Stop it, or allow it (docs/RULES.md).".into(),
    ];
    f
}

/// The state file was unreadable or gone, and with it whether the host was
/// armed. `armed`: it is all the same, because its config says so.
pub fn lost_report(armed: bool) -> Finding {
    if armed {
        let mut f = disarmed(
            "This host is armed, but the agent's saved state could not be read",
            "It is armed because its config says so (response.alert_only_days = 0). If someone had disarmed it with `tripvex-agent disarm`, that is forgotten. A damaged state file can be a disk problem, or someone's doing.",
        );
        f.next_steps = vec![
            "If this host should only alert, run `tripvex-agent disarm` on it again.".into(),
            "Find out what happened to the state file: look at the disk, and at who was on the host.".into(),
        ];
        return f;
    }
    disarmed(
        "This host is not armed: the agent's saved state could not be read",
        "Whether it was armed before is not known, so it only alerts. Run `tripvex-agent arm` on it if it should be. A damaged state file can be a disk problem, or someone's doing.",
    )
}

fn disarmed(title: &str, detail: &str) -> Finding {
    let mut f = Finding::new("agent.disarmed", Severity::Medium, title).detail(detail);
    f.next_steps = vec![
        "Confirm that someone on your team did this on purpose.".into(),
        "If nobody did, someone else is root on this host: treat it as compromised.".into(),
        "Arm it again with `tripvex-agent arm` on its console.".into(),
    ];
    f
}

/// The daily reminder for a host that nobody has armed.
pub fn overdue(cfg: &Config, state: &State, hold: Hold, now: u64) -> Option<String> {
    if cfg.response.action == ResponseKind::Alert
        || !matches!(hold, Hold::NotArmed | Hold::Disarmed)
        || now < respond::review_ends(cfg, state.first_seen_ts)
    {
        return None;
    }
    Some(format!(
        "a breach would not be contained on this host: {}",
        hold.reason()
    ))
}

/// The state as it is on disk, for looking only: never written back.
pub fn look(cfg: &Config, now: u64) -> State {
    let mut state = State::load_read_only(&cfg.agent.state_dir);
    respond::settle_arming(cfg, &mut state, now);
    state
}

/// What an administrator should know before arming this host.
fn review(cfg: &Config, state: &State, isolation: &str, now: u64) -> Vec<String> {
    let r = &cfg.response;
    let verb = if r.action == ResponseKind::Shutdown {
        "shut down"
    } else {
        "isolated"
    };
    let mut out = Vec::new();
    match state.would_have_since {
        0 => out.push(
            "The agent has not run on this host yet: there are no alerts to review.".to_string(),
        ),
        t => {
            out.push(format!(
                "Watched since {} ({}), while it only alerted.",
                util::timestamp(t),
                ago(now.saturating_sub(t))
            ));
            if now.saturating_sub(t) < 7 * 86_400 {
                out.push(
                    "That is a short time: weekly jobs and updates may not have run yet.".into(),
                );
            }
        }
    }
    if state.would_have.is_empty() {
        out.push(format!(
            "No finding would have {} this host in that time.",
            verb
        ));
    } else {
        out.push(format!("This host would have been {} by:", verb));
        let mut list: Vec<_> = state.would_have.iter().collect();
        list.sort_by_key(|w| std::cmp::Reverse(w.last_ts));
        for w in list {
            out.push(format!(
                "  {}: {}",
                plain(&w.rule, 80),
                plain(&w.title, 200)
            ));
            out.push(if w.count == 1 {
                format!("      once, {}", util::timestamp(w.last_ts))
            } else {
                format!(
                    "      {} times, {} to {}",
                    w.count,
                    util::timestamp(w.first_ts),
                    util::timestamp(w.last_ts)
                )
            });
        }
        if state.would_have_more > 0 {
            out.push(format!(
                "  and {} more: see this host's incidents on the dashboard.",
                state.would_have_more
            ));
        }
        let lower = match r.min_severity {
            Severity::Critical => "high",
            Severity::High => "medium",
            _ => "low",
        };
        out.push(
            "If one of these is normal here, do not arm yet. In agent.toml, either allow it".into(),
        );
        out.push(
            "under [allow] (process_names, process_paths, config_management: see docs/RULES.md)"
                .into(),
        );
        out.push("or keep its alert without the containment:".into());
        out.push(format!(
            "    [rules.\"{}\"]",
            plain(&state.would_have[0].rule, 80)
        ));
        out.push(format!("    severity = \"{}\"", lower));
        out.push("Then restart the agent.".into());
    }
    if r.action == ResponseKind::Isolate {
        out.push(format!("Isolation on this host: {}.", isolation));
    }
    out.push(if !r.lock_account {
        "Accounts are not locked (response.lock_account = false).".into()
    } else if r.never_lock.is_empty() {
        "The account in a finding is locked too, unless it is root's. response.never_lock is empty: add your emergency administrator to it.".into()
    } else {
        format!(
            "The account in a finding is locked too, except root and: {}.",
            plain(&r.never_lock.join(", "), 500)
        )
    });
    if r.dry_run {
        out.push("dry_run is on: even armed, this host only logs what it would do.".into());
    }
    out
}

fn ago(secs: u64) -> String {
    match secs / 86_400 {
        0 => "less than a day".into(),
        1 => "1 day".into(),
        d => format!("{} days", d),
    }
}

/// Does someone at the terminal say yes?
fn confirmed(question: &str) -> Result<bool, String> {
    if !std::io::stdin().is_terminal() {
        return Err("not armed: there are findings to review above. Run this in a terminal, or add --yes once you have reviewed them".into());
    }
    util::ask(question)
}

/// Whoever is at the console, for the report (root can claim any name).
fn who() -> String {
    ["SUDO_USER", "USER", "USERNAME"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .find(|v| !v.is_empty())
        .map(|v| plain(&v, 64))
        .unwrap_or_default()
}

/// `tripvex-agent arm [--yes]` and `tripvex-agent disarm [--for <time>]`.
pub fn command(cfg_path: &Path, arm: bool, yes: bool, secs: Option<u64>) -> Result<(), String> {
    let name = if arm { "arm" } else { "disarm" };
    if !util::is_admin() {
        return Err(format!(
            "{} must be run as root / an elevated Administrator",
            name
        ));
    }
    let mut unread = false;
    let cfg = match Config::load_for_undo(cfg_path) {
        (c, None) => c,
        (_, Some(e)) if arm => return Err(e),
        // Switching off must not wait for the config to be repaired.
        (c, Some(e)) => {
            println!(
                "note: {}; using the state directory {}",
                e,
                c.agent.state_dir.display()
            );
            unread = true;
            c
        }
    };
    crate::prepare_state_dir(&cfg)?;
    let now = tripvex_common::now();
    let mut hold = Hold::None;
    if arm {
        if let Some(why) = respond::nothing_to_arm(&cfg) {
            return Err(why);
        }
        let mut state = look(&cfg, now);
        for line in review(&cfg, &state, &respond::isolation_method(), now) {
            println!("{}", line);
        }
        hold = respond::machine_hold(&cfg, &Default::default(), &mut state, now);
        if hold != Hold::None {
            println!("But {}.", hold.reason());
        }
        if !state.would_have.is_empty()
            && !yes
            && !confirmed("Arm this host although these findings would have contained it?")?
        {
            return Err("not armed: nothing changed".into());
        }
    } else if secs.is_some() && !unread {
        let mut state = look(&cfg, now);
        hold = respond::machine_hold(&cfg, &Default::default(), &mut state, now);
        if hold != Hold::None {
            println!("Note: {}.", hold.reason());
        }
    }
    let lock = crate::open_lock(&cfg)?;
    let said = if lock.try_lock().is_ok() {
        let mut state = State::load(&cfg.agent.state_dir);
        respond::settle_arming(&cfg, &mut state, now);
        let said = match secs {
            // Whether it is armed depends on its config, and so does what it
            // goes back to.
            Some(_) if unread => return Err("nothing changed: the config cannot be read, so it is not known whether this host is armed. Repair it first, or run `tripvex-agent disarm` now and `tripvex-agent arm` when the work is done".into()),
            Some(secs) => work::start(&cfg, &mut state, secs, &who(), now)?,
            None => respond::set_arming(&cfg, &mut state, arm, &who(), now)?,
        };
        if state.unsaved() {
            return Err(format!(
                "nothing changed: the state in {} could not be saved (is the disk full or read-only?)",
                cfg.agent.state_dir.display()
            ));
        }
        format!(
            "{}\nThe agent is not running: this applies when it starts.",
            said
        )
    } else {
        let what = match secs {
            Some(_) => FOR_A_WHILE,
            None => name,
        };
        ask_running_agent(&cfg, what, secs, Duration::from_secs(60))?
    };
    println!("{}", with_hold(said, hold));
    Ok(())
}

/// The answer to `arm` says that a finding now contains this host: not so
/// on a machine that is held for what it is. (Why was said before.)
fn with_hold(said: String, hold: Hold) -> String {
    if hold.is_about_this_machine() {
        said + "\nBut this machine still only alerts, for the reason above."
    } else {
        said
    }
}

/// Have the running agent do it, and wait for its answer.
fn ask_running_agent(
    cfg: &Config,
    what: &str,
    secs: Option<u64>,
    limit: Duration,
) -> Result<String, String> {
    let (req, done) = (request_file(cfg), answer_file(cfg));
    let _ = std::fs::remove_file(&done);
    let mut text = format!("{}\n{}\n{}\n", what, who(), tripvex_common::now());
    if let Some(secs) = secs {
        text.push_str(&format!("{}\n", secs));
    }
    util::write_private(&req, text.as_bytes())
        .map_err(|e| format!("cannot write {}: {}", req.display(), e))?;
    let wait = |limit: Duration| {
        let t = Instant::now();
        loop {
            if let Some(a) = util::read_lossy(&done) {
                let _ = std::fs::remove_file(&done);
                return Some(a);
            }
            if t.elapsed() >= limit {
                return None;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    let mut answer = wait(limit);
    // Taken back, so that it does not happen later, unannounced. If it is
    // gone, the agent has just taken it.
    if answer.is_none() && std::fs::remove_file(&req).is_err() {
        answer = wait(limit.min(Duration::from_secs(10)));
        if answer.is_none() {
            // It died in between, or cannot write. The state says what came
            // of it.
            let is = match look(cfg, tripvex_common::now()).arming {
                Some(crate::state::Arming::Armed) => "armed",
                Some(crate::state::Arming::Disarmed) => "disarmed",
                _ => "not armed",
            };
            return Err(format!(
                "the running agent took the request but did not answer (it may have been restarted, or its disk is full). Its saved state says: {}. Look again in a minute with `tripvex-agent check`",
                is
            ));
        }
    }
    let answer = answer.ok_or(
        "nothing changed: the running agent did not answer. It may be busy with an incident (try again), or still be a version before 0.5 (restart it, then try again)",
    )?;
    match answer.split_once('\n') {
        Some(("ok", said)) => Ok(said.to_string()),
        Some((_, why)) => Err(why.to_string()),
        None => Err("the running agent's answer could not be read".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Arming;

    const NOW: u64 = 1_800_000_000;
    const DAY: u64 = 86_400;

    fn setup(name: &str) -> (Config, State) {
        let d = std::env::temp_dir().join(format!("tripvex-arm-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut cfg = Config::default();
        cfg.agent.state_dir = d.clone();
        cfg.response.action = ResponseKind::Isolate;
        let mut st = State::load(&d);
        st.first_seen_ts = NOW;
        (cfg, st)
    }

    /// The last line must not say that a finding isolates a machine that is
    /// held for what it is.
    #[test]
    fn arming_a_hypervisor_says_that_it_still_only_alerts() {
        let said = "armed: a critical finding now isolates this host.";
        let s = with_hold(said.into(), Hold::Hypervisor);
        assert!(s.starts_with(said), "{}", s);
        assert!(s.contains("still only alerts"), "{}", s);
        assert_eq!(with_hold(said.into(), Hold::None), said);
    }

    #[test]
    fn a_console_request_is_carried_out_once_and_answered() {
        let (cfg, mut st) = setup("serve");
        assert!(!serve(&cfg, &mut st), "nothing asked, nothing done");
        assert_eq!(st.arming, Some(Arming::Waiting));
        std::fs::write(request_file(&cfg), "arm\nalice\n").unwrap();
        assert!(requested(&cfg) && serve(&cfg, &mut st));
        assert_eq!(st.arming, Some(Arming::Armed));
        assert!(!requested(&cfg));
        let said = std::fs::read_to_string(answer_file(&cfg)).unwrap();
        assert!(said.starts_with("ok\narmed"), "{}", said);
        // Kept across a restart, together with the report.
        let again = State::load(&cfg.agent.state_dir);
        assert_eq!(again.arming, Some(Arming::Armed));
        assert_eq!(again.arming_reports[0].by, "alice");
        // One that was left behind is not carried out later.
        let now = tripvex_common::now();
        std::fs::write(request_file(&cfg), format!("disarm\nbob\n{}\n", now - 3600)).unwrap();
        assert!(serve(&cfg, &mut st) && !requested(&cfg));
        assert_eq!(st.arming, Some(Arming::Armed));
        std::fs::write(request_file(&cfg), format!("disarm\nbob\n{}\n", now)).unwrap();
        assert!(serve(&cfg, &mut st));
        assert_eq!(st.arming, Some(Arming::Disarmed));
        // Half a request, or none, changes nothing.
        for junk in ["", "ar", "ARM", "arm it"] {
            std::fs::write(request_file(&cfg), junk).unwrap();
            assert!(serve(&cfg, &mut st));
            assert_eq!(st.arming, Some(Arming::Disarmed), "{:?}", junk);
            let said = std::fs::read_to_string(answer_file(&cfg)).unwrap();
            assert!(said.starts_with("refused\n"), "{}", said);
        }
        std::fs::remove_dir_all(&cfg.agent.state_dir).unwrap();
    }

    #[test]
    fn planned_work_is_asked_for_on_the_console_too() {
        let (cfg, mut st) = setup("work");
        st.arming = Some(Arming::Armed);
        let now = tripvex_common::now();
        let ask = |secs: &str| {
            let text = format!("{}\nalice\n{}\n{}", FOR_A_WHILE, now, secs);
            std::fs::write(request_file(&cfg), text).unwrap();
        };
        for junk in ["", "soon", "5", "99999999999"] {
            ask(junk);
            assert!(serve(&cfg, &mut st));
            assert_eq!(st.arming, Some(Arming::Armed), "{:?}", junk);
        }
        ask("7200");
        assert!(serve(&cfg, &mut st));
        assert_eq!(st.work.as_ref().unwrap().secs, 7200);
        let said = std::fs::read_to_string(answer_file(&cfg)).unwrap();
        assert!(said.starts_with("ok\ndisarmed for 2 hours"), "{}", said);
        // Kept over a restart, and not overdue.
        let hold = respond::arming_hold(&cfg, &look(&cfg, now), now);
        assert!(matches!(hold, Hold::Work(_)), "{:?}", hold);
        assert!(overdue(&cfg, &st, hold, u64::MAX).is_none());
        std::fs::remove_dir_all(&cfg.agent.state_dir).unwrap();
    }

    #[test]
    fn the_command_and_the_running_agent_talk() {
        let (cfg, mut st) = setup("talk");
        let agent = {
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                let t = Instant::now();
                while !serve(&cfg, &mut st) && t.elapsed() < Duration::from_secs(20) {
                    std::thread::sleep(Duration::from_millis(20));
                }
                st.arming
            })
        };
        let said = ask_running_agent(&cfg, "arm", None, Duration::from_secs(20)).unwrap();
        assert!(said.starts_with("armed"), "{}", said);
        assert_eq!(agent.join().unwrap(), Some(Arming::Armed));
        assert!(!answer_file(&cfg).exists() && !requested(&cfg));
        // Nobody answers: the request is taken back.
        let e = ask_running_agent(&cfg, "arm", None, Duration::from_millis(50)).unwrap_err();
        assert!(e.contains("did not answer"), "{}", e);
        assert!(!requested(&cfg));
        std::fs::remove_dir_all(&cfg.agent.state_dir).unwrap();
    }

    /// The agent takes the request, does it, and dies before it answers.
    #[test]
    fn a_crash_between_request_and_answer_is_not_called_nothing_changed() {
        let (cfg, mut st) = setup("crash");
        let agent = {
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                while !requested(&cfg) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                std::fs::remove_file(request_file(&cfg)).unwrap();
                respond::set_arming(&cfg, &mut st, true, "alice", NOW).unwrap();
            })
        };
        let said = ask_running_agent(&cfg, "arm", None, Duration::from_secs(1));
        agent.join().unwrap();
        assert_eq!(look(&cfg, NOW).arming, Some(Arming::Armed));
        let said = said.unwrap_or_else(|e| e);
        assert!(!said.contains("nothing changed"), "{}", said);
        assert!(said.contains("armed"), "{}", said);
        std::fs::remove_dir_all(&cfg.agent.state_dir).unwrap();
    }

    #[test]
    fn looking_changes_nothing_on_disk() {
        let (cfg, _) = setup("look");
        let f = cfg.agent.state_dir.join("state.json");
        let old = format!("{{\"first_seen_ts\":{}}}", NOW - 20 * DAY);
        std::fs::write(&f, &old).unwrap();
        assert_eq!(look(&cfg, NOW).arming, Some(Arming::Armed));
        assert_eq!(std::fs::read_to_string(&f).unwrap(), old);
        std::fs::remove_dir_all(&cfg.agent.state_dir).unwrap();
    }

    #[test]
    fn the_review_lists_what_happened_and_what_to_do() {
        let (mut cfg, mut st) = setup("review");
        let text = |cfg: &Config, st: &State| review(cfg, st, "iptables", NOW).join("\n");
        let t = text(&cfg, &st);
        assert!(t.contains("has not run"), "{}", t);
        st.would_have_since = NOW - 20 * DAY;
        let t = text(&cfg, &st);
        assert!(t.contains("20 days") && t.contains("No finding would have isolated"));
        assert!(!t.contains("short time"));
        assert!(t.contains("Isolation on this host: iptables."));
        assert!(t.contains("never_lock is empty"), "{}", t);

        let f = Finding::new(
            "fim.sudoers",
            Severity::Critical,
            "sudoers\u{1b}[2J changed",
        )
        .key("k");
        st.note_would_have([&f, &f].into_iter(), NOW - DAY);
        st.would_have_more = 7;
        st.would_have_since = NOW - DAY;
        cfg.response.never_lock = vec!["breakglass".into()];
        let t = text(&cfg, &st);
        for want in [
            "fim.sudoers: sudoers?[2J changed",
            "2 times",
            "and 7 more",
            "short time",
            "[rules.\"fim.sudoers\"]",
            "severity = \"high\"",
            "[allow]",
            "breakglass",
        ] {
            assert!(t.contains(want), "{:?} in {}", want, t);
        }
        assert!(!t.contains('\u{1b}'));
        // The advice must really stop the containment.
        cfg.response.min_severity = Severity::High;
        assert!(text(&cfg, &st).contains("severity = \"medium\""));
        cfg.response.action = ResponseKind::Shutdown;
        cfg.response.lock_account = false;
        let t = text(&cfg, &st);
        assert!(t.contains("shut down by") && t.contains("Accounts are not locked"));
        assert!(!t.contains("Isolation on this host"));
        std::fs::remove_dir_all(&cfg.agent.state_dir).unwrap();
    }

    #[test]
    fn arming_and_disarming_reach_the_server_in_the_default_profile() {
        let (cfg, mut st) = setup("reports");
        assert!(reports(&st).is_empty());
        respond::set_arming(&cfg, &mut st, true, "alice", NOW).unwrap();
        respond::set_arming(&cfg, &mut st, false, "bob", NOW).unwrap();
        let mut all = reports(&st);
        all.push(lost_report(false));
        assert!(lost_report(true).title.contains("is armed"));
        let all = crate::detect::apply_rule_overrides(&cfg, all);
        let got: Vec<_> = all.iter().map(|f| (f.rule.as_str(), f.severity)).collect();
        assert_eq!(
            got,
            [
                ("agent.armed", Severity::Low),
                ("agent.disarmed", Severity::Medium),
                ("agent.disarmed", Severity::Medium)
            ]
        );
        assert_eq!(all[1].evidence["requested_by"], "bob");
        std::fs::remove_dir_all(&cfg.agent.state_dir).unwrap();
    }

    #[test]
    fn an_unarmed_host_is_mentioned_once_its_review_time_is_over() {
        let (mut cfg, st) = setup("overdue");
        let end = NOW + 14 * DAY;
        assert!(overdue(&cfg, &st, Hold::NotArmed, end - 1).is_none());
        let said = overdue(&cfg, &st, Hold::NotArmed, end).unwrap();
        assert!(said.contains("tripvex-agent arm"), "{}", said);
        assert!(overdue(&cfg, &st, Hold::Disarmed, end).is_some());
        assert!(overdue(&cfg, &st, Hold::None, end).is_none());
        assert!(overdue(&cfg, &st, Hold::Until(end + 5), end).is_none());
        cfg.response.action = ResponseKind::Alert;
        assert!(overdue(&cfg, &st, Hold::NotArmed, end).is_none());
        std::fs::remove_dir_all(&cfg.agent.state_dir).unwrap();
    }
}
