//! Planned work: `tripvex-agent disarm --for 2h`.
//!
//! The host only alerts until then and arms itself again, so that nobody has
//! to remember it. What changed in the last minutes of the work is still
//! looked at before that: it belongs to the work, and must not contain the
//! host once it is over.

use crate::config::Config;
use crate::respond::{self, Hold};
use crate::state::{plain, Arming, ArmingReport, State};
use crate::util;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use tripvex_common::{span, ResponseKind};

const SHORTEST: u64 = 60;
const LONGEST: u64 = 7 * 86_400;
/// How long the end waits for the package manager to say what it changed.
const PATIENCE: Duration = Duration::from_secs(600);

/// As it is kept in the state file.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct Work {
    pub began: u64,
    pub until: u64,
    pub secs: u64,
    /// What `State::arming` was, and will be again.
    pub before: Option<Arming>,
    /// Who asked for it, and for more time: the ones to tell when it ends.
    pub by: Vec<String>,
}

/// What this run of the agent knows about it.
#[derive(Default, Debug)]
pub struct Run {
    /// The end by a clock that nobody can set. (That one stands still while
    /// the machine sleeps; whichever comes first counts.)
    ends: Option<Instant>,
    noticed: bool,
    closing: Option<Instant>,
}

/// How long before the end whoever is logged in is told. None for work so
/// short that they have only just started it.
fn notice(secs: u64) -> Option<u64> {
    match secs {
        1200.. => Some(600),
        300.. => Some(120),
        _ => None,
    }
}

/// The length given with `--for`.
pub fn length(s: &str) -> Result<u64, String> {
    match span::parse(s) {
        Some(secs) if (SHORTEST..=LONGEST).contains(&secs) => Ok(secs),
        Some(_) => Err("--for takes 1 minute to 7 days. For longer, use `tripvex-agent disarm` alone, and `tripvex-agent arm` when the work is done".into()),
        None => Err(format!(
            "--for: '{}' is not a length of time. Examples: 30m, 2h, 1h30m, 1d",
            plain(s, 40)
        )),
    }
}

/// Only alert for so long. Ok: what it means for this host. Err: why nothing
/// changed.
pub fn start(
    cfg: &Config,
    state: &mut State,
    secs: u64,
    by: &str,
    now: u64,
) -> Result<String, String> {
    if !(SHORTEST..=LONGEST).contains(&secs) {
        return Err("nothing changed: that is not between 1 minute and 7 days".into());
    }
    if cfg.response.action == ResponseKind::Alert {
        return Err(
            "nothing changed: response.action is \"alert\", so this host only alerts anyway".into(),
        );
    }
    let until = now.saturating_add(secs);
    let mut running = None;
    let before = match respond::arming_hold(cfg, state, now) {
        Hold::Work(_) => {
            running = state.work.take();
            running.as_ref().and_then(|w| w.before)
        }
        Hold::Disarmed => {
            return Err("nothing changed: this host is disarmed already, without an end. To have it arm itself after the work, run `tripvex-agent arm` and then this again".into())
        }
        Hold::NotArmed => {
            return Err("nothing changed: this host is not armed, so it only alerts anyway, until someone runs `tripvex-agent arm` on it".into())
        }
        Hold::Until(t) if t >= until => {
            return Err(format!(
                "nothing changed: this host only alerts until {} anyway",
                util::timestamp(t)
            ))
        }
        _ => state.arming,
    };
    state.arming = Some(Arming::Disarmed);
    // More time for the same work: what was found so far is part of it.
    let (began, mut names) = match running {
        Some(w) => (w.began, w.by),
        None => {
            state.would_have.iter_mut().for_each(|f| f.in_work = false);
            (now, Vec::new())
        }
    };
    let name = plain(by, 64);
    if !name.is_empty() && !names.contains(&name) && names.len() < 10 {
        names.push(name);
    }
    state.work = Some(Work {
        began,
        until,
        secs,
        before,
        by: names,
    });
    state.work_run = Run::default();
    respond::note_arming(
        state,
        ArmingReport {
            by: plain(by, 64),
            ts: now,
            until,
            ..Default::default()
        },
    );
    let mut s = format!(
        "disarmed for {}: this host only alerts until {}, and then arms itself again.\nTo extend that, run this again. To end it now, run `tripvex-agent arm`.",
        span::words(secs),
        util::timestamp(until)
    );
    s.push_str(respond::still_isolated(state));
    s.push_str(respond::unsaved(state));
    Ok(s)
}

/// Seconds to its end, 0 once that has come.
fn left(w: &Work, run: &mut Run, now: u64) -> u64 {
    // A clock that was put back must not make it longer.
    let by_clock = w.until.saturating_sub(now).min(w.secs);
    let ends = *run
        .ends
        .get_or_insert_with(|| Instant::now() + Duration::from_secs(by_clock));
    by_clock.min(ends.saturating_duration_since(Instant::now()).as_secs())
}

/// Before each pass. True when the time is up: this pass has to look at
/// everything.
pub fn time_is_up(state: &mut State, now: u64) -> bool {
    let Some(w) = &mut state.work else {
        return false;
    };
    let left = left(w, &mut state.work_run, now);
    // The clock was put back. Kept, so that a restart does not start over.
    let until = now.saturating_add(left);
    let moved = w.until > until.saturating_add(60);
    if moved {
        w.until = until;
    }
    let (secs, by) = (w.secs, w.by.clone());
    if moved {
        state.touch();
    }
    if left > 0 {
        if notice(secs).is_some_and(|n| left <= n) && !state.work_run.noticed {
            state.work_run.noticed = true;
            tell(
                &by,
                &format!(
                    "Tripvex: the planned work on this host ends in {}. After that it reacts to a breach as it did before the work. Need more time? Run: tripvex-agent disarm --for 1h",
                    span::words(left.next_multiple_of(60))
                ),
            );
        }
        return false;
    }
    if state.work_run.closing.is_some() {
        return false;
    }
    state.work_run.closing = Some(Instant::now());
    true
}

/// After each pass, once its findings have been dealt with. True when the
/// work is over and the host is as it was before. `machine`: what holds this
/// machine whether it is armed or not (`respond::machine_hold`).
pub fn finish(
    cfg: &Config,
    state: &mut State,
    now: u64,
    machine: impl FnOnce(&mut State) -> Hold,
) -> bool {
    let Some(since) = state.work_run.closing else {
        return false;
    };
    // What the package manager is still being asked about is part of it.
    if (!state.held.is_empty() || state.extended.waits()) && since.elapsed() < PATIENCE {
        return false;
    }
    state.work_run = Run::default();
    let Some(w) = state.work.take() else {
        return false;
    };
    state.arming = w.before;
    let hold = match machine(state) {
        Hold::None => respond::arming_hold(cfg, state, now),
        hold => hold,
    };
    let armed = respond::would_act(cfg, hold);
    let found: Vec<String> = state
        .would_have
        .iter()
        .filter(|f| f.in_work)
        .map(|f| format!("{}: {}", f.rule, f.title))
        .collect();
    if armed {
        // They are in the report. The next list starts from here.
        state.would_have.clear();
        state.would_have_more = 0;
        state.would_have_since = now;
    }
    let what = match armed {
        true => ": this host is armed again".to_string(),
        false if hold != Hold::None => format!(", but {}", hold.reason()),
        false => {
            ", but this host only logs what it would do (dry_run or action = \"alert\")".into()
        }
    };
    tell(
        &w.by,
        &format!("Tripvex: the planned work on this host is over{}.", what),
    );
    respond::note_arming(
        state,
        ArmingReport {
            armed,
            ts: now,
            until: w.until,
            over: true,
            found,
            ..Default::default()
        },
    );
    true
}

/// In the log, and on the terminals of root and of whoever asked for the
/// work. Nobody else's: an intruder must not learn when nothing stops them.
fn tell(by: &[String], text: &str) {
    crate::warn!("{}", text);
    #[cfg(all(unix, not(test)))]
    {
        use std::io::Write;
        use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
        let (by, text) = (by.to_vec(), format!("\r\n{}\r\n", text));
        std::thread::spawn(move || {
            // (No `who` here: it is in the log.)
            let Ok(o) = std::process::Command::new("who").output() else {
                return;
            };
            for t in terminals(&String::from_utf8_lossy(&o.stdout), &by) {
                // A terminal that takes nothing must not hold this up.
                let f = std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_NOFOLLOW)
                    .open(t);
                if let Ok(mut f) = f {
                    if f.metadata().is_ok_and(|m| m.file_type().is_char_device()) {
                        let _ = f.write_all(text.as_bytes());
                    }
                }
            }
        });
    }
    #[cfg(not(all(unix, not(test))))]
    let _ = by;
}

/// The terminals of root and of these users, from what `who` prints.
#[cfg_attr(not(all(unix, not(test))), allow(dead_code))]
fn terminals(who: &str, by: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for l in who.lines() {
        let mut w = l.split_whitespace();
        let (Some(name), Some(tty)) = (w.next(), w.next()) else {
            continue;
        };
        // (Not `:0`, the display of a graphical login.)
        let plain = tty
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_'));
        if (name == "root" || by.iter().any(|b| b == name)) && plain && !tty.starts_with('/') {
            out.push(format!("/dev/{}", tty));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tripvex_common::{Finding, Severity};

    const NOW: u64 = 1_800_000_000;
    const HOUR: u64 = 3600;

    fn host(arming: Arming) -> State {
        let mut st = State::default();
        st.first_seen_ts = NOW;
        st.arming = Some(arming);
        st
    }

    fn armed() -> (Config, State) {
        let mut cfg = Config::default();
        cfg.response.action = ResponseKind::Isolate;
        (cfg, host(Arming::Armed))
    }

    /// Nothing about the machine itself holds it.
    fn finish(cfg: &Config, st: &mut State, now: u64) -> bool {
        super::finish(cfg, st, now, |_| Hold::None)
    }

    #[test]
    fn lengths() {
        assert_eq!(length("1h30m"), Ok(5400));
        assert_eq!(length("7d"), Ok(LONGEST));
        for s in ["", "2", "59s", "8d", "soon", "\u{1b}[2J"] {
            let e = length(s).unwrap_err();
            assert!(e.contains("--for") && !e.contains('\u{1b}'), "{}", e);
        }
    }

    #[test]
    fn the_host_arms_itself_when_the_work_is_over() {
        let (cfg, mut st) = armed();
        let said = start(&cfg, &mut st, 2 * HOUR, "alice", NOW).unwrap();
        assert!(
            said.starts_with(
                "disarmed for 2 hours: this host only alerts until 2027-01-15T10:00:00Z"
            ),
            "{}",
            said
        );
        let hold = |st: &State, t| respond::arming_hold(&cfg, st, t);
        assert_eq!(hold(&st, NOW), Hold::Work(NOW + 2 * HOUR));
        assert!(!time_is_up(&mut st, NOW + 60) && !finish(&cfg, &mut st, NOW + 60));
        let f = Finding::new("fim.sudoers", Severity::Critical, "sudoers changed").key("k");
        st.note_would_have([&f].into_iter(), NOW + 70);

        // Held until everything has been looked at, however late that is.
        let end = NOW + 2 * HOUR;
        assert_ne!(hold(&st, end + 5), Hold::None);
        assert!(time_is_up(&mut st, end));
        assert!(!time_is_up(&mut st, end + 1), "said once");
        let held = serde_json::json!({ "finding": f, "place": "/usr/bin/x" });
        st.held.push(serde_json::from_value(held).unwrap());
        assert!(
            !finish(&cfg, &mut st, end + 1),
            "the package manager is asked"
        );
        assert_eq!(hold(&st, end + 1), Hold::Work(end));
        st.held.clear();
        // The rules of the extended profile keep theirs elsewhere.
        st.extended = crate::detect::extended::waiting(f);
        assert!(!finish(&cfg, &mut st, end + 1));
        st.extended = Default::default();
        assert!(finish(&cfg, &mut st, end + 2));
        assert_eq!(
            (hold(&st, end + 2), st.arming),
            (Hold::None, Some(Arming::Armed))
        );
        assert!(!finish(&cfg, &mut st, end + 3) && !time_is_up(&mut st, end + 3));
        assert!(st.would_have.is_empty());

        let r = crate::arm::reports(&st);
        assert_eq!(r.len(), 2);
        assert_eq!(
            (r[0].rule.as_str(), r[0].severity),
            ("agent.disarmed", Severity::Medium)
        );
        assert!(r[0].title.contains("until 2027-01-15T10:00:00Z"));
        assert_eq!(
            (r[1].rule.as_str(), r[1].severity),
            ("agent.armed", Severity::Medium)
        );
        assert_eq!(
            r[1].evidence["would_have_contained"],
            "fim.sudoers: sudoers changed"
        );
    }

    /// Neither more time nor a clock that is corrected takes a finding out of
    /// the report.
    #[test]
    fn what_was_found_before_an_extension_is_in_the_report() {
        let (cfg, mut st) = armed();
        let f = |k: &str| Finding::new("a.b", Severity::Critical, k).key(k);
        st.note_would_have([&f("before")].into_iter(), NOW - 10);
        start(&cfg, &mut st, HOUR, "alice", NOW).unwrap();
        st.note_would_have([&f("during")].into_iter(), NOW - 900);
        start(&cfg, &mut st, HOUR, "bob", NOW + 60).unwrap();
        start(&cfg, &mut st, HOUR, "bob", NOW + 90).unwrap();
        let w = st.work.clone().unwrap();
        assert_eq!((w.began, w.by), (NOW, vec!["alice".into(), "bob".into()]));
        let end = NOW + 90 + HOUR;
        assert!(time_is_up(&mut st, end) && finish(&cfg, &mut st, end));
        let r = crate::arm::reports(&st).pop().unwrap();
        assert_eq!(r.severity, Severity::Medium);
        assert_eq!(r.evidence["would_have_contained"], "a.b: during");
        // The next work starts with an empty list.
        st.note_would_have([&f("during")].into_iter(), end + 1);
        start(&cfg, &mut st, HOUR, "", end + 2).unwrap();
        assert!(st.would_have.iter().all(|f| !f.in_work));
    }

    /// The server's own machine only alerts after the work as well.
    #[test]
    fn the_end_does_not_say_armed_on_a_machine_that_is_never_contained() {
        let (cfg, mut st) = armed();
        start(&cfg, &mut st, HOUR, "a", NOW).unwrap();
        assert!(time_is_up(&mut st, NOW + HOUR));
        assert!(super::finish(&cfg, &mut st, NOW + HOUR, |_| {
            Hold::Hypervisor
        }));
        assert_eq!(st.arming, Some(Arming::Armed));
        let r = crate::arm::reports(&st).pop().unwrap();
        assert!(r.title.contains("still only alerts"), "{}", r.title);
    }

    #[test]
    fn only_those_at_work_are_told() {
        let who = "root     tty1         2026-12-30 20:51\nalice    pts/0        2026-12-30 20:51 (192.0.2.7)\nmallory  pts/1        2026-12-30 20:51 (198.51.100.9)\nalice    :0           2026-12-30 20:51 (:0)\nalice    ../etc/x  x\nalice /etc/x x\n\nbob\n";
        assert_eq!(
            terminals(who, &["alice".into()]),
            ["/dev/tty1", "/dev/pts/0"]
        );
        assert_eq!(terminals(who, &[]), ["/dev/tty1"]);
    }

    #[test]
    fn an_uneventful_end_is_only_put_on_record() {
        let (cfg, mut st) = armed();
        // From before the work: somebody has seen that.
        let f = Finding::new("a.b", Severity::Critical, "old").key("k");
        st.note_would_have([&f].into_iter(), NOW - 10);
        start(&cfg, &mut st, HOUR, "", NOW).unwrap();
        assert!(time_is_up(&mut st, NOW + HOUR) && finish(&cfg, &mut st, NOW + HOUR));
        let r = crate::arm::reports(&st).pop().unwrap();
        assert_eq!(
            (r.rule.as_str(), r.severity),
            ("agent.armed", Severity::Low)
        );
        assert!(!r.evidence.contains_key("requested_by"));
    }

    #[test]
    fn it_can_be_extended_ended_and_made_endless() {
        let (cfg, mut st) = armed();
        // Armed by its config, not by hand: that is what it returns to.
        let mut always = cfg.clone();
        always.response.alert_only_days = 0;
        st.arming = Some(Arming::Waiting);
        start(&always, &mut st, HOUR, "a", NOW).unwrap();
        start(&always, &mut st, 3 * HOUR, "a", NOW + 60).unwrap();
        let until = NOW + 60 + 3 * HOUR;
        assert_eq!(respond::arming_hold(&always, &st, NOW), Hold::Work(until));
        assert!(!time_is_up(&mut st, NOW + 2 * HOUR));
        assert!(time_is_up(&mut st, until) && finish(&always, &mut st, until));
        assert_eq!(st.arming, Some(Arming::Waiting));
        assert_eq!(respond::arming_hold(&always, &st, until), Hold::None);

        // Extended at the last moment.
        start(&always, &mut st, HOUR, "a", NOW).unwrap();
        assert!(time_is_up(&mut st, NOW + HOUR));
        start(&always, &mut st, HOUR, "a", NOW + HOUR).unwrap();
        assert!(!finish(&always, &mut st, NOW + HOUR));

        respond::set_arming(&cfg, &mut st, true, "b", NOW).unwrap();
        assert!(st.work.is_none() && !time_is_up(&mut st, NOW + 9 * HOUR));
        start(&cfg, &mut st, HOUR, "a", NOW).unwrap();
        let n = st.arming_reports.len();
        let said = respond::set_arming(&cfg, &mut st, false, "b", NOW).unwrap();
        assert!(
            said.starts_with("disarmed: this host only alerts until someone"),
            "{}",
            said
        );
        assert_eq!(
            respond::arming_hold(&cfg, &st, NOW + 9 * HOUR),
            Hold::Disarmed
        );
        assert_eq!(st.arming_reports.len(), n + 1, "that it has no end is news");
    }

    #[test]
    fn a_host_that_only_alerts_anyway_says_so() {
        let (cfg, mut st) = armed();
        for (arming, days, says) in [
            (Arming::Waiting, 14, "is not armed"),
            (Arming::Disarmed, 14, "without an end"),
        ] {
            let mut cfg = cfg.clone();
            cfg.response.alert_only_days = days;
            let mut st = host(arming);
            let e = start(&cfg, &mut st, HOUR, "a", NOW).unwrap_err();
            assert!(
                e.starts_with("nothing changed") && e.contains(says),
                "{}",
                e
            );
            assert!(st.work.is_none() && st.arming_reports.is_empty());
        }
        let mut alert = cfg.clone();
        alert.response.action = ResponseKind::Alert;
        assert!(start(&alert, &mut st, HOUR, "a", NOW).is_err());
        assert!(start(&cfg, &mut st, 5, "a", NOW).is_err());
    }

    /// A clock that jumps back, and a restart, do not make it longer.
    #[test]
    fn a_clock_that_was_put_back_does_not_prolong_it() {
        let (cfg, mut st) = armed();
        start(&cfg, &mut st, HOUR, "a", NOW).unwrap();
        let w = st.work.clone().unwrap();
        // (Or the full hour, if no whole second has passed.)
        let l = left(&w, &mut Run::default(), NOW - 1000 * HOUR);
        assert!((HOUR - 1..=HOUR).contains(&l), "{}", l);
        let mut run = Run {
            ends: Some(Instant::now()),
            ..Default::default()
        };
        assert_eq!(left(&w, &mut run, NOW - 1000 * HOUR), 0);
        // Kept over a restart.
        let text = serde_json::to_string(&st).unwrap();
        let mut again: State = serde_json::from_str(&text).unwrap();
        assert_eq!(again.work, Some(w));
        assert!(time_is_up(&mut again, NOW + 5 * HOUR));
        // Set far ahead when the work began, and corrected since: restarts do
        // not start it over each time.
        start(&cfg, &mut st, HOUR, "a", NOW + 9000 * HOUR).unwrap();
        for minutes in [0, 20, 40] {
            assert!(!time_is_up(&mut st, NOW + minutes * 60));
            assert!(st.work.as_ref().unwrap().until <= NOW + HOUR + 1);
            st = serde_json::from_str(&serde_json::to_string(&st).unwrap()).unwrap();
        }
        assert!(time_is_up(&mut st, NOW + HOUR + 1));
        // A version that does not know it stays disarmed.
        assert!(text.contains("\"arming\":\"disarmed\""));
    }

    #[test]
    fn whoever_is_at_work_is_told_ahead_once() {
        for (secs, before) in [(HOUR, 600), (1200, 600), (1199, 120), (300, 120)] {
            let (cfg, mut st) = armed();
            start(&cfg, &mut st, secs, "a", NOW).unwrap();
            assert!(!time_is_up(&mut st, NOW + secs - before - 60) && !st.work_run.noticed);
            assert!(!time_is_up(&mut st, NOW + secs - before + 1) && st.work_run.noticed);
        }
        let (cfg, mut st) = armed();
        start(&cfg, &mut st, 299, "a", NOW).unwrap();
        assert!(!time_is_up(&mut st, NOW + 280) && !st.work_run.noticed);
    }
}
