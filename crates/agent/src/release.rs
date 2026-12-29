//! `tripvex-agent release`: undo containment on the host's console.
//!
//! A release undoes everything that holds the host at that moment, also an
//! isolation that came after the one somebody looked into. So the command
//! lists all of it first and asks. If the host isolates itself again in the
//! meantime, nothing is released: the command lists what there is now, and
//! asks again.
//!
//! The running agent owns the state, so the command asks it through a file in
//! the state directory (root only), as `arm` does. With no agent running it
//! changes the state itself.

use crate::config::Config;
use crate::respond;
use crate::state::{plain, Containment, State};
use crate::util;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Containments remembered one by one. A host that stays under attack adds
/// one every `response.cooldown_secs`.
const MAX_CONTAINMENTS: usize = 50;
/// First line of the agent's answer when it released nothing.
const REFUSED: &str = "refused";
/// In the request: the command has released what it lists by itself, because
/// the agent did not react.
const DONE_ALREADY: &str = "done-already";
/// Written before a package is removed, just before the script releases the
/// host. The scripts of packages up to 0.5.3 do not say `--yes`.
const PACKAGE_REMOVED: &str = "/var/lib/tripvex/.package-removed";

/// An agent starts, so its package is not being removed. (Installing it again
/// does not always delete the mark, and with it `release --keep-accounts`
/// would not ask.)
pub fn installed() {
    let _ = std::fs::remove_file(PACKAGE_REMOVED);
}

fn request_file(cfg: &Config) -> PathBuf {
    cfg.agent.state_dir.join("release.request")
}

fn answer_file(cfg: &Config) -> PathBuf {
    cfg.agent.state_dir.join("release.done")
}

/// Is a release waiting for the running agent?
pub fn requested(cfg: &Config) -> bool {
    request_file(cfg).exists()
}

/// Why this host is being contained, for whoever releases it.
pub struct Cause<'a> {
    pub incident: &'a str,
    pub title: &'a str,
}

/// Remember an isolation. Call it before `state.isolation` is set: one that
/// was there already, from a version that did not note why, is listed too.
pub fn note_isolated(state: &mut State, cause: &Cause, now: u64) {
    if !state.isolation.is_empty() && !state.containments.iter().any(|c| c.isolated) {
        state.containments.push(Containment {
            isolated: true,
            ..Default::default()
        });
    }
    entry(state, cause, now).isolated = true;
}

/// Remember which accounts are being locked.
pub fn note_locked(state: &mut State, cause: &Cause, users: &[String], now: u64) {
    if !users.is_empty() {
        let c = entry(state, cause, now);
        c.accounts.extend_from_slice(users);
        c.accounts.dedup();
    }
}

fn entry<'a>(state: &'a mut State, cause: &Cause, now: u64) -> &'a mut Containment {
    state.touch();
    let list = &mut state.containments;
    let at = list.iter().position(|c| c.incident == cause.incident);
    let at = at.unwrap_or_else(|| {
        list.push(Containment {
            incident: cause.incident.to_string(),
            ts: now,
            title: plain(cause.title, 200),
            ..Default::default()
        });
        if list.len() > MAX_CONTAINMENTS && list.remove(0).isolated {
            state.containments_dropped += 1;
        }
        list.len() - 1
    });
    &mut list[at]
}

/// After a release: only what still holds (`isolated`: it did not work) and
/// the accounts that are still locked.
pub fn forget_released(state: &mut State, isolated: bool) {
    let locked = respond::accounts_to_unlock(state);
    for c in &mut state.containments {
        c.isolated &= isolated;
        c.accounts.retain(|a| locked.contains(a));
    }
    state
        .containments
        .retain(|c| c.isolated || !c.accounts.is_empty());
    if !isolated {
        state.containments_dropped = 0;
    }
    state.touch();
}

/// What a release would undo.
#[derive(Debug, Default, PartialEq)]
struct Held {
    /// For whoever is at the console.
    lines: Vec<String>,
    /// The same, to compare: one for each isolation, and for each reason why
    /// an account is locked.
    items: Vec<String>,
}

fn held(state: &State, keep_accounts: bool, now: u64) -> Held {
    let mut h = Held::default();
    if !state.isolation.is_empty() {
        let mut of: Vec<Containment> = state
            .containments
            .iter()
            .filter(|c| c.isolated)
            .cloned()
            .collect();
        if of.is_empty() {
            of.push(Containment::default());
        }
        // (The entry above stands for the older ones, if they are all there is.)
        let older = state.containments_dropped;
        let n = older
            + of.iter()
                .filter(|c| older == 0 || !c.incident.is_empty())
                .count() as u64;
        h.lines.push(match n {
            1 => "The network isolation of this host:".into(),
            n => format!("The network isolation of this host, for {} incidents:", n),
        });
        if older > 0 {
            h.lines.push(format!(
                "  {} older, no longer listed here: see this host's incidents on the dashboard",
                older
            ));
        }
        let last = of.len() - 1;
        for (i, c) in of.iter().enumerate() {
            h.items.push(format!("isolated:{}", c.incident));
            if c.incident.is_empty() {
                if older > 0 {
                    continue;
                }
                h.lines
                    .push("  isolated by an earlier version, which did not note why".into());
                continue;
            }
            h.lines.push(format!(
                "  {}{}{}: incident {}",
                util::timestamp(c.ts),
                ago(c.ts, now),
                if i == last && n > 1 {
                    ", the newest"
                } else {
                    ""
                },
                plain(&c.incident, 80)
            ));
            h.lines.push(format!("      {}", plain(&c.title, 200)));
        }
    }
    for user in respond::accounts_to_unlock(state) {
        let name = plain(&user, 80);
        if keep_accounts {
            h.lines.push(format!("(Account '{}' stays locked.)", name));
            continue;
        }
        let why = reasons(state, &user);
        h.lines.push(match why.len() {
            0 => format!("The lock on account '{}'", name),
            1 => format!(
                "The lock on account '{}': incident {}",
                name,
                plain(&why[0], 80)
            ),
            _ => format!(
                "The lock on account '{}': incidents {}",
                name,
                plain(&why.join(", "), 500)
            ),
        });
        h.items.push(format!("account:{}", user));
        h.items
            .extend(why.iter().map(|i| format!("account:{}:{}", user, i)));
    }
    h
}

/// The incidents an account is locked for: this host's own, and those of
/// other hosts.
fn reasons(state: &State, user: &str) -> Vec<String> {
    let own = state
        .containments
        .iter()
        .filter(|c| c.accounts.iter().any(|a| a == user))
        .map(|c| &c.incident);
    let fleet = state
        .lock_prior
        .get(user)
        .into_iter()
        .flat_map(|p| std::iter::once(&p.incident).chain(&p.also));
    let mut out: Vec<String> = Vec::new();
    for i in own.chain(fleet) {
        if !i.is_empty() && !out.contains(i) {
            out.push(i.clone());
        }
    }
    out
}

/// " (3 minutes ago)", or nothing if the clock has been set back since.
fn ago(ts: u64, now: u64) -> String {
    let Some(secs) = now.checked_sub(ts) else {
        return String::new();
    };
    let (n, unit) = match secs {
        0..=59 => return " (less than a minute ago)".into(),
        60..=3599 => (secs / 60, "minute"),
        3600..=86_399 => (secs / 3600, "hour"),
        _ => (secs / 86_400, "day"),
    };
    format!(" ({} {}{} ago)", n, unit, if n == 1 { "" } else { "s" })
}

/// Release this host, unless there is something to release that is not among
/// `shown`. (None: whoever asked wants all of it released, whatever it is.)
fn carry_out(
    state: &mut State,
    state_dir: &Path,
    keep_accounts: bool,
    shown: Option<&[String]>,
) -> Result<Vec<String>, Held> {
    if let Some(shown) = shown {
        let h = held(state, keep_accounts, tripvex_common::now());
        if h.items.iter().any(|i| !shown.contains(i)) {
            return Err(h);
        }
    }
    let notes = respond::release(state, state_dir, keep_accounts);
    state.touch();
    state.save();
    Ok(notes)
}

/// What was shown has been released while this agent did not react, and its
/// state still says otherwise. So it does the same again: or it would soon
/// put the isolation back. What came later stays.
fn catch_up(
    state: &mut State,
    state_dir: &Path,
    keep_accounts: bool,
    shown: &[String],
) -> Vec<String> {
    let items = held(state, keep_accounts, tripvex_common::now()).items;
    let new = |of: &str| {
        let below = format!("{}:", of);
        items
            .iter()
            .any(|i| (i == of || i.starts_with(&below)) && !shown.contains(i))
    };
    let mut notes = Vec::new();
    if new("isolated") {
        notes.push("the host stays isolated: it isolated itself again since".to_string());
    } else if !state.isolation.is_empty() {
        notes = respond::release(state, state_dir, true);
        notes.retain(|n| !n.ends_with("stays locked"));
    }
    for user in respond::accounts_to_unlock(state) {
        if keep_accounts || new(&format!("account:{}", user)) {
            notes.push(format!("account '{}' stays locked", user));
        } else if respond::unlock_account(state, &user) {
            notes.push(format!("account '{}' unlocked", user));
        } else {
            notes.push(format!("account '{}' could not be unlocked", user));
        }
    }
    if notes.is_empty() {
        notes.push("the command had done it by itself, because this agent did not react".into());
    }
    let isolated = !state.isolation.is_empty();
    forget_released(state, isolated);
    state.save();
    notes
}

/// A request as the agent reads it.
struct Request {
    keep_accounts: bool,
    /// `DONE_ALREADY`
    already: bool,
    /// None: everything there is.
    shown: Option<Vec<String>>,
}

fn read_request(text: &str) -> Request {
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    Request {
        keep_accounts: first.contains("keep-accounts"),
        already: first.contains(DONE_ALREADY),
        // (Unreadable: as if nothing had been shown.)
        shown: lines
            .next()
            .map(|l| serde_json::from_str(l).unwrap_or_default()),
    }
}

/// The first line is all that agents up to 0.5 read. They release everything.
fn request(keep_accounts: bool, shown: Option<&[String]>) -> String {
    let mut s = String::from("release");
    if keep_accounts {
        s.push_str(" keep-accounts");
    }
    if let Some(items) = shown {
        s.push('\n');
        s.push_str(&serde_json::to_string(items).unwrap_or_default());
    }
    s
}

fn answer(done: &Result<Vec<String>, Held>) -> String {
    match done {
        Ok(notes) => notes.join("\n"),
        Err(h) => format!(
            "{}\n{}\n{}",
            REFUSED,
            serde_json::to_string(&h.items).unwrap_or_default(),
            h.lines.join("\n")
        ),
    }
}

fn read_answer(text: &str) -> Result<Vec<String>, Held> {
    let mut lines = text.lines();
    if lines.clone().next() != Some(REFUSED) {
        return Ok(lines.map(String::from).collect());
    }
    lines.next();
    let items = lines.next().and_then(|l| serde_json::from_str(l).ok());
    Err(Held {
        items: items.unwrap_or_default(),
        lines: lines.map(String::from).collect(),
    })
}

/// Carry out a `release` asked for on the console. The running agent owns
/// the state, so it is the one to do it.
pub fn serve(cfg: &Config, state: &mut State) {
    let file = request_file(cfg);
    if !file.exists() {
        return;
    }
    let r = read_request(&util::read_lossy(&file).unwrap_or_default());
    let (keep, already, shown) = (r.keep_accounts, r.already, r.shown);
    let dir = &cfg.agent.state_dir;
    let done = match &shown {
        Some(shown) if already => Ok(catch_up(state, dir, keep, shown)),
        shown => carry_out(state, dir, keep, shown.as_deref()),
    };
    // Before the answer: whoever gets it may ask again at once.
    let _ = std::fs::remove_file(&file);
    let _ = util::write_private(&answer_file(cfg), answer(&done).as_bytes());
    match done {
        Ok(notes) => crate::warn!("released on the console: {}", notes.join("; ")),
        Err(h) => crate::warn!(
            "a release asked for on the console was not carried out, because there is more to release than was listed there: {}",
            h.lines.join("; ")
        ),
    }
}

/// `tripvex-agent release [--keep-accounts] [--yes]`.
pub fn command(cfg_path: &Path, keep_accounts: bool, yes: bool) -> Result<(), String> {
    if !util::is_admin() {
        return Err("release must be run as root / an elevated Administrator".into());
    }
    // A package is being removed: this host must not stay cut off with no
    // tool left to undo it.
    let removal = keep_accounts && !at_terminal() && Path::new(PACKAGE_REMOVED).exists();
    let yes = yes || removal;
    let (cfg, broken) = Config::load_for_undo(cfg_path);
    if let Some(e) = broken {
        println!(
            "note: {}; using the state directory {}",
            e,
            cfg.agent.state_dir.display()
        );
    }
    crate::prepare_state_dir(&cfg)?;
    let lock = crate::open_lock(&cfg)?;
    let dir = &cfg.agent.state_dir;
    let mut h = held(
        &State::load_read_only(dir),
        keep_accounts,
        tripvex_common::now(),
    );
    let notes = loop {
        if h.items.is_empty() {
            println!("Tripvex has nothing on record that it isolated or locked on this host.");
        } else {
            println!("This will be released:");
        }
        for l in &h.lines {
            println!("  {}", l);
        }
        let question = if h.items.is_empty() {
            "Remove Tripvex's isolation rules anyway, if there are any?"
        } else {
            "Look into each incident first. Release all of this?"
        };
        if !yes && !confirmed(question)? {
            return Err("nothing was released".into());
        }
        let shown = (!yes).then_some(h.items.as_slice());
        match attempt(&cfg, &lock, keep_accounts, shown, Duration::from_secs(60))? {
            Ok(notes) => break notes,
            Err(more) => {
                println!("\nNothing has been released: there is more than was listed. The host may have isolated itself again just now.");
                h = more;
            }
        }
    };
    for note in notes {
        println!("{}", note);
    }
    println!("release finished. Investigate the incident before reconnecting this host.");
    Ok(())
}

fn at_terminal() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// Does someone who has seen the list say yes?
fn confirmed(question: &str) -> Result<bool, String> {
    if !at_terminal() {
        return Err("nothing was released: someone has to look at this first. Run this in a terminal, or add --yes to release everything without being asked".into());
    }
    util::ask(question)
}

/// Have it done by the running agent, or do it here if there is none.
fn attempt(
    cfg: &Config,
    lock: &std::fs::File,
    keep_accounts: bool,
    shown: Option<&[String]>,
    limit: Duration,
) -> Result<Result<Vec<String>, Held>, String> {
    let file = request_file(cfg);
    let mut hangs = false;
    // What an earlier run has released by itself, if the agent has not read
    // that yet. It goes into this request too: or the agent would take it for
    // an isolation that came later, and put it back.
    let mut earlier = None;
    let mut all = shown.map(<[String]>::to_vec);
    if lock.try_lock().is_err() {
        earlier = util::read_lossy(&file)
            .map(|t| read_request(&t))
            .filter(|r| r.already);
        if let Some(before) = &earlier {
            all = all.zip(before.shown.clone()).map(|(a, b)| [a, b].concat());
        }
        let ask = request(keep_accounts, all.as_deref());
        if let Some(a) = ask_running_agent(cfg, &ask, limit)? {
            return Ok(read_answer(&a));
        }
        println!("the agent did not react; releasing directly.");
        hangs = true;
        // Withdrawn: whoever is asked again may say no.
        let _ = std::fs::remove_file(&file);
    }
    let mut state = State::load(&cfg.agent.state_dir);
    let listed = all.as_deref().or(shown);
    let done = carry_out(&mut state, &cfg.agent.state_dir, keep_accounts, listed);
    // For when the agent gets to it: it would put the isolation back.
    let left = match (&done, earlier) {
        (Ok(_), before) if hangs => Some(Request {
            // (The list has the accounts that the earlier run unlocked.)
            keep_accounts: keep_accounts && before.is_none_or(|b| b.keep_accounts),
            already: true,
            shown: all,
        }),
        (Err(_), before) => before,
        _ => None,
    };
    if let Some(r) = left {
        let text = request(r.keep_accounts, r.shown.as_deref());
        let text = text.replacen("release", &format!("release {}", DONE_ALREADY), 1);
        if let Err(e) = util::write_private(&file, text.as_bytes()) {
            println!("the agent may isolate this host again when it goes on, because it could not be told: {}. Run this again then.", e);
        }
    }
    // Not kept while someone is asked again: the agent could not start.
    let _ = lock.unlock();
    Ok(done)
}

fn ask_running_agent(
    cfg: &Config,
    request: &str,
    limit: Duration,
) -> Result<Option<String>, String> {
    let (req, done) = (request_file(cfg), answer_file(cfg));
    let _ = std::fs::remove_file(&done);
    util::write_private(&req, request.as_bytes())
        .map_err(|e| format!("cannot write {}: {}", req.display(), e))?;
    println!("asking the running agent to release this host...");
    let t = Instant::now();
    while t.elapsed() < limit {
        if let Some(a) = util::read_lossy(&done) {
            let _ = std::fs::remove_file(&done);
            return Ok(Some(a));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn setup(name: &str) -> Config {
        let d =
            std::env::temp_dir().join(format!("tripvex-release-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut cfg = Config::default();
        cfg.agent.state_dir = d;
        cfg
    }

    fn cause<'a>(incident: &'a str, title: &'a str) -> Cause<'a> {
        Cause { incident, title }
    }

    /// As `respond::execute` leaves it. (The method is one that nothing knows
    /// how to undo. Release no host here that is not isolated: on macOS that
    /// loads the packet filter's rules anew.)
    fn isolate(st: &mut State, incident: &str, title: &str, ts: u64) {
        note_isolated(st, &cause(incident, title), ts);
        st.isolation = vec!["test-only".into()];
        st.isolation_managed = true;
    }

    /// An account that does not exist: nothing real could be unlocked.
    fn lock_for(st: &mut State, user: &str, incident: &str) {
        st.locked_accounts.push(user.into());
        st.lock_prior.entry(user.into()).or_default().incident = incident.into();
    }

    #[test]
    fn everything_that_would_be_released_is_listed() {
        let mut st = State::default();
        assert_eq!(
            held(&st, false, NOW),
            Held::default(),
            "nothing to ask about"
        );

        isolate(
            &mut st,
            "aaa",
            "Reverse shell: \u{1b}[2Jbash\nfake line",
            NOW - 7200,
        );
        note_locked(&mut st, &cause("aaa", ""), &["tvx-none".into()], NOW - 7200);
        lock_for(&mut st, "tvx-none", "");
        let one = held(&st, false, NOW);
        assert_eq!(
            one.items,
            ["isolated:aaa", "account:tvx-none", "account:tvx-none:aaa"]
        );
        let text = one.lines.join("\n");
        for part in [
            "(2 hours ago): incident aaa",
            "Reverse shell: ?[2Jbash?fake line",
            "'tvx-none': incident aaa",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert!(!text.contains("newest"), "there is only one: {text}");

        // Isolated again, and the account is wanted by another host too.
        isolate(&mut st, "bbb", "Decoy read", NOW - 61);
        st.lock_prior
            .get_mut("tvx-none")
            .unwrap()
            .also
            .insert("ccc".into());
        let two = held(&st, false, NOW);
        assert_eq!(
            two.items,
            [
                "isolated:aaa",
                "isolated:bbb",
                "account:tvx-none",
                "account:tvx-none:aaa",
                "account:tvx-none:ccc"
            ]
        );
        let text = two.lines.join("\n");
        for part in [
            "for 2 incidents",
            "(1 minute ago), the newest: incident bbb",
            "incidents aaa, ccc",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }

        // `--keep-accounts` unlocks nobody.
        let keep = held(&st, true, NOW);
        assert_eq!(keep.items, ["isolated:aaa", "isolated:bbb"]);
        assert!(keep.lines.last().unwrap().contains("stays locked"));
        // An account locked for another host only, on a host that is not
        // isolated.
        let mut st = State::default();
        lock_for(&mut st, "tvx-none", "ddd");
        assert_eq!(
            held(&st, false, NOW).items,
            ["account:tvx-none", "account:tvx-none:ddd"]
        );
        assert!(held(&st, true, NOW).items.is_empty());
    }

    /// Isolated by a version that did not note why: listed, not hidden.
    #[test]
    fn an_isolation_without_a_reason_on_record_is_listed_too() {
        let mut st = State::default();
        st.isolation = vec!["test-only".into()];
        let h = held(&st, false, NOW);
        assert_eq!(h.items, ["isolated:"]);
        assert!(h.lines[1].contains("earlier version"), "{:?}", h.lines);
        isolate(&mut st, "bbb", "Decoy read", NOW);
        assert_eq!(held(&st, false, NOW).items, ["isolated:", "isolated:bbb"]);
    }

    #[test]
    fn the_newest_of_many_containments_are_kept() {
        let mut st = State::default();
        for i in 0..MAX_CONTAINMENTS + 3 {
            isolate(&mut st, &format!("i{i}"), "t", NOW + i as u64);
        }
        assert_eq!(st.containments.len(), MAX_CONTAINMENTS);
        assert_eq!(st.containments[0].incident, "i3");
        let h = held(&st, false, NOW);
        assert_eq!(h.items.len(), MAX_CONTAINMENTS);
        assert!(h.lines[0].contains("for 53 incidents"), "{}", h.lines[0]);
        assert!(h.lines[1].contains("3 older"), "{}", h.lines[1]);

        // Incidents that only locked an account push the isolations out.
        for i in 0..MAX_CONTAINMENTS {
            let id = format!("l{i}");
            note_locked(&mut st, &cause(&id, "t"), &["tvx-none".into()], NOW);
        }
        assert_eq!(st.containments_dropped, 53);
        let h = held(&st, true, NOW);
        assert_eq!(h.items, ["isolated:"]);
        assert_eq!(h.lines.len(), 2, "{:?}", h.lines);
        assert!(h.lines[0].contains("for 53 incidents"), "{}", h.lines[0]);
        note_locked(&mut st, &cause("last", "t"), &["tvx-none".into()], NOW);
        assert_eq!(st.containments_dropped, 53, "not an isolation");
        forget_released(&mut st, false);
        assert_eq!((st.containments.len(), st.containments_dropped), (0, 0));
    }

    #[test]
    fn what_still_holds_after_a_release_is_remembered() {
        let mut st = State::default();
        isolate(&mut st, "aaa", "t", NOW);
        note_locked(&mut st, &cause("aaa", ""), &["tvx-none".into()], NOW);
        lock_for(&mut st, "tvx-none", "");
        isolate(&mut st, "bbb", "t", NOW);
        let notes = respond::release(&mut st, Path::new("/nonexistent"), true);
        assert!(notes.iter().any(|n| n.contains("stays locked")));
        // The account is still locked, and still says why.
        let h = held(&st, false, NOW);
        assert_eq!(h.items, ["account:tvx-none", "account:tvx-none:aaa"]);
        assert_eq!(st.containments.len(), 1);
        // An isolation that could not be undone keeps its reasons.
        isolate(&mut st, "ccc", "t", NOW);
        forget_released(&mut st, true);
        assert_eq!(held(&st, true, NOW).items, ["isolated:ccc"]);
    }

    #[test]
    fn a_console_release_is_carried_out_once() {
        let cfg = setup("once");
        let mut st = State::default();
        isolate(&mut st, "aaa", "t", NOW);
        serve(&cfg, &mut st);
        assert_eq!(st.isolation.len(), 1, "nothing asked for, nothing done");
        // As earlier versions ask, and as `--yes` does.
        std::fs::write(request_file(&cfg), request(false, None)).unwrap();
        assert!(requested(&cfg));
        serve(&cfg, &mut st);
        assert!(st.isolation.is_empty() && !st.isolation_managed);
        assert!(st.containments.is_empty());
        assert!(answer_file(&cfg).exists() && !requested(&cfg));
        let a = std::fs::read_to_string(answer_file(&cfg)).unwrap();
        assert!(read_answer(&a).is_ok(), "{a}");
        let _ = std::fs::remove_dir_all(&cfg.agent.state_dir);
    }

    /// Someone looks at the list, and says yes to it. Meanwhile the host
    /// isolates itself for something else.
    #[test]
    fn what_was_not_listed_is_not_released() {
        let cfg = setup("more");
        let mut st = State::default();
        isolate(&mut st, "aaa", "t", NOW);
        let seen = held(&st, false, NOW).items;
        isolate(&mut st, "bbb", "Decoy read", NOW);
        let ask = |st: &mut State, keep: bool, shown: &str| {
            std::fs::write(
                request_file(&cfg),
                format!("{}\n{}", request(keep, None), shown),
            )
            .unwrap();
            serve(&cfg, st);
            assert!(!requested(&cfg));
            read_answer(&std::fs::read_to_string(answer_file(&cfg)).unwrap())
        };
        let json = |i: &[String]| serde_json::to_string(i).unwrap();
        let more = ask(&mut st, false, &json(&seen)).unwrap_err();
        assert_eq!(st.isolation.len(), 1, "still isolated");
        assert_eq!(st.containments.len(), 2);
        // The answer has all there is to look at, also what the state file
        // may not say yet.
        assert_eq!(more, held(&st, false, tripvex_common::now()));
        assert!(more.lines.join("\n").contains("Decoy read"));
        // Nor if the request cannot be read, or nothing was on record.
        for shown in ["[", "[]"] {
            assert!(ask(&mut st, false, shown).is_err(), "{shown}");
        }
        // An account that was locked in the meantime matters, unless the
        // accounts stay locked anyway.
        lock_for(&mut st, "tvx-none", "ccc");
        assert!(ask(&mut st, false, &json(&more.items)).is_err());
        assert_eq!(st.locked_accounts, ["tvx-none"]);
        let notes = ask(&mut st, true, &json(&more.items)).unwrap();
        assert!(notes.iter().any(|n| n.contains("stays locked")));
        assert!(st.isolation.is_empty());
        // Less than was listed is fine: the rest was released meanwhile.
        isolate(&mut st, "aaa", "t", NOW);
        assert!(ask(&mut st, true, &json(&more.items)).is_ok());
        let _ = std::fs::remove_dir_all(&cfg.agent.state_dir);
    }

    /// The agent hangs, so the command releases the host by itself.
    #[test]
    fn an_agent_that_hung_does_not_put_the_isolation_back() {
        let cfg = setup("hung");
        let agent = crate::open_lock(&cfg).unwrap();
        agent.try_lock().unwrap();
        let lock = crate::open_lock(&cfg).unwrap();
        let mut st = State::load(&cfg.agent.state_dir);
        isolate(&mut st, "aaa", "t", NOW);
        st.save();
        let seen = held(&st, false, NOW).items;
        let release =
            |shown: &[String]| attempt(&cfg, &lock, false, Some(shown), Duration::ZERO).unwrap();
        // Refused, and whoever is asked again says no: nothing may be left
        // that the agent would carry out later.
        assert!(release(&[]).is_err());
        assert!(!requested(&cfg));

        assert!(release(&seen).is_ok());
        assert!(requested(&cfg));
        // Before the agent gets to it, it locks an account for another host.
        lock_for(&mut st, "tvx-none", "bbb");
        serve(&cfg, &mut st);
        assert!(st.isolation.is_empty(), "or it would be put back");
        assert_eq!(st.locked_accounts, ["tvx-none"], "nobody has seen that");
        assert!(!requested(&cfg));

        // Run a second time while it still hangs, when nothing is on record
        // any more: the agent has to learn of the first time all the same.
        st.locked_accounts.clear();
        st.lock_prior.clear();
        isolate(&mut st, "aaa", "t", NOW);
        st.save();
        assert!(release(&seen).is_ok());
        assert!(release(&[]).is_ok());
        serve(&cfg, &mut st);
        assert!(st.isolation.is_empty(), "or it would be put back");
        // Also if it goes on during the second time,
        isolate(&mut st, "aaa", "t", NOW);
        st.save();
        assert!(release(&seen).is_ok());
        std::thread::scope(|s| {
            let st = &mut st;
            s.spawn(|| {
                let first = std::fs::read(request_file(&cfg)).unwrap();
                while std::fs::read(request_file(&cfg)).map_or(true, |r| r == first) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                serve(&cfg, st);
            });
            let limit = Duration::from_secs(20);
            assert!(attempt(&cfg, &lock, true, Some(&[]), limit)
                .unwrap()
                .is_ok());
        });
        assert!(st.isolation.is_empty(), "nobody is asked about it again");
        // and if the second time is refused, for something that is new.
        isolate(&mut st, "aaa", "t", NOW);
        st.save();
        assert!(release(&seen).is_ok());
        let mut disk = State::load(&cfg.agent.state_dir);
        isolate(&mut disk, "ddd", "t", NOW);
        disk.save();
        assert!(release(&[]).is_err());
        serve(&cfg, &mut st);
        assert!(st.isolation.is_empty());

        // The same, but it has isolated itself for something else.
        isolate(&mut st, "aaa", "t", NOW);
        st.save();
        assert!(release(&held(&st, false, NOW).items).is_ok());
        isolate(&mut st, "ccc", "t", NOW);
        serve(&cfg, &mut st);
        assert_eq!(st.isolation.len(), 1);
        assert_eq!(held(&st, true, NOW).items, ["isolated:aaa", "isolated:ccc"]);
        let _ = std::fs::remove_dir_all(&cfg.agent.state_dir);
    }

    /// The command and the agent, each with its own view of the state.
    #[test]
    fn the_running_agent_answers_the_command() {
        let cfg = setup("ask");
        let lock = crate::open_lock(&cfg).unwrap();
        // No agent: the command does it, and lets an agent start afterwards.
        let mut st = State::load(&cfg.agent.state_dir);
        isolate(&mut st, "000", "t", NOW);
        st.save();
        let here = |shown: &[String]| attempt(&cfg, &lock, false, Some(shown), Duration::ZERO);
        let more = here(&[]).unwrap().unwrap_err();
        assert!(!State::load(&cfg.agent.state_dir).isolation.is_empty());
        assert!(here(&more.items).unwrap().is_ok());
        assert!(State::load(&cfg.agent.state_dir).isolation.is_empty());
        let agent = crate::open_lock(&cfg).unwrap();
        assert!(agent.try_lock().is_ok(), "not kept");

        let c = cfg.clone();
        let running = std::thread::spawn(move || {
            let mut st = State::default();
            isolate(&mut st, "aaa", "t", NOW);
            for _ in 0..2 {
                while !requested(&c) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                serve(&c, &mut st);
            }
            st.isolation.is_empty()
        });
        let limit = Duration::from_secs(20);
        let more = attempt(&cfg, &lock, false, Some(&[]), limit).unwrap();
        let more = more.unwrap_err();
        assert_eq!(more.items, ["isolated:aaa"]);
        let done = attempt(&cfg, &lock, false, Some(&more.items), limit).unwrap();
        assert!(done.is_ok());
        assert!(running.join().unwrap());
        let _ = std::fs::remove_dir_all(&cfg.agent.state_dir);
    }

    #[test]
    fn times_are_said_as_people_do() {
        for (secs, want) in [
            (5, " (less than a minute ago)"),
            (60, " (1 minute ago)"),
            (7199, " (1 hour ago)"),
            (200_000, " (2 days ago)"),
        ] {
            assert_eq!(ago(NOW - secs, NOW), want);
        }
        assert_eq!(ago(NOW + 5, NOW), "", "the clock was set back");
    }
}
