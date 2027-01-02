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
use serde::{Deserialize, Serialize};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Containments remembered one by one. A host that stays under attack adds
/// one every `response.cooldown_secs`.
const MAX_CONTAINMENTS: usize = 50;
/// First line of the agent's answer when it released nothing.
const REFUSED: &str = "refused";
/// Written before a package is removed, just before the script releases the
/// host. The scripts of packages up to 0.5.3 do not say `--yes`.
const PACKAGE_REMOVED: &str = "/var/lib/tripvex/.package-removed";

/// An agent starts.
pub fn starting(cfg: &Config) {
    // So its package is not being removed. (Installing it again does not
    // always delete the mark, and with it `release --keep-accounts` would not
    // ask.)
    let _ = std::fs::remove_file(PACKAGE_REMOVED);
    drop_old_notes(cfg);
}

/// A note may be left from before somebody went back to a version that does
/// not read it. So whoever loads the state that is kept starts with this. (An
/// agent that was running when it was written follows it, however long it
/// hangs.)
pub fn drop_old_notes(cfg: &Config) {
    for file in notes_left(cfg) {
        let at = read_note(&file).at;
        // (Not old if the clock has been set back since.)
        if tripvex_common::now().saturating_sub(at) > MAX_NOTE_AGE_SECS {
            crate::warn!(
                "not following what the command `tripvex-agent release` noted for this agent on {}: that is too long ago",
                util::timestamp(at)
            );
            let _ = std::fs::remove_file(&file);
            respond::forget_kept_backup(&cfg.agent.state_dir);
        }
    }
}

fn request_file(cfg: &Config) -> PathBuf {
    cfg.agent.state_dir.join("release.request")
}

fn answer_file(cfg: &Config) -> PathBuf {
    cfg.agent.state_dir.join("release.done")
}

/// Is a release waiting for the running agent?
pub fn requested(cfg: &Config) -> bool {
    request_file(cfg).exists() || !notes_left(cfg).is_empty()
}

/// What the command released by itself, because the agent did not react. The
/// agent still has it in memory, and has to be told: or it would put the
/// isolation back when it goes on.
#[derive(Serialize, Deserialize, Default, Debug)]
#[serde(default)]
struct Released {
    keep_accounts: bool,
    /// `Held::items` that someone agreed to, or all that were on record.
    items: Vec<String>,
    /// Accounts the command did unlock. Whoever locked one of them since did
    /// it by hand.
    unlocked: Vec<String>,
    /// `State::isolation` at that time. The agent may have been about to do
    /// some of it.
    undo: Vec<String>,
    at: u64,
}

/// An agent that starts does not follow an older note.
const MAX_NOTE_AGE_SECS: u64 = 86_400;

/// Each run of the command leaves a file of its own here, so none can undo
/// what an earlier one has to say.
fn notes_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("release.already")
}

fn leave_note(cfg: &Config, note: &Released) -> std::io::Result<PathBuf> {
    let dir = notes_dir(&cfg.agent.state_dir);
    std::fs::create_dir_all(&dir)?;
    let at = std::time::UNIX_EPOCH.elapsed().unwrap_or_default();
    let name = format!("{:020}-{}.json", at.as_nanos(), std::process::id());
    let file = dir.join(name);
    util::write_private(&file, &serde_json::to_vec(note)?)?;
    Ok(file)
}

fn read_note(file: &Path) -> Released {
    // (Unreadable: as if it had listed nothing.)
    try_note(file).unwrap_or_default()
}

fn try_note(file: &Path) -> Option<Released> {
    serde_json::from_str(&util::read_lossy(file)?).ok()
}

/// The oldest first. (Not those that are still being written.)
fn notes_left(cfg: &Config) -> Vec<PathBuf> {
    notes_in(&cfg.agent.state_dir)
}

fn notes_in(state_dir: &Path) -> Vec<PathBuf> {
    let list = std::fs::read_dir(notes_dir(state_dir))
        .into_iter()
        .flatten();
    let mut notes: Vec<PathBuf> = list
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    notes.sort();
    notes
}

/// The agent isolates this host although it has been released, and is about to
/// do this. If it ends before it follows the notes, the next one undoes it.
/// (On record it would not last: the command may still save its own view.)
pub fn note_to_undo(state_dir: &Path, methods: &[String]) {
    for file in notes_in(state_dir) {
        let Some(mut note) = try_note(&file) else {
            continue;
        };
        for m in methods {
            if !note.undo.contains(m) {
                note.undo.push(m.clone());
            }
        }
        write_note(&file, &note);
    }
}

fn write_note(file: &Path, note: &Released) {
    // (Gone if the agent has followed it already.)
    if file.exists() {
        let _ = util::write_private(file, &serde_json::to_vec(note).unwrap_or_default());
    }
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

impl Held {
    /// (None: whoever asked wants all of it released, whatever it is.)
    fn all_in(&self, shown: Option<&[String]>) -> bool {
        shown.is_none_or(|s| self.items.iter().all(|i| s.contains(i)))
    }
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
    let h = held(state, keep_accounts, tripvex_common::now());
    if !h.all_in(shown) {
        return Err(h);
    }
    let notes = respond::release(state, state_dir, keep_accounts);
    state.touch();
    state.save();
    Ok(notes)
}

/// An account is no longer locked for the incidents in `released`.
fn forget_reasons(state: &mut State, user: &str, released: &[String]) {
    let gone = |i: &str| released.contains(&format!("account:{}:{}", user, i));
    for c in &mut state.containments {
        if gone(&c.incident) {
            c.accounts.retain(|a| a != user);
        }
    }
    let own = state
        .containments
        .iter()
        .any(|c| c.accounts.iter().any(|a| a == user));
    if let Some(p) = state.lock_prior.get_mut(user) {
        // (Empty: for incidents of this host, which are the ones above.)
        let wanted = |i: &str| if i.is_empty() { own } else { !gone(i) };
        p.also.retain(|i| wanted(i));
        if !wanted(&p.incident) {
            p.incident = p.also.pop_first().unwrap_or_default();
        }
    }
}

/// The command has released this host while the agent did not react, and the
/// agent's state still says otherwise. So it does the same again. What came
/// later stays.
fn catch_up(state: &mut State, state_dir: &Path, done: &Released) -> Vec<String> {
    let keep_accounts = done.keep_accounts;
    let known = &done.items;
    let listed = known.iter().any(|i| i.starts_with("isolated:"));
    let mut items = held(state, keep_accounts, tripvex_common::now()).items;
    // An isolation that began since has its incident on record. One without is
    // what an agent noted that went on with the old one, and ended before it
    // could follow this (`respond::note_to_undo`).
    let old = !state.isolation_managed && !state.containments.iter().any(|c| c.isolated);
    if listed && old {
        items.retain(|i| i != "isolated:");
    }
    let new = |of: &str| {
        let below = format!("{}:", of);
        items
            .iter()
            .any(|i| (i == of || i.starts_with(&below)) && !known.contains(i))
    };
    let mut notes = Vec::new();
    let again = new("isolated");
    // Also if nothing is on record: an agent that was isolating the host then
    // can have gone on with that, and ended before it noted it.
    if !again && listed {
        for m in respond::left_behind(&done.undo) {
            if !state.isolation.contains(&m) {
                state.isolation.push(m);
            }
        }
    }
    // (On macOS a release does more than look for that.)
    let look = listed && !cfg!(target_os = "macos");
    if again {
        notes.push("the host stays isolated: it isolated itself again since".to_string());
    } else if !state.isolation.is_empty() || look {
        respond::firewall_backup_again(state_dir);
        notes = respond::release(state, state_dir, true);
        notes.retain(|n| !n.ends_with("stays locked") && !n.starts_with(respond::NOT_ON_RECORD));
    }
    for user in respond::accounts_to_unlock(state) {
        let item = format!("account:{}", user);
        if !keep_accounts && known.contains(&item) && new(&item) {
            // The command has unlocked it, and it is wanted for something
            // else since: that may have found it locked, and done nothing.
            let ok = respond::lock_again(state, &user);
            if !ok {
                // Not "locked already" for whoever wants it next.
                state.locked_accounts.retain(|a| *a != user);
            }
            forget_reasons(state, &user, known);
            notes.push(format!(
                "account '{}' {} again, for a newer incident",
                user,
                if ok { "locked" } else { "could not be locked" }
            ));
        } else if keep_accounts || new(&item) {
            notes.push(format!("account '{}' stays locked", user));
        } else if done.unlocked.contains(&user)
            && state.locked_at.get(&user).is_none_or(|t| *t < done.at)
        {
            // Left as it is now, which may be locked by hand. (Unless the
            // agent was still locking it when the command unlocked it.)
            respond::forget_lock(state, &user);
            notes.push(format!("account '{}' was unlocked already", user));
        } else if respond::unlock_account(state, &user) {
            notes.push(format!("account '{}' unlocked", user));
        } else {
            notes.push(format!("account '{}' could not be unlocked", user));
        }
    }
    if notes.is_empty() {
        notes.push("nothing was left to do".into());
    }
    let isolated = !state.isolation.is_empty();
    forget_released(state, isolated);
    state.save();
    notes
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

/// Do what the command has done by itself, one note after the other.
fn take_notes(cfg: &Config, state: &mut State) -> Vec<String> {
    let mut did = Vec::new();
    for file in notes_left(cfg) {
        let done = read_note(&file);
        did.push(catch_up(state, &cfg.agent.state_dir, &done).join("; "));
        let _ = std::fs::remove_file(&file);
        // The command may still be saving its own view of the state.
        state.touch();
    }
    did
}

/// Has the command released this host by itself for this incident already?
/// `accounts`: and wants no accounts locked for it.
pub fn released(cfg: &Config, cause: &Cause, accounts: bool) -> bool {
    let isolated = format!("isolated:{}", cause.incident);
    let locked = format!(":{}", cause.incident);
    let is_for = |i: &String| *i == isolated || i.starts_with("account:") && i.ends_with(&locked);
    notes_left(cfg)
        .iter()
        .map(|file| read_note(file))
        .any(|done| !(accounts && done.keep_accounts) && done.items.iter().any(is_for))
}

/// Follow the notes, and log it. Call this before the agent saves what it had in
/// memory while it hung: if it is killed after that, the next one believes it.
pub fn follow_notes(cfg: &Config, state: &mut State) {
    for did in take_notes(cfg, state) {
        crate::warn!("the command `tripvex-agent release` has released this host by itself, because this agent did not react: {}", did);
    }
    // An agent that ended in the middle of a lock left these. That is over
    // now, and a release from here on is later.
    let now = tripvex_common::now();
    let mut found = false;
    for at in state.locked_at.values_mut() {
        if *at == respond::LOCKING {
            *at = now;
            found = true;
        }
    }
    if found {
        state.touch();
    }
}

/// Carry out a `release` asked for on the console. The running agent owns
/// the state, so it is the one to do it.
pub fn serve(cfg: &Config, state: &mut State) {
    // First: whoever asks now takes these for done.
    follow_notes(cfg, state);
    let file = request_file(cfg);
    if !file.exists() {
        return;
    }
    let text = util::read_lossy(&file).unwrap_or_default();
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    let keep = first.contains("keep-accounts");
    // Unreadable, or just withdrawn: as if nothing had been shown.
    let shown: Option<Vec<String>> = match lines.next() {
        None if first.starts_with("release") => None,
        list => Some(serde_json::from_str(list.unwrap_or_default()).unwrap_or_default()),
    };
    let done = carry_out(state, &cfg.agent.state_dir, keep, shown.as_deref());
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
    for note in &notes {
        println!("{}", note);
    }
    println!("{}", outcome(&notes)?);
    Ok(())
}

fn outcome(notes: &[String]) -> Result<&'static str, String> {
    if respond::release_incomplete(notes) {
        return Err("not everything was released: see what \"could not\" be done above".into());
    }
    Ok("release finished. Investigate the incident before reconnecting this host.")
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
    let mut hangs = false;
    if lock.try_lock().is_err() {
        if let Some(a) = ask_running_agent(cfg, &request(keep_accounts, shown), limit)? {
            return Ok(read_answer(&a));
        }
        println!("the agent did not react; releasing directly.");
        hangs = true;
        // Withdrawn: whoever is asked again may say no.
        let _ = std::fs::remove_file(request_file(cfg));
    }
    let mut state = State::load(&cfg.agent.state_dir);
    let now = tripvex_common::now();
    let h = held(&state, keep_accounts, now);
    // Before the release: if this command is interrupted, the agent does it.
    let mut left = None;
    if hangs && h.all_in(shown) {
        let note = Released {
            keep_accounts,
            items: shown.map_or(h.items, <[String]>::to_vec),
            undo: state.isolation.clone(),
            at: now,
            ..Default::default()
        };
        match leave_note(cfg, &note) {
            Ok(file) => {
                left = Some((file, note));
                // (Taken down since this has loaded the state.)
                let now = State::load_read_only(&cfg.agent.state_dir).isolation;
                note_to_undo(&cfg.agent.state_dir, &now);
            }
            Err(e) => println!("the agent may isolate this host again when it goes on, because it could not be told: {}. Run this again then.", e),
        }
    }
    let locked = respond::accounts_to_unlock(&state);
    if left.is_some() {
        respond::keep_firewall_backup(&cfg.agent.state_dir);
    }
    let done = carry_out(&mut state, &cfg.agent.state_dir, keep_accounts, shown);
    if let Some((file, note)) = left {
        let still = respond::accounts_to_unlock(&state);
        // (The agent may have added to it.)
        let mut note = try_note(&file).unwrap_or(note);
        note.unlocked = locked
            .into_iter()
            .filter(|u| !still.contains(u) && !respond::is_expired(u))
            .collect();
        if !note.unlocked.is_empty() {
            write_note(&file, &note);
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
    fn a_release_that_left_something_undone_is_an_error() {
        let notes = |n: &str| vec!["removed iptables isolation chain".to_string(), n.into()];
        assert!(outcome(&notes("unlocked account 'bob'")).is_ok());
        let left = "the nftables isolation rules could not be removed: this host is still cut off";
        assert!(outcome(&notes(left)).is_err());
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
        std::fs::write(request_file(&cfg), "").unwrap();
        serve(&cfg, &mut st);
        assert_eq!(st.isolation.len(), 1, "a request that is empty");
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

    /// The agent hangs while it isolates the host, and the command releases it.
    #[test]
    fn a_release_halfway_through_an_isolation_holds() {
        let cfg = setup("halfway");
        let dir = &cfg.agent.state_dir;
        for case in 0..8 {
            let [before, keep, works] = [1, 2, 4].map(|bit| case & bit != 0);
            let mut st = State::load(dir);
            if before {
                isolate(&mut st, "aaa", "t", NOW);
            }
            let mut failed = Vec::new();
            let b = cause("bbb", "Decoy read");
            let over = respond::isolate_on_record(&cfg, &mut st, &b, &mut failed, |_, was| {
                assert_eq!(!was.is_empty(), before);
                // What the command finds.
                let h = held(&State::load_read_only(dir), keep, NOW);
                assert!(h.lines.join("\n").contains("incident bbb"), "{:?}", h.lines);
                assert_eq!(h.items.len(), if before { 2 } else { 1 });
                let note = Released {
                    keep_accounts: keep,
                    items: h.items,
                    at: tripvex_common::now(),
                    ..Default::default()
                };
                leave_note(&cfg, &note).unwrap();
                // (Or the release was in the way of that.)
                works.then(|| "test-only".into()).into_iter().collect()
            });
            assert_eq!(over, !keep, "{case}");
            assert_eq!(failed, [""; 0], "{case}: not wanted any more");
            for st in [&st, &State::load(dir)] {
                assert!(st.isolation.is_empty() && !st.isolation_managed, "{case}");
                assert!(st.containments.is_empty(), "{case}");
            }
            assert!(!requested(&cfg));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The agent hung while it isolated the host, went on after the release,
    /// and ended before it followed that. The next one finds what it noted.
    #[test]
    fn the_next_agent_follows_a_release_that_the_last_one_did_not() {
        let cfg = setup("next-agent");
        let dir = &cfg.agent.state_dir;
        let note = |undo: &[&str]| {
            let note = Released {
                items: vec!["isolated:bbb".into()],
                undo: undo.iter().map(|u| u.to_string()).collect(),
                at: tripvex_common::now(),
                ..Default::default()
            };
            leave_note(&cfg, &note).unwrap();
        };
        // (There is no such interface, so bringing it up fails. Windows takes
        // none down: it has a firewall for certain.)
        let link = "link-down:tvx-none0";
        note(&[]);
        let mut st = State::load(dir);
        st.isolation = vec![link.into()];
        let did = take_notes(&cfg, &mut st).concat();
        assert_eq!(did.contains("interface tvx-none0"), cfg!(unix), "{did}");
        assert!(st.isolation.is_empty());
        // It noted that, and the command saved its own view after it.
        note(&["under-way"]);
        respond::note_to_undo(dir, &[link.into()]);
        let mut st = State::default();
        let did = take_notes(&cfg, &mut st).concat();
        assert_eq!(
            did.contains("interface tvx-none0"),
            cfg!(target_os = "macos"),
            "{did}"
        );
        assert!(st.isolation.is_empty() && !requested(&cfg));
        // The same, and the command could not undo all that it knew of.
        note(&["test-only"]);
        respond::note_to_undo(dir, &[link.into()]);
        let mut st = State::default();
        isolate(&mut st, "bbb", "t", NOW);
        st.isolation_managed = false;
        let did = take_notes(&cfg, &mut st).concat();
        assert_eq!(
            did.contains("interface tvx-none0"),
            cfg!(target_os = "macos"),
            "{did}"
        );
        assert!(st.isolation.is_empty() && !requested(&cfg));
        // The host was isolated for something else since.
        note(&[link]);
        isolate(&mut st, "ccc", "t", NOW);
        let did = take_notes(&cfg, &mut st).concat();
        assert!(did.contains("stays isolated"), "{did}");
        assert_eq!(st.isolation, ["test-only"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Nobody releases it then.
    #[test]
    fn an_isolation_is_on_record_from_its_start() {
        let cfg = setup("start");
        let dir = &cfg.agent.state_dir;
        // A release of this one did not work: the agent does not put it back.
        let mut st = State::load(dir);
        isolate(&mut st, "aaa", "t", NOW);
        st.isolation_managed = false;
        let mut failed = Vec::new();
        let mut run = |st: &mut State, incident: &str, methods: &[&str]| {
            let methods: Vec<String> = methods.iter().map(|m| m.to_string()).collect();
            respond::isolate_on_record(&cfg, st, &cause(incident, "t"), &mut failed, |_, _| {
                let st = State::load_read_only(dir);
                assert!(st.isolation_managed && st.isolation.len() == 2);
                methods
            })
        };
        // It fails: all is as it was.
        assert!(!run(&mut st, "bbb", &[]));
        for st in [&st, &State::load(dir)] {
            assert_eq!(st.isolation, ["test-only"]);
            assert!(!st.isolation_managed);
            assert_eq!(held(st, false, NOW).items, ["isolated:aaa"]);
        }
        st.isolation_lapsed = true;
        assert!(!run(&mut st, "ccc", &["test-only"]));
        assert!(!st.isolation_lapsed, "of the one before");
        for st in [&st, &State::load(dir)] {
            assert_eq!(st.isolation, ["test-only"]);
            assert!(st.isolation_managed);
            assert_eq!(held(st, false, NOW).items, ["isolated:aaa", "isolated:ccc"]);
        }
        assert_eq!(failed.len(), 1, "{failed:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The command is run again while the agent still hangs. What the agent
    /// has in memory when it goes on is what it had before the first time.
    #[test]
    fn a_second_release_does_not_undo_what_the_first_one_did() {
        let cfg = setup("twice");
        let dir = &cfg.agent.state_dir;
        let agent = crate::open_lock(&cfg).unwrap();
        agent.try_lock().unwrap();
        let lock = crate::open_lock(&cfg).unwrap();
        let hung = || {
            for note in notes_left(&cfg) {
                std::fs::remove_file(note).unwrap();
            }
            let mut st = State::load(dir);
            st.containments.clear();
            st.locked_accounts.clear();
            st.lock_prior.clear();
            isolate(&mut st, "aaa", "t", NOW);
            note_locked(&mut st, &cause("aaa", ""), &["tvx-none".into()], NOW);
            lock_for(&mut st, "tvx-none", "");
            st.save();
            st
        };
        // Both ways to ask: someone looks at the list, or `--yes`.
        let run = |keep: bool, yes: bool, limit: Duration| {
            let shown = held(&State::load(dir), keep, NOW).items;
            attempt(&cfg, &lock, keep, (!yes).then_some(shown.as_slice()), limit).unwrap()
        };
        // (There is no such account, so unlocking it fails: but it is tried.)
        let unlocked = |did: &[String], user: &str| {
            let tried = format!("account '{user}' could not be unlocked");
            did.iter().any(|d| d.contains(&tried))
        };
        for (first_yes, second_yes) in [(false, false), (false, true), (true, false), (true, true)]
        {
            let case = format!("--yes: {first_yes}, {second_yes}");
            // Unlocked by either of them, whatever the other says.
            for (first_keeps, second_keeps) in
                [(false, true), (true, false), (false, false), (true, true)]
            {
                let case = format!("{case}, --keep-accounts: {first_keeps}, {second_keeps}");
                let mut st = hung();
                run(first_keeps, first_yes, Duration::ZERO).unwrap();
                run(second_keeps, second_yes, Duration::ZERO).unwrap();
                let did = take_notes(&cfg, &mut st);
                assert_eq!(did.len(), 2, "{case}");
                assert!(st.isolation.is_empty(), "{case}: or it is put back");
                assert_eq!(
                    unlocked(&did, "tvx-none"),
                    !(first_keeps && second_keeps),
                    "{case}: {did:?}"
                );
                assert!(!requested(&cfg));
            }
            // Isolated again before it gets to that, and another account is
            // locked: nobody has agreed to either.
            let mut st = hung();
            run(true, first_yes, Duration::ZERO).unwrap();
            run(false, second_yes, Duration::ZERO).unwrap();
            isolate(&mut st, "ccc", "t", NOW);
            note_locked(&mut st, &cause("ccc", ""), &["tvx-none2".into()], NOW);
            lock_for(&mut st, "tvx-none2", "");
            let did = take_notes(&cfg, &mut st);
            assert_eq!(st.isolation.len(), 1, "{case}");
            assert!(unlocked(&did, "tvx-none"), "{case}: {did:?}");
            assert!(!unlocked(&did, "tvx-none2"), "{case}: {did:?}");

            // The account itself is wanted for another host meanwhile. The
            // agent took it for locked, but it has been unlocked.
            let mut st = hung();
            run(false, first_yes, Duration::ZERO).unwrap();
            let prior = st.lock_prior.get_mut("tvx-none").unwrap();
            prior.also.insert("xxx".into());
            let did = take_notes(&cfg, &mut st);
            assert!(st.isolation.is_empty(), "{case}");
            assert!(did[0].contains("locked again"), "{case}: {did:?}");
            // For that one only, and it is still on record how it was.
            assert_eq!(st.lock_prior["tvx-none"].incident, "xxx", "{case}");
            assert_eq!(reasons(&st, "tvx-none"), ["xxx"], "{case}");

            // It was wanted for three: another host's incident, one of this
            // host, and one that came later. Only that one is left, so the
            // account is unlocked when it ends. (What this host's own response
            // locked, only a release unlocks.)
            for (first, own_is_new) in [("yyy", false), ("", false), ("yyy", true)] {
                let mut st = hung();
                let prior = st.lock_prior.get_mut("tvx-none").unwrap();
                prior.incident = first.into();
                let second = if first.is_empty() { "yyy" } else { "" };
                prior.also.insert(second.into());
                st.touch();
                st.save();
                run(false, first_yes, Duration::ZERO).unwrap();
                let prior = st.lock_prior.get_mut("tvx-none").unwrap();
                prior.also.insert("zzz".into());
                if own_is_new {
                    note_locked(&mut st, &cause("ccc", ""), &["tvx-none".into()], NOW);
                }
                take_notes(&cfg, &mut st);
                let prior = &st.lock_prior["tvx-none"];
                let left: Vec<&str> = std::iter::once(&prior.incident)
                    .chain(&prior.also)
                    .map(String::as_str)
                    .collect();
                let want: &[&str] = if own_is_new { &["", "zzz"] } else { &["zzz"] };
                assert_eq!(left, want, "{case}, {first:?}");
            }

            // The second one is interrupted while it waits.
            let mut st = hung();
            run(false, first_yes, Duration::ZERO).unwrap();
            let left = request(false, (!second_yes).then_some(&[]));
            std::fs::write(request_file(&cfg), left).unwrap();
            run(false, second_yes, Duration::ZERO).unwrap();
            serve(&cfg, &mut st);
            assert!(st.isolation.is_empty(), "{case}");

            // The agent goes on while the second one waits.
            let mut st = hung();
            run(false, first_yes, Duration::ZERO).unwrap();
            std::thread::scope(|s| {
                s.spawn(|| {
                    while !request_file(&cfg).exists() {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    // (The other way round, it would say that there is more to
                    // release than was listed.)
                    serve(&cfg, &mut st);
                });
                run(true, second_yes, Duration::from_secs(20)).unwrap();
            });
            assert!(st.isolation.is_empty(), "{case}");

            // It isolates the host again, and hangs again: whoever is asked
            // about that says no.
            let mut st = hung();
            run(false, first_yes, Duration::ZERO).unwrap();
            isolate(&mut st, "ccc", "t", NOW);
            st.save();
            assert!(attempt(&cfg, &lock, false, Some(&[]), Duration::ZERO)
                .unwrap()
                .is_err());
            serve(&cfg, &mut st);
            assert_eq!(st.isolation.len(), 1, "{case}: they said no");
        }
        // The command did unlock it: it is not touched again, since somebody
        // may have locked it by hand after that. Unless the agent was still
        // locking it then.
        for (locked_at, again, restarts) in [
            (None, false, false),
            (Some(NOW - 1), false, false),
            (Some(NOW - 1), false, true),
            (Some(NOW), true, false),
            (Some(NOW), true, true),
            (Some(respond::LOCKING), true, true),
        ] {
            let mut st = hung();
            st.locked_at
                .extend(locked_at.map(|t| ("tvx-none".to_string(), t)));
            if restarts {
                // The next agent follows the note.
                st.touch();
                st.save();
                st = State::load(dir);
            }
            let note = Released {
                items: held(&st, false, NOW).items,
                unlocked: vec!["tvx-none".into()],
                at: NOW,
                ..Default::default()
            };
            leave_note(&cfg, &note).unwrap();
            let did = take_notes(&cfg, &mut st);
            assert_eq!(unlocked(&did, "tvx-none"), again, "{did:?}");
            let left = held(&st, false, NOW).items.is_empty();
            assert_eq!(left, !again, "off the record");
        }
        // Killed in the middle of a lock, and no release then: the mark must not
        // make a release that comes later look like an earlier one.
        let mut st = hung();
        st.locked_at.insert("tvx-none".into(), respond::LOCKING);
        st.touch();
        st.save();
        let mut st = State::load(dir);
        follow_notes(&cfg, &mut st);
        st.save();
        let at = State::load(dir).locked_at["tvx-none"];
        assert!(at <= tripvex_common::now(), "{at}");
        // The agent has been hanging for days: it follows the note. One that
        // starts does not: who knows what happened since.
        for (starts, days, isolated) in [(false, 3, false), (true, 3, true), (true, -3, false)] {
            let mut st = hung();
            let ago = days * MAX_NOTE_AGE_SECS as i64;
            let note = Released {
                items: held(&st, false, NOW).items,
                at: tripvex_common::now().saturating_add_signed(-ago),
                ..Default::default()
            };
            leave_note(&cfg, &note).unwrap();
            if starts {
                starting(&cfg);
            }
            serve(&cfg, &mut st);
            assert_eq!(!st.isolation.is_empty(), isolated, "{starts}, {days}");
            assert!(!requested(&cfg));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// It loads the state that is kept, before an agent has started.
    #[test]
    fn learning_a_new_baseline_does_not_follow_an_old_note() {
        let cfg = setup("baseline");
        let dir = &cfg.agent.state_dir;
        let file = dir.join("agent.toml");
        std::fs::write(&file, format!("[agent]\nstate_dir = {:?}\n", dir)).unwrap();
        for (days, on_record) in [(3, true), (0, false)] {
            let mut st = State::load(dir);
            respond::forget_lock(&mut st, "tvx-none");
            lock_for(&mut st, "tvx-none", "aaa");
            st.save();
            let note = Released {
                items: held(&st, false, NOW).items,
                unlocked: vec!["tvx-none".into()],
                at: tripvex_common::now() - days * MAX_NOTE_AGE_SECS,
                ..Default::default()
            };
            leave_note(&cfg, &note).unwrap();
            // (A program that another test is just starting can still hold the
            // lock of the time before.)
            let mut tries = 0;
            while let Err(e) = crate::cmd_baseline(&file) {
                tries += 1;
                assert!(e.contains("is running") && tries < 100, "{}", e);
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            assert!(!requested(&cfg));
            let st = State::load(dir);
            assert_eq!(!st.locked_accounts.is_empty(), on_record, "{days} days");
        }
        let _ = std::fs::remove_dir_all(dir);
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
