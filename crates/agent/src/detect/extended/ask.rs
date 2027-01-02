//! Findings that wait for the package managers.
//!
//! Installing or updating software changes the same files as an intruder does:
//! programs in /usr/bin, setuid files, hooks in /etc. The package managers'
//! records tell the two apart. They are read for many files at once, on a
//! thread of their own that only runs while there is something to look up.
//!
//! An answer is about one state of a file. If the file changes again before
//! the answer is used, it is asked about again.

use super::places::{self, Places};
use super::programs;
use crate::detect::kevents;
use crate::packages::{self, Packages};
use md5::{Digest as _, Md5};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tripvex_common::{Finding, Severity};

/// While a package manager is at work, a file it has no record of is looked up
/// again for this long.
const RECORDING: Duration = Duration::from_secs(120);
/// Without an answer for this long, a finding goes out as it is.
const PATIENCE: Duration = Duration::from_secs(180);
/// Findings that wait at one time. More are reported as they are. (After the
/// update to another release, with the agent stopped, it can be thousands.)
const MAX_HELD: usize = 10_000;
/// Longer than this the first pass does not wait for package records.
const AT_ONCE: Duration = Duration::from_secs(20);
/// Larger files are not read.
const MAX_FILE: u64 = 256 << 20;
const MAX_LIST: u64 = 64 << 20;
/// So many files of the same kind are reported one by one, more as one finding.
const ONE_BY_ONE: usize = 4;
/// Files of ordinary users that are looked up at one time: of one of them, and
/// of all. Their programs come from no package, so little is lost.
const ONE_USERS: usize = 4;
const ALL_USERS: usize = 32;
/// And how often the records are read for them.
const USERS_EVERY: Duration = Duration::from_secs(10);
/// A name longer than this is cut in a report about many files, so that a few
/// long ones don't push out the others.
const MAX_NAME: usize = 150;
/// All the names in one report.
const MAX_NAMES: usize = 2000;

/// Evidence of a finding from the first pass whose answer came later: what
/// happened while the agent was not running is never acted on.
pub const NOTICED: &str = "noticed";
pub(super) const AT_START: &str = "when the agent started: it happened before that";

/// What the package managers know about one file.
#[derive(Clone, Debug, PartialEq)]
pub enum Known {
    /// A package has this content on record, and perhaps these permissions.
    Ships {
        package: String,
        mode: Option<u32>,
    },
    /// The file belongs to this package, which has other content on record.
    Differs {
        package: String,
    },
    /// The file belongs to this package, which does not say what is in it.
    Listed {
        package: String,
    },
    /// pip has this content on record.
    Pip {
        package: String,
        /// The other package whose file it replaced.
        over: Option<String>,
    },
    /// Exactly the system's own program of this name.
    Copy {
        of: PathBuf,
    },
    /// Part of another system that is kept in this directory, with package
    /// records of its own that have this content.
    Another {
        system: PathBuf,
    },
    /// No package has the file.
    Unowned,
    /// dpkg was told to put its own file somewhere else.
    Diverted,
    /// It is an ordinary user's, so nobody was asked.
    Users,
    /// It is not there any more.
    Gone,
    NoAnswer,
    /// The agent stops before there is an answer.
    NotYet,
    /// Not on record, but that may change: a package manager is at work.
    Later,
}

/// What was noticed about a file, which decides what a record of it excuses.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A program or library in a system directory: changed content.
    Program,
    /// The same, but it may be nothing: only its change time is new.
    Touched,
    /// The same, not there before.
    NewProgram,
    /// A program became a link to a file that is not there (yet).
    Dangling,
    /// A program elsewhere that root's jobs run.
    Job,
    /// A new setuid or setgid file.
    Setuid,
    /// The same, and somebody started it.
    SetuidUsed,
    /// A file that was there got the setuid or setgid bit.
    MadeSetuid,
    /// Something that runs by itself: a hook, a job, a unit.
    Hook,
    /// A program that was started right after it was written.
    Started,
}

/// A finding that waits. Part of the state: an agent that is restarted asks
/// again.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Held {
    pub finding: Finding,
    #[serde(with = "any_name")]
    pub file: PathBuf,
    pub kind: Kind,
    /// Reported unchecked when the agent stopped.
    #[serde(default)]
    pub told: bool,
}

impl Held {
    pub fn new(finding: Finding, file: PathBuf, kind: Kind) -> Held {
        Held {
            finding,
            file,
            kind,
            told: false,
        }
    }

    /// The file the finding is about. (`file` is the one to look up: of a
    /// link, what it leads to.)
    fn own(&self) -> PathBuf {
        match self.finding.evidence.get("path") {
            Some(p) => PathBuf::from(p),
            None => self.file.clone(),
        }
    }
}

/// A file name can hold any bytes, and JSON only text. Without this one name
/// that is not text would keep the whole state from being saved.
mod any_name {
    use super::{Path, PathBuf};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(p: &Path, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::escaped(p, true))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<PathBuf, D::Error> {
        Ok(super::unescaped(&String::deserialize(d)?))
    }
}

#[cfg(unix)]
fn bytes(p: &Path) -> std::borrow::Cow<'_, [u8]> {
    use std::os::unix::ffi::OsStrExt;
    p.as_os_str().as_bytes().into()
}

#[cfg(not(unix))]
fn bytes(p: &Path) -> std::borrow::Cow<'_, [u8]> {
    p.to_string_lossy().into_owned().into_bytes().into()
}

/// A path as text, with `\xff` for every byte that is not part of any. `back`:
/// so that it can be read back.
fn escaped(p: &Path, back: bool) -> String {
    let mut out = String::new();
    for part in bytes(p).utf8_chunks() {
        for c in part.valid().chars() {
            match c {
                '\\' if back => out.push_str("\\x5c"),
                // (A name with a line break is no text for a log.)
                c if c.is_ascii_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
                c => out.push(c),
            }
        }
        for b in part.invalid() {
            out.push_str(&format!("\\x{:02x}", b));
        }
    }
    out
}

fn unescaped(s: &str) -> PathBuf {
    let mut out: Vec<u8> = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find("\\x") {
        out.extend(&rest.as_bytes()[..i]);
        let hex = rest.get(i + 2..i + 4);
        match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
            Some(b) => {
                out.push(b);
                rest = &rest[i + 4..];
            }
            None => {
                out.extend(b"\\x");
                rest = &rest[i + 2..];
            }
        }
    }
    out.extend(rest.as_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec(out).into()
    }
    #[cfg(not(unix))]
    {
        String::from_utf8_lossy(&out).into_owned().into()
    }
}

/// A path for people to read, and to remember a file by.
pub fn named(p: &Path) -> String {
    escaped(p, false)
}

/// One state of a file. Whoever changes the file changes this: the kernel
/// sets the change time, and nobody can put it back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl Stamp {
    #[cfg(unix)]
    fn of(m: &std::fs::Metadata) -> Stamp {
        use std::os::unix::fs::MetadataExt;
        Stamp {
            ino: m.ino(),
            size: m.size(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        }
    }

    #[cfg(not(unix))]
    fn of(m: &std::fs::Metadata) -> Stamp {
        Stamp {
            ino: 0,
            size: m.len(),
            mtime: (0, 0),
            ctime: (0, 0),
        }
    }
}

/// Is this in one of the directories where the system keeps its own files?
pub fn of_the_system(p: &Path) -> bool {
    let within = |d: &str| p.starts_with(d);
    within("/usr") && !within("/usr/local")
        || [
            "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc",
        ]
        .iter()
        .any(|d| within(d))
}

/// (Where /usr lies on a file server, that one is in use anyway.)
const BASE: &str = "/usr";

/// What decides about a file besides the file itself.
pub struct Around<'a> {
    pub homes: &'a [PathBuf],
    pub places: &'a Places,
}

/// Whose files a report is about. An ordinary user's are never reported
/// together with what root has: they could hide it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Whose {
    System,
    /// Root's, in somebody's home.
    In(PathBuf),
    Home(PathBuf),
    User(u32),
}

#[cfg(unix)]
fn owner(m: &std::fs::Metadata) -> u32 {
    std::os::unix::fs::MetadataExt::uid(m)
}

#[cfg(not(unix))]
fn owner(_m: &std::fs::Metadata) -> u32 {
    0
}

impl Around<'_> {
    /// What there is at this path, unless looking could take for ever.
    fn look(&self, p: &Path) -> Option<std::fs::Metadata> {
        let real = self.places.real(Path::new(BASE), p)?;
        places::stat(&real).ok()
    }

    fn home_of(&self, p: &Path) -> Option<&PathBuf> {
        let homes = self.homes.iter().filter(|h| *h != Path::new("/root"));
        homes
            .filter(|h| p.starts_with(h))
            .max_by_key(|h| h.components().count())
    }

    /// The ordinary user this file belongs to.
    fn user(&self, p: &Path) -> Option<u32> {
        if of_the_system(p) {
            return None;
        }
        self.look(p).map(|m| owner(&m)).filter(|u| *u != 0)
    }

    fn whose(&self, h: &Held) -> Whose {
        let own = h.own();
        if of_the_system(&own) {
            return Whose::System;
        }
        // (`own` is text, which is not always what the file is called.)
        let user = self.user(&own).or_else(|| self.user(&h.file));
        match (self.home_of(&own), user) {
            (Some(home), None) if self.look(&h.file).is_some() => Whose::In(home.clone()),
            (Some(home), _) => Whose::Home(home.clone()),
            (None, Some(u)) => Whose::User(u),
            (None, None) => Whose::System,
        }
    }
}

/// What a finding becomes once the answer is there. `None`: nothing happened
/// that is worth a report.
fn rate(mut h: Held, known: &Known) -> Option<Held> {
    use Kind::*;
    let f = &mut h.finding;
    let mode = f
        .evidence
        .get("mode")
        .and_then(|m| u32::from_str_radix(m, 8).ok())
        .unwrap_or(0);
    let caps = f.evidence.get("capabilities").cloned().unwrap_or_default();
    let usual = programs::usually_privileged(&h.file, &caps);
    let more = match (known, h.kind) {
        (Known::Later, _) => return None,
        (Known::Gone, Started) => "The file was gone again when its package was looked up.".into(),
        (Known::Gone, Setuid | SetuidUsed | MadeSetuid)
            if h.kind == SetuidUsed || programs::was_used(&h.file) =>
        {
            "Somebody started it, and it was gone again when its package was looked up.".into()
        }
        (Known::Gone, Dangling) => "There is no file at that place now. Whoever puts one there decides what this command does.".into(),
        (Known::Gone, _) => return None,
        (Known::Ships { .. }, Program | Touched | NewProgram | Started | Dangling | Job) => {
            return None
        }
        (Known::Ships { package, .. }, Hook) => {
            f.severity = Severity::Low;
            format!("It is exactly what the package {package} brings along, so this was a package being installed or updated.")
        }
        (Known::Ships { package, mode: Some(m) }, Setuid | SetuidUsed | MadeSetuid)
            if caps.is_empty() || mode & !m & 0o6000 != 0 =>
        {
            if mode & !m & 0o6000 == 0 {
                return None;
            }
            format!("The package {package} ships this file without that permission.")
        }
        (Known::Ships { package, .. }, Setuid | SetuidUsed) => {
            if usual {
                return None;
            }
            f.severity = Severity::Low;
            format!("The file came with the package {package}.")
        }
        (Known::Ships { package, .. }, MadeSetuid) => {
            if usual {
                f.severity = Severity::Low;
            }
            format!("The file belongs to the package {package}, but its permissions were changed afterwards.")
        }
        (Known::Differs { package }, _) => {
            if matches!(h.kind, Program | Touched | NewProgram | Dangling) {
                f.severity = f.severity.max(Severity::High);
            }
            format!("The package {package} has other content on record for this file. If nobody here changed it on purpose, install that package again and look for how this happened.")
        }
        (Known::Listed { package }, kind) => {
            if matches!(kind, NewProgram | Started) || usual && matches!(kind, Setuid | SetuidUsed) {
                f.severity = Severity::Low;
            }
            format!("The package {package} lists this file, but has no record of what is in it.")
        }
        (Known::Pip { package, over }, _) => match over {
            None => {
                f.severity = Severity::Low;
                format!("It was installed by pip ({package}).")
            }
            Some(o) => format!("It was installed by pip ({package}), over the file of the package {o}."),
        },
        (Known::Copy { of }, _) => {
            f.severity = Severity::Low;
            format!("It is an exact copy of the system's own {}, as in a backup or a second system in a directory.", of.display())
        }
        (Known::Another { system }, _) => {
            f.severity = Severity::Low;
            format!("It belongs to another system that is kept in {}, whose own package records have it.", system.display())
        }
        (Known::Unowned, _) => "No package has this file on record.".into(),
        (Known::Diverted, _) => "dpkg was told to put the package's own file elsewhere (dpkg-divert), so no package says what this one should be.".into(),
        (Known::Users, _) => "It belongs to an ordinary user, so no package has it on record.".into(),
        (Known::NoAnswer, _) => {
            "Whether a package brought it is not known: no package records could be read for it.".into()
        }
        (Known::NotYet, _) => "The package records had not been read yet when this was sent: installing or updating a package may have done it.".into(),
    };
    if h.kind == Touched && !matches!(known, Known::Differs { .. }) {
        f.severity = Severity::Low;
    }
    if let Known::Ships { package, .. }
    | Known::Differs { package }
    | Known::Listed { package }
    | Known::Pip { package, .. } = known
    {
        f.evidence.insert("package".into(), package.clone());
    }
    f.detail = format!("{} {}", f.detail, more);
    Some(h)
}

/// A build or an installer changes hundreds of files: that is one report. But
/// not together with what someone else did.
fn together(found: Vec<(Whose, Held)>) -> Vec<Finding> {
    let mut groups: BTreeMap<(Whose, String, Severity, Kind), Vec<Held>> = BTreeMap::new();
    for (whose, h) in found {
        let k = (whose, h.finding.rule.clone(), h.finding.severity, h.kind);
        groups.entry(k).or_default().push(h);
    }
    let mut out = Vec::new();
    for ((whose, _, _, kind), mut g) in groups {
        if g.len() <= ONE_BY_ONE || kind == Kind::Started && whose == Whose::System {
            out.extend(g.into_iter().map(|h| h.finding));
            continue;
        }
        g.sort_by_cached_key(|h| (!of_the_system(&h.own()), h.own()));
        let names: Vec<String> = g
            .iter()
            .map(|h| crate::util::clip(&named(&h.own()), MAX_NAME))
            .collect();
        let more = names.len() - 1;
        let mut f = g.swap_remove(0).finding;
        f.title = format!("{} (+{} more)", crate::util::clip(&f.title, 400), more);
        let mut files = String::new();
        let mut listed = 0;
        for n in &names {
            if files.len() + n.len() > MAX_NAMES {
                break;
            }
            files.push_str(if listed > 0 { ", " } else { "" });
            files.push_str(n);
            listed += 1;
        }
        // (An ordinary user does not decide how long the log gets.)
        let most = if whose == Whose::System { 2000 } else { 50 };
        if listed < names.len() {
            files.push_str(&format!(" and {} more", names.len() - listed));
            if names.len() <= most {
                files.push_str(" (all of them are in the agent's log)");
            }
        }
        for some in names[..names.len().min(most)].chunks(50) {
            crate::info!("{}", one_line(&format!("{}: {}", f.title, some.join(", "))));
        }
        f = f.ev("files", files);
        f.key = format!("{}|and {} more", f.key, more);
        out.push(f);
    }
    out
}

/// A name with a line break in it is no line of the log.
fn one_line(s: &str) -> String {
    s.replace(|c: char| c.is_control(), "?")
}

/// As they are, because the agent stops before there is an answer.
pub fn unchecked<'a>(held: impl Iterator<Item = &'a Held>, around: &Around) -> Vec<Finding> {
    let found = held.filter_map(|h| {
        let h = rate(h.clone(), &Known::NotYet)?;
        Some((around.whose(&h), h))
    });
    together(found.collect())
}

struct Question {
    no: u64,
    file: PathBuf,
    kind: Kind,
    /// It is an ordinary user's.
    users: bool,
    since: Instant,
}

struct Answer {
    no: u64,
    /// The file as it was then.
    seen: Option<Stamp>,
    known: Known,
}

#[derive(Default)]
struct Desk {
    questions: Vec<Question>,
    /// Nobody waits for the answer to these any more.
    dropped: BTreeSet<u64>,
    staffed: bool,
}

/// What a finding is about: a new one takes the place of the old one.
type Subject = (String, Kind, PathBuf, PathBuf);

fn subject(h: &Held) -> Subject {
    // (Touched and then changed, or the other way round, is one change.)
    let kind = match h.kind {
        Kind::Touched => Kind::Program,
        k => k,
    };
    (h.finding.rule.clone(), kind, h.own(), h.file.clone())
}

/// A question that is not answered yet.
struct Asked {
    no: u64,
    /// The finding it was asked for.
    key: String,
    since: Instant,
    /// Whose file it is, if an ordinary user's.
    user: Option<u32>,
    /// The first answer was: not yet.
    later: bool,
}

pub struct Asker {
    packages: Arc<Packages>,
    desk: Arc<Mutex<Desk>>,
    answer: Sender<Answer>,
    answers: Receiver<Answer>,
    asked: BTreeMap<Subject, Asked>,
    number: u64,
    /// What has been answered, and for which state of the file.
    settled: BTreeMap<Subject, Stamp>,
    /// Changes that a package has on record, for the log.
    updates: BTreeMap<String, usize>,
    updates_since: Option<Instant>,
    /// Programs that were reported as new.
    new: VecDeque<(PathBuf, Option<Stamp>)>,
    /// Does it make no difference which of two rules reports one? (Not if
    /// the severity of one was set by hand.)
    pub either: bool,
}

fn lock(desk: &Mutex<Desk>) -> MutexGuard<'_, Desk> {
    desk.lock().unwrap_or_else(|e| e.into_inner())
}

/// As many of these lines as there is room for. What counts can stand at the
/// start as well as at the end.
fn both_ends(lines: Vec<String>, mut room: usize) -> Vec<String> {
    let mut lines = VecDeque::from(lines);
    let (mut start, mut end) = (Vec::new(), Vec::new());
    loop {
        let (next, to) = match start.len() <= end.len() {
            true => (lines.pop_front(), &mut start),
            false => (lines.pop_back(), &mut end),
        };
        let Some(l) = next.filter(|l| l.chars().count() < room) else {
            break;
        };
        room -= l.chars().count() + 1;
        to.push(l);
    }
    start.extend(end.into_iter().rev());
    start
}

/// A file changed again before the first change was reported. The lines of both
/// have to come out: the second may only be a comment.
fn with_earlier(last: &mut Finding, first: &Finding) {
    const AGAIN: &str = " It changed more than once before this was reported.";
    // (Only what is said about files that changed has this.)
    if !first.evidence.contains_key("old_sha256") {
        return;
    }
    // Compared with the same as the first, the last one has it all: unless the
    // file was gone, or as before, in between.
    let same = first.evidence.get("old_sha256") == last.evidence.get("old_sha256");
    let lines_of = |f: &Finding| -> Vec<String> {
        let l = f.changed_lines.lines();
        let l = l.filter(|l| l.starts_with(['+', '-']));
        l.map(String::from).collect()
    };
    let (one, two) = (lines_of(first), lines_of(last));
    let (both, more): (Vec<_>, Vec<_>) = one.into_iter().partition(|l| same && two.contains(l));
    if !same || !more.is_empty() {
        let mut all = 0;
        for (k, sign) in [("lines_added", '+'), ("lines_removed", '-')] {
            let shown = |l: &[String]| l.iter().filter(|l| l.starts_with(sign)).count();
            let said = |f: &Finding| f.evidence.get(k)?.parse::<usize>().ok();
            let (a, b) = (said(first), said(last));
            if a.is_none() && b.is_none() {
                continue;
            }
            let b = b.unwrap_or(0).max(shown(&two));
            let mut n = a.unwrap_or(0).saturating_sub(shown(&both));
            // (Those that the last one does not show can be the same ones.)
            if same {
                n = n.saturating_sub(b - shown(&two));
            }
            let n = n.max(shown(&more));
            last.evidence.insert(k.into(), (n + b).to_string());
            all += n + b;
        }
        // Neither pushes the other out.
        let long = |l: &[String]| l.iter().map(|l| l.chars().count() + 1).sum::<usize>();
        let room = |other: usize| super::MOST_LINES - other.min(super::MOST_LINES / 2);
        let (n, m) = (long(&more), long(&two));
        let mut lines = both_ends(more, room(m));
        lines.extend(both_ends(two, room(n)));
        let left_out = all.saturating_sub(lines.len());
        if left_out > 0 && !lines.is_empty() {
            lines.push(format!("({} more changed lines are not shown)", left_out));
        }
        last.changed_lines = lines.join("\n");
    }
    // (Said only where the owner changed.)
    let owner = first.evidence.get("new_owner");
    if let Some(v) = owner.filter(|_| !last.evidence.contains_key("new_owner")) {
        last.evidence.insert("new_owner".into(), v.clone());
    }
    for k in ["old_sha256", "old_mode", "old_owner"] {
        if let Some(v) = first.evidence.get(k) {
            last.evidence.insert(k.into(), v.clone());
        }
    }
    let new = first.evidence.get("change").filter(|c| *c == "created");
    if let Some(c) = new {
        last.evidence.insert("change".into(), c.clone());
    }
    // Configuration management wrote to it last, but somebody else before.
    let by_it = |f: &Finding| f.expected && !f.evidence.contains_key(NOTICED);
    if by_it(last) && !by_it(first) {
        last.expected = first.expected;
        last.title = first.title.clone();
        last.detail = first.detail.clone();
        let of_run = |k: &str| k.starts_with("config_management") || k.starts_with("writer");
        last.evidence.retain(|k, _| !of_run(k));
        let writer = first.evidence.iter().filter(|(k, _)| {
            k.starts_with("writer") || [NOTICED, "not_config_management"].contains(&k.as_str())
        });
        last.evidence
            .extend(writer.map(|(k, v)| (k.clone(), v.clone())));
        let why = "somebody else changed it shortly before";
        last.evidence
            .entry("not_config_management".into())
            .or_insert_with(|| why.into());
    }
    if !last.detail.ends_with(AGAIN) {
        last.detail.push_str(AGAIN);
    }
}

/// Of several findings about the same thing only the last one counts. Returns
/// whether any had to go.
fn one_each(held: &mut Vec<Held>) -> bool {
    let before = held.len();
    let mut at: HashMap<Subject, usize> = HashMap::new();
    let mut keep: Vec<Held> = Vec::with_capacity(before);
    for h in std::mem::take(held).into_iter().rev() {
        match at.get(&subject(&h)) {
            // What was serious does not become less so by being done again.
            Some(i) => {
                let last = &mut keep[*i];
                last.finding.severity = last.finding.severity.max(h.finding.severity);
                if last.kind == Kind::Touched {
                    last.kind = h.kind;
                }
                with_earlier(&mut last.finding, &h.finding);
            }
            None => {
                at.insert(subject(&h), keep.len());
                keep.push(h);
            }
        }
    }
    keep.reverse();
    *held = keep;
    held.len() != before
}

impl Asker {
    pub fn new(packages: Packages) -> Asker {
        let (answer, answers) = channel();
        Asker {
            packages: Arc::new(packages),
            desk: Arc::default(),
            answer,
            answers,
            asked: BTreeMap::new(),
            number: 0,
            settled: BTreeMap::new(),
            updates: BTreeMap::new(),
            updates_since: None,
            new: VecDeque::new(),
            either: true,
        }
    }

    /// A program can be found by two rules: as it is started, and by the next
    /// look at its directory. One report is enough.
    fn twice(&mut self, h: &Held, around: &Around) -> bool {
        let new = matches!(h.kind, Kind::NewProgram | Kind::Started);
        if !self.either || !new || h.finding.severity > Severity::Medium {
            return false;
        }
        // (One that is put there again is another one.)
        let file = (h.own(), around.look(&h.file).map(|m| Stamp::of(&m)));
        if self.new.contains(&file) {
            return true;
        }
        if self.new.len() >= 256 {
            self.new.pop_front();
        }
        self.new.push_back(file);
        false
    }

    /// The findings that need not wait any longer. Asks about new ones. Also
    /// says whether `held` is another one now.
    pub fn judged(&mut self, held: &mut Vec<Held>, around: &Around) -> (Vec<Finding>, bool) {
        let (found, changed) = self.answered(held, around);
        self.log_updates(held.is_empty());
        (together(found), changed)
    }

    /// The same for the first pass, which waits for the answers as long as a
    /// pass may take. What happened while the agent was not running is never
    /// acted on, also if the answer comes later.
    pub fn at_once(&mut self, held: &mut Vec<Held>, around: &Around) -> Vec<Finding> {
        held.retain(|h| !h.told);
        for f in held.iter_mut().map(|h| &mut h.finding) {
            if !f.expected {
                f.expected = true;
                f.evidence.insert(NOTICED.into(), AT_START.into());
            }
        }
        let until = Instant::now() + AT_ONCE;
        let mut out = Vec::new();
        loop {
            out.extend(self.answered(held, around).0);
            // (Those that a package manager may still record can wait.)
            if self.asked.values().all(|a| a.later) || Instant::now() >= until {
                break;
            }
            // (Not a timed wait for the next answer: before Linux 2.6.25 that
            // keeps a processor busy.)
            std::thread::sleep(Duration::from_millis(50));
        }
        self.log_updates(held.is_empty());
        // (Whoever handles these knows that they are from the start.)
        for f in out.iter_mut().map(|(_, h)| &mut h.finding) {
            f.expected &= !f.evidence.contains_key(NOTICED);
        }
        together(out)
    }

    fn answered(&mut self, held: &mut Vec<Held>, around: &Around) -> (Vec<(Whose, Held)>, bool) {
        let mut changed = one_each(held);
        let mut answers: HashMap<u64, Answer> = HashMap::new();
        for a in self.answers.try_iter() {
            if a.known == Known::Later {
                if let Some(q) = self.asked.values_mut().find(|q| q.no == a.no) {
                    q.later = true;
                }
            } else {
                answers.insert(a.no, a);
            }
        }
        let mut out = Vec::new();
        let mut ask = Vec::new();
        let mut open: BTreeMap<u32, usize> = BTreeMap::new();
        for u in self.asked.values().filter_map(|a| a.user) {
            *open.entry(u).or_default() += 1;
        }
        let over = held.len().saturating_sub(MAX_HELD);
        let mut waiting = BTreeSet::new();
        for (i, h) in std::mem::take(held).into_iter().enumerate() {
            let id = subject(&h);
            let before = self.asked.get(&id);
            // Asked about this one, and not about an earlier change.
            let same = before.filter(|a| a.key == h.finding.key);
            let since = before.map_or_else(Instant::now, |a| a.since);
            let mut known = None;
            if i < over || since.elapsed() >= PATIENCE {
                known = Some(Known::NoAnswer);
            } else if let Some(a) = same {
                match answers.remove(&a.no) {
                    None => {
                        waiting.insert(id);
                        held.push(h);
                        continue;
                    }
                    // Only for what it was given for.
                    Some(a) if a.seen == around.look(&h.file).map(|m| Stamp::of(&m)) => {
                        // (What only seemed to be touched can have changed since.)
                        let sure = h.kind != Kind::Touched
                            || matches!(a.known, Known::Ships { .. } | Known::Differs { .. });
                        if let Some(s) = a.seen.filter(|_| sure && h.own() == h.file) {
                            self.settled.insert(id.clone(), s);
                        }
                        known = Some(a.known);
                    }
                    Some(_) => {}
                }
            } else {
                changed = true;
                let now = around.look(&h.file).map(|m| Stamp::of(&m));
                if now.is_some() && self.settled.get(&id) == now.as_ref() {
                    continue; // looked up already, exactly as it is now
                }
            }
            if known.is_none() {
                let user = around.user(&h.file);
                if let Some(u) = user {
                    let of_all: usize = open.values().sum();
                    let of_one = open.entry(u).or_default();
                    // Nothing in a home comes from a package.
                    let ask = around.home_of(&h.file).is_none()
                        && (same.is_some() || *of_one < ONE_USERS && of_all < ALL_USERS);
                    if ask {
                        *of_one += usize::from(same.is_none());
                    } else {
                        known = Some(Known::Users);
                    }
                }
                if known.is_none() {
                    self.number += 1;
                    let a = Asked {
                        no: self.number,
                        key: h.finding.key.clone(),
                        since,
                        user,
                        later: false,
                    };
                    ask.push(Question {
                        no: a.no,
                        file: h.file.clone(),
                        kind: h.kind,
                        users: user.is_some(),
                        since: Instant::now(),
                    });
                    self.drop_question(&id);
                    self.asked.insert(id.clone(), a);
                    waiting.insert(id);
                    held.push(h);
                    continue;
                }
            }
            changed = true;
            let known = known.unwrap_or(Known::NoAnswer);
            let whose = around.whose(&h);
            match (rate(h, &known), known) {
                (Some(h), _) if self.twice(&h, around) => {}
                (Some(h), _) => out.push((whose, h)),
                (None, Known::Ships { package, .. }) => {
                    *self.updates.entry(package).or_default() += 1;
                    self.updates_since.get_or_insert_with(Instant::now);
                }
                _ => {}
            }
        }
        let gone: Vec<Subject> = self
            .asked
            .keys()
            .filter(|k| !waiting.contains(*k))
            .cloned()
            .collect();
        for id in gone {
            self.drop_question(&id);
        }
        if self.settled.len() > MAX_HELD {
            self.settled.clear();
        }
        self.ask(ask);
        (out, changed)
    }

    fn drop_question(&mut self, id: &Subject) {
        if let Some(a) = self.asked.remove(id) {
            let mut desk = lock(&self.desk);
            if desk.staffed {
                desk.dropped.insert(a.no);
            }
        }
    }

    /// One line for a whole update.
    fn log_updates(&mut self, done: bool) {
        let waited = |t: Instant| t.elapsed() >= Duration::from_secs(60);
        if self.updates.is_empty() || !(done || self.updates_since.is_some_and(waited)) {
            return;
        }
        let n: usize = self.updates.values().sum();
        let mut names: Vec<&str> = self.updates.keys().map(String::as_str).collect();
        let more = names.len().saturating_sub(20);
        names.truncate(20);
        let more = if more > 0 {
            format!(" and {} more packages", more)
        } else {
            String::new()
        };
        crate::info!(
            "package update: {} new or changed files are exactly what their packages have on record, and not reported: {}{}",
            n,
            one_line(&names.join(", ")),
            more
        );
        self.updates.clear();
        self.updates_since = None;
    }

    fn ask(&self, questions: Vec<Question>) {
        if questions.is_empty() {
            return;
        }
        let mut desk = lock(&self.desk);
        desk.questions.extend(questions);
        if desk.staffed {
            return;
        }
        let (packages, answer) = (self.packages.clone(), self.answer.clone());
        let at = self.desk.clone();
        let started = std::thread::Builder::new().spawn(move || work(&packages, &at, &answer));
        desk.staffed = started.is_ok();
    }
}

/// The thread that reads the records, until nothing is left to look up.
fn work(packages: &Packages, desk: &Mutex<Desk>, answer: &Sender<Answer>) {
    let first = Duration::from_secs(1);
    let mut open: Vec<Question> = Vec::new();
    let mut pause = first;
    let mut users_at: Option<Instant> = None;
    loop {
        {
            let mut desk = lock(desk);
            if !desk.questions.is_empty() {
                pause = first;
            }
            open.append(&mut desk.questions);
            let dropped = std::mem::take(&mut desk.dropped);
            open.retain(|q| !dropped.contains(&q.no) && q.since.elapsed() < PATIENCE);
            if open.is_empty() {
                desk.staffed = false;
                return;
            }
        }
        // The system's own files first.
        open.sort_by_cached_key(|q| (q.users, !of_the_system(&q.file), q.file.clone()));
        let users = users_at.is_none_or(|t| t.elapsed() >= USERS_EVERY);
        let now: Vec<&Question> = open.iter().filter(|q| users || !q.users).collect();
        if now.iter().any(|q| q.users) {
            users_at = Some(Instant::now());
        }
        let mut done = HashSet::new();
        let mut woken = Instant::now();
        look_up(packages, &now, &mut |q, seen, known| {
            if known != Known::Later {
                done.insert(q.no);
            }
            let _ = answer.send(Answer {
                no: q.no,
                seen,
                known,
            });
            if woken.elapsed() >= Duration::from_secs(1) {
                kevents::wake();
                woken = Instant::now();
            }
        });
        kevents::wake();
        open.retain(|q| !done.contains(&q.no));
        // (New questions need not wait for the old ones.)
        let until = Instant::now() + pause;
        while !open.is_empty() && Instant::now() < until && lock(desk).questions.is_empty() {
            std::thread::sleep(Duration::from_millis(200));
        }
        pause = (pause * 2).min(Duration::from_secs(10));
    }
}

// ----------------------------------------------------------- package records

#[derive(Clone, Debug, PartialEq)]
enum Sum {
    Md5(String),
    Sha1(Vec<u8>),
    Sha256(String),
    /// The package has the file, but nothing about its content.
    None,
    /// What is there is not the package's file: that was put elsewhere.
    Diverted,
}

#[derive(Clone, Debug, PartialEq)]
struct Record {
    package: String,
    sum: Sum,
    mode: Option<u32>,
    size: Option<u64>,
}

impl Record {
    fn new(package: String, sum: Sum) -> Record {
        Record {
            package,
            sum,
            mode: None,
            size: None,
        }
    }

    fn has_sum(&self) -> bool {
        !matches!(self.sum, Sum::None | Sum::Diverted)
    }
}

/// The digests that package managers use, of one file.
#[derive(Default)]
struct Sums {
    md5: Option<Md5>,
    sha1: Option<Sha1>,
    sha256: Option<Sha256>,
}

impl Sums {
    /// Only those that the records have: a large file takes seconds.
    fn wanted(records: &[Record]) -> Sums {
        let any = |of: fn(&Sum) -> bool| records.iter().any(|r| of(&r.sum));
        Sums {
            md5: any(|s| matches!(s, Sum::Md5(_))).then(Md5::new),
            sha1: any(|s| matches!(s, Sum::Sha1(_))).then(Sha1::new),
            sha256: any(|s| matches!(s, Sum::Sha256(_))).then(Sha256::new),
        }
    }

    fn all_of(mut self, mut r: impl Read) -> Option<Sums> {
        let mut buf = vec![0u8; 65536];
        let mut left = MAX_FILE;
        loop {
            let n = r.read(&mut buf).ok()?;
            if n == 0 {
                return Some(self);
            }
            left = left.checked_sub(n as u64)?;
            if let Some(d) = &mut self.md5 {
                d.update(&buf[..n]);
            }
            if let Some(d) = &mut self.sha1 {
                d.update(&buf[..n]);
            }
            if let Some(d) = &mut self.sha256 {
                d.update(&buf[..n]);
            }
        }
    }

    fn is(&self, s: &Sum) -> bool {
        let hex = |b: &[u8]| tripvex_common::hex(b);
        match s {
            Sum::Md5(m) => self.md5.clone().is_some_and(|d| hex(&d.finalize()) == *m),
            Sum::Sha1(b) => self
                .sha1
                .clone()
                .is_some_and(|d| d.finalize().as_slice() == b.as_slice()),
            Sum::Sha256(h) => self
                .sha256
                .clone()
                .is_some_and(|d| hex(&d.finalize()) == *h),
            Sum::None | Sum::Diverted => false,
        }
    }
}

/// The names packages may list a file under: /bin/ls where /bin leads to
/// /usr/bin. Only for the system's own directories: whoever makes another one
/// a link could pass off content that is on record for another file.
fn names(root: &Path, file: &Path, places: &Places) -> Vec<String> {
    let mut out = Vec::new();
    let mut add = |p: &Path| {
        if let Ok(p) = p.strip_prefix(root) {
            let p = named(p);
            if !out.contains(&p) {
                out.push(p);
            }
        }
    };
    add(file);
    for d in [
        "bin",
        "sbin",
        "lib",
        "lib32",
        "lib64",
        "libx32",
        "usr/sbin",
        "usr/bin",
        "usr/lib64",
    ] {
        let dir = root.join(d);
        if !places.near(Path::new(BASE), &dir)
            || !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_symlink())
        {
            continue;
        }
        let Some(to) = places.real(Path::new(BASE), &dir) else {
            continue;
        };
        if let Ok(rest) = file.strip_prefix(&to) {
            add(&dir.join(rest));
        }
    }
    out
}

/// Whether the records have changed since: what was read from them may then be
/// out of date.
fn records(root: &Path) -> Vec<Option<Stamp>> {
    [
        "var/lib/dpkg/status",
        "var/lib/dpkg/info",
        "var/lib/dpkg/diversions",
        "lib/apk/db/installed",
        "usr/lib/apk/db/installed",
        "var/lib/pacman/local",
        "var/lib/rpm/Packages",
        "var/lib/rpm/Packages.db",
        "var/lib/rpm/rpmdb.sqlite",
        "var/lib/rpm/rpmdb.sqlite-wal",
        "usr/lib/sysimage/rpm/Packages",
        "usr/lib/sysimage/rpm/Packages.db",
        "usr/lib/sysimage/rpm/rpmdb.sqlite",
        "usr/lib/sysimage/rpm/rpmdb.sqlite-wal",
    ]
    .iter()
    .map(|p| std::fs::metadata(root.join(p)).ok().map(|m| Stamp::of(&m)))
    .collect()
}

/// Look all of these up, in this order, and tell each answer as soon as it is
/// known. The paths must be free of links. By name first: only a file that a
/// package claims is read.
fn look_up(
    packages: &Packages,
    open: &[&Question],
    tell: &mut dyn FnMut(&Question, Option<Stamp>, Known),
) {
    let places = Places::now();
    let base = Path::new(BASE);
    // (In this order: what is recorded in between is found.)
    let mut busy = (packages.busy)();
    let mut busy_at = Instant::now();
    let as_read = records(&packages.root);
    let mut answer = |q: &Question, seen: Option<Stamp>, known: Known, wait: bool| {
        let sure = match known {
            Known::Ships { .. }
            | Known::Pip { .. }
            | Known::Copy { .. }
            | Known::Another { .. } => true,
            Known::Gone => q.kind != Kind::Dangling,
            _ => false,
        };
        // (One that has begun since then is changing the files already.)
        if !sure && !busy && busy_at.elapsed() >= Duration::from_millis(200) {
            busy = (packages.busy)() || records(&packages.root) != as_read;
            busy_at = Instant::now();
        }
        let later = !sure && (busy && q.since.elapsed() < RECORDING || wait);
        tell(q, seen, if later { Known::Later } else { known });
    };
    // The same file can be asked about for more than one reason.
    let mut files: Vec<(&PathBuf, PathBuf, Vec<&Question>)> = Vec::new();
    let mut at: HashMap<&PathBuf, usize> = HashMap::new();
    let mut wanted = Wanted::new();
    for &q in open {
        if let Some(i) = at.get(&q.file) {
            files[*i].2.push(q);
            continue;
        }
        let real = places.real(base, &q.file);
        let there = real.filter(|r| places::exists(r));
        let Some(real) = there else {
            let far = !places.near(base, &q.file);
            let known = if far { Known::NoAnswer } else { Known::Gone };
            answer(q, None, known, false);
            continue;
        };
        at.insert(&q.file, files.len());
        files.push((&q.file, real, vec![q]));
        for n in names(&packages.root, &q.file, &places) {
            wanted.insert(n, &q.file);
        }
    }
    let mut by_file: BTreeMap<&PathBuf, Vec<Record>> = BTreeMap::new();
    let mut answered = false;
    for of in [dpkg, apk, pacman, rpm] {
        let Some(found) = (!wanted.is_empty()).then(|| of(packages, &wanted)) else {
            break;
        };
        let Some(found) = found else {
            continue;
        };
        answered = true;
        for (name, r) in found {
            if let Some(f) = wanted.get(&name) {
                by_file.entry(*f).or_default().push(r);
            }
        }
    }
    let mut pip = Pip::default();
    for (file, real, questions) in files {
        let rs = by_file.get(file).map(Vec::as_slice).unwrap_or_default();
        let (seen, known) = compared(packages, file, &real, rs, answered);
        let known = match &known {
            Known::Unowned | Known::NoAnswer | Known::Differs { .. } => {
                match pip.has(file, &real, &places) {
                    Some(package) => Known::Pip {
                        package,
                        over: rs.first().map(|r| r.package.clone()),
                    },
                    None => known,
                }
            }
            _ => known,
        };
        for q in questions {
            let setuid = matches!(q.kind, Kind::Setuid | Kind::SetuidUsed | Kind::MadeSetuid);
            if setuid && matches!(known, Known::Unowned | Known::NoAnswer) {
                let (known, wait) = second_system(packages, file, &real, &known, &places);
                answer(q, seen, known, wait && q.since.elapsed() < RECORDING / 2);
            } else {
                answer(q, seen, known.clone(), false);
            }
        }
    }
}

/// Is what is in this file what its package has on record?
fn compared(
    packages: &Packages,
    file: &Path,
    real: &Path,
    rs: &[Record],
    answered: bool,
) -> (Option<Stamp>, Known) {
    let mut seen = places::stat(real).ok().map(|m| Stamp::of(&m));
    let package = |of: fn(&Record) -> bool| {
        let r = rs.iter().find(|r| of(r));
        r.map(|r| r.package.clone())
    };
    let Some(with_sum) = package(Record::has_sum) else {
        let known = match package(|r| r.sum == Sum::None) {
            Some(package) => Known::Listed { package },
            None if !rs.is_empty() => Known::Diverted,
            None if answered => Known::Unowned,
            None => Known::NoAnswer,
        };
        return (seen, known);
    };
    // CentOS 5 and 6 rewrite programs so that they start faster; the package
    // has the digest from before that.
    let prelink = packages.root.join("usr/sbin/prelink");
    let prelink = prelink.is_file().then_some(prelink);
    let fits = |r: &&Record| r.size.is_none() || r.size == seen.map(|s| s.size);
    let may_be: Vec<Record> = rs.iter().filter(fits).cloned().collect();
    let hit = |s: &Sums| rs.iter().find(|r| s.is(&r.sum)).cloned();
    let mut found = None;
    if may_be.iter().any(Record::has_sum) {
        let Some(f) = places::open(real) else {
            return (seen, Known::NoAnswer);
        };
        // (As it is before it is read: a change after that is noticed.)
        seen = f.metadata().ok().map(|m| Stamp::of(&m));
        match Sums::wanted(&may_be).all_of(f) {
            Some(s) => found = hit(&s),
            None => return (seen, Known::NoAnswer),
        }
    }
    if let (None, Some(prelink)) = (&found, &prelink) {
        found = before_prelink(prelink, file, rs, packages.wait).and_then(|s| hit(&s));
    }
    let known = match found {
        Some(r) => Known::Ships {
            package: r.package,
            mode: r.mode,
        },
        None => Known::Differs { package: with_sum },
    };
    (seen, known)
}

/// A setuid program that no package of this host has: is it from a copy of
/// this system, or of another one that lies in a directory? Also says whether
/// it is worth another look, because that system is still being unpacked.
fn second_system(
    packages: &Packages,
    file: &Path,
    real: &Path,
    known: &Known,
    places: &Places,
) -> (Known, bool) {
    if let Some(of) = programs::copy_of(&packages.root, real) {
        return (Known::Copy { of }, false);
    }
    // (sudo and mount are setuid everywhere. Any other name says something.)
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    if !programs::usual_name(&name) {
        return (known.clone(), false);
    }
    let mut unpacking = false;
    for system in file.ancestors().skip(2) {
        let of_root = |p: &str| {
            let p = system.join(p);
            places.near(Path::new(BASE), &p)
                && places::stat(&p).is_ok_and(|m| m.is_file() && owner(&m) == 0)
        };
        if system == packages.root || system.parent().is_none() {
            break;
        }
        let records = [
            "var/lib/dpkg/status",
            "lib/apk/db/installed",
            "usr/lib/apk/db/installed",
        ];
        if !records.iter().any(|p| of_root(p)) {
            unpacking |= ["etc", "usr"].iter().all(|d| {
                let d = system.join(d);
                places.near(Path::new(BASE), &d)
                    && places::stat(&d).is_ok_and(|m| m.is_dir() && owner(&m) == 0)
            });
            continue;
        }
        // (Its records are only read: no program of that system is run.)
        let there = Packages {
            root: system.to_path_buf(),
            busy: Box::new(|| false),
            wait: packages.wait,
        };
        let file = file.to_path_buf();
        let wanted: Wanted = names(system, &file, places)
            .into_iter()
            .map(|n| (n, &file))
            .collect();
        let rs: Vec<Record> = [dpkg, apk]
            .iter()
            .filter_map(|of| of(&there, &wanted))
            .flatten()
            .map(|(_, r)| r)
            .collect();
        if let (_, Known::Ships { .. }) = compared(&there, &file, real, &rs, true) {
            let system = system.to_path_buf();
            return (Known::Another { system }, false);
        }
        unpacking = true;
    }
    (known.clone(), unpacking)
}

type Found = Vec<(String, Record)>;
type Wanted<'a> = HashMap<String, &'a PathBuf>;

fn listed(p: &str) -> &str {
    p.trim_start_matches("./").trim_start_matches('/')
}

/// dpkg-divert: one package's file moves aside, and another's takes its name.
#[derive(Default)]
struct Diversions {
    /// Name -> the package that has it now (":" if none).
    taken: HashMap<String, String>,
    /// Where the other file went -> its name before, and who has that now.
    moved: HashMap<String, (String, String)>,
}

impl Diversions {
    /// Three lines each: the name, where its file goes, and for whom.
    fn read(text: &str) -> Diversions {
        let mut out = Diversions::default();
        let lines: Vec<&str> = text.lines().collect();
        for [name, to, by] in lines.as_chunks().0 {
            let (name, to) = (listed(name), listed(to));
            out.taken.insert(name.into(), by.to_string());
            out.moved.insert(to.into(), (name.into(), by.to_string()));
        }
        out
    }
}

/// Which packages' records of a name count for a file.
enum From {
    Any,
    Only(String),
    Not(String),
}

fn dpkg(packages: &Packages, wanted: &Wanted) -> Option<Found> {
    let info = packages.root.join("var/lib/dpkg/info");
    let status = packages::read(&packages.root.join("var/lib/dpkg/status"));
    if status.is_none() && !info.is_dir() {
        return None;
    }
    let mut out: Found = Vec::new();
    let mut entries: Vec<PathBuf> = std::fs::read_dir(&info)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();
    let package = |p: &Path| {
        let n = p.file_stem().map(|n| n.to_string_lossy().into_owned());
        n.unwrap_or_default()
    };
    let ends = |p: &Path, e: &str| p.extension().is_some_and(|x| x == e);
    let diversions = packages::read(&packages.root.join("var/lib/dpkg/diversions"));
    let diversions = Diversions::read(diversions.as_deref().unwrap_or_default());
    // Name in a package's list -> what it says something about.
    let mut lists: HashMap<&str, Vec<(&str, From)>> = HashMap::new();
    for name in wanted.keys() {
        let from = match (diversions.taken.get(name), diversions.moved.get(name)) {
            (Some(by), _) => From::Only(by.clone()),
            (None, Some((before, by))) => {
                let from = From::Not(by.clone());
                lists.entry(before).or_default().push((name, from));
                From::Any
            }
            (None, None) => From::Any,
        };
        lists.entry(name).or_default().push((name, from));
    }
    let about = |list_name: &str, package: &str| -> Vec<String> {
        // (libc6:amd64)
        let package = package.split(':').next().unwrap_or_default();
        let all = lists.get(listed(list_name)).map(Vec::as_slice);
        all.unwrap_or_default()
            .iter()
            .filter(|(_, from)| match from {
                From::Any => true,
                From::Only(p) => p == package,
                From::Not(p) => p != package,
            })
            .map(|(n, _)| n.to_string())
            .collect()
    };
    let label = |p: &str| format!("{} (dpkg)", p);
    for p in entries.iter().filter(|p| ends(p, "md5sums")) {
        let Some(list) = packages::read(p) else {
            continue;
        };
        for (sum, name) in list.lines().filter_map(|l| l.split_once("  ")) {
            for n in about(name, &package(p)) {
                let sum = Sum::Md5(sum.to_string());
                out.push((n, Record::new(label(&package(p)), sum)));
            }
        }
    }
    // Configuration files are only in here.
    let mut name = "";
    let mut conf = false;
    for l in status.as_deref().unwrap_or_default().lines() {
        if let Some(n) = l.strip_prefix("Package: ") {
            name = n;
        }
        if l.starts_with(' ') && conf {
            let mut w = l.split_whitespace();
            if let (Some(p), Some(sum)) = (w.next(), w.next()) {
                for n in about(p, name) {
                    let sum = Sum::Md5(sum.to_string());
                    out.push((n, Record::new(label(name), sum)));
                }
            }
        } else {
            conf = l == "Conffiles:";
        }
    }
    // Those a package's own scripts put in place.
    let ucf = packages::read(&packages.root.join("var/lib/ucf/hashfile"));
    for l in ucf.as_deref().unwrap_or_default().lines() {
        let mut w = l.split_whitespace();
        if let (Some(sum), Some(p)) = (w.next(), w.next()) {
            if wanted.contains_key(listed(p)) {
                let sum = Sum::Md5(sum.to_string());
                out.push((listed(p).to_string(), Record::new(label("ucf"), sum)));
            }
        }
    }
    let known: BTreeSet<&PathBuf> = out
        .iter()
        .filter_map(|(n, _)| wanted.get(n))
        .copied()
        .collect();
    let rest: BTreeSet<&str> = wanted
        .iter()
        .filter(|(_, f)| !known.contains(*f))
        .map(|(n, _)| n.as_str())
        .collect();
    let mut claimed = BTreeSet::new();
    if !rest.is_empty() {
        for p in entries.iter().filter(|p| ends(p, "list")) {
            let list = packages::read(p).unwrap_or_default();
            for l in list.lines() {
                for n in about(l, &package(p)) {
                    if rest.contains(n.as_str()) {
                        claimed.insert(n.clone());
                        out.push((n, Record::new(label(&package(p)), Sum::None)));
                    }
                }
            }
        }
    }
    for n in rest {
        if diversions.taken.contains_key(n) && !claimed.contains(n) {
            out.push((n.into(), Record::new(label("dpkg-divert"), Sum::Diverted)));
        }
    }
    Some(out)
}

/// Alpine: one text file with everything.
fn apk(packages: &Packages, wanted: &Wanted) -> Option<Found> {
    let db = ["lib/apk/db/installed", "usr/lib/apk/db/installed"]
        .iter()
        .find_map(|p| packages::read(&packages.root.join(p)))?;
    let mut out: Found = Vec::new();
    let (mut package, mut dir, mut file) = ("", "", String::new());
    for l in db.lines() {
        let Some((k, v)) = l.split_once(':') else {
            file.clear();
            continue;
        };
        match k {
            "P" => (package, dir) = (v, ""),
            "F" => {
                dir = v;
                file.clear();
            }
            "R" => {
                file = format!("{}/{}", dir, v);
                if wanted.contains_key(&file) {
                    let mut r = Record::new(format!("{} (apk)", package), Sum::None);
                    r.mode = Some(0o755);
                    out.push((file.clone(), r));
                }
            }
            "a" | "Z" => {
                let Some((_, r)) = out.last_mut().filter(|(n, _)| *n == file) else {
                    continue;
                };
                if k == "a" {
                    let m = v.split(':').nth(2);
                    r.mode = m.and_then(|m| u32::from_str_radix(m, 8).ok());
                } else if let Some(b) = v.strip_prefix("Q1").and_then(base64) {
                    r.sum = Sum::Sha1(b);
                }
            }
            _ => {}
        }
    }
    Some(out)
}

fn base64(s: &str) -> Option<Vec<u8>> {
    const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let (mut bits, mut n) = (0u32, 0);
    for c in s.trim_end_matches('=').bytes() {
        bits = (bits << 6) | ABC.iter().position(|a| *a == c)? as u32;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    Some(out)
}

fn pacman(packages: &Packages, wanted: &Wanted) -> Option<Found> {
    let dir = std::fs::read_dir(packages.root.join("var/lib/pacman/local")).ok()?;
    let mut out = Vec::new();
    for e in dir.flatten() {
        let list = packages::read(&e.path().join("files")).unwrap_or_default();
        if !list.lines().any(|l| wanted.contains_key(l)) {
            continue;
        }
        let package = format!("{} (pacman)", e.file_name().to_string_lossy());
        let mtree = e.path().join("mtree");
        let args = ["-dc", "--", &mtree.to_string_lossy()];
        let o = crate::util::run_cmd_capped("/usr/bin/gzip", &args, packages.wait, MAX_LIST);
        let text = o.filter(|o| o.ok).map(|o| o.stdout).unwrap_or_default();
        let found = mtree_records(&text, &package, wanted);
        if found.is_empty() {
            for l in list.lines().filter(|l| wanted.contains_key(*l)) {
                out.push((l.to_string(), Record::new(package.clone(), Sum::None)));
            }
        }
        out.extend(found);
    }
    Some(out)
}

/// "/set mode=644", then "./usr/bin/sudo time=1.0 mode=4755 sha256digest=..."
fn mtree_records(text: &str, package: &str, wanted: &Wanted) -> Found {
    let mut out = Vec::new();
    let mut usual = None;
    for l in text.lines() {
        let mut words = l.split(' ');
        let path = words.next().unwrap_or("");
        let (mut mode, mut sum, mut size) = (usual, Sum::None, None);
        for w in words {
            if let Some(m) = w.strip_prefix("mode=") {
                mode = u32::from_str_radix(m, 8).ok();
            } else if let Some(h) = w.strip_prefix("sha256digest=") {
                sum = Sum::Sha256(h.to_string());
            } else if let Some(n) = w.strip_prefix("size=") {
                size = n.parse().ok();
            }
        }
        if path == "/set" {
            usual = mode;
        } else if wanted.contains_key(listed(path)) {
            let package = package.to_string();
            let r = Record {
                package,
                sum,
                mode,
                size,
            };
            out.push((listed(path).to_string(), r));
        }
    }
    out
}

fn rpm(packages: &Packages, wanted: &Wanted) -> Option<Found> {
    let rpm = ["usr/bin/rpm", "bin/rpm"]
        .iter()
        .map(|p| packages.root.join(p))
        .find(|p| p.is_file())?;
    // Debian has the program too, for a database it does not use.
    let db = ["var/lib/rpm", "usr/lib/sysimage/rpm"];
    let filled = |d: &&str| {
        std::fs::read_dir(packages.root.join(d)).is_ok_and(|mut rd| {
            rd.any(|e| e.is_ok_and(|e| e.metadata().is_ok_and(|m| m.is_file() && m.len() > 0)))
        })
    };
    if !db.iter().any(filled) {
        return None;
    }
    let ask = |args: &[&str]| {
        let mut c = Command::new(&rpm);
        c.args(args);
        packages::without_rights(&mut c);
        let o = crate::util::run_capped(&mut c, packages.wait, MAX_LIST)?;
        o.ended.then_some(o.stdout)
    };
    // It says "not owned by any package" also when it cannot open its
    // database. Then it does not find itself either.
    let itself = ask(&["-q", "--qf", "=%{NAME}\\n", "--whatprovides", "rpm"])?;
    if !itself.lines().any(|l| l.starts_with('=')) {
        return None;
    }
    let files: Vec<String> = wanted.keys().map(|k| format!("/{}", k)).collect();
    let mut owners = BTreeSet::new();
    for some in files.chunks(200) {
        let mut args = vec![
            "-qf",
            "--qf",
            "=%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\\n",
            "--",
        ];
        args.extend(some.iter().map(String::as_str));
        let names = ask(&args)?;
        owners.extend(
            names
                .lines()
                .filter_map(|l| l.strip_prefix('='))
                .map(str::to_string),
        );
    }
    let owners: Vec<&str> = owners.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    for some in owners.chunks(50) {
        // (CentOS 5 only knows the older name.)
        for digests in ["FILEDIGESTS", "FILEMD5S"] {
            let format = format!(
                "[%{{=NAME}}|%{{{}}}|%{{FILEMODES}}|%{{FILESIZES}}|%{{FILENAMES}}\\n]",
                digests
            );
            let mut args = vec!["-q", "--qf", &format, "--"];
            args.extend(some);
            let list = ask(&args)?;
            for l in list.lines() {
                let w: Vec<&str> = l.splitn(5, '|').collect();
                let [name, digest, mode, size, path] = w[..] else {
                    continue;
                };
                if !wanted.contains_key(listed(path)) {
                    continue;
                }
                let sum = match digest.len() {
                    32 => Sum::Md5(digest.to_string()),
                    64 => Sum::Sha256(digest.to_string()),
                    _ => Sum::None,
                };
                // (A 16-bit number, which old versions print as negative.)
                let mode = mode.parse::<i64>().ok().map(|m| (m & 0xffff) as u32);
                let r = Record {
                    package: format!("{} (rpm)", name),
                    sum,
                    mode,
                    size: size.parse().ok(),
                };
                out.push((listed(path).to_string(), r));
            }
            if !list.is_empty() {
                break;
            }
        }
    }
    Some(out)
}

/// The digests of a program as it was before prelink rewrote it.
fn before_prelink(prelink: &Path, file: &Path, rs: &[Record], wait: Duration) -> Option<Sums> {
    let mut c = Command::new(prelink);
    c.arg("-y").arg(file);
    packages::without_rights(&mut c);
    let mut child = c
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let out = child.stdout.take()?;
    let sums = Sums::wanted(rs);
    let reader = std::thread::spawn(move || sums.all_of(out));
    let until = Instant::now() + wait;
    let ok = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s.success(),
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };
    let sums = reader.join().ok().flatten();
    sums.filter(|_| ok)
}

/// pip writes down what it put where, with digests: next to the interpreter
/// that a script names in its first line, or next to the script.
#[derive(Default)]
struct Pip {
    /// Directory of an installation -> its programs, with what is in them.
    read: BTreeMap<PathBuf, HashMap<PathBuf, (Vec<u8>, String)>>,
}

const MAX_RECORDS: usize = 3000;
const MAX_RECORD: u64 = 4 << 20;

impl Pip {
    /// The pip package that has exactly this content on record for this file.
    fn has(&mut self, file: &Path, real: &Path, places: &Places) -> Option<String> {
        let head = places::read(real, 256)?;
        let line = head.strip_prefix(b"#!")?.split(|b| *b == b'\n').next()?;
        let line = String::from_utf8_lossy(line).into_owned();
        let interpreter = line.split_whitespace().next()?;
        if !line.contains("python") && !line.contains("pypy") {
            return None;
        }
        let digest = Sha256::digest(places::read(real, 1 << 20)?).to_vec();
        let near = [Path::new(interpreter), file];
        for prefix in near.iter().filter_map(|p| p.parent()?.parent()) {
            for site in sites(prefix, places) {
                let of = self
                    .read
                    .entry(site.clone())
                    .or_insert_with(|| pip_programs(&site, places));
                if let Some((sum, package)) = of.get(file) {
                    if *sum == digest {
                        return Some(package.clone());
                    }
                }
            }
        }
        None
    }
}

/// Where the packages of a Python installation are.
fn sites(prefix: &Path, places: &Places) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for lib in ["lib", "lib64", "local/lib", "local/lib64"] {
        let lib = prefix.join(lib);
        let Some(real) = places.real(Path::new(BASE), &lib) else {
            continue;
        };
        let entries = places::list(&real).into_iter().flatten().flatten();
        for e in entries.take(20_000) {
            let name = e.file_name();
            if name.to_string_lossy().starts_with("python") || name == "pypy" {
                for d in ["site-packages", "dist-packages"] {
                    let d = lib.join(&name).join(d);
                    if places.near(Path::new(BASE), &d) && out.len() < 20 {
                        out.push(d);
                    }
                }
            }
        }
    }
    out
}

fn pip_programs(site: &Path, places: &Places) -> HashMap<PathBuf, (Vec<u8>, String)> {
    let mut out = HashMap::new();
    let Some(real) = places.real(Path::new(BASE), site) else {
        return out;
    };
    let entries = places::list(&real).into_iter().flatten().flatten();
    let named = entries.take(20_000).filter_map(|e| {
        let n = e.file_name().to_string_lossy().into_owned();
        Some((e.path(), n.strip_suffix(".dist-info")?.to_string()))
    });
    for (dir, package) in named.take(MAX_RECORDS) {
        let list = dir.join("RECORD");
        // (Whoever is not root cannot excuse anything.)
        if !places.near(Path::new(BASE), &list)
            || !places::stat(&list).is_ok_and(|m| owner(&m) == 0 || !cfg!(target_os = "linux"))
        {
            continue;
        }
        let text = places::read(&list, MAX_RECORD).unwrap_or_default();
        // ../../../bin/gunicorn,sha256=...,220
        for l in String::from_utf8_lossy(&text).lines() {
            let mut w = l.rsplitn(3, ',').skip(1);
            let (Some(sum), Some(path)) = (w.next(), w.next()) else {
                continue;
            };
            let sum = sum.strip_prefix("sha256=").and_then(|s| {
                let s: String = s.replace('-', "+").replace('_', "/");
                base64(&s)
            });
            if let Some(sum) = sum.filter(|_| path.contains("/bin/")) {
                let p = joined(site, Path::new(path.trim_matches('"')));
                out.insert(p, (sum, package.clone()));
            }
        }
    }
    out
}

/// A path as it is meant, by its text alone.
pub fn joined(dir: &Path, p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in dir.join(p).components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn held(kind: Kind, file: &str, mode: &str) -> Held {
        Held {
            finding: Finding::new("fim.x", Severity::Medium, format!("changed: {}", file))
                .key(file)
                .ev("mode", mode),
            file: file.into(),
            kind,
            told: false,
        }
    }

    #[test]
    fn what_the_package_records_make_of_it() {
        let ships = |mode| Known::Ships {
            package: "x (dpkg)".into(),
            mode,
        };
        let differs = Known::Differs {
            package: "x (dpkg)".into(),
        };
        let severity = |kind, mode: &str, known: &Known| {
            rate(held(kind, "/usr/bin/x", mode), known).map(|h| h.finding.severity)
        };
        let (low, medium, high) = (
            Some(Severity::Low),
            Some(Severity::Medium),
            Some(Severity::High),
        );
        use Kind::*;
        for k in [Program, NewProgram, Touched, Started] {
            assert_eq!(severity(k, "755", &ships(None)), None, "{:?}", k);
        }
        for k in [Program, NewProgram, Touched] {
            assert_eq!(severity(k, "755", &differs), high, "{:?}", k);
        }
        for (k, want) in [
            (Program, medium),
            (Started, medium),
            (Hook, medium),
            (Touched, low),
        ] {
            assert_eq!(severity(k, "755", &Known::Unowned), want, "{:?}", k);
            assert_eq!(severity(k, "755", &Known::NoAnswer), want, "{:?}", k);
        }
        assert_eq!(severity(Hook, "644", &ships(None)), low);
        assert_eq!(severity(Hook, "644", &differs), medium);
        assert_eq!(severity(Program, "755", &Known::Gone), None);
        assert_eq!(severity(Started, "755", &Known::Gone), medium);
        // A setuid file that is gone again matters if somebody started it,
        // also if that was heard after the file was noticed.
        for (kind, file) in [(Setuid, "/opt/a.gone"), (MadeSetuid, "/opt/b.gone")] {
            let gone = || rate(held(kind, file, "4755"), &Known::Gone);
            assert!(gone().is_none());
            programs::note_used(Path::new(file));
            assert!(gone().unwrap().finding.detail.contains("started it"));
        }
        // The package says whether it is meant to be setuid.
        assert_eq!(severity(Setuid, "4755", &ships(Some(0o104755))), None);
        assert_eq!(severity(MadeSetuid, "4755", &ships(Some(0o100755))), medium);
        assert_eq!(severity(Setuid, "4755", &ships(None)), low);
        assert_eq!(severity(MadeSetuid, "4755", &ships(None)), medium);
        let sudo = rate(held(Setuid, "/usr/bin/sudo", "4755"), &ships(None));
        assert!(sudo.is_none(), "it always is");
    }

    #[test]
    fn many_at_once_are_one_report() {
        let many: Vec<Held> = (0..300)
            .map(|i| held(Kind::NewProgram, &format!("/usr/bin/a{:03}", i), "755"))
            .collect();
        let of_system = |h| (Whose::System, h);
        let f = together(many.into_iter().map(of_system).collect());
        assert_eq!(f.len(), 1);
        assert!(f[0].title.ends_with("a000 (+299 more)"), "{}", f[0].title);
        let few: Vec<Held> = (0..3)
            .map(|i| held(Kind::NewProgram, &format!("/usr/bin/a{}", i), "755"))
            .collect();
        assert_eq!(together(few.into_iter().map(of_system).collect()).len(), 3);
    }

    fn host(name: &str) -> Packages {
        let d = std::env::temp_dir().join(format!("tripvex-ask-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("usr/bin")).unwrap();
        let root = std::fs::canonicalize(&d).unwrap();
        Packages {
            root,
            busy: Box::new(|| false),
            wait: Duration::from_secs(5),
        }
    }

    fn looked_up(p: &Packages, files: &[&PathBuf]) -> HashMap<PathBuf, Known> {
        let ask = |(i, f): (usize, &&PathBuf)| Question {
            no: i as u64,
            file: f.to_path_buf(),
            kind: Kind::Program,
            users: false,
            since: Instant::now(),
        };
        let open: Vec<Question> = files.iter().enumerate().map(ask).collect();
        let mut out = HashMap::new();
        look_up(p, &open.iter().collect::<Vec<_>>(), &mut |q, _, known| {
            out.insert(q.file.clone(), known);
        });
        out
    }

    fn around(homes: &[PathBuf]) -> Around<'_> {
        static NEAR: std::sync::OnceLock<Places> = std::sync::OnceLock::new();
        Around {
            homes,
            places: NEAR.get_or_init(Places::default),
        }
    }

    /// Passes until something comes out of them.
    fn answered(a: &mut Asker, held: &mut Vec<Held>, around: &Around) -> Vec<Finding> {
        let until = Instant::now() + Duration::from_secs(20);
        let mut f = Vec::new();
        while f.is_empty() && !held.is_empty() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
            f = a.judged(held, around).0;
        }
        f
    }

    fn put(p: &Packages, file: &str, text: &str) -> PathBuf {
        let f = p.root.join(file);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(&f, text).unwrap();
        f
    }

    #[test]
    fn records_of_dpkg_and_apk() {
        let p = host("dpkg");
        let ssh = put(&p, "usr/bin/ssh", "hello");
        let bad = put(&p, "usr/bin/scp", "other");
        let conf = put(&p, "etc/apt/apt.conf.d/20x", "hello");
        let list = put(&p, "usr/bin/listed", "x");
        let own = put(&p, "usr/bin/own", "x");
        let md5 = "5d41402abc4b2a76b9719d911017c592"; // hello
        let i = "var/lib/dpkg/info";
        put(
            &p,
            &format!("{}/ssh.md5sums", i),
            &format!("{}  usr/bin/ssh\n{}  usr/bin/scp\n", md5, md5),
        );
        put(&p, &format!("{}/ssh.list", i), "/.\n/usr/bin/listed\n");
        put(
            &p,
            "var/lib/dpkg/status",
            &format!(
                "Package: apt\nConffiles:\n /etc/apt/apt.conf.d/20x {}\nDescription: x\n",
                md5
            ),
        );
        let gone = p.root.join("usr/bin/gone");
        let k = looked_up(&p, &[&ssh, &bad, &conf, &list, &own, &gone]);
        let ships = |n: &str| Known::Ships {
            package: n.into(),
            mode: None,
        };
        assert_eq!(k[&ssh], ships("ssh (dpkg)"));
        assert_eq!(
            k[&bad],
            Known::Differs {
                package: "ssh (dpkg)".into()
            }
        );
        assert_eq!(k[&conf], ships("apt (dpkg)"));
        let listed = Known::Listed {
            package: "ssh (dpkg)".into(),
        };
        assert_eq!(k[&list], listed, "without a digest");
        assert_eq!(k[&own], Known::Unowned);
        assert_eq!(k[&gone], Known::Gone);
        std::fs::remove_dir_all(&p.root).unwrap();

        let p = host("apk");
        let ssh = put(&p, "usr/bin/ssh", "hello");
        let own = put(&p, "usr/bin/own", "x");
        // SHA-1 of "hello", in base64.
        put(
            &p,
            "lib/apk/db/installed",
            "P:ssh\nF:usr/bin\nR:ssh\na:0:0:4755\nZ:Q1qvTGHdzF6KLavt4PO0gs2a6pQ00=\n\nP:x\n",
        );
        let k = looked_up(&p, &[&ssh, &own]);
        assert_eq!(
            k[&ssh],
            Known::Ships {
                package: "ssh (apk)".into(),
                mode: Some(0o4755)
            }
        );
        assert_eq!(k[&own], Known::Unowned);
        std::fs::remove_dir_all(&p.root).unwrap();
    }

    #[test]
    fn records_of_pacman() {
        let sha = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        let text = format!("#mtree\n/set type=file uid=0 gid=0 mode=644\n./usr/bin/sudo time=1.0 mode=4755 size=5 sha256digest={}\n./usr/share/x time=1.0\n", sha);
        let f = PathBuf::from("/usr/bin/sudo");
        let wanted = Wanted::from([
            ("usr/bin/sudo".to_string(), &f),
            ("usr/share/x".to_string(), &f),
        ]);
        let r = mtree_records(&text, "sudo", &wanted);
        assert_eq!(
            (r[0].1.mode, &r[0].1.sum),
            (Some(0o4755), &Sum::Sha256(sha.into()))
        );
        assert_eq!(r[1].1.mode, Some(0o644));
    }

    #[test]
    fn findings_wait_for_the_answer() {
        let p = host("wait");
        let own = put(&p, "usr/bin/own", "x");
        put(&p, "var/lib/dpkg/status", "Package: apt\n");
        put(&p, "var/lib/dpkg/info/apt.list", "/.\n");
        let root = p.root.clone();
        let mut a = Asker::new(p);
        let around = around(&[]);
        let new = || held(Kind::NewProgram, &own.to_string_lossy(), "755");
        let mut h = vec![new()];
        let (f, changed) = a.judged(&mut h, &around);
        assert!(f.is_empty() && changed, "it has to be saved");
        let f = answered(&mut a, &mut h, &around);
        assert!(
            f.len() == 1 && h.is_empty() && f[0].detail.contains("No package"),
            "{:?}",
            f
        );
        // The first pass waits; and one that was told unchecked as the agent
        // stopped is done with.
        let mut a = Asker::new(host("wait2"));
        let mut told = new();
        told.told = true;
        let mut h = vec![new(), told];
        assert_eq!(a.at_once(&mut h, &around).len(), 1);
        assert!(h.is_empty());
        std::fs::remove_dir_all(&root).unwrap();
        std::fs::remove_dir_all(&a.packages.root).unwrap();
    }

    const HELLO: &str = "5d41402abc4b2a76b9719d911017c592"; // MD5 of "hello"

    /// A host whose package ssh has "hello" on record for /usr/bin/ssh.
    fn with_ssh(name: &str) -> (Packages, PathBuf) {
        let p = host(name);
        let ssh = put(&p, "usr/bin/ssh", "hello");
        let list = format!("{}  usr/bin/ssh\n", HELLO);
        put(&p, "var/lib/dpkg/info/ssh.md5sums", &list);
        (p, ssh)
    }

    #[test]
    fn an_answer_is_only_for_what_was_looked_at() {
        let (p, ssh) = with_ssh("twice");
        let root = p.root.clone();
        let around = around(&[]);
        let mut a = Asker::new(p);
        let change = |key: &str| {
            let mut h = held(Kind::Program, &ssh.to_string_lossy(), "755");
            h.finding.key = key.into();
            h
        };
        // The package's own content, and other content before the answer is used.
        let mut h = vec![change("1")];
        a.judged(&mut h, &around);
        std::thread::sleep(Duration::from_millis(300));
        std::fs::write(&ssh, "other").unwrap();
        h.push(change("2"));
        let f = answered(&mut a, &mut h, &around);
        assert_eq!(f.len(), 1, "one for each file");
        assert_eq!((f[0].severity, &*f[0].key), (Severity::High, "2"));
        // Also if nobody has noticed the second change yet.
        std::fs::write(&ssh, "hello").unwrap();
        let mut h = vec![change("3")];
        a.judged(&mut h, &around);
        std::thread::sleep(Duration::from_millis(300));
        std::fs::write(&ssh, "other").unwrap();
        assert_eq!(answered(&mut a, &mut h, &around).len(), 1);
        // The next pass finds it, too. That has been reported.
        let mut h = vec![change("4")];
        assert!(answered(&mut a, &mut h, &around).is_empty() && h.is_empty());
        // The harmless case: only an update.
        std::fs::write(&ssh, "hello").unwrap();
        let mut h = vec![change("5")];
        assert!(answered(&mut a, &mut h, &around).is_empty() && h.is_empty());
        // Touched, and changed before it was looked up: one report.
        std::fs::write(&ssh, "other").unwrap();
        let mut h = vec![change("6")];
        h[0].kind = Kind::Touched;
        assert_eq!(answered(&mut a, &mut h, &around).len(), 1);
        let mut h = vec![change("7")];
        assert!(answered(&mut a, &mut h, &around).is_empty() && h.is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_last_change_of_a_file_counts() {
        let mut one = held(Kind::Program, "/usr/bin/x", "755");
        one.finding.severity = Severity::High;
        let two = held(Kind::Program, "/usr/bin/x", "4755");
        let other = held(Kind::MadeSetuid, "/usr/bin/x", "4755");
        let mut h = vec![one, two, other];
        assert!(one_each(&mut h));
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].finding.evidence["mode"], "4755");
        assert_eq!(h[0].finding.severity, Severity::High);
        assert!(!one_each(&mut h));
        // Changed, and then only touched: it is still a change.
        h.push(held(Kind::Touched, "/usr/bin/x", "755"));
        assert!(one_each(&mut h));
        assert_eq!((h.len(), h[1].kind), (2, Kind::Program));
    }

    #[test]
    fn a_second_change_does_not_hide_the_lines_of_the_first() {
        let change = |old: &str, lines: String, n: usize| {
            let mut h = held(Kind::Hook, "/etc/update-motd.d/50-x", "755");
            h.finding = h.finding.ev("old_sha256", old);
            h.finding = h.finding.ev("lines_added", n.to_string());
            h.finding.changed_lines = lines;
            h
        };
        let mut h = vec![
            change("a", "+ run this".into(), 1),
            change("b", "+ # comment".into(), 1),
            change("c", "+ # more".into(), 1),
        ];
        assert!(one_each(&mut h));
        let f = &h[0].finding;
        assert_eq!(f.changed_lines, "+ run this\n+ # comment\n+ # more");
        let of = |k: &str| f.evidence[k].as_str();
        assert_eq!((of("old_sha256"), of("lines_added")), ("a", "3"));
        assert_eq!(f.detail.matches("more than once").count(), 1);

        // Both compared with the same: the second has all of it.
        let two = "+ one\n+ two";
        let mut h = vec![change("a", two.into(), 2), change("a", two.into(), 2)];
        one_each(&mut h);
        let f = &h[0].finding;
        assert_eq!(
            (f.changed_lines.as_str(), &*f.evidence["lines_added"]),
            (two, "2")
        );

        // But not if it was as before, or gone, in between.
        let (one, two) = ("+ #!/bin/sh\n+ run this", "+ #!/bin/sh\n+ # hello");
        let mut h = vec![change("a", one.into(), 2), change("a", two.into(), 2)];
        one_each(&mut h);
        let f = &h[0].finding;
        assert_eq!(f.changed_lines, "+ run this\n+ #!/bin/sh\n+ # hello");
        assert_eq!(f.evidence["lines_added"], "3");

        // Of a first one that did not show all of its lines this is still said.
        let many = |n: usize| {
            (0..n)
                .map(|i| format!("+ step {}\n", i))
                .collect::<String>()
        };
        let one = many(20) + "(30 more changed lines are not shown)";
        let mut h = vec![change("a", one, 50), change("a", two.into(), 2)];
        one_each(&mut h);
        let f = &h[0].finding;
        assert_eq!(f.evidence["lines_added"], "52");
        assert_eq!(f.changed_lines.lines().count(), 23);
        assert!(f
            .changed_lines
            .ends_with("(30 more changed lines are not shown)"));
        // What both have counts once, shown or not.
        let one = many(10) + "+ gone\n(40 more changed lines are not shown)";
        let two = many(10) + "(40 more changed lines are not shown)";
        let mut h = vec![change("a", one, 51), change("a", two, 50)];
        one_each(&mut h);
        let f = &h[0].finding;
        assert_eq!(f.evidence["lines_added"], "51");
        assert!(f.changed_lines.starts_with("+ gone\n+ step 0\n"));
        // Long lines of the one that is gone leave the end of what is there.
        let long = |c: &str| {
            (0..19)
                .map(|_| format!("+ {}\n", c.repeat(160)))
                .collect::<String>()
        };
        let two = long("b") + "+ run this";
        let mut h = vec![change("a", long("a"), 19), change("a", two, 20)];
        one_each(&mut h);
        let f = &h[0].finding;
        assert_eq!(f.evidence["lines_added"], "39");
        let shown = f
            .changed_lines
            .lines()
            .filter(|l| l.starts_with('+'))
            .count();
        assert!(f.changed_lines.contains("\n+ run this\n") && f.changed_lines.len() < 3600);
        assert!(f.changed_lines.ends_with(&format!(
            "({} more changed lines are not shown)",
            39 - shown
        )));

        // Who owns it is said by the first alone.
        let mut one = change("a", "+ x".into(), 1);
        one.finding = one
            .finding
            .ev("old_owner", "root (0)")
            .ev("new_owner", "501");
        let mut h = vec![one, change("b", "+ y".into(), 1)];
        one_each(&mut h);
        assert_eq!(h[0].finding.evidence["new_owner"], "501");

        // Configuration management wrote to it after somebody else, or before.
        let puppet = |old: &str| {
            let mut h = change(old, "+ # managed".into(), 1);
            h.finding.expected = true;
            h.finding.title += " (by Puppet, allowed configuration management)";
            h.finding = h
                .finding
                .ev("config_management", "Puppet")
                .ev("writer", "puppet");
            h
        };
        let mut other = change("a", "+ run this".into(), 1);
        other.finding = other.finding.ev("writer", "vi");
        for mut h in [
            vec![other.clone(), puppet("b")],
            vec![puppet("0"), other.clone()],
        ] {
            one_each(&mut h);
            let f = &h[0].finding;
            assert!(!f.expected && !f.title.contains("Puppet"), "{}", f.title);
            assert!(f.changed_lines.contains("+ run this") && f.changed_lines.contains("managed"));
            assert!(!f.evidence.contains_key("config_management"));
            assert_eq!(f.evidence["writer"], "vi");
        }

        // The reason that is known, not a guess.
        let mut one = change("a", "+ x".into(), 1);
        one.finding = one
            .finding
            .ev("not_config_management", "vim (pid 42) also wrote to it");
        let mut h = vec![one, puppet("b")];
        one_each(&mut h);
        let f = &h[0].finding;
        assert!(f.evidence["not_config_management"].starts_with("vim"));
        // Found as the agent started: nothing to act on, but not Puppet's.
        let mut one = change("a", "+ x".into(), 1);
        one.finding.expected = true;
        one.finding = one.finding.ev(NOTICED, "as the agent started");
        let mut h = vec![one, puppet("b")];
        one_each(&mut h);
        let f = &h[0].finding;
        assert!(f.expected && f.evidence.contains_key(NOTICED));
        assert!(!f.title.contains("Puppet") && !f.evidence.contains_key("config_management"));

        // However much the other one wrote.
        let much = vec!["+ # x".repeat(20); 60].join("\n");
        for (one, two) in [("+ run this", much.as_str()), (much.as_str(), "+ run this")] {
            let mut h = vec![change("a", one.into(), 1), change("b", two.into(), 1)];
            one_each(&mut h);
            let l = &h[0].finding.changed_lines;
            assert!(l.lines().any(|l| l == "+ run this"), "{}", l);
            assert!(l.chars().count() < 3700);
            assert!(l.contains("more changed lines are not shown"));
        }
    }

    #[test]
    fn a_new_program_that_was_started_is_one_finding() {
        let p = host("one-finding");
        let (one, two) = (put(&p, "usr/bin/a", "x"), put(&p, "usr/bin/b", "x"));
        let root = p.root.clone();
        let around = around(&[]);
        let mut a = Asker::new(p);
        let twice = |a: &mut Asker, kind, file: &Path, s| {
            let mut h = held(kind, &file.to_string_lossy(), "755");
            h.finding.severity = s;
            a.twice(&h, &around)
        };
        use Severity::{High, Medium};
        assert!(!twice(&mut a, Kind::Started, &one, Medium));
        assert!(twice(&mut a, Kind::NewProgram, &one, Medium));
        assert!(!twice(&mut a, Kind::NewProgram, &one, High));
        assert!(!twice(&mut a, Kind::Program, &one, Medium));
        assert!(!twice(&mut a, Kind::NewProgram, &two, Medium));
        assert!(twice(&mut a, Kind::Started, &two, Medium));
        // Removed, and put there again.
        std::fs::remove_file(&one).unwrap();
        std::fs::write(&one, "another one").unwrap();
        assert!(!twice(&mut a, Kind::Started, &one, Medium));
        // One of the rules may be set so that nobody hears of it.
        a.either = false;
        assert!(!twice(&mut a, Kind::NewProgram, &one, Medium));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn while_a_package_manager_is_at_work() {
        let (mut p, ssh) = with_ssh("busy");
        let busy = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let b = busy.clone();
        p.busy = Box::new(move || b.load(std::sync::atomic::Ordering::Relaxed));
        let own = put(&p, "usr/bin/own", "x");
        let own2 = put(&p, "usr/bin/own2", "x");
        let root = p.root.clone();
        let around = around(&[]);
        let mut a = Asker::new(p);
        let new = |f: &Path| held(Kind::NewProgram, &f.to_string_lossy(), "755");
        // The first pass does not wait for it to end, and does not report
        // what may be on record soon.
        let mut h = vec![new(&ssh), new(&own)];
        let start = Instant::now();
        assert!(a.at_once(&mut h, &around).is_empty());
        assert!(start.elapsed() < Duration::from_secs(5));
        assert_eq!(h.len(), 1);
        // It comes later, and is not acted on then either.
        busy.store(false, std::sync::atomic::Ordering::Relaxed);
        let f = answered(&mut a, &mut h, &around);
        assert_eq!(f.len(), 1);
        assert!(f[0].expected && f[0].evidence[NOTICED].contains("started"));
        // What there is an answer for right away is part of the first pass.
        let mut h = vec![new(&own2)];
        let f = a.at_once(&mut h, &around);
        assert!(f.len() == 1 && !f[0].expected, "{:?}", f);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn names_with_any_bytes_can_be_saved() {
        use std::os::unix::ffi::OsStrExt;
        let odd = std::ffi::OsStr::from_bytes(b"/tmp/a\xfe\\x41\\b \xc3\xa4");
        let h = Held::new(
            Finding::new("x", Severity::Low, "x".to_string()),
            odd.into(),
            Kind::Hook,
        );
        let text = serde_json::to_string(&h).unwrap();
        let back: Held = serde_json::from_str(&text).unwrap();
        assert_eq!(back.file, h.file);
        assert_eq!(named(Path::new("/usr/bin/ssh")), "/usr/bin/ssh");
        assert_eq!(named(Path::new(odd)), "/tmp/a\\xfe\\x41\\b \u{e4}");
        for s in ["", "\\x", "\\xZZ", "a\\x4", "\\x\u{e4}"] {
            assert_eq!(unescaped(s), PathBuf::from(s), "{:?}", s);
        }
    }

    #[test]
    fn one_user_cannot_hide_what_others_do() {
        let homes = [PathBuf::from("/root"), PathBuf::from("/home/alice")];
        let around = around(&homes);
        let mut found: Vec<Held> = (0..16)
            .map(|i| {
                let name = format!("/home/alice/{}{:03}", "b".repeat(190), i);
                held(Kind::Setuid, &name, "4755")
            })
            .collect();
        for f in ["/opt/s/t/rootsh", "/root/x"] {
            found.push(held(Kind::Setuid, f, "4755"));
        }
        let found = found.into_iter().map(|h| (around.whose(&h), h)).collect();
        let f = together(found);
        let titles: Vec<&str> = f.iter().map(|f| f.title.as_str()).collect();
        assert_eq!(f.len(), 3, "{:?}", titles);
        assert!(titles.contains(&"changed: /opt/s/t/rootsh"));
        let alice = f.iter().find(|f| f.title.contains("alice")).unwrap();
        assert!(alice.title.ends_with("(+15 more)"));
        let files = &alice.evidence["files"];
        assert!(
            files.contains(" more (all of them") && files.contains("log"),
            "{}",
            files
        );
        // The system's own directories come first.
        let mut many: Vec<Held> = (0..50)
            .map(|i| held(Kind::NewProgram, &format!("/opt/a{}", i), "755"))
            .collect();
        many.push(held(Kind::NewProgram, "/usr/bin/zz", "755"));
        let f = together(many.into_iter().map(|h| (Whose::System, h)).collect());
        assert!(f[0].title.contains("/usr/bin/zz"));
        assert!(f[0].evidence["files"].starts_with("/usr/bin/zz, "));
    }

    #[test]
    fn at_a_stop_all_is_told_together() {
        let around = around(&[]);
        let held: Vec<Held> = (0..1900)
            .map(|i| held(Kind::NewProgram, &format!("/usr/bin/zz{}", i), "755"))
            .collect();
        let f = unchecked(held.iter(), &around);
        assert_eq!(f.len(), 1);
        assert!(f[0].detail.contains("had not been read yet"));
        assert_eq!(f[0].severity, Severity::Medium);
    }

    #[test]
    fn diverted_files() {
        let p = host("divert");
        let man = put(&p, "usr/bin/man", "stub");
        let real = put(&p, "usr/bin/man.REAL", "hello");
        let zcat = put(&p, "usr/bin/zcat", "hello");
        let gzip = put(&p, "usr/bin/zcat.gzip", "changed");
        let sums = |of: &str| format!("{}  usr/bin/{}\n", HELLO, of);
        let i = "var/lib/dpkg/info";
        put(&p, &format!("{}/man-db.md5sums", i), &sums("man"));
        put(&p, &format!("{}/man-db.list", i), "/.\n/usr/bin/man\n");
        put(&p, &format!("{}/zutils.md5sums", i), &sums("zcat"));
        put(&p, &format!("{}/gzip.md5sums", i), &sums("zcat"));
        put(
            &p,
            "var/lib/dpkg/diversions",
            "/usr/bin/man\n/usr/bin/man.REAL\n:\n/usr/bin/zcat\n/usr/bin/zcat.gzip\nzutils\n",
        );
        let k = looked_up(&p, &[&man, &real, &zcat, &gzip]);
        let ships = |n: &str| Known::Ships {
            package: n.into(),
            mode: None,
        };
        assert_eq!(k[&man], Known::Diverted, "nobody says what it should be");
        assert_eq!(k[&real], ships("man-db (dpkg)"));
        assert_eq!(k[&zcat], ships("zutils (dpkg)"));
        let gzip_s = Known::Differs {
            package: "gzip (dpkg)".into(),
        };
        assert_eq!(k[&gzip], gzip_s);
        std::fs::remove_dir_all(&p.root).unwrap();
    }

    #[test]
    fn installed_by_pip() {
        let p = host("pip");
        put(&p, "var/lib/dpkg/info/apt.list", "/.\n");
        let python = put(&p, "usr/bin/python3", "x");
        let script = format!("#!{}\nhello\n", python.display());
        let good = put(&p, "usr/local/bin/http", &script);
        let bad = put(&p, "usr/local/bin/https", &format!("{}more\n", script));
        let own = put(&p, "usr/local/bin/own", &script);
        let sum = Sha256::digest(script.as_bytes());
        // (base64, as pip writes it)
        const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut text = String::new();
        for c in sum.chunks(3) {
            let n = c.iter().fold(0u32, |n, b| n << 8 | *b as u32) << (8 * (3 - c.len()));
            for i in 0..=c.len() {
                text.push(ABC[(n >> (18 - 6 * i) & 63) as usize] as char);
            }
        }
        put(
            &p,
            "usr/local/lib/python3.11/dist-packages/httpie-3.2.dist-info/RECORD",
            &format!(
                "../../../bin/http,sha256={},9\n../../../bin/https,sha256={},9\nhttpie/x.py,,\n",
                text, text
            ),
        );
        let k = looked_up(&p, &[&good, &bad, &own]);
        // (Only root's records count. In this test they are the user's.)
        if crate::util::is_admin() || !cfg!(target_os = "linux") {
            let pip = Known::Pip {
                package: "httpie-3.2".into(),
                over: None,
            };
            assert_eq!(k[&good], pip);
        }
        assert_eq!(k[&bad], Known::Unowned, "changed afterwards");
        assert_eq!(k[&own], Known::Unowned);
        std::fs::remove_dir_all(&p.root).unwrap();
    }

    #[test]
    fn only_what_may_be_a_package_s_is_read() {
        let (p, ssh) = with_ssh("size");
        // rpm says how long the file is; one of another length is not read.
        let r = Record {
            size: Some(5),
            ..Record::new("ssh (rpm)".into(), Sum::Md5(HELLO.into()))
        };
        let at = |r: &Record| compared(&p, &ssh, &ssh, std::slice::from_ref(r), true).1;
        assert!(matches!(at(&r), Known::Ships { .. }));
        std::fs::write(&ssh, "hello, world").unwrap();
        assert!(matches!(at(&r), Known::Differs { .. }));
        std::fs::remove_dir_all(&p.root).unwrap();
    }

    #[test]
    fn a_second_system_in_a_directory() {
        let p = host("chroot");
        put(&p, "var/lib/dpkg/info/apt.list", "/.\n");
        let own = put(&p, "srv/c/usr/bin/sudo", "hello");
        let evil = put(&p, "srv/c/usr/bin/su", "hello");
        let named_otherwise = put(&p, "srv/c/usr/bin/x", "hello");
        put(&p, "srv/c/var/lib/dpkg/status", "Package: sudo\n");
        put(
            &p,
            "srv/c/var/lib/dpkg/info/sudo.md5sums",
            &format!("{}  usr/bin/sudo\n{}  usr/bin/x\n", HELLO, HELLO),
        );
        let near = Places::default();
        let of = |f: &Path| second_system(&p, f, f, &Known::Unowned, &near).0;
        if crate::util::is_admin() {
            let system = p.root.join("srv/c");
            assert_eq!(of(&own), Known::Another { system });
        }
        assert_eq!(of(&evil), Known::Unowned);
        assert_eq!(of(&named_otherwise), Known::Unowned);
        std::fs::remove_dir_all(&p.root).unwrap();
    }
}
