//! Log files: emptied, shortened, rewritten or deleted, and not rotated.
//!
//! A log only ever gets longer. When it is rotated, its old content is in
//! another file next to it afterwards. So what is looked for is content that
//! is nowhere any more.

use super::super::places::{self, Places};
use super::super::Book;
use super::rotation::{self, Named, Rotation};
use super::LOG_RULE;
use crate::detect::procs::Captured;
use crate::util::clip;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::BuildHasher;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tripvex_common::{Finding, ProcInfo, Severity};

/// Logs that are watched, in all and in one directory. Those of services and
/// users have fewer places, so that they cannot take those of all others.
const MAX_LOGS: usize = 8000;
const MAX_IN_DIR: usize = 4000;
const MAX_OTHERS: usize = 2000;
const MAX_IN_OTHERS_DIR: usize = 1000;
/// Names that are read: in one directory and in all.
const MAX_NAMES: usize = 20_000;
const MAX_ALL_NAMES: usize = 200_000;
const MAX_DIRS: usize = 1000;
const MAX_DEPTH: usize = 3;
/// For as long as this, one pass looks at directories, and into logs.
const LOOKING: Duration = Duration::from_secs(3);
const READING: Duration = Duration::from_millis(200);
/// Of a log, so much at its beginning and at its end is compared.
const SAMPLE: u64 = 4096;
/// A log that somebody renamed is followed for this long.
const FOLLOWED: Duration = Duration::from_secs(3600);
const MAX_FOLLOWED: usize = 200;
/// So many are reported one by one, more as one finding.
const ONE_BY_ONE: usize = 4;
const DAY: u64 = 86_400;

/// Device and number of a file.
type Id = (u64, u64);

#[derive(Clone, Copy, Debug, PartialEq)]
struct Stat {
    id: Id,
    size: u64,
    mtime: (i64, i64),
    uid: u32,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Is {
    File(Stat),
    Dir(u32),
    /// A link or a device.
    Else,
    Gone,
    Unknown,
}

fn look_at(p: &Path) -> Is {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match places::stat(p) {
            Ok(m) if m.is_file() => Is::File(Stat {
                id: (m.dev(), m.ino()),
                size: m.size(),
                mtime: (m.mtime(), m.mtime_nsec()),
                uid: m.uid(),
            }),
            Ok(m) if m.is_dir() => Is::Dir(m.uid()),
            Ok(_) => Is::Else,
            Err(e) if crate::detect::fim::gone(&e) => Is::Gone,
            Err(_) => Is::Unknown,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = p;
        Is::Unknown
    }
}

#[derive(Clone, Debug)]
struct Log {
    stat: Stat,
    /// Seen to get longer: something appends to it.
    grew: u32,
    /// Seen to be another file than before, which was not left anywhere.
    /// More often than it got longer: it is replaced each time, and no log.
    anew: u32,
    /// In a directory that belongs to root.
    roots: bool,
    /// Its size when the sample was taken, and that.
    sample: Option<(u64, u64)>,
}

impl Log {
    fn new(stat: Stat, roots: bool) -> Log {
        Log {
            stat,
            grew: 0,
            anew: 0,
            roots,
            sample: None,
        }
    }
}

/// A log that was renamed, and not by a rotation.
struct Renamed {
    from: PathBuf,
    to: PathBuf,
    old: Log,
    at: Instant,
}

#[derive(Default)]
pub struct Logs {
    seen: BTreeMap<PathBuf, Log>,
    learned: bool,
    scanned: Option<Instant>,
    rotations: Vec<Rotation>,
    renamed: Vec<Renamed>,
    /// Scans for which a package manager still counts as just finished.
    packages: u8,
    keys: RandomState,
    /// Said once: not all of them are watched.
    warned: bool,
}

/// What a scan needs to know.
pub struct Look<'a> {
    pub root: &'a Path,
    pub places: &'a Places,
    /// A package manager is at work: it removes the logs of what it removes.
    pub busy: bool,
    /// `log.truncated` reports a login log that is emptied in place.
    pub logins: bool,
    pub now: u64,
}

// ------------------------------------------------------------------- names

fn name_of(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Directories with something else in them than logs of this host that only
/// get longer.
fn left_alone(dir: &str) -> bool {
    matches!(
        dir,
        "journal"
            | "pods"
            | "containers"
            | "installer"
            | "anaconda"
            | "sysstat"
            | "sa"
            | "unattended-upgrades"
    )
}

/// Files that are no logs in the sense that they only get longer.
fn other(dir: &Path, name: &str) -> bool {
    const NAMES: &[&str] = &[
        "wtmp.db",
        "faillog",
        "tallylog",
        "dmesg",
        "boot.log",
        "boot",
        "bootstrap.log",
        "lastlog2.db",
        "README",
    ];
    const ENDS: &[&str] = &[
        ".index", ".idx", ".db", ".tdb", ".sqlite", ".rrd", ".pid", ".lock", ".state", ".status",
        ".tmp", ".swp", ".html", ".xml",
    ];
    NAMES.contains(&name)
        || ENDS.iter().any(|e| name.ends_with(e))
        || rotated_name(name)
        // PostgreSQL can name them by the day or the hour, and starts over.
        || dir.to_string_lossy().contains("postgres") && {
            let n = part_of_date(name);
            n.len() <= 2 && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
        }
        || (name.starts_with("sa") && name[2..].bytes().all(|b| b.is_ascii_digit()))
}

const PACKED: &[&str] = &[
    ".gz", ".xz", ".bz2", ".zst", ".lz4", ".Z", ".tgz", ".zip", ".lzo", ".lzma", ".br", ".7z",
];

/// The last word of a name before `.log` and the like.
fn part_of_date(name: &str) -> &str {
    let n = [".log", ".csv", ".json", ".txt"]
        .iter()
        .find_map(|e| name.strip_suffix(e))
        .unwrap_or(name);
    n.rsplit(['.', '-', '_']).next().unwrap_or("")
}

/// An older log, which goes away by itself: x.1, x.2.gz, x-20261230, x.old.
/// Or one of a series that starts over: x-Mon.log.
fn rotated_name(name: &str) -> bool {
    if PACKED.iter().any(|e| name.ends_with(e))
        || name.ends_with(".old")
        || name.ends_with(".O")
        || name.ends_with('~')
    {
        return true;
    }
    let tail = name.rsplit(['.', '-', '_']).next().unwrap_or("");
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    // access_log.2026-12-30, app-2026-12-30.log
    if digits(tail) || name.bytes().filter(u8::is_ascii_digit).count() >= 6 {
        return true;
    }
    const DAYS: &[&str] = &[
        "monday",
        "tuesday",
        "wednesday",
        "thursday",
        "friday",
        "saturday",
        "sunday",
        "january",
        "february",
        "march",
        "april",
        "may",
        "june",
        "july",
        "august",
        "september",
        "october",
        "november",
        "december",
    ];
    let day = part_of_date(name).to_ascii_lowercase();
    // (Not mon.log, which has nothing before it.)
    !name.to_ascii_lowercase().starts_with(&day)
        && DAYS
            .iter()
            .any(|d| day == *d || day.len() == 3 && d.starts_with(&day))
}

/// The login logs that `log.truncated` watches.
fn of_logins(name: &str) -> bool {
    matches!(name, "auth.log" | "secure")
}

/// Records of who was logged in: written at the end only. (`lastlog` has a
/// place for each user, which is written again and again.)
fn of_records(name: &str) -> bool {
    matches!(name, "wtmp" | "btmp")
}

/// The system's own logs. No package removes them.
fn of_the_system(name: &str) -> bool {
    of_logins(name) || of_records(name) || matches!(name, "messages" | "syslog" | "lastlog")
}

fn called_log(name: &str) -> bool {
    name.contains("log") || name.ends_with(".out") || name.ends_with(".err")
}

/// A daemon's own log: that one gets longer until it is rotated, also when
/// that has not been seen yet.
fn of_a_daemon(path: &Path) -> bool {
    let (p, name) = (path.to_string_lossy(), name_of(path));
    called_log(&name)
        && [
            "/apache2/",
            "/httpd/",
            "/nginx/",
            "/audit/",
            "/mysql/",
            "/mariadb/",
            "/postgresql/",
            "/squid/",
            "/samba/",
            "/exim4/",
            "/caddy/",
            "/lighttpd/",
            "/tomcat",
        ]
        .iter()
        .any(|d| p.contains(d))
        || of_the_system(&name)
        || matches!(
            &*name,
            "mail.log"
                | "mail.info"
                | "mail.warn"
                | "mail.err"
                | "maillog"
                | "kern.log"
                | "cron"
                | "cron.log"
                | "daemon.log"
                | "user.log"
                | "debug"
                | "spooler"
                | "dpkg.log"
                | "yum.log"
                | "dnf.log"
                | "fail2ban.log"
                | "ufw.log"
                | "firewalld"
                | "sudo.log"
                | "vsftpd.log"
                | "mysqld.log"
        )
}

/// What the names of the older logs of this one start with.
fn stem(name: &str) -> &str {
    [".log", ".csv", ".json", ".txt"]
        .iter()
        .find_map(|e| name.strip_suffix(e))
        .filter(|s| !s.is_empty())
        .unwrap_or(name)
}

fn starts_like(name: &str, stems: &BTreeSet<String>) -> bool {
    stems.contains(name)
        || name
            .char_indices()
            .any(|(i, c)| !c.is_alphanumeric() && stems.contains(&name[..i]))
}

/// An archive that may hold any log of its directory.
fn archive(name: &str) -> bool {
    [".tar", ".tgz", ".zip", ".7z"]
        .iter()
        .any(|e| name.ends_with(e))
        || name.contains(".tar.")
}

// ---------------------------------------------------------------- judgment

/// What became of a log that has to be explained.
fn change(name: &str, old: &Stat, now: &Is, logins: bool) -> Option<&'static str> {
    let now = match now {
        Is::File(s) => s,
        Is::Gone => return Some("deleted"),
        Is::Else | Is::Dir(_) => return Some("replaced by something else"),
        Is::Unknown => return None,
    };
    let same = now.id == old.id;
    if same && of_logins(name) && logins {
        return None;
    }
    if now.size == 0 {
        return Some("emptied");
    }
    if now.size < old.size {
        // Written anew, and shorter: lines were taken out.
        return Some(if same {
            "cut short"
        } else {
            "replaced by a shorter one"
        });
    }
    if !same {
        return Some("written anew");
    }
    (of_records(name) && now.size == old.size && now.mtime != old.mtime)
        .then_some("changed: a record in it was overwritten")
}

/// Is what the log held in this other file now? Only one that is as large as
/// the log was counts, or a compressed one that can hold as much.
fn is_copy(q: &Path, s: &Stat, old: &Stat, known: bool) -> bool {
    let name = name_of(q);
    // (An older one from the last rotation is not it.)
    if s.size == 0 || s.mtime.0 + 2 < old.mtime.0 {
        return false;
    }
    if PACKED.iter().any(|e| name.ends_with(e)) {
        return holds(q, s.size, old.size);
    }
    s.size >= old.size && (rotated_name(&name) || !known)
}

/// Can this compressed file hold so many bytes?
fn holds(q: &Path, size: u64, want: u64) -> bool {
    const STARTS: &[&[u8]] = &[
        b"\xfd7zXZ",
        b"BZh",
        b"\x28\xb5\x2f\xfd",
        b"\x04\x22\x4d\x18",
        b"\x1f\x9d",
        b"PK\x03\x04",
        b"\x89LZO",
        b"\x5d\x00\x00",
        b"7z\xbc\xaf",
    ];
    // (Repeated lines pack well, but not without end.)
    let enough = size.saturating_mul(2000) >= want;
    if q.extension().is_some_and(|e| e == "br") {
        return enough; // which has no mark
    }
    let Some(mut f) = places::open(q) else {
        return false;
    };
    let mut head = [0u8; 6];
    if f.read_exact(&mut head).is_err() {
        return false;
    }
    if !head.starts_with(b"\x1f\x8b") {
        return enough && STARTS.iter().any(|s| head.starts_with(s));
    }
    // gzip says at its end how much it was (of the last part, if there are
    // several, and only up to 4 GiB).
    let mut tail = [0u8; 4];
    let said = f.seek(SeekFrom::End(-4)).is_ok() && f.read_exact(&mut tail).is_ok();
    said && u64::from(u32::from_le_bytes(tail)) >= want
        || enough && (want >= 1 << 32 || size >= want / 20)
}

/// What a file has at its beginning and just before `size`: in a log, that
/// stays as it is.
fn sample(p: &Path, size: u64, keys: &RandomState) -> Option<u64> {
    let mut f = places::open(p)?;
    let mut b = Vec::new();
    let n = size.min(SAMPLE);
    (&mut f).take(n).read_to_end(&mut b).ok()?;
    if size > SAMPLE {
        f.seek(SeekFrom::Start(size - n)).ok()?;
        (&mut f).take(n).read_to_end(&mut b).ok()?;
    }
    let whole = b.len() as u64 == if size > SAMPLE { 2 * n } else { n };
    whole.then(|| keys.hash_one(&b))
}

/// Logs that are read to see whether they were changed inside. (Where each
/// look at the kernel's audit log is itself a record in it, not that one.)
fn sampled(p: &Path) -> bool {
    !p.parent().is_some_and(|d| d.ends_with("audit")) && name_of(p) != "lastlog"
}

/// Has this been reported, and is it what happens to this file anyway? Some
/// jobs and programs start their log anew each time. Notes it.
fn usual(told: &mut Book, p: &Path, daemon: bool, now: u64) -> bool {
    let name = clip(&p.to_string_lossy(), 400);
    let mut before = None;
    if let Some(i) = told
        .seen
        .iter()
        .position(|s| s.rsplitn(3, ' ').nth(2) == Some(&name))
    {
        let s = told.seen.remove(i).unwrap_or_default();
        let mut w = s.rsplit(' ').map(|n| n.parse::<u64>().unwrap_or(0));
        before = Some((w.next().unwrap_or(0), w.next().unwrap_or(0)));
    }
    let (mut times, mut quiet) = (0, false);
    if let Some((last, n)) = before {
        let age = now.abs_diff(last);
        // Once a month at least, or it is no habit.
        if age < 35 * DAY {
            times = n;
            // A daemon's log is cleared by whoever has something to hide: so
            // that is one only at the same time of another day.
            let same_time = age > DAY / 2 && {
                let off = age % DAY;
                off.min(DAY - off) < 5400
            };
            quiet = !daemon || same_time || n >= 3;
        }
    }
    if !quiet {
        times += 1;
    }
    told.learn(format!("{} {} {}", name, times, now));
    quiet
}

/// One thing to report: a log, or a directory with all that was in it.
struct Item {
    path: PathBuf,
    how: String,
    /// With their sizes.
    logs: Vec<(PathBuf, u64)>,
    roots: bool,
}

struct Lost {
    path: PathBuf,
    how: String,
    old: Log,
    /// The directory that went with it.
    dir: Option<PathBuf>,
}

/// What is found on the way through the directories.
#[derive(Default)]
struct Found {
    new: Vec<(PathBuf, Log)>,
    /// Where the files with a wanted number are.
    at: HashMap<u64, Vec<PathBuf>>,
    copies: Vec<PathBuf>,
    /// Directories of which not all was read.
    cut: BTreeSet<PathBuf>,
    /// Some were not read at all: of root's, or only of others.
    ended_in: Option<bool>,
}

impl Found {
    /// Were some left out that this log could be in? Root's come first, so
    /// that nobody else can hide one of those.
    fn ended(&self, roots: bool) -> bool {
        self.ended_in.is_some_and(|r| r || !roots)
    }
}

/// A directory with logs, as it is now.
#[derive(Clone)]
enum DirIs {
    There,
    Gone(PathBuf),
    /// A link leads there.
    At(PathBuf),
    Unknown,
}

fn dir_is(root: &Path, dir: &Path, places: &Places) -> DirIs {
    let mut cur = root.to_path_buf();
    for c in dir.strip_prefix(root).unwrap_or(dir).components() {
        cur.push(c);
        if !places.near(root, &cur) {
            return DirIs::Unknown;
        }
        match look_at(&cur) {
            Is::Dir(_) => {}
            Is::Unknown => return DirIs::Unknown,
            Is::Gone | Is::File(_) => return DirIs::Gone(cur),
            Is::Else => {
                let near = places::leads_to(&cur)
                    .is_ok_and(|to| !to.is_absolute() || places.near(root, &to));
                return match places.real(root, dir) {
                    Some(d) => DirIs::At(d),
                    None if near => DirIs::Gone(cur),
                    None => DirIs::Unknown,
                };
            }
        }
    }
    DirIs::There
}

impl Logs {
    /// What started since the last pass, and what is running.
    pub fn started<'a>(&mut self, new: impl Iterator<Item = &'a Captured>, running: &[ProcInfo]) {
        for c in new {
            if self.rotations.len() < 32 {
                self.rotations.extend(rotation::of(&c.p));
            }
            if rotation::changes_packages(&c.p) {
                self.packages = 2;
            }
        }
        for r in self.rotations.iter_mut().filter(|r| r.ended.is_none()) {
            if !running.iter().any(|p| (p.pid, p.start) == (r.pid, r.start)) {
                r.ended = Some(Instant::now());
            }
        }
    }

    pub fn scan(&mut self, look: &Look, told: &mut Book) -> Vec<Finding> {
        let Some(root) = look.places.real(Path::new("/"), look.root) else {
            return Vec::new();
        };
        // What rotated until a minute before the last look explains nothing
        // that happened since.
        let since = self.scanned.replace(Instant::now());
        self.rotations.retain(|r| match (r.ended, since) {
            (Some(e), Some(s)) => e + Duration::from_secs(60) > s,
            _ => true,
        });
        if look.busy {
            self.packages = 2;
        }

        // (In this order: a log that is renamed in between is found later.)
        let (mut next, mut lost) = self.known(&root, look);
        let lost_from: Vec<usize> = self.follow(look.places);
        let mut wanted: BTreeSet<u64> = lost.iter().map(|l| l.old.stat.id.1).collect();
        let mut stems: BTreeSet<String> = lost
            .iter()
            .map(|l| stem(&name_of(&l.path)).to_string())
            .collect();
        for i in &lost_from {
            wanted.insert(self.renamed[*i].old.stat.id.1);
            stems.insert(stem(&name_of(&self.renamed[*i].from)).to_string());
        }
        let found = self.walk(&root, look.places, &next, &wanted, &stems);

        let names = if lost.is_empty() || self.rotations.is_empty() {
            Named::default()
        } else {
            rotation::named(&self.rotations, look.places, (&root, look.root))
        };
        // It renames only while it runs. (That it ended is seen a pass later.)
        let just = self.rotations.iter().any(|r| match (r.ended, since) {
            (Some(e), Some(s)) => e + Duration::from_secs(2) > s,
            _ => true,
        });
        lost.retain(|l| self.unexplained(l, &found, just.then_some(&names)));
        lost.extend(self.renamed_and_gone(&lost_from, &found));
        // (Not when that empties everything.)
        let excused = |l: &Lost| l.dir.is_none() && names.takes(&l.path);
        if lost.iter().filter(|l| excused(l)).count() <= ONE_BY_ONE {
            lost.retain(|l| !excused(l));
        }
        for (p, l) in found.new {
            next.entry(p).or_insert(l);
        }
        for l in &lost {
            if let Some(log) = next.get_mut(&l.path) {
                log.anew += u32::from(log.stat.id != l.old.stat.id);
            }
        }
        self.seen = next;
        let recent = self.packages > 0;
        self.packages = self.packages.saturating_sub(1);
        if !std::mem::replace(&mut self.learned, true) {
            return Vec::new();
        }
        report(lost, look, recent, told)
    }

    /// Those that are known already, one by one: how they are now, and which
    /// of them lost something.
    fn known(&self, root: &Path, look: &Look) -> (BTreeMap<PathBuf, Log>, Vec<Lost>) {
        let mut dirs: HashMap<PathBuf, DirIs> = HashMap::new();
        let (mut next, mut lost) = (BTreeMap::new(), Vec::new());
        let started = Instant::now();
        for (p, old) in &self.seen {
            let (name, dir) = (name_of(p), p.parent().unwrap_or(root));
            let is = dirs
                .entry(dir.to_path_buf())
                .or_insert_with(|| dir_is(root, dir, look.places))
                .clone();
            let mut gone_with = None;
            let now = match is {
                DirIs::There => look_at(p),
                DirIs::Unknown => Is::Unknown,
                DirIs::Gone(d) => {
                    gone_with = Some(d);
                    Is::Gone
                }
                // Moved to another disk, and a link left in its place.
                DirIs::At(d) => match look_at(&d.join(&name)) {
                    Is::File(s) if s.size >= old.stat.size => continue,
                    _ => Is::Gone,
                },
            };
            // (A status file gets longer and shorter all the time.)
            let is_log = of_a_daemon(p)
                || old.grew > 0 && (called_log(&name) || old.grew > 3 && old.anew == 0);
            let counts = old.stat.size > 0 && is_log && old.anew <= old.grew;
            let mut how = change(&name, &old.stat, &now, look.logins).filter(|_| counts);
            if now == Is::Else && how.is_some() {
                // Moved as well, unless the link leads nowhere.
                let to = look.places.real(root, p).map(|t| look_at(&t));
                if matches!(to, Some(Is::File(s)) if s.size >= old.stat.size) {
                    how = None;
                }
            }
            if let Is::File(s) = now {
                let mut log = old.clone();
                log.stat = s;
                if s.id != old.stat.id {
                    log.sample = None;
                } else if s.size > old.stat.size {
                    log.grew = log.grew.saturating_add(1);
                }
                let changed = s.size != old.stat.size || s.mtime != old.stat.mtime;
                if !counts && !called_log(&name) && s.size < old.stat.size {
                    log.anew = log.anew.saturating_add(1);
                }
                if how.is_some() {
                    log.sample = None;
                } else if counts
                    && sampled(p)
                    && (changed || log.sample.is_none())
                    && started.elapsed() < READING
                {
                    if let Some((size, was)) = log.sample {
                        if sample(p, size, &self.keys).is_some_and(|is| is != was) {
                            // (A job that writes its file anew also gets here.)
                            if old.grew > 2 || of_a_daemon(p) {
                                how = Some("edited in place");
                            } else {
                                log.anew = log.anew.saturating_add(1);
                            }
                        }
                    }
                    log.sample = sample(p, s.size, &self.keys).map(|h| (s.size, h));
                }
                next.insert(p.clone(), log);
            } else if now == Is::Unknown {
                next.insert(p.clone(), old.clone());
            }
            if let Some(how) = how {
                lost.push(Lost {
                    path: p.clone(),
                    how: how.into(),
                    old: old.clone(),
                    dir: gone_with,
                });
            }
        }
        (next, lost)
    }

    /// Of the renamed ones, those that are not where they were.
    fn follow(&mut self, places: &Places) -> Vec<usize> {
        self.renamed.retain(|r| r.at.elapsed() < FOLLOWED);
        let there = |r: &Renamed| {
            !places.near(&r.from, &r.to)
                || matches!(look_at(&r.to), Is::File(s)
                    if s.id == r.old.stat.id && s.size >= r.old.stat.size)
        };
        (0..self.renamed.len())
            .filter(|i| !there(&self.renamed[*i]))
            .collect()
    }

    /// Through all directories, root's own first.
    fn walk(
        &mut self,
        root: &Path,
        places: &Places,
        known: &BTreeMap<PathBuf, Log>,
        wanted: &BTreeSet<u64>,
        stems: &BTreeSet<String>,
    ) -> Found {
        let started = Instant::now();
        let mut f = Found::default();
        let mut in_dir: HashMap<PathBuf, usize> = HashMap::new();
        for p in known.keys() {
            *in_dir.entry(p.parent().unwrap_or(root).into()).or_default() += 1;
        }
        let mut others = known.values().filter(|l| !l.roots).count();
        let mut all = known.len();
        let owner = match look_at(root) {
            Is::Dir(uid) => uid,
            _ => 0,
        };
        let (mut roots, mut rest) = (vec![(root.to_path_buf(), 0)], Vec::new());
        let (mut dirs, mut names) = (0, 0);
        let mut full = false;
        loop {
            let of_root = !roots.is_empty();
            let Some((dir, depth)) = roots.pop().or_else(|| rest.pop()) else {
                break;
            };
            dirs += 1;
            if dirs > MAX_DIRS || names > MAX_ALL_NAMES || started.elapsed() > LOOKING {
                f.ended_in = Some(of_root);
                full = true;
                break;
            }
            // (Still a directory, and no link to who knows where?)
            let Is::Dir(uid) = look_at(&dir) else {
                continue;
            };
            let ours = uid == 0 || uid == owner;
            let here = in_dir.entry(dir.clone()).or_default();
            let most = if ours { MAX_IN_DIR } else { MAX_IN_OTHERS_DIR };
            let entries = places::list(&dir).into_iter().flatten().flatten();
            for (i, e) in entries.enumerate() {
                if i >= MAX_NAMES {
                    f.cut.insert(dir.clone());
                    full = true;
                    break;
                }
                names += 1;
                let (p, Ok(t)) = (e.path(), e.file_type()) else {
                    continue;
                };
                let name = e.file_name().to_string_lossy().into_owned();
                if t.is_dir() {
                    if depth < MAX_DEPTH && !left_alone(&name) && places.near(root, &p) {
                        // (Whose it is only matters for the order.)
                        match look_at(&p) {
                            Is::Dir(u) if u == 0 || u == owner => roots.push((p, depth + 1)),
                            _ if rest.len() < MAX_DIRS => rest.push((p, depth + 1)),
                            _ => full = true,
                        }
                    }
                    continue;
                }
                if !t.is_file() {
                    continue;
                }
                let ino = e.number();
                if wanted.contains(&ino) {
                    f.at.entry(ino).or_default().push(p.clone());
                }
                if !stems.is_empty()
                    && f.copies.len() < MAX_NAMES
                    && (starts_like(&name, stems) || archive(&name))
                {
                    f.copies.push(p.clone());
                }
                if other(&dir, &name) || known.contains_key(&p) {
                    continue;
                }
                if *here >= most || all >= MAX_LOGS || !ours && others >= MAX_OTHERS {
                    full = true;
                    continue;
                }
                if let Is::File(s) = look_at(&p) {
                    *here += 1;
                    all += 1;
                    others += usize::from(!ours);
                    f.new.push((p, Log::new(s, ours)));
                }
            }
        }
        let far = places.left_out(root);
        if (full || far.is_some()) && !std::mem::replace(&mut self.warned, true) {
            match far {
                Some(m) if !full => crate::warn!("log files: {} is on a file system that may not answer, its logs are not watched", m.display()),
                _ => crate::warn!("log files: there are more below {} than can be watched ({} are): the others can be emptied unnoticed", root.display(), all),
            }
        }
        f
    }

    /// Is there no sign of the content left?
    fn unexplained(&mut self, l: &Lost, found: &Found, rotated: Option<&Named>) -> bool {
        let old = &l.old.stat;
        let in_place = matches!(&*l.how, "edited in place") || l.how.starts_with("changed");
        if in_place {
            return true;
        }
        for q in found.at.get(&old.id.1).into_iter().flatten() {
            let Is::File(s) = look_at(q) else {
                continue;
            };
            if s.id == old.id && s.size >= old.size && *q != l.path {
                let to = name_of(q);
                let usual = rotated_name(&to) && !PACKED.iter().any(|e| to.ends_with(e));
                if !usual || !rotated.is_some_and(|n| n.knows(&l.path)) {
                    self.note_renamed(l, q);
                }
                return false;
            }
        }
        let dir = l.path.parent().unwrap_or(&l.path);
        // (Where not all was read, it may be there all the same.)
        if (found.cut.contains(dir) || found.ended(l.old.roots)) && l.how != "emptied" {
            return false;
        }
        !self.copied(&l.path, old, &found.copies)
    }

    /// Next to it, in a directory below that, or where old logs are kept.
    fn copied(&self, path: &Path, old: &Stat, copies: &[PathBuf]) -> bool {
        let dir = path.parent().unwrap_or(path);
        let stems = BTreeSet::from([stem(&name_of(path)).to_string()]);
        copies.iter().filter(|q| *q != path).any(|q| {
            let at = q.parent().unwrap_or(q);
            let archives = at.components().any(|c| {
                let c = c.as_os_str().to_string_lossy().to_ascii_lowercase();
                ["arch", "old", "backup", "rotat", "hist"]
                    .iter()
                    .any(|w| c.starts_with(w))
            });
            let name = name_of(q);
            if !(at.starts_with(dir) || archives) || !(starts_like(&name, &stems) || archive(&name))
            {
                return false;
            }
            let Is::File(s) = look_at(q) else {
                return false;
            };
            let known = self.seen.get(q).is_some_and(|k| k.stat.id == s.id);
            is_copy(q, &s, old, known)
        })
    }

    fn note_renamed(&mut self, l: &Lost, to: &Path) {
        while self.renamed.len() >= MAX_FOLLOWED {
            // The oldest, of a service's or user's own before root's.
            let i = self.renamed.iter().position(|r| !r.old.roots).unwrap_or(0);
            self.renamed.remove(i);
        }
        self.renamed.push(Renamed {
            from: l.path.clone(),
            to: to.to_path_buf(),
            old: l.old.clone(),
            at: Instant::now(),
        });
    }

    /// Renamed first and deleted a little later is deleted as well.
    fn renamed_and_gone(&mut self, missing: &[usize], found: &Found) -> Vec<Lost> {
        let mut out = Vec::new();
        let mut done = Vec::new();
        for &i in missing {
            let r = &self.renamed[i];
            let old = &r.old.stat;
            let moved = found.at.get(&old.id.1).into_iter().flatten().find(
                |q| matches!(look_at(q), Is::File(s) if s.id == old.id && s.size >= old.size),
            );
            if let Some(q) = moved {
                self.renamed[i].to = q.clone();
                continue;
            }
            done.push(i);
            // Programs that rotate their logs themselves delete the oldest:
            // a newer one is left then.
            let newer = found.copies.iter().any(|q| {
                rotated_name(&name_of(q))
                    && *q != r.from
                    && q.parent() == r.to.parent()
                    && starts_like(
                        &name_of(q),
                        &BTreeSet::from([stem(&name_of(&r.from)).to_string()]),
                    )
                    && matches!(look_at(q), Is::File(s)
                        if s.size > 0 && s.id != old.id && s.mtime > old.mtime)
            });
            if newer
                || self.copied(&r.from, old, &found.copies)
                || self.copied(&r.to, old, &found.copies)
                || found.ended(r.old.roots)
                || found.cut.contains(r.to.parent().unwrap_or(&r.to))
            {
                continue;
            }
            out.push(Lost {
                path: r.from.clone(),
                how: format!("renamed to {} and then deleted", name_of(&r.to)),
                old: r.old.clone(),
                dir: None,
            });
        }
        let mut i = 0;
        self.renamed.retain(|_| {
            i += 1;
            !done.contains(&(i - 1))
        });
        out
    }
}

fn report(lost: Vec<Lost>, look: &Look, recent: bool, told: &mut Book) -> Vec<Finding> {
    let mut items: [Vec<Item>; 2] = Default::default();
    let mut dirs: BTreeMap<(bool, PathBuf), Item> = BTreeMap::new();
    for l in lost {
        let deleted = l.how == "deleted";
        let name = name_of(&l.path);
        let idle = look.now.saturating_sub(l.old.stat.mtime.0.max(0) as u64) > 7 * DAY;
        // Removing a package removes its logs, and an update starts daemons
        // again. Old logs that nobody writes to any more are cleaned up.
        let low = !of_the_system(&name) && deleted && (look.busy || recent || idle);
        if !low && usual(told, &l.path, of_a_daemon(&l.path), look.now) {
            continue;
        }
        let log = (l.path.clone(), l.old.stat.size);
        let item = match &l.dir {
            Some(d) => dirs.entry((low, d.clone())).or_insert_with(|| Item {
                path: d.clone(),
                how: l.how.clone(),
                logs: Vec::new(),
                roots: l.old.roots,
            }),
            None => {
                items[usize::from(low)].push(Item {
                    path: l.path.clone(),
                    how: l.how,
                    logs: vec![log],
                    roots: l.old.roots,
                });
                continue;
            }
        };
        item.logs.push(log);
    }
    for ((low, _), i) in dirs {
        items[usize::from(low)].push(i);
    }
    let mut out = Vec::new();
    for (low, mut items) in items.into_iter().enumerate() {
        let severity = if low == 1 {
            Severity::Low
        } else {
            Severity::Medium
        };
        // The system's own first, where a list has to end somewhere.
        items.sort_by_key(|i| (!i.roots, !of_the_system(&name_of(&i.path))));
        let mut found: Vec<Finding> = if items.len() > ONE_BY_ONE {
            vec![together(&items, severity)]
        } else {
            items.iter().map(|i| one(i, severity)).collect()
        };
        if low == 1 {
            for f in &mut found {
                f.detail = format!("{} Here a package was being installed or removed at that moment, or nobody had written to it for a week: that explains it.", f.detail);
            }
        }
        out.append(&mut found);
    }
    out
}

fn list<'a>(logs: impl Iterator<Item = &'a PathBuf>) -> String {
    let names: Vec<String> = logs
        .take(200)
        .map(|p| clip(&p.to_string_lossy(), 150))
        .collect();
    clip(&names.join(", "), 2000)
}

const WHY: &str = "Intruders remove the traces of how they came in.";

fn one(i: &Item, severity: Severity) -> Finding {
    let (p, how) = (i.path.display(), &i.how);
    let size: u64 = i.logs.iter().map(|l| l.1).sum();
    if i.logs.first().is_none_or(|l| l.0 != i.path) {
        return Finding::new(LOG_RULE, severity, format!("Log directory deleted: {}", p))
            .key(i.path.to_string_lossy())
            .detail(format!("{} was deleted with {} log file(s) in it, {} bytes in all. {} If somebody removed the program that wrote them, that explains it.", p, i.logs.len(), size, WHY))
            .ev("path", p)
            .ev("change", how)
            .ev("files", list(i.logs.iter().map(|l| &l.0)))
            .ev("size_before", size);
    }
    let detail = if how.starts_with("changed") {
        format!("{} holds a record for each login. New ones are added at its end, and nothing in it is ever changed. Here one was overwritten: that hides a login.", p)
    } else if how == "edited in place" {
        format!("Something in {} was changed where it stood, while a log only gets longer. An address or a name is replaced like this to hide who it was.", p)
    } else {
        format!("{} had {} bytes and was {} without being rotated: nothing with its content is left next to it. {} Some programs and jobs also start their log anew each time: that is reported once.", p, size, how, WHY)
    };
    let short = how.split(':').next().unwrap_or(how);
    Finding::new(LOG_RULE, severity, format!("Log file {}: {}", short, p))
        .key(i.path.to_string_lossy())
        .detail(detail)
        .ev("path", p)
        .ev("change", how)
        .ev("size_before", size)
}

fn together(items: &[Item], severity: Severity) -> Finding {
    let files: usize = items.iter().map(|i| i.logs.len()).sum();
    let first = list(items.iter().map(|i| &i.path).take(3));
    let mut hows: Vec<&str> = items.iter().map(|i| i.how.as_str()).collect();
    hows.sort_unstable();
    hows.dedup();
    let how = clip(&hows.join(", "), 300);
    let title = format!("{} log files emptied or deleted at once: {}", files, first);
    let all = list(items.iter().map(|i| &i.path));
    Finding::new(LOG_RULE, severity, title)
        .key(clip(&all, 400))
        .detail(format!("{} log files lost their content at about the same time ({}), and it is not in other files next to them. {} The first are named in `files`.", files, how, WHY))
        .ev("path", items.first().map(|i| i.path.display().to_string()).unwrap_or_default())
        .ev("change", how)
        .ev("files", all)
        .ev("count", files)
}

#[cfg(all(test, unix))]
mod tests {
    use super::super::tests::{append, dir};
    use super::*;
    use crate::detect::extended::anything;

    struct Host {
        root: PathBuf,
        logs: Logs,
        told: Book,
        busy: bool,
        logins: bool,
        now: u64,
        places: Places,
    }

    impl Host {
        fn new(name: &str) -> Host {
            Host {
                root: dir(name),
                logs: Default::default(),
                told: Default::default(),
                busy: false,
                logins: true,
                now: tripvex_common::now(),
                places: Default::default(),
            }
        }
        fn at(&self, name: &str) -> PathBuf {
            let p = self.root.join(name);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            p
        }
        fn write(&self, name: &str, text: &str) -> PathBuf {
            let p = self.at(name);
            std::fs::write(&p, text).unwrap();
            p
        }
        /// A log that was seen to get longer.
        fn log(&mut self, name: &str) -> PathBuf {
            let p = self.write(name, &line(0..20));
            self.look();
            append(&p, &line(20..40));
            assert_eq!(self.scan(), [], "{}", name);
            p
        }
        fn look(&mut self) -> Vec<Finding> {
            let look = Look {
                root: &self.root,
                places: &self.places,
                busy: self.busy,
                logins: self.logins,
                now: self.now,
            };
            self.logs.scan(&look, &mut self.told)
        }
        /// Which file, and what became of it.
        fn scan(&mut self) -> Vec<(String, String)> {
            let root = self.root.clone();
            self.look()
                .iter()
                .map(|f| {
                    let p = Path::new(&f.evidence["path"]).strip_prefix(&root).unwrap();
                    (p.display().to_string(), f.evidence["change"].clone())
                })
                .collect()
        }
        fn one(&mut self) -> String {
            let got = self.scan();
            assert_eq!(got.len(), 1, "{:?}", got);
            got[0].1.clone()
        }
        fn run(&mut self, exe: &str, cmdline: &str) {
            let p = ProcInfo {
                pid: 7,
                user: "root".into(),
                exe: exe.into(),
                cmdline: cmdline.into(),
                ..Default::default()
            };
            let c = Captured {
                started_by: Vec::new(),
                opened: false,
                p,
                ancestors: Vec::new(),
                program: None,
                socket: None,
                pipe: None,
                memory: Default::default(),
            };
            self.logs.started([c].iter(), &[]);
        }
    }

    impl Drop for Host {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn line(r: std::ops::Range<usize>) -> String {
        r.map(|i| format!("{} request from 192.0.2.7\n", i))
            .collect()
    }

    /// As `gzip` writes it: all that is looked at is its beginning and end.
    fn gz(content: usize) -> Vec<u8> {
        let mut b = b"\x1f\x8b\x08\x00".to_vec();
        b.extend([0; 40]);
        b.extend((content as u32).to_le_bytes());
        b
    }

    #[test]
    fn what_can_happen_to_a_log() {
        let mut h = Host::new("logs");
        type Act = fn(&Path);
        let acts: &[(&str, Act)] = &[
            ("emptied", |p| std::fs::write(p, "").unwrap()),
            ("cut short", |p| std::fs::write(p, line(0..3)).unwrap()),
            ("deleted", |p| std::fs::remove_file(p).unwrap()),
            ("replaced by a shorter one", |p| {
                // As `sed -i` does.
                let new = p.with_file_name("sedXYZ");
                std::fs::write(&new, line(5..40)).unwrap();
                std::fs::rename(new, p).unwrap();
            }),
            ("written anew", |p| {
                // And something came in before the next look.
                let new = p.with_file_name("sedXYZ");
                std::fs::write(&new, line(5..60)).unwrap();
                std::fs::rename(new, p).unwrap();
            }),
            ("replaced by something else", |p| {
                std::fs::remove_file(p).unwrap();
                std::os::unix::fs::symlink("/dev/null", p).unwrap();
            }),
        ];
        for (i, (how, act)) in acts.iter().enumerate() {
            for name in ["app", "nginx/access", "syslog.d/messages"] {
                let p = h.log(&format!("{}{}.log", name, i));
                act(&p);
                assert_eq!(h.one(), *how, "{}", name);
                assert_eq!(h.scan(), []);
            }
        }
        // A daemon's own log needs not be seen growing.
        h.write("nginx/error.log", "one\n");
        h.write("quiet.log", "one\n");
        h.scan();
        h.write("nginx/error.log", "");
        h.write("quiet.log", "");
        assert_eq!(h.one(), "emptied");
    }

    #[test]
    fn rotated_is_not_lost() {
        let mut h = Host::new("rotated");
        let web = h.log("apache2/access.log");
        let app = h.log("app.log");
        let java = h.log("svc/service.log");
        // Renamed, and started anew.
        std::fs::rename(&web, h.at("apache2/access.log.1")).unwrap();
        std::fs::write(&web, "").unwrap();
        // Copied, and emptied.
        std::fs::copy(&app, h.at("app.log.1")).unwrap();
        std::fs::write(&app, "").unwrap();
        // Packed into a directory of its own.
        std::fs::write(
            h.at("svc/archived/service.2026-12-30.0.log.gz"),
            gz(line(0..40).len()),
        )
        .unwrap();
        std::fs::write(&java, "started\n").unwrap();
        assert_eq!(h.scan(), []);
        for p in [&web, &app, &java] {
            append(p, "three\n");
        }
        assert_eq!(h.scan(), []);
        for old in ["app.log.1", "svc/archived/service.2026-12-30.0.log.gz"] {
            std::fs::remove_file(h.at(old)).unwrap();
        }
        assert_eq!(h.scan(), [], "old logs go away by themselves");
    }

    #[test]
    fn a_file_that_only_looks_like_the_old_log() {
        let mut h = Host::new("fake");
        let old = line(0..40).len();
        for (name, text) in [
            ("a.log.1", b"x".to_vec()),
            ("a.log.1.gz", b"x".to_vec()),
            ("a.log.1.gz", gz(10)),
            ("a-other.txt", b"x\n".to_vec()),
            ("b.log.1", line(0..60).into_bytes()),
        ] {
            let p = h.log("a.log");
            std::fs::write(h.at(name), text).unwrap();
            std::fs::write(&p, "").unwrap();
            assert_eq!(h.one(), "emptied", "{}", name);
            std::fs::remove_file(h.at(name)).unwrap();
            h.told = Default::default();
        }
        // An old one that was there before is not it either.
        std::fs::write(h.at("a.log.1"), line(0..90)).unwrap();
        let past = std::time::SystemTime::now() - Duration::from_secs(5000);
        let f = std::fs::File::options().append(true).open(h.at("a.log.1"));
        f.unwrap().set_modified(past).unwrap();
        let p = h.log("a.log");
        std::fs::write(&p, "").unwrap();
        assert_eq!(h.one(), "emptied");
        // Real ones.
        for (name, text) in [
            ("a.log.2.gz", gz(old)),
            ("a-20261230.log", line(0..40).into_bytes()),
            ("a.log.save", line(0..40).into_bytes()),
        ] {
            h.told = Default::default();
            let p = h.log("a.log");
            std::fs::write(h.at(name), text).unwrap();
            std::fs::write(&p, "").unwrap();
            assert_eq!(h.scan(), [], "{}", name);
            std::fs::remove_file(h.at(name)).unwrap();
            h.scan();
        }
    }

    #[test]
    fn renamed_first_and_deleted_later() {
        let mut h = Host::new("renamed");
        let p = h.log("a.log");
        std::fs::rename(&p, h.at("a.log.1")).unwrap();
        assert_eq!(h.scan(), []);
        assert_eq!(h.scan(), []);
        std::fs::remove_file(h.at("a.log.1")).unwrap();
        assert_eq!(h.one(), "renamed to a.log.1 and then deleted");
        assert_eq!(h.scan(), []);
        // Emptied there is the same. Moved on, or packed, is not.
        let p = h.log("b.log");
        std::fs::rename(&p, h.at("b.log.1")).unwrap();
        h.scan();
        h.write("b.log.1", "");
        assert_eq!(h.scan().len(), 1);
        let p = h.log("c.log");
        std::fs::rename(&p, h.at("c.log.1")).unwrap();
        h.scan();
        std::fs::rename(h.at("c.log.1"), h.at("c.log.2")).unwrap();
        assert_eq!(h.scan(), []);
        std::fs::write(h.at("c.log.2.gz"), gz(line(0..40).len())).unwrap();
        std::fs::remove_file(h.at("c.log.2")).unwrap();
        assert_eq!(h.scan(), []);
        // A program that keeps two old ones deletes the oldest by itself.
        let p = h.log("d.log");
        std::fs::rename(&p, h.at("d.log.1")).unwrap();
        std::fs::write(&p, "").unwrap();
        h.scan();
        std::thread::sleep(Duration::from_millis(20));
        append(&p, &line(0..90));
        h.scan();
        std::fs::rename(&p, h.at("d.log.1")).unwrap();
        assert_eq!(h.scan(), []);
    }

    #[test]
    fn a_whole_directory() {
        let mut h = Host::new("directory");
        h.log("nginx/access.log");
        h.log("nginx/error.log");
        h.log("nginx/sites/a.log");
        std::fs::remove_dir_all(h.at("nginx/x").parent().unwrap()).unwrap();
        let f = h.look();
        assert_eq!(f.len(), 1, "{:?}", f);
        assert!(f[0].title.starts_with("Log directory deleted"));
        for n in ["access.log", "error.log", "sites/a.log"] {
            assert!(f[0].evidence["files"].contains(n), "{}", n);
        }
        assert_eq!(h.scan(), []);
        // Moved away as a whole, within the log directory: nothing is lost.
        h.log("b/access.log");
        std::fs::rename(h.root.join("b"), h.root.join("c")).unwrap();
        assert_eq!(h.scan(), []);
        // And everything at once.
        for i in 0..6 {
            h.log(&format!("many{}.log", i));
        }
        h.log("auth.log");
        for i in 0..6 {
            std::fs::remove_file(h.at(&format!("many{}.log", i))).unwrap();
        }
        std::fs::remove_file(h.at("auth.log")).unwrap();
        let f = h.look();
        assert_eq!(f.len(), 1, "{:?}", f);
        assert_eq!(f[0].evidence["count"], "7");
        assert!(f[0].evidence["path"].ends_with("auth.log"), "that first");
    }

    #[test]
    fn a_login_log_and_records() {
        for (logins, want) in [(true, 0), (false, 1)] {
            let mut h = Host::new("logins");
            h.logins = logins;
            let p = h.log("auth.log");
            std::fs::write(&p, "").unwrap();
            assert_eq!(h.scan().len(), want, "log.truncated has it: {}", logins);
            h.told = Default::default();
            for act in ["rm", "sed"] {
                let p = h.log("secure");
                if act == "sed" {
                    // (Written next to it, so it is another file for sure.)
                    std::fs::write(h.at("sedA1"), line(0..60)).unwrap();
                    std::fs::rename(h.at("sedA1"), &p).unwrap();
                } else {
                    std::fs::remove_file(&p).unwrap();
                }
                assert_eq!(h.scan().len(), 1, "{}", act);
                h.told = Default::default();
            }
        }
        let mut h = Host::new("records");
        let p = h.at("wtmp");
        std::fs::write(&p, vec![7; 384 * 60]).unwrap();
        h.scan();
        append(&p, &"x".repeat(384));
        assert_eq!(h.scan(), []);
        let wipe = |p: &Path| {
            use std::io::Write;
            std::thread::sleep(Duration::from_millis(20));
            let mut f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
            f.seek(SeekFrom::Start(384 * 30)).unwrap();
            f.write_all(&[0; 384]).unwrap();
        };
        wipe(&p);
        assert!(h.one().contains("record"));
        // (`lastlog` has a place for each user.)
        let p = h.at("lastlog");
        std::fs::write(&p, vec![7; 384 * 60]).unwrap();
        h.scan();
        wipe(&p);
        assert_eq!(h.scan(), []);
    }

    #[test]
    fn edited_where_it_stands() {
        let mut h = Host::new("inplace");
        let p = h.write("nginx/access.log", &line(0..900));
        h.scan();
        let edit = |p: &Path, at: u64, more: &str| {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
            f.seek(SeekFrom::Start(at)).unwrap();
            f.write_all(b"XXXX").unwrap();
            drop(f);
            append(p, more);
        };
        append(&p, &line(0..5));
        assert_eq!(h.scan(), []);
        edit(&p, 10, "more\n");
        assert_eq!(h.one(), "edited in place");
        assert_eq!(h.scan(), []);
        h.told = Default::default();
        let end = std::fs::metadata(&p).unwrap().len();
        edit(&p, end - 500, "");
        assert_eq!(h.one(), "edited in place");
        // A job that writes its own anew each time is another matter.
        let job = h.log("job.log");
        for more in [190, 280, 370] {
            std::fs::write(&job, line(100..more)).unwrap();
            assert_eq!(h.scan(), [], "{}", more);
        }
        // An application that kept appending to its log did not do that.
        let app = h.log("app.log");
        for i in 0..3 {
            append(&app, &line(i..i + 1));
            assert_eq!(h.scan(), []);
        }
        std::fs::write(&app, line(100..190)).unwrap();
        assert_eq!(h.one(), "edited in place");
    }

    #[test]
    fn a_status_file_is_no_log() {
        let mut h = Host::new("status");
        let status = h.write("app/status.json", &line(0..5));
        let full = h.write("asterisk/full", &line(0..5));
        assert_eq!(h.scan(), []);
        for n in [8, 12, 4, 9, 14, 20, 26, 30, 3, 9, 2] {
            std::fs::write(&status, line(0..n)).unwrap();
            append(&full, &line(0..2));
            assert_eq!(h.scan(), [], "{}", n);
        }
        // One that only ever got longer is a log, whatever it is called.
        std::fs::write(&full, "").unwrap();
        assert_eq!(h.one(), "emptied");
    }

    #[test]
    fn logrotate_excuses_what_it_takes_away_and_nothing_else() {
        let mut h = Host::new("logrotate");
        let conf = h.write(
            "conf",
            &format!(
                "{0}/gone*.log {{\n rotate 0\n}}\n{0}/kept.log {{\n rotate 4\n}}\n",
                h.root.display()
            ),
        );
        let run = format!("logrotate {}", conf.display());
        for (name, exe, cmd, want) in [
            ("gone.log", "/usr/sbin/logrotate", &*run, 0),
            ("kept.log", "/usr/sbin/logrotate", &*run, 1),
            ("other.log", "/usr/sbin/logrotate", &*run, 1),
            ("gone.log", "/usr/sbin/logrotate", "logrotate --version", 1),
            ("gone.log", "/tmp/logrotate", &*run, 1),
        ] {
            h.told = Default::default();
            h.logs.rotations.clear();
            let p = h.log(name);
            h.run(exe, cmd);
            std::fs::write(&p, "").unwrap();
            // (The configuration of the test is not in one of the usual
            // places on every system.)
            let temp = ["/tmp", "/var/tmp"].iter().any(|d| h.root.starts_with(d));
            let want = if temp { 1 } else { want };
            assert_eq!(h.scan().len(), want, "{} {} {}", name, exe, cmd);
        }
        // What it renames is not followed, what is renamed later or to a name
        // that it does not give is.
        for (to, before, want) in [("log.1", 0, 0), ("log.1", 20, 1), ("log.gz", 0, 1)] {
            h.logs.rotations.clear();
            let p = h.log("kept.log");
            h.told = Default::default();
            h.run("/usr/sbin/logrotate", &run);
            h.logs.rotations[0].ended = Instant::now().checked_sub(Duration::from_secs(before));
            let to = p.with_extension(to);
            std::fs::rename(&p, &to).unwrap();
            h.write("kept.log", "new\n");
            assert_eq!(h.scan(), []);
            std::fs::remove_file(&to).unwrap();
            let temp = ["/tmp", "/var/tmp"].iter().any(|d| h.root.starts_with(d));
            let want = if temp { 1 } else { want };
            assert_eq!(h.scan().len(), want, "{} {}", to.display(), before);
        }
        // Many at once are reported even then.
        h.logs.rotations.clear();
        for i in 0..6 {
            h.log(&format!("gone{}.log", i));
        }
        h.run("/usr/sbin/logrotate", &run);
        for i in 0..6 {
            h.write(&format!("gone{}.log", i), "");
        }
        assert_eq!(h.scan().len(), 1);
    }

    #[test]
    fn a_package_is_removed() {
        let severities =
            |f: Vec<Finding>| -> Vec<Severity> { f.iter().map(|f| f.severity).collect() };
        for by in ["lock", "command", "neither"] {
            let mut h = Host::new("purge");
            let (p, s) = (h.log("fail2ban.log"), h.log("syslog"));
            match by {
                "lock" => {
                    h.busy = true;
                    h.scan();
                    h.busy = false;
                }
                "command" => h.run("/usr/bin/dpkg", "/usr/bin/dpkg --purge fail2ban"),
                _ => {}
            }
            std::fs::remove_file(&p).unwrap();
            let want = if by == "neither" {
                Severity::Medium
            } else {
                Severity::Low
            };
            assert_eq!(severities(h.look()), [want], "{}", by);
            // (Whoever holds that lock can still not empty one unnoticed.)
            let q = h.log("nginx/access.log");
            h.busy = by == "lock";
            h.scan();
            std::fs::write(&q, "").unwrap();
            assert_eq!(severities(h.look()), [Severity::Medium], "{}", by);
            h.busy = false;
            // The system's own are not any package's.
            std::fs::remove_file(&s).unwrap();
            assert_eq!(severities(h.look()), [Severity::Medium], "{}", by);
            // A while later it explains nothing.
            h.log("later.log");
            h.scan();
            std::fs::remove_file(h.at("later.log")).unwrap();
            assert_eq!(severities(h.look()), [Severity::Medium], "{}", by);
        }
    }

    #[test]
    fn a_job_that_starts_its_log_anew_is_reported_once() {
        let mut h = Host::new("job");
        let night = |h: &mut Host, name: &str| {
            let p = h.write(name, "night\n");
            let n = h.scan().len();
            append(&p, &line(0..9));
            h.scan();
            n
        };
        h.log("jobs/backup.log");
        assert_eq!(night(&mut h, "jobs/backup.log"), 1);
        h.now += DAY;
        assert_eq!(night(&mut h, "jobs/backup.log"), 0);
        // The agent is restarted, and remembers.
        let kept = serde_json::to_string(&h.told).unwrap();
        h.told = serde_json::from_str(&kept).unwrap();
        h.logs = Default::default();
        h.log("jobs/backup.log");
        h.now += 40_000;
        assert_eq!(night(&mut h, "jobs/backup.log"), 0);
        // Not for months: no habit.
        h.now += 40 * DAY;
        assert_eq!(night(&mut h, "jobs/backup.log"), 1);
        // A daemon's log is emptied by others too: only at the same time of
        // the day is it a habit.
        h.log("nginx/access.log");
        assert_eq!(night(&mut h, "nginx/access.log"), 1);
        h.now += 3 * 3600;
        assert_eq!(night(&mut h, "nginx/access.log"), 1);
        h.now += DAY + 600;
        assert_eq!(night(&mut h, "nginx/access.log"), 0);
    }

    #[test]
    fn replaced_each_time_is_no_log() {
        let mut h = Host::new("anew");
        let new = |h: &Host, n: usize| {
            let t = h.write("nginx/t", &line(0..n));
            std::fs::rename(t, h.at("nginx/log.stats")).unwrap();
        };
        new(&h, 1);
        h.scan();
        let mut found = 0;
        for n in 2..12 {
            new(&h, n);
            found += h.scan().len();
        }
        assert_eq!(found, 1, "reported once, then known");
    }

    #[test]
    fn names_that_start_over() {
        let pg = Path::new("/var/log/postgresql");
        for n in [
            "postgresql-Mon.log",
            "postgresql-Thu.csv",
            "app-friday.log",
            "postgresql-07.log",
            "mysql-bin.index",
            "x.log.1",
            "x.log-20261230",
            "x.2026-12-30.log",
            "x.log.old",
            "catalina.2026-12-30.log",
        ] {
            assert!(other(pg, n), "{}", n);
        }
        let log = Path::new("/var/log");
        for n in [
            "access.log",
            "postgresql-15-main.log",
            "syslog",
            "messages",
            "auth.log",
            "secure",
            "common.log",
            "mon.log",
            "wtmp",
            "server-07.log",
            "samba.log",
        ] {
            assert!(!other(log, n), "{}", n);
        }
    }

    /// One service's thousands of files must not push out those of others.
    #[test]
    fn more_logs_than_places() {
        let mut h = Host::new("limits");
        for i in 0..MAX_IN_DIR + 40 {
            h.write(&format!("nginx/site{:05}.log", i), "one\n");
        }
        let app = h.log("zz/app.log");
        for i in 0..5 {
            h.write(&format!("nginx/new{}.log", i), "one\n");
            assert_eq!(h.scan(), [], "nothing was deleted");
        }
        let watched = h.logs.seen.keys().filter(|p| !p.ends_with("app.log"));
        assert_eq!(watched.count(), MAX_IN_DIR);
        assert!(h.logs.warned);
        std::fs::remove_file(&app).unwrap();
        assert_eq!(h.one(), "deleted");
    }

    #[test]
    fn where_nobody_answers_nothing_is_looked_at() {
        let mut h = Host::new("far");
        h.log("remote/a.log");
        h.places = Places::of(&format!(
            "nas:/x {} nfs rw 0 0\n",
            h.at("remote/x").parent().unwrap().display()
        ));
        std::fs::remove_file(h.root.join("remote/a.log")).unwrap();
        assert_eq!(h.scan(), []);
        assert!(h.logs.seen.contains_key(&h.root.join("remote/a.log")));
    }

    #[test]
    fn the_log_directory_is_a_link() {
        let mut h = Host::new("link");
        let p = h.log("real/log/a.log");
        let real = p.parent().unwrap().to_path_buf();
        std::os::unix::fs::symlink(&real, h.root.join("log")).unwrap();
        h.root = h.root.join("log");
        h.logs = Default::default();
        let base = h.root.clone();
        h.look();
        append(&real.join("a.log"), "x\n");
        h.look();
        std::fs::write(real.join("a.log"), "").unwrap();
        assert_eq!(h.look().len(), 1);
        h.root = base.parent().unwrap().to_path_buf();
    }

    /// Whatever stands there, it must not stop the agent.
    #[test]
    fn anything_can_be_read() {
        anything::texts(include_str!("logs.rs"), |_, t| {
            left_alone(t);
            other(Path::new("/var/log/postgresql"), t);
            part_of_date(t);
            rotated_name(t);
            stem(t);
            archive(t);
            of_a_daemon(Path::new(t));
            called_log(t);
        });
    }
}
