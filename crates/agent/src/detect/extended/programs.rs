//! The system's own programs and libraries, and files that run as root for
//! whoever starts them.
//!
//! Reading all of /usr/bin to notice a change would cost too much on every
//! pass. A replaced or edited file always has a new change time, which the
//! kernel sets and nobody can put back. So only that, the size and the mode are
//! compared, and a file is read once it differs.

use super::ask::{self, named, Held, Kind};
use super::places::{self, Held as At, Places};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tripvex_common::{Finding, Severity};

pub const PROGRAM_RULE: &str = "fim.program_changed";
pub const SETUID_RULE: &str = "fim.setuid_added";

/// Entries of one directory that are looked at, and of all of the system's.
const MAX_ENTRIES: usize = 20_000;
const MAX_ALL: usize = 60_000;
/// Of one directory where only setuid files matter, and of all homes.
const MAX_LOOSE: usize = 2000;
const MAX_HOMES: usize = 40_000;
/// Files that are remembered one by one, wherever they are.
const MAX_SINGLE: usize = 2000;
/// What was seen is written to disk at most this often.
const SAVE_EVERY: Duration = Duration::from_secs(30);
/// How long a file that was just written is looked at.
const LATELY: Duration = Duration::from_secs(600);
/// So many of root's are kept in mind, and of each other user.
const OF_ROOT: usize = 8192;
const OF_A_USER: usize = 256;
const OF_ALL_USERS: usize = 4096;
/// Directories where a new program got another name: so many wait, so many are
/// looked at in one pass, for files that changed within so many seconds.
const MAX_MOVED: usize = 32;
const MOVED_AT_ONCE: usize = 4;
const MOVED_LATELY: i64 = 60;

/// Programs that are setuid or setgid on ordinary systems.
const USUAL: &[&str] = &[
    "sudo",
    "sudoedit",
    "su",
    "su-rs",
    "sudo-rs",
    "passwd",
    "chfn",
    "chsh",
    "chage",
    "expiry",
    "gpasswd",
    "newgrp",
    "sg",
    "mount",
    "umount",
    "fusermount",
    "fusermount3",
    "ping",
    "ping4",
    "ping6",
    "arping",
    "clockdiff",
    "traceroute6",
    "mtr",
    "mtr-packet",
    "fping",
    "crontab",
    "at",
    "pkexec",
    "polkit-agent-helper-1",
    "dbus-daemon-launch-helper",
    "unix_chkpwd",
    "unix2_chkpwd",
    "unix_update",
    "pam_timestamp_check",
    "pam_extrausers_chkpwd",
    "ssh-keysign",
    "ssh-agent",
    "chrome-sandbox",
    "snap-confine",
    "Xorg.wrap",
    "Xorg",
    "pppd",
    "exim4",
    "exim",
    "sendmail",
    "sendmail.sendmail",
    "postdrop",
    "postqueue",
    "procmail",
    "lockfile",
    "mount.nfs",
    "mount.cifs",
    "mount.ntfs-3g",
    "ntfs-3g",
    "mount.ecryptfs_private",
    "bwrap",
    "firejail",
    "vmware-user-suid-wrapper",
    "wall",
    "bsd-write",
    "locate",
    "mlocate",
    "plocate",
    "screen",
    "utempter",
    "usernetctl",
    "userhelper",
    "newuidmap",
    "newgidmap",
    "dumpcap",
    "gst-ptp-helper",
    "suexec",
    "ksu",
    "staprun",
    "vlock-main",
    "kismet_cap_linux_wifi",
    "VBoxHeadless",
    "VirtualBoxVM",
    "qemu-bridge-helper",
    "lxc-user-nic",
    "apptainer-suid",
    "starter-suid",
    "doas",
    "pam-tmpdir-helper",
    "cockpit-session",
    "abrt-action-install-debuginfo-to-abrt-cache",
    "grub2-set-bootflag",
    "sudo.ws",
    "bbsuid",
    "authenticate_pam",
    "nullmailer-queue",
    "slirp4netns",
    "systemd-detect-virt",
    "camel-lock-helper-1.2",
    "lppasswd",
];

/// Capabilities amounting to root that a program of this name has where they
/// are used in place of the setuid bit.
const USUAL_CAPS: &[(&str, &[&str])] = &[
    ("newuidmap", &["cap_setuid"]),
    ("newgidmap", &["cap_setgid"]),
    ("suexec", &["cap_setgid", "cap_setuid"]),
    (
        "systemd-detect-virt",
        &["cap_dac_override", "cap_sys_ptrace"],
    ),
    (
        "snap-confine",
        &[
            "cap_chown",
            "cap_dac_override",
            "cap_dac_read_search",
            "cap_fowner",
            "cap_setgid",
            "cap_setuid",
            "cap_sys_admin",
            "cap_sys_ptrace",
        ],
    ),
];

pub fn usual_name(name: &str) -> bool {
    USUAL.contains(&name)
}

/// Is it normal that this file runs as root, and has these capabilities
/// (separated by commas)? A name alone says nothing: it has to lie where the
/// system keeps its programs.
pub fn usually_privileged(path: &Path, caps: &str) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let known = USUAL_CAPS.iter().find(|(n, _)| *n == name);
    let known = known.map_or(&[][..], |(_, c)| c);
    ask::of_the_system(path)
        && !path.starts_with("/etc")
        && usual_name(&name)
        && caps
            .split(", ")
            .filter(|c| !c.is_empty())
            .all(|c| known.contains(&c))
}

/// Groups whose members can become root or read the password hashes. (In
/// /etc/group; the group with the number 0 always counts.)
const POWERFUL_GROUPS: &[&str] = &[
    "shadow", "disk", "docker", "sudo", "wheel", "adm", "kmem", "lxd",
];

/// Where container engines keep the files of their images. Whole systems lie
/// there, with everything that is setuid in them, out of reach for the users of
/// this host.
const STORES: &[&str] = &[
    "/var/lib/containers",
    "/var/lib/docker",
    "/var/lib/containerd",
    "/var/lib/rancher",
    "/var/lib/lxc",
    "/var/lib/lxd",
    "/var/lib/machines",
    "/var/snap/docker",
    "/var/lib/kubelet",
];

pub fn in_a_store(p: &Path) -> bool {
    STORES.iter().any(|s| p.starts_with(s))
}

/// Capabilities that amount to being root.
const POWERFUL: &[(u32, &str)] = &[
    (0, "cap_chown"),
    (1, "cap_dac_override"),
    (2, "cap_dac_read_search"),
    (3, "cap_fowner"),
    (6, "cap_setgid"),
    (7, "cap_setuid"),
    (8, "cap_setpcap"),
    (16, "cap_sys_module"),
    (17, "cap_sys_rawio"),
    (19, "cap_sys_ptrace"),
    (21, "cap_sys_admin"),
    (27, "cap_mknod"),
    (31, "cap_setfcap"),
];

/// Those of a file's capabilities (`security.capability`) that amount to root.
pub fn powerful(xattr: &[u8]) -> Vec<&'static str> {
    let word = |i: usize| {
        let b = xattr.get(i..i + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let (Some(magic), Some(low)) = (word(0), word(4)) else {
        return Vec::new();
    };
    // Any user can give these out in a user namespace of their own. They hold
    // in there and nowhere else (version 3, with the namespace's root).
    if magic >> 24 == 3 && word(20) != Some(0) {
        return Vec::new();
    }
    POWERFUL
        .iter()
        .filter(|(bit, _)| low & (1 << bit) != 0)
        .map(|(_, n)| *n)
        .collect()
}

/// Seconds and nanoseconds.
type Time = (i64, i64);

fn now() -> Time {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let t = t.unwrap_or_default();
    (t.as_secs() as i64, t.subsec_nanos() as i64)
}

/// What is remembered of a file.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Seen {
    #[serde(rename = "s")]
    size: u64,
    #[serde(rename = "m")]
    mtime: Time,
    #[serde(rename = "c")]
    ctime: Time,
    /// Which file it is. (Not a change by itself: some file systems number
    /// their files anew when they are mounted.)
    #[serde(rename = "i", default)]
    ino: u64,
    #[serde(rename = "p")]
    mode: u32,
    #[serde(rename = "u")]
    uid: u32,
    #[serde(rename = "g")]
    gid: u32,
    /// Where it leads, if it is a link.
    #[serde(rename = "l", default, skip_serializing_if = "String::is_empty")]
    link: String,
    /// Capabilities that amount to root.
    #[serde(rename = "k", default, skip_serializing_if = "String::is_empty")]
    caps: String,
}

impl Seen {
    #[cfg(unix)]
    fn of(m: &std::fs::Metadata) -> Seen {
        use std::os::unix::fs::MetadataExt;
        Seen {
            size: m.size(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
            ino: m.ino(),
            mode: m.mode() & 0o7777,
            uid: m.uid(),
            gid: m.gid(),
            ..Seen::default()
        }
    }

    #[cfg(not(unix))]
    fn of(m: &std::fs::Metadata) -> Seen {
        Seen {
            size: m.len(),
            ..Seen::default()
        }
    }

    #[cfg(target_os = "linux")]
    fn quick(f: &places::Quick) -> Seen {
        Seen {
            size: f.size,
            mtime: f.mtime,
            ctime: f.ctime,
            ino: f.id.1,
            mode: f.mode & 0o7777,
            uid: f.uid,
            gid: f.gid,
            ..Seen::default()
        }
    }

    /// The same, whatever its number.
    fn is(&self, other: &Seen) -> bool {
        let ino = other.ino;
        Seen {
            ino,
            ..self.clone()
        } == *other
    }

    /// The same content, as far as it can be told without reading it.
    fn holds_what(&self, other: &Seen) -> bool {
        self.link == other.link && (self.size, self.mtime) == (other.size, other.mtime)
    }
}

/// What a directory is watched for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Of {
    /// Programs: everything in it.
    Programs,
    /// The same where other files lie next to them: what can be run or loaded.
    Runnable,
    /// Libraries: files with ".so" in their name.
    Libraries,
    /// /usr/local: people install things there by hand. A program that comes
    /// before one of the system's by the same name is reported.
    Local,
    /// The same for libraries.
    LocalLibraries,
    /// Which program a command stands for (/etc/alternatives).
    Alternatives,
    /// Only setuid files matter.
    Loose,
}

impl Of {
    fn of_the_system(self) -> bool {
        matches!(self, Of::Programs | Of::Runnable | Of::Libraries)
    }
}

pub const PROGRAM_DIRS: &[&str] = &["bin", "sbin", "usr/bin", "usr/sbin", "usr/libexec"];
/// Programs that root or a login runs, one directory further down.
const DEEPER: &[&str] = &[
    "usr/libexec/openssh",
    "usr/libexec/sudo",
    "usr/lib/sudo",
    "usr/lib/apt",
    "usr/lib/apt/methods",
    "usr/lib/git-core",
    "usr/libexec/git-core",
];
const RUNNABLE: &[&str] = &["usr/lib/systemd", "lib/systemd"];
const LIBRARY_DIRS: &[&str] = &["lib", "lib64", "usr/lib", "usr/lib64"];
const LOCAL_LIBRARIES: &[&str] = &["usr/local/lib", "usr/local/lib64"];
/// What nobody puts into a directory of their own without a reason, because it
/// asks for a password there.
const ASK_PASSWORDS: &[&str] = &["sudo", "su", "ssh", "passwd", "doas", "gpg", "login"];
const OWN_DIRS: &[&str] = &["bin", ".local/bin"];

/// What `scan` needs to know.
pub struct Look<'a> {
    pub homes: &'a [PathBuf],
    /// Watched by another rule.
    pub covered: &'a dyn Fn(&str) -> bool,
    pub places: &'a Places,
    /// Which of the two rules are on.
    pub programs: bool,
    pub setuid: bool,
}

#[derive(Default)]
pub struct Programs {
    root: PathBuf,
    file: Option<PathBuf>,
    kept: Saved,
    /// Number -> name of the groups that lead to root.
    groups: Groups,
    /// As of the last pass.
    places: Places,
    unsaved: bool,
    /// Something was reported that must not be reported again.
    urgent: bool,
    saved: Option<Instant>,
    /// Owner -> files written lately, wherever they are.
    written: BTreeMap<u32, Lately>,
    /// Where a file was gone right after it was written: installers write one
    /// under another name first. Those only root can write to, and others.
    moved: [VecDeque<PathBuf>; 2],
    /// Programs that were there a moment ago.
    gone: BTreeMap<String, (Seen, Instant)>,
    /// The home that is looked at first.
    home: usize,
    jobs: Jobs,
    /// When a file that is not root's was last reported.
    told: BTreeMap<String, Instant>,
}

type Groups = BTreeMap<u32, String>;

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Saved {
    /// Directories whose content has been learned, or that were not there.
    dirs: BTreeSet<String>,
    seen: BTreeMap<String, Seen>,
    /// Since when a setuid file counts as new: the first pass with the rule on.
    setuid_since: Option<Time>,
    /// The same for programs in homes.
    programs_since: Option<Time>,
    /// Those in homes that ask for a password.
    own: BTreeMap<String, Seen>,
    /// Setuid files elsewhere that were written or started.
    elsewhere: BTreeMap<String, Seen>,
    /// Setuid files that only root could get at.
    closed: BTreeSet<String>,
    /// Programs elsewhere that the system runs, by the name it has for them.
    /// `None`: there was none by that name.
    run: BTreeMap<String, Option<Seen>>,
}

fn capped(dir: &Path, most: usize) -> Vec<PathBuf> {
    places::list(dir)
        .map(|rd| rd.flatten().take(most).map(|e| e.path()).collect())
        .unwrap_or_default()
}

/// What package managers call a file until it is complete. One that stays gets
/// looked at like any other.
fn on_its_way(name: &str) -> bool {
    let rpm = name
        .rsplit_once(';')
        .is_some_and(|(_, id)| id.len() == 8 && id.bytes().all(|b| b.is_ascii_hexdigit()));
    rpm || name.starts_with(".apk.")
        || [".dpkg-new", ".dpkg-tmp", ".dpkg-old"]
            .iter()
            .any(|e| name.ends_with(e))
}

/// (Where /usr lies on a file server, that one is in use anyway.)
const BASE: &str = "/usr";

/// Where a link leads.
#[derive(Debug, PartialEq)]
enum Lead {
    File(PathBuf),
    /// A directory: no program.
    Other(PathBuf),
    /// Nothing is there (yet).
    Nowhere(PathBuf),
    /// It would have to be asked for on another machine.
    Far(PathBuf),
}

fn lead(path: &Path, link: &str, places: &Places) -> Lead {
    let base = Path::new(BASE);
    if let Some(p) = places.real(base, path) {
        return match places::stat(&p) {
            Ok(m) if m.is_file() => Lead::File(p),
            _ => Lead::Other(p),
        };
    }
    let to = ask::joined(path.parent().unwrap_or(Path::new("/")), Path::new(link));
    if places.near(base, &to) {
        Lead::Nowhere(to)
    } else {
        Lead::Far(to)
    }
}

/// Can somebody who is not root get at this file, and start it?
fn within_reach(path: &Path, s: &Seen) -> bool {
    let lets = |mode: u32, uid: u32, gid: u32| {
        mode & 0o001 != 0 || uid != 0 && mode & 0o100 != 0 || gid != 0 && mode & 0o010 != 0
    };
    lets(s.mode, s.uid, s.gid)
        && path.ancestors().skip(1).all(|d| {
            places::stat(d).map_or(true, |m| {
                let d = Seen::of(&m);
                !cfg!(unix) || lets(d.mode, d.uid, d.gid)
            })
        })
}

/// Is this file exactly the program of this name that the system has, and is
/// that one meant to run as root, too?
pub fn copy_of(root: &Path, file: &Path) -> Option<PathBuf> {
    const MOST: u64 = 32 << 20;
    let name = file.file_name()?;
    let rights = |p: &Path| {
        let held = places::held(p).ok()?;
        let s = Seen::of(&held.metadata().ok().filter(|m| m.is_file())?);
        Some((
            s.mode & 0o6000,
            s.uid,
            s.gid,
            powerful(&capabilities(&held)),
            s.size,
        ))
    };
    let mine = rights(file).filter(|r| r.4 <= MOST)?;
    let more = ["usr/lib/openssh", "usr/lib/dbus-1.0", "usr/lib/polkit-1"];
    PROGRAM_DIRS
        .iter()
        .chain(DEEPER)
        .chain(&more)
        .find_map(|d| {
            let own = std::fs::canonicalize(root.join(d).join(name)).ok()?;
            let same = own != *file && rights(&own).as_ref() == Some(&mine);
            (same && places::read(&own, MOST)? == places::read(file, MOST)?).then_some(own)
        })
}

/// Everything a file is remembered by, or `None` if it cannot be looked at.
fn at(places: &Places, p: &Path) -> Option<std::fs::Metadata> {
    places::stat(&places.real(Path::new(BASE), p)?).ok()
}

/// A file is gone that was just written: look for it in the same directory.
fn note_moved(moved: &mut [VecDeque<PathBuf>; 2], places: &Places, p: &Path) {
    let Some(d) = p.parent().filter(|d| !in_a_store(d)) else {
        return;
    };
    let Some(s) = at(places, d).map(|m| Seen::of(&m)) else {
        return;
    };
    let others = s.uid != 0 || s.mode & 0o022 != 0;
    let dirs = &mut moved[usize::from(others)];
    if dirs.len() < MAX_MOVED && !dirs.iter().any(|h| h == d) {
        dirs.push_back(d.into());
    }
}

/// Files that were written lately, the latest at the end.
#[derive(Default)]
struct Lately {
    order: VecDeque<(PathBuf, Instant)>,
    have: HashSet<PathBuf>,
}

impl Lately {
    fn note(&mut self, p: PathBuf, most: usize) {
        if self.have.insert(p.clone()) {
            self.order.push_back((p, Instant::now()));
        }
        while self.order.len() > most {
            self.forget_one();
        }
    }

    fn forget_one(&mut self) {
        if let Some((p, _)) = self.order.pop_front() {
            self.have.remove(&p);
        }
    }

    fn keep(&mut self, mut wanted: impl FnMut(&Path) -> bool) {
        let have = &mut self.have;
        self.order.retain(|(p, at)| {
            let keep = at.elapsed() < LATELY && wanted(p);
            if !keep {
                have.remove(p);
            }
            keep
        });
    }
}

/// How many written programs of ordinary users are passed on: the queue is
/// also there for what others write.
pub struct Pace {
    since: Instant,
    by: HashMap<u32, usize>,
    all: usize,
}

impl Pace {
    pub fn new() -> Pace {
        Pace {
            since: Instant::now(),
            by: HashMap::new(),
            all: 0,
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn lets(&mut self, m: &std::fs::Metadata) -> bool {
        let s = Seen::of(m);
        if s.uid == 0 || s.mode & 0o6000 != 0 {
            return true;
        }
        if self.since.elapsed() >= Duration::from_secs(1) {
            *self = Pace::new();
        }
        let n = self.by.entry(s.uid).or_default();
        let lets = *n < 50 && self.all < 300;
        if lets {
            *n += 1;
            self.all += 1;
        }
        lets
    }
}

/// What the threads that hear of a start need, and what they found. (Nothing
/// as long as the rule is off.)
struct Noted {
    places: Places,
    groups: Groups,
    used: VecDeque<Used>,
}

/// A program that gives rights was started: what it was like at that moment. It
/// can be gone by the time of the next pass.
#[derive(Debug)]
struct Used {
    path: PathBuf,
    seen: Seen,
    dev: u64,
}

static NOTED: Mutex<Option<Noted>> = Mutex::new(None);

/// Files that give rights and were started, the latest at the end: such a file
/// matters even if it is gone when its package is looked up.
static STARTED: Mutex<VecDeque<PathBuf>> = Mutex::new(VecDeque::new());

pub fn note_used(p: &Path) {
    let mut s = STARTED.lock().unwrap_or_else(|e| e.into_inner());
    if !s.iter().any(|h| h == p) {
        if s.len() >= 256 {
            s.pop_front();
        }
        s.push_back(p.into());
    }
}

pub fn was_used(p: &Path) -> bool {
    let s = STARTED.lock().unwrap_or_else(|e| e.into_inner());
    s.iter().any(|h| h == p)
}

fn noted() -> std::sync::MutexGuard<'static, Option<Noted>> {
    NOTED.lock().unwrap_or_else(|e| e.into_inner())
}

/// Called as soon as a start is heard.
#[cfg(target_os = "linux")]
pub fn note_start(pid: u32, program: &str) {
    let exe = PathBuf::from(format!("/proc/{}/exe", pid));
    let link = std::fs::read_link(&exe).unwrap_or_default();
    let named = Path::new(program);
    // (It can have become another program already.)
    let still = link == named;
    let near = |n: &Noted| n.places.near(Path::new(BASE), named);
    if !program.starts_with('/') || !noted().as_ref().is_some_and(near) {
        return;
    }
    let held = places::held(named).ok();
    let here = held.as_ref().and_then(|h| h.quick());
    let runs = match still {
        true => places::at_once(&exe),
        false => here,
    };
    let Some(m) = runs else {
        return;
    };
    // Any user can mount a file system of their own out of sight, on which a
    // file seems to be whatever they like. The rights it gives end there too.
    let same = here.is_some_and(|h| h.id == m.id);
    if !same && !places::has_name("/", named, &m) {
        return;
    }
    let path = match program.strip_suffix(" (deleted)") {
        Some(p) if m.links == 0 => p,
        _ => program,
    };
    super::fresh::note(pid, Path::new(path), &m);
    let mut s = Seen::quick(&m);
    if let Some(held) = held.filter(|_| same) {
        s.caps = powerful(&capabilities(&held)).join(", ");
    }
    let mut n = noted();
    let Some(n) = n.as_mut().filter(|n| rights(&s, &n.groups).is_some()) else {
        return;
    };
    let known = |u: &Used| u.dev == m.id.0 && u.seen == s;
    if n.used.iter().any(known) {
        return;
    }
    // A container has files of its own.
    if !places::same_root(pid) {
        return;
    }
    note_used(Path::new(path));
    if n.used.len() >= 256 {
        n.used.pop_front();
    }
    n.used.push_back(Used {
        path: path.into(),
        seen: s,
        dev: m.id.0,
    });
}

/// The rights a file gives to whoever starts it, in words.
fn rights(s: &Seen, groups: &Groups) -> Option<String> {
    if !s.link.is_empty() || s.mode & 0o111 == 0 {
        return None;
    }
    let group = groups.get(&s.gid);
    match () {
        _ if s.mode & 0o4000 != 0 && s.uid == 0 => Some("is setuid root".into()),
        _ if s.mode & 0o2000 != 0 && s.gid == 0 => Some("is setgid root".into()),
        _ if s.mode & 0o2000 != 0 && group.is_some() => {
            Some(format!("is setgid {}", group.map_or("", |g| g)))
        }
        _ if !s.caps.is_empty() => Some(format!("has {}", s.caps)),
        _ => None,
    }
}

fn powerful_groups(text: &str) -> Groups {
    let mut out = Groups::new();
    for l in text.lines() {
        let mut f = l.split(':');
        if let (Some(name), Some(Ok(gid))) = (f.next(), f.nth(1).map(str::parse)) {
            if POWERFUL_GROUPS.contains(&name) {
                out.insert(gid, name.into());
            }
        }
    }
    out
}

/// One pass over all directories.
#[derive(Default)]
struct Pass {
    now: BTreeMap<String, Seen>,
    looked: BTreeSet<String>,
    /// Directories that were not looked at, or not to the end.
    partly: BTreeSet<String>,
    /// Names of the system's libraries.
    libraries: HashSet<String>,
    /// Alternatives that a command or library leads to.
    alternatives: HashSet<String>,
    out: Vec<Held>,
}

struct Dir {
    path: PathBuf,
    of: Of,
    /// Found by looking into another one, and not by its name.
    within: Option<PathBuf>,
}

impl Programs {
    pub fn new(root: &Path, state_dir: Option<&Path>) -> Programs {
        let file = state_dir.map(|d| d.join("programs.json"));
        let kept: Saved = file
            .as_ref()
            .and_then(|f| std::fs::read(f).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Programs {
            root: root.to_path_buf(),
            file,
            kept,
            ..Programs::default()
        }
    }

    /// The directories to look at, each once and without links. Those that are
    /// not there are noted: if one is made later, all in it is new.
    fn dirs(&mut self, look: &Look, looked: &mut BTreeSet<String>) -> Vec<Dir> {
        let mut out: Vec<Dir> = Vec::new();
        let mut have: HashSet<PathBuf> = HashSet::new();
        let root = &self.root;
        let real = |p: &Path| look.places.real(Path::new(BASE), p);
        let mut add = |p: PathBuf, of: Of, within: Option<&Path>| {
            let Some(path) = real(&p) else {
                let up = p.parent().and_then(real);
                if let (Some(up), Some(n), true) = (up, p.file_name(), of != Of::Loose) {
                    if look.places.near(Path::new(BASE), &up.join(n)) {
                        looked.insert(named(&up.join(n)));
                    }
                }
                return;
            };
            if have.insert(path.clone()) {
                let within = within.map(Path::to_path_buf);
                out.push(Dir { path, of, within });
            }
        };
        for d in PROGRAM_DIRS.iter().chain(DEEPER) {
            add(root.join(d), Of::Programs, None);
        }
        for d in RUNNABLE {
            add(root.join(d), Of::Runnable, None);
        }
        let below = |d: &Path| -> Vec<PathBuf> {
            let near = |p: &PathBuf| look.places.near(Path::new(BASE), p);
            let all = real(d).map(|d| capped(&d, MAX_ENTRIES)).unwrap_or_default();
            let is_dir = |p: &PathBuf| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
            all.into_iter().filter(near).filter(is_dir).collect()
        };
        for d in LIBRARY_DIRS {
            let d = root.join(d);
            add(d.join("security"), Of::Libraries, None);
            add(d.join("openssh"), Of::Programs, None);
            // Debian: /usr/lib/x86_64-linux-gnu.
            let triplet = |p: &PathBuf| {
                p.file_name()
                    .is_some_and(|n| n.to_string_lossy().contains("-linux-"))
            };
            let up = real(&d);
            for sub in below(&d).into_iter().filter(triplet) {
                add(sub.join("security"), Of::Libraries, up.as_deref());
                add(sub, Of::Libraries, up.as_deref());
            }
            add(d, Of::Libraries, None);
        }
        add(root.join("etc/alternatives"), Of::Alternatives, None);
        for d in ["usr/local/bin", "usr/local/sbin"] {
            add(root.join(d), Of::Local, None);
        }
        for d in LOCAL_LIBRARIES {
            let d = root.join(d);
            let up = real(&d);
            for sub in below(&d).into_iter().take(200) {
                add(sub, Of::LocalLibraries, up.as_deref());
            }
            add(d, Of::LocalLibraries, None);
        }
        if look.setuid {
            // Where anybody, or an intruder in a hurry, puts files.
            for d in [
                "tmp",
                "var/tmp",
                "dev/shm",
                "root",
                "opt",
                "srv",
                "etc",
                "var",
                "var/www",
                "usr",
                "usr/local",
                "usr/share",
                "var/lib",
                "run",
                "boot",
                "",
            ] {
                add(root.join(d), Of::Loose, None);
            }
            // (All of them in turn, if there are too many for one pass.)
            let at = self.home.min(look.homes.len());
            for h in look.homes[at..].iter().chain(&look.homes[..at]) {
                add(h.clone(), Of::Loose, None);
            }
        }
        out
    }

    /// Files that were just written: looked at for a while, wherever they are.
    pub fn note_written(&mut self, written: Vec<PathBuf>) {
        for p in written {
            let Some(m) = at(&self.places, &p) else {
                note_moved(&mut self.moved, &self.places, &p);
                continue;
            };
            if !m.is_file() {
                continue;
            }
            let s = Seen::of(&m);
            // An ordinary user can fill up no list but their own.
            let owner = if rights(&s, &self.groups).is_some() {
                0
            } else {
                s.uid
            };
            if owner != 0 && p.as_os_str().len() > 1024 {
                continue;
            }
            let most = if owner == 0 { OF_ROOT } else { OF_A_USER };
            self.written.entry(owner).or_default().note(p, most);
        }
        loop {
            let users = self.written.iter_mut().filter(|(u, _)| **u != 0);
            let mut users: Vec<&mut Lately> = users.map(|(_, l)| l).collect();
            if users.iter().map(|l| l.order.len()).sum::<usize>() <= OF_ALL_USERS {
                break;
            }
            if let Some(l) = users.iter_mut().max_by_key(|l| l.order.len()) {
                l.forget_one();
            }
        }
    }

    /// Programs that were started since the last pass: is one new to us that
    /// gives rights? Finds those that lie where nobody looks.
    pub fn started<'a>(&mut self, paths: impl Iterator<Item = &'a str>) -> Vec<Held> {
        let used = noted().as_mut().map(|n| std::mem::take(&mut n.used));
        let mut out = Vec::new();
        for u in used.unwrap_or_default() {
            out.extend(self.single(&u.path, u.seen, true));
        }
        for p in paths.map(Path::new) {
            let there = look_at(&self.places, p, &self.groups);
            if there.is_some() {
                note_used(p);
            }
            out.extend(there.and_then(|s| self.single(p, s, true)));
        }
        out
    }

    /// A file that gives rights, wherever it is.
    fn single(&mut self, path: &Path, s: Seen, used: bool) -> Option<Held> {
        let since = self.kept.setuid_since?;
        let name = named(path);
        let known = |m: &BTreeMap<String, Seen>| m.get(&name).is_some_and(|k| k.is(&s));
        if in_a_store(path) || known(&self.kept.seen) || known(&self.kept.elsewhere) {
            return None;
        }
        let watched = self.is_watched(path);
        let old = self.kept.elsewhere.get(&name).cloned();
        if old.is_none() && self.kept.elsewhere.len() >= MAX_SINGLE {
            // (Those that are gone make room.)
            let places = &self.places;
            let there = |n: &String| at(places, Path::new(n)).is_some();
            self.kept.elsewhere.retain(|n, _| there(n));
            if self.kept.elsewhere.len() >= MAX_SINGLE {
                self.kept.elsewhere.pop_first();
            }
        }
        self.unsaved = true;
        self.kept.elsewhere.insert(name.clone(), s.clone());
        if s.ctime <= since {
            return None; // it was there before the agent
        }
        let gone = at(&self.places, path).is_none();
        let kind = if used && gone {
            Kind::SetuidUsed
        } else {
            Kind::Setuid
        };
        let old = old.or_else(|| self.kept.seen.get(&name).cloned());
        self.gives_rights(path, &name, (old.as_ref(), watched), &s, Some(kind))
    }

    /// The finding for a file that gives rights since `old`, once somebody
    /// besides root can get at it. `watched`: other content is reported anyway.
    fn gives_rights(
        &mut self,
        path: &Path,
        name: &str,
        (old, watched): (Option<&Seen>, bool),
        s: &Seen,
        kind: Option<Kind>,
    ) -> Option<Held> {
        // Another program in its place gives these rights to something new.
        let before = old.filter(|o| watched || o.holds_what(s));
        let mut h = privileged(path, before, s, &self.groups)?;
        if old.is_some() && before.is_none() {
            h.finding.detail.push_str(" Another file had this name before: a new version of your own software does that, too.");
        }
        if let Some(k) = kind.filter(|_| h.kind == Kind::Setuid) {
            h.kind = k;
        }
        // (The name is all there is to find it by later.)
        let findable = Path::new(name) == path && self.kept.closed.len() < MAX_SINGLE;
        if findable && !within_reach(path, s) {
            self.kept.closed.insert(name.into());
            self.unsaved = true;
            return None;
        }
        self.urgent = true;
        Some(h)
    }

    /// Compare everything with the last pass.
    pub fn scan(&mut self, look: &Look) -> Vec<Held> {
        let start = now();
        let group = self.root.join("etc/group");
        self.groups = powerful_groups(&crate::util::read_lossy(group).unwrap_or_default());
        self.places = look.places.clone();
        {
            let mut n = noted();
            let used = n.take().map(|n| n.used).unwrap_or_default();
            *n = look.setuid.then(|| Noted {
                places: self.places.clone(),
                groups: self.groups.clone(),
                used,
            });
        }
        // A rule that is switched on again begins anew.
        if !look.setuid {
            self.kept.setuid_since = None;
            self.kept.elsewhere.clear();
            self.kept.closed.clear();
            self.written.clear();
            self.moved = Default::default();
        }
        if !look.programs {
            self.kept.programs_since = None;
            self.kept.own.clear();
            self.kept.run.clear();
        }
        let mut pass = Pass::default();
        let mut left = MAX_ALL;
        let mut left_homes = MAX_HOMES;
        let homes: HashSet<&PathBuf> = look.homes.iter().collect();
        let mut next_home = None;
        for d in self.dirs(look, &mut pass.looked) {
            let dir_name = named(&d.path);
            pass.looked.insert(dir_name.clone());
            let home = homes.contains(&d.path);
            let budget = if home { &mut left_homes } else { &mut left };
            let most = match d.of {
                Of::Loose => MAX_LOOSE,
                _ => MAX_ENTRIES,
            };
            let most = most.min(*budget);
            if most == 0 {
                if home && next_home.is_none() {
                    next_home = look.homes.iter().position(|h| *h == d.path);
                }
                pass.partly.insert(dir_name);
                continue;
            }
            let entries = capped(&d.path, most);
            *budget -= entries.len();
            if entries.len() >= most {
                pass.partly.insert(dir_name.clone());
            }
            let up = d.within.as_ref().map(|u| named(u));
            let known = |n: &String| self.kept.dirs.contains(n);
            let learned = known(&dir_name) || up.as_ref().is_some_and(known);
            for path in entries {
                self.entry(&path, d.of, learned, look, &mut pass);
            }
        }
        self.home = next_home.unwrap_or(0);
        if look.programs {
            self.homes_of_users(look, &mut pass.out);
            self.run_by_jobs(look, &mut pass);
        }
        self.remember(&mut pass, look.places);
        // (A clock that was never set says nothing about what is old.)
        let start = Some(start).filter(|t| t.0 > 1_577_836_800);
        if look.programs && self.kept.programs_since.is_none() {
            self.kept.programs_since = start;
        }
        if look.setuid {
            if self.kept.setuid_since.is_none() {
                self.kept.setuid_since = start;
            }
            self.look_at_written(&mut pass.out);
            self.look_at_closed(&mut pass.out);
        }
        self.urgent |= !pass.out.is_empty();
        pass.out
    }

    /// Take over what this pass saw.
    fn remember(&mut self, pass: &mut Pass, places: &Places) {
        let before = std::mem::take(&mut self.kept.seen);
        let count = before.len();
        self.gone.retain(|_, (_, at)| at.elapsed() < LATELY);
        for (p, s) in before {
            if pass.now.contains_key(&p) {
                continue;
            }
            let path = Path::new(&p);
            let dir = path.parent().unwrap_or(Path::new("/"));
            let dir_name = dir.to_string_lossy();
            let near = places.near(Path::new(BASE), dir);
            // (A file system that is not there for a moment is no deletion.)
            let missed = match pass.looked.contains(&*dir_name) {
                true => pass.partly.contains(&*dir_name) && (!near || places::exists(path)),
                false => !near || !places::is_dir(dir),
            };
            if missed {
                pass.now.insert(p, s);
            } else if self.is_the_system_s(path) && self.gone.len() < MAX_SINGLE {
                self.gone.insert(p, (s, Instant::now()));
            }
        }
        self.unsaved |= count != pass.now.len();
        self.kept.seen = std::mem::take(&mut pass.now);
        let dirs = self.kept.dirs.len();
        self.kept.dirs.append(&mut pass.looked);
        self.unsaved |= dirs != self.kept.dirs.len();
    }

    fn entry(&mut self, path: &Path, of: Of, learned: bool, look: &Look, pass: &mut Pass) {
        if !look.places.near(Path::new(BASE), path) {
            return;
        }
        let file = path.file_name().unwrap_or_default().to_string_lossy();
        if of == Of::Alternatives && !pass.alternatives.contains(&*file) {
            return;
        }
        let name = named(path);
        let old = self.kept.seen.get(&name);
        let Some(s) = self::look(path, of, old, &self.groups) else {
            return;
        };
        let same = old.is_some_and(|o| o.is(&s));
        if on_its_way(&file) && !same && (now().0 - s.ctime.0).abs() < LATELY.as_secs() as i64 {
            return;
        }
        if of == Of::Libraries {
            pass.libraries.insert(file.to_string());
        }
        if of.of_the_system() && s.link.contains("/alternatives/") {
            let to = Path::new(&s.link).file_name().unwrap_or_default();
            pass.alternatives.insert(to.to_string_lossy().into_owned());
        }
        if !same {
            self.unsaved = true;
            let mut old = old.cloned();
            let new = match (of, self.kept.setuid_since) {
                (_, None) => false,
                (Of::Loose, Some(since)) => old.is_some() || s.ctime > since,
                _ => learned,
            };
            let known = self.kept.elsewhere.get(&name).is_some_and(|k| k.is(&s));
            if look.setuid && new && !known {
                let old = (old.as_ref(), of.of_the_system());
                let h = self.gives_rights(path, &name, old, &s, None);
                pass.out.extend(h);
            }
            if look.programs && learned && of != Of::Loose {
                if let (None, Some((s, _))) = (&old, self.gone.remove(&name)) {
                    old = Some(s);
                }
                if !(of.of_the_system() && (look.covered)(&name)) {
                    let c = Change {
                        path,
                        name: &name,
                        of,
                        old: old.as_ref(),
                        s: &s,
                    };
                    let h = self.changed(&c, look.places, pass);
                    pass.out.extend(h);
                }
            }
        }
        pass.now.insert(name, s);
    }

    fn is_the_system_s(&self, p: &Path) -> bool {
        let below = p.strip_prefix(&self.root);
        below.is_ok_and(|p| ask::of_the_system(&Path::new("/").join(p)))
    }

    /// Is this file one of those that are watched here, and was it there in the
    /// last pass? Then it is reported by itself if it changes.
    fn is_watched(&self, p: &Path) -> bool {
        let dir = p.parent().map(named).unwrap_or_default();
        self.is_the_system_s(p)
            && !p.starts_with(self.root.join("etc"))
            && self.kept.dirs.contains(&dir)
            && self.kept.seen.contains_key(&named(p))
    }

    /// The system's own file that has this name, if it is another one.
    fn namesake(&self, c: &Change, places: &Places, pass: &Pass) -> Option<String> {
        let file = c.path.file_name()?;
        if c.of == Of::LocalLibraries {
            let name = file.to_string_lossy().into_owned();
            return pass.libraries.contains(&name).then_some(name);
        }
        let real = |p: &Path| places.real(Path::new(BASE), p);
        let mine = real(c.path);
        let mut all = PROGRAM_DIRS.iter().map(|d| self.root.join(d).join(file));
        all.find(|p| {
            let other = real(p).filter(|r| Some(r) != mine.as_ref());
            other.is_some_and(|r| places::stat(&r).is_ok_and(|m| m.is_file()))
        })
        .map(|p| p.display().to_string())
    }

    fn changed(&self, c: &Change, places: &Places, pass: &Pass) -> Option<Held> {
        let (name, s) = (c.name, c.s);
        let library = matches!(c.of, Of::Libraries | Of::LocalLibraries);
        let what = if library { "library" } else { "program" };
        if matches!(c.of, Of::Local | Of::LocalLibraries) {
            let system = self.namesake(c, places, pass)?;
            let file = c.path.file_name().unwrap_or_default().to_string_lossy();
            let effect = if library {
                format!("Programs that need {} may load this file instead of the system's, because /usr/local comes first where libraries are searched for. Installing software by hand does this on purpose; intruders do it to run their own code in programs like sshd.", file)
            } else {
                format!("Whoever types '{}' now gets this file and not {}, because /usr/local comes first in the search path. Installers and administrators do this on purpose; intruders do it to collect passwords.", file, system)
            };
            let title = match c.old {
                None => format!("{} put before a system {}: {}", capital(what), what, name),
                Some(_) => format!(
                    "{} that comes before a system {} changed: {}",
                    capital(what),
                    what,
                    name
                ),
            };
            let kind = match c.old {
                None => Kind::NewProgram,
                Some(o) if o.holds_what(s) => Kind::Touched,
                Some(_) => Kind::Program,
            };
            let h = c.hold(Severity::Medium, title, &effect, kind);
            return match s.link.is_empty() {
                true => Some(h),
                false => self.leading(h, lead(c.path, &s.link, places)),
            };
        }
        match (c.old, s.link.is_empty()) {
            (None, true) => Some(c.hold(
                Severity::Medium,
                format!("New {} in a system directory: {}", what, name),
                "Files in this directory normally come from packages. Intruders put their tools here so that they look like part of the system.",
                Kind::NewProgram,
            )),
            (Some(o), true) => {
                // Only the change time is new: a link to it was made, or it was
                // labelled. Or somebody put everything else back.
                let same = o.link.is_empty() && (o.ino, o.size, o.mtime, o.mode, o.uid) == (s.ino, s.size, s.mtime, s.mode, s.uid);
                Some(c.hold(
                    Severity::Medium,
                    format!("System {} changed: {}", what, name),
                    "Intruders replace programs and libraries of the system to steal passwords, to hide, or to get back in.",
                    if same { Kind::Touched } else { Kind::Program },
                ))
            }
            // A new name for something. Nothing was replaced.
            (None, false) => {
                let to = lead(c.path, &s.link, places);
                if !matches!(to, Lead::File(_)) {
                    return None;
                }
                let h = c.hold(
                    Severity::Low,
                    format!("New link in a system directory: {}", name),
                    "Whoever types this name gets a program that lies elsewhere.",
                    Kind::NewProgram,
                );
                self.leading(h, to)
            }
            (Some(o), false) if o.link != s.link => {
                let severity = if o.link.is_empty() {
                    Severity::High
                } else {
                    Severity::Medium
                };
                let h = c.hold(
                    severity,
                    format!("System {} replaced by a link: {}", what, name),
                    "This name leads to another file now, which is not one of the system's own that were there before.",
                    Kind::Program,
                );
                self.leading(h, lead(c.path, &s.link, places))
            }
            _ => None,
        }
    }

    /// The finding about a link: what it leads to decides.
    fn leading(&self, mut h: Held, to: Lead) -> Option<Held> {
        let (file, there) = match to {
            // (If something is wrong with that one, it is reported itself.)
            Lead::File(p) if self.is_watched(&p) => return None,
            Lead::File(p) => (p, true),
            Lead::Nowhere(p) | Lead::Far(p) => (p, false),
            // A directory in place of a program is no program any more.
            Lead::Other(p) if h.finding.severity == Severity::High => (p, false),
            Lead::Other(_) => return None,
        };
        let f = &mut h.finding;
        f.title = match f.title.split_once(" by a link: ") {
            Some((a, name)) => format!("{} by a link to {}: {}", a, named(&file), name),
            None => format!("{} (leads to {})", f.title, named(&file)),
        };
        f.evidence.insert("leads_to".into(), named(&file));
        if !there {
            h.kind = Kind::Dangling;
        }
        h.file = file;
        Some(h)
    }

    /// Files written in the last minutes that give rights by now.
    fn look_at_written(&mut self, out: &mut Vec<Held>) {
        self.follow_moved();
        let mut found = Vec::new();
        for l in self.written.values_mut() {
            l.keep(|p| {
                let Some(m) = at(&self.places, p) else {
                    note_moved(&mut self.moved, &self.places, p);
                    return false;
                };
                let s = m.is_file().then(|| look_at(&self.places, p, &self.groups));
                match s.flatten() {
                    Some(s) => found.push((p.to_path_buf(), s)),
                    None => return true,
                }
                false
            });
        }
        self.written.retain(|_, l| !l.order.is_empty());
        for (p, s) in found {
            out.extend(self.single(&p, s, false));
        }
    }

    /// Files that were written under another name: root's that changed just
    /// now in the same directory are looked at from here on.
    fn follow_moved(&mut self) {
        let since = now().0 - MOVED_LATELY;
        let mut files = Vec::new();
        for dirs in &mut self.moved {
            for d in dirs.drain(..dirs.len().min(MOVED_AT_ONCE)) {
                let Some(real) = self.places.real(Path::new(BASE), &d) else {
                    continue;
                };
                for p in capped(&real, MAX_LOOSE) {
                    let m = places::stat(&p).ok();
                    let s = m.filter(|m| m.is_file()).map(|m| Seen::of(&m));
                    if s.is_some_and(|s| s.uid == 0 && s.ctime.0 >= since) {
                        files.push(p);
                    }
                }
            }
        }
        self.note_written(files);
    }

    /// Files only root could get at: is that still so?
    fn look_at_closed(&mut self, out: &mut Vec<Held>) {
        for name in std::mem::take(&mut self.kept.closed) {
            let path = Path::new(&name);
            let Some(s) = look_at(&self.places, path, &self.groups) else {
                self.unsaved = true;
                continue;
            };
            out.extend(self.gives_rights(path, &name, (None, false), &s, None));
        }
    }

    /// Programs in people's own directories that ask for a password.
    fn homes_of_users(&mut self, look: &Look, out: &mut Vec<Held>) {
        let mut now: BTreeMap<String, Seen> = BTreeMap::new();
        for home in look.homes {
            for d in OWN_DIRS {
                let Some(d) = look.places.real(Path::new(BASE), &home.join(d)) else {
                    continue;
                };
                for path in ASK_PASSWORDS.iter().map(|p| d.join(p)) {
                    if now.len() >= MAX_SINGLE || !look.places.near(Path::new(BASE), &path) {
                        continue;
                    }
                    let Some(s) = self::look(&path, Of::Local, None, &self.groups) else {
                        continue;
                    };
                    let name = named(&path);
                    let old = self.kept.own.get(&name);
                    if !old.is_some_and(|o| o.is(&s)) {
                        self.unsaved = true;
                        let link = !s.link.is_empty();
                        let new = self
                            .kept
                            .programs_since
                            .is_some_and(|t| s.ctime > t || link);
                        let c = Change {
                            path: &path,
                            name: &name,
                            of: Of::Programs,
                            old,
                            s: &s,
                        };
                        let file = path.file_name().unwrap_or_default().to_string_lossy();
                        let (title, severity) = match old {
                            None => ("Program put before a system program", Severity::Medium),
                            Some(_) => (
                                "Program that comes before a system program changed",
                                Severity::Low,
                            ),
                        };
                        let h = c.hold(
                            severity,
                            format!("{}: {}", title, name),
                            &format!("If this user types '{}', this file is started and not the system's, on most systems: this directory comes first in their search path. Intruders do it to collect passwords. Ask the user whether they put it there.", file),
                            Kind::NewProgram,
                        );
                        let h = match link {
                            true => self.leading(h, lead(&path, &s.link, look.places)),
                            false => Some(h),
                        };
                        if new && self.not_told_lately(&name) {
                            out.extend(h);
                        }
                    }
                    now.insert(name, s);
                }
            }
        }
        self.kept.own = now;
    }

    /// Whoever owns a file can change it all the time.
    fn not_told_lately(&mut self, name: &str) -> bool {
        self.told
            .retain(|_, t| t.elapsed() < Duration::from_secs(3600));
        let new = self.told.len() < MAX_SINGLE && !self.told.contains_key(name);
        if new {
            self.told.insert(name.into(), Instant::now());
        }
        new
    }

    /// Programs that root's jobs and services run, where nobody else looks.
    fn run_by_jobs(&mut self, look: &Look, pass: &mut Pass) {
        let mut run: BTreeMap<String, Option<Seen>> = BTreeMap::new();
        for (p, by) in self.jobs.programs(&self.root, look.places) {
            let name = named(&p);
            if run.contains_key(&name) || run.len() >= MAX_SINGLE {
                continue;
            }
            let old = self.kept.run.get(&name).cloned();
            let real = look.places.real(Path::new(BASE), &p);
            let there = real.and_then(|r| {
                let m = places::stat(&r).ok().filter(|m| m.is_file())?;
                Some((r, Seen::of(&m)))
            });
            let Some((real, s)) = there else {
                let far = !look.places.near(Path::new(BASE), &p);
                run.insert(name, old.filter(|_| far).unwrap_or_default());
                continue;
            };
            // The system's directories are looked at anyway, and /etc by the
            // rules about hooks.
            let dir = real.parent().map(named).unwrap_or_default();
            let hook = ["etc/cron", "etc/init.d/"]
                .iter()
                .any(|d| named(&real).starts_with(&*named(&self.root.join(d))));
            let watched = hook || self.is_the_system_s(&real) && pass.looked.contains(&dir);
            let same = matches!(&old, Some(Some(o)) if o.is(&s));
            if !watched && !same {
                self.unsaved = true;
                if let Some(old) = &old {
                    let what = if old.is_some() { "changed" } else { "appeared" };
                    let c = Change {
                        path: &p,
                        name: &name,
                        of: Of::Programs,
                        old: old.as_ref(),
                        s: &s,
                    };
                    let touched = old.as_ref().is_some_and(|o| {
                        (o.ino, o.size, o.mtime, o.mode, o.uid)
                            == (s.ino, s.size, s.mtime, s.mode, s.uid)
                    });
                    let mut h = c.hold(
                        Severity::Medium,
                        format!("Program that root runs automatically {}: {}", what, name),
                        &format!("{} starts it with root's rights. A new version of your own software does this, too. If nobody here installed one, look at what is in it now.", named(&by)),
                        if touched { Kind::Touched } else { Kind::Job },
                    );
                    h.finding.evidence.insert("run_by".into(), named(&by));
                    h.file = real;
                    let twice = pass.out.iter().any(|o| {
                        o.finding.rule == PROGRAM_RULE
                            && o.finding.evidence.get("path") == Some(&name)
                    });
                    if !twice && (s.uid == 0 || self.not_told_lately(&name)) {
                        pass.out.push(h);
                    }
                }
            }
            run.insert(name, Some(s));
        }
        self.unsaved |= run.len() != self.kept.run.len();
        self.kept.run = run;
    }

    /// Write down what was seen: after the state with the findings that wait,
    /// so that a change is not forgotten when the agent is killed in between.
    pub fn save(&mut self) {
        let due = self.saved.is_none_or(|t| t.elapsed() >= SAVE_EVERY);
        if self.kept.dirs.is_empty() || !(self.unsaved && due || self.urgent) {
            return;
        }
        let Some(file) = &self.file else {
            return;
        };
        if let Ok(b) = serde_json::to_vec(&self.kept) {
            if let Err(e) = crate::util::write_private(file, &b) {
                crate::warn!("cannot write {}: {}", file.display(), e);
            }
        }
        (self.unsaved, self.urgent) = (false, false);
        self.saved = Some(Instant::now());
    }
}

fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().chain(c).collect())
        .unwrap_or_default()
}

/// A file that is not what it was.
struct Change<'a> {
    path: &'a Path,
    name: &'a str,
    of: Of,
    old: Option<&'a Seen>,
    s: &'a Seen,
}

impl Change<'_> {
    fn hold(&self, severity: Severity, title: String, detail: &str, kind: Kind) -> Held {
        let s = self.s;
        let mut f = Finding::new(PROGRAM_RULE, severity, title)
            .key(format!(
                "{}|{}|{}.{}|{}",
                self.name, s.size, s.ctime.0, s.ctime.1, s.link
            ))
            .detail(detail)
            .ev("path", self.name);
        // (Of a link, these say nothing.)
        if s.link.is_empty() {
            f = f
                .ev("size", s.size)
                .ev("mode", format!("{:o}", s.mode & 0o7777))
                .ev("changed", crate::util::timestamp(s.ctime.0.max(0) as u64));
        }
        Held::new(f, self.path.to_path_buf(), kind)
    }
}

// ------------------------------------------------------------- root's jobs

/// Which programs the system runs by itself as root, as far as crontabs and
/// units name them.
#[derive(Default)]
struct Jobs {
    /// File -> what it was like when it was read, and what it names.
    read: BTreeMap<PathBuf, (Seen, Vec<Named>)>,
}

#[derive(Clone, Debug, PartialEq)]
struct Named {
    path: PathBuf,
    /// It is started, and not only mentioned.
    run: bool,
}

const MAX_JOBS: usize = 1000;
const MAX_JOB: u64 = 64 << 10;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Job {
    /// With the user's name in each line.
    Table,
    /// Root's own.
    OwnTable,
    Script,
    Unit,
}

impl Jobs {
    fn files(root: &Path, places: &Places) -> Vec<(PathBuf, Job)> {
        let mut out = vec![(root.join("etc/crontab"), Job::Table)];
        for t in [
            "var/spool/cron/crontabs/root",
            "var/spool/cron/tabs/root",
            "var/spool/cron/root",
            "etc/crontabs/root",
        ] {
            out.push((root.join(t), Job::OwnTable));
        }
        let list = |d: &str| {
            let d = places.real(Path::new(BASE), &root.join(d));
            d.map(|d| capped(&d, MAX_JOBS)).unwrap_or_default()
        };
        out.extend(list("etc/cron.d").into_iter().map(|p| (p, Job::Table)));
        for d in ["hourly", "daily", "weekly", "monthly"] {
            for d in [format!("etc/cron.{}", d), format!("etc/periodic/{}", d)] {
                out.extend(list(&d).into_iter().map(|p| (p, Job::Script)));
            }
        }
        for p in list("etc/systemd/system") {
            let name = p.file_name().unwrap_or_default().to_string_lossy();
            if name.ends_with(".service") {
                out.push((p, Job::Unit));
            } else if name.ends_with(".service.d") {
                let d = places.real(Path::new(BASE), &p);
                let files = d.map(|d| capped(&d, 50)).unwrap_or_default();
                out.extend(files.into_iter().map(|p| (p, Job::Unit)));
            }
        }
        out.truncate(MAX_JOBS);
        out
    }

    /// The programs, and the file that names each.
    fn programs(&mut self, root: &Path, places: &Places) -> Vec<(PathBuf, PathBuf)> {
        let mut read = BTreeMap::new();
        let mut out = Vec::new();
        for (p, job) in Jobs::files(root, places) {
            let Some(m) = at(places, &p).filter(|m| m.is_file()) else {
                continue;
            };
            let s = Seen::of(&m);
            let names = match self.read.remove(&p) {
                Some((as_read, names)) if as_read == s => names,
                _ => {
                    let real = places.real(Path::new(BASE), &p);
                    let text = real.and_then(|p| places::read(&p, MAX_JOB));
                    names_in(&String::from_utf8_lossy(&text.unwrap_or_default()), job)
                }
            };
            for n in &names {
                if n.run || places_program(places, &n.path) {
                    out.push((n.path.clone(), p.clone()));
                }
            }
            read.insert(p, (s, names));
        }
        self.read = read;
        out
    }
}

/// Something that is only mentioned: is it a program?
fn places_program(places: &Places, p: &Path) -> bool {
    let script = p.extension().is_some_and(|e| {
        ["sh", "py", "pl", "rb", "php", "js"]
            .iter()
            .any(|s| e == *s)
    });
    script || at(places, p).is_some_and(|m| m.is_file() && Seen::of(&m).mode & 0o111 != 0)
}

/// The programs that these lines of a crontab or a unit start as root. (Not
/// those they only name: a job can also look for a program, or remove it.)
pub(super) fn started_by(file: &str, lines: &str) -> Vec<PathBuf> {
    let job = match file {
        f if f.starts_with("/etc/cron") => Job::Table,
        f if f.starts_with("/var/spool/cron/") => Job::OwnTable,
        f if f.starts_with("/etc/systemd/") => Job::Unit,
        _ => return Vec::new(),
    };
    let named = names_in(lines, job).into_iter();
    named.filter(|n| n.run).map(|n| n.path).collect()
}

fn names_in(text: &str, job: Job) -> Vec<Named> {
    let mut out: Vec<Named> = Vec::new();
    for l in text.lines().map(str::trim) {
        if l.is_empty() || l.starts_with(['#', ';']) {
            continue;
        }
        let command = match job {
            Job::Script => l,
            Job::Unit => {
                let Some((k, v)) = l.split_once('=') else {
                    continue;
                };
                let (k, v) = (k.trim(), v.trim());
                if k == "User" && !["", "root", "0"].contains(&v) {
                    return Vec::new();
                }
                if !k.starts_with("Exec") {
                    continue;
                }
                v.trim_start_matches(['@', '-', ':', '+', '!'])
            }
            Job::Table | Job::OwnTable => {
                let times = if l.starts_with('@') { 1 } else { 5 };
                let mut rest = l;
                // (Not of a line that sets a variable.)
                let mut take = || {
                    let (word, more) = rest.split_once(char::is_whitespace)?;
                    rest = more.trim_start();
                    Some(word)
                };
                let mut when = (0..times).map(|_| take());
                let time = |w: &str| {
                    w.starts_with(['*', '@', '~'])
                        || w.starts_with(|c: char| c.is_ascii_alphanumeric())
                };
                if !when.all(|w| w.is_some_and(|w| time(w) && !w.contains('='))) {
                    continue;
                }
                if job == Job::Table && take().is_none_or(|user| user != "root") {
                    continue;
                }
                rest
            }
        };
        let mut first = job != Job::Script;
        let split = |c: char| c.is_whitespace() || "'\"`;|&()<>=,".contains(c);
        for w in command.split(split).filter(|w| !w.is_empty()) {
            let run = std::mem::take(&mut first);
            let p = Path::new(w);
            // (What an interpreter runs comes after its options.)
            let name = crate::util::basename(w);
            let interpreter = name.starts_with("python")
                || [
                    "sh", "bash", "dash", "env", "perl", "php", "ruby", "node", "nice", "ionice",
                ]
                .contains(&name);
            if run && (interpreter || w.starts_with('-')) {
                first = true;
            }
            if w.starts_with('/')
                && w.len() < 1024
                && !w.contains(['$', '*', '?', '%', '{'])
                && p.components().count() > 2
            {
                let run = run && !interpreter;
                let path = ask::joined(Path::new("/"), p);
                if let Some(n) = out.iter_mut().find(|n| n.path == path) {
                    n.run |= run;
                } else if out.len() < 200 {
                    out.push(Named { path, run });
                }
            }
        }
    }
    out
}

// ------------------------------------------------------------ single files

/// What a file is like now. `None`: nothing that is watched here. In a
/// directory that is only watched for setuid files, nothing else is kept.
fn look(path: &Path, of: Of, before: Option<&Seen>, groups: &Groups) -> Option<Seen> {
    let library = || {
        let n = path.file_name().unwrap_or_default().to_string_lossy();
        n.contains(".so")
    };
    if matches!(of, Of::Libraries | Of::LocalLibraries) && !library() {
        return None;
    }
    let held = match of {
        // (Thousands, and only root decides about them.)
        Of::Programs | Of::Libraries | Of::Runnable => At::by_name(path.into()),
        _ => places::held(path).ok()?,
    };
    let m = held.metadata().ok()?;
    let mut s = Seen::of(&m);
    if m.is_symlink() {
        if of == Of::Loose {
            return None;
        }
        s.link = named(&held.leads_to().ok()?);
        // (What a link leads to counts, not when it was made.)
        (s.size, s.mtime, s.ctime, s.ino) = (0, (0, 0), (0, 0), 0);
        return Some(s);
    }
    if !m.is_file() || of == Of::Runnable && s.mode & 0o111 == 0 && !library() {
        return None;
    }
    match before {
        // Whoever changes them changes the time as well.
        Some(b) if b.ctime == s.ctime => s.caps.clone_from(&b.caps),
        _ if s.mode & 0o111 != 0 => s.caps = powerful(&capabilities(&held)).join(", "),
        _ => {}
    }
    if of == Of::Loose && rights(&s, groups).is_none() {
        return None;
    }
    Some(s)
}

/// A file anywhere that gives rights.
fn look_at(places: &Places, p: &Path, groups: &Groups) -> Option<Seen> {
    look(&places.real(Path::new(BASE), p)?, Of::Loose, None, groups)
}

#[cfg(target_os = "linux")]
fn capabilities(file: &At) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    let Ok(p) = std::ffi::CString::new(file.path().as_os_str().as_bytes()) else {
        return Vec::new();
    };
    let ask = if file.is_open() {
        libc::getxattr
    } else {
        libc::lgetxattr
    };
    let mut buf = [0u8; 64];
    // SAFETY: NUL-terminated names, and a buffer of the given length.
    let n = unsafe {
        ask(
            p.as_ptr(),
            c"security.capability".as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    buf[..n.max(0) as usize].to_vec()
}

#[cfg(not(target_os = "linux"))]
fn capabilities(_file: &At) -> Vec<u8> {
    Vec::new()
}

/// The finding for a file that gives rights to whoever starts it since `old`.
fn privileged(path: &Path, old: Option<&Seen>, s: &Seen, groups: &Groups) -> Option<Held> {
    let how = rights(s, groups)?;
    let bits = !how.starts_with("has ");
    let had = |o: &Seen| {
        o.mode & 0o6000 == s.mode & 0o6000
            && (o.uid, o.gid, &o.caps) == (s.uid, s.gid, &s.caps)
            && rights(o, groups).as_ref() == Some(&how)
    };
    // (Package managers can't always say which capabilities a file should have.)
    if old.is_some_and(had) || !bits && usually_privileged(path, &s.caps) {
        return None;
    }
    let name = named(path);
    let group = how.strip_prefix("is setgid ").filter(|g| *g != "root");
    let (title, whose) = match group {
        None => (
            "New program that acts as root for everyone",
            "root's rights".to_string(),
        ),
        Some(g) => (
            "New program that lends everyone the rights of a powerful group",
            format!(
                "the rights of the group {}, which can read password hashes or become root",
                g
            ),
        ),
    };
    let only_mode =
        old.is_some_and(|o| o.link.is_empty() && (o.size, o.mtime) == (s.size, s.mtime));
    let kind = if only_mode {
        Kind::MadeSetuid
    } else {
        Kind::Setuid
    };
    let f = Finding::new(
        SETUID_RULE,
        Severity::High,
        format!("{}: {} {}", title, name, how),
    )
    .key(format!("{}|{:o}|{}|{}", name, s.mode, s.caps, s.ctime.0))
    .detail(format!("Whoever starts {} runs it with {} ({}). Leaving such a file behind is a common way to become root again later.", name, whose, how))
    .ev("path", &name)
    .ev("mode", format!("{:o}", s.mode))
    .ev("capabilities", &s.caps)
    .ev("size", s.size)
    .ev("changed", crate::util::timestamp(s.ctime.0.max(0) as u64));
    Some(Held::new(f, path.to_path_buf(), kind))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::detect::extended::anything;
    use std::os::unix::fs::{symlink, PermissionsExt};

    /// A small system: /bin leads to /usr/bin.
    fn system(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("tripvex-programs-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for s in [
            "usr/bin",
            "usr/sbin",
            "usr/local/bin",
            "usr/lib/x86_64-linux-gnu/security",
            "opt/x",
            "tmp",
            "etc",
        ] {
            std::fs::create_dir_all(d.join(s)).unwrap();
        }
        let d = std::fs::canonicalize(d).unwrap();
        symlink("usr/bin", d.join("bin")).unwrap();
        for f in ["ssh", "curl", "ls", "passwd"] {
            program(&d.join("usr/bin").join(f), "one");
        }
        std::fs::write(
            d.join("usr/lib/x86_64-linux-gnu/security/pam_unix.so"),
            "one",
        )
        .unwrap();
        d
    }

    fn program(p: &Path, content: &str) {
        std::fs::write(p, content).unwrap();
        mode(p, 0o755);
    }

    fn mode(p: &Path, m: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    }

    /// One pass, with both rules on: the names, how serious and why.
    fn scan(p: &mut Programs) -> Vec<(String, Severity, Kind)> {
        let short = |h: Held| {
            let f = Path::new(&h.finding.evidence["path"]).file_name();
            let f = f.unwrap().to_string_lossy().into_owned();
            (f, h.finding.severity, h.kind)
        };
        pass(p, &[], (true, true)).into_iter().map(short).collect()
    }

    fn pass(p: &mut Programs, homes: &[PathBuf], (programs, setuid): (bool, bool)) -> Vec<Held> {
        // (The clock of a file system may tick only every few milliseconds.)
        std::thread::sleep(Duration::from_millis(15));
        let out = p.scan(&Look {
            homes,
            covered: &|p| p.ends_with("/passwd"),
            places: &Places::default(),
            programs,
            setuid,
        });
        std::thread::sleep(Duration::from_millis(15));
        out
    }

    /// Whether files of this user can be setuid root at all.
    fn root() -> bool {
        crate::util::is_admin()
    }

    #[test]
    fn a_replaced_or_edited_program() {
        let d = system("change");
        let mut p = Programs::new(&d, None);
        assert!(scan(&mut p).is_empty(), "learned");
        assert!(scan(&mut p).is_empty());
        let bin = d.join("usr/bin");
        program(&bin.join("ssh.new"), "two");
        std::fs::rename(bin.join("ssh.new"), bin.join("ssh")).unwrap();
        let medium = |f: &str, k| (f.to_string(), Severity::Medium, k);
        assert_eq!(scan(&mut p), [medium("ssh", Kind::Program)]);
        assert!(scan(&mut p).is_empty(), "once");
        // In place, with the same size, and the time put back.
        let was = std::fs::metadata(bin.join("curl"))
            .unwrap()
            .modified()
            .unwrap();
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(bin.join("curl"))
            .unwrap();
        std::io::Write::write_all(&mut &f, b"two").unwrap();
        f.set_modified(was).unwrap();
        drop(f);
        assert_eq!(scan(&mut p), [medium("curl", Kind::Touched)]);
        program(&bin.join("kworker"), "x");
        assert_eq!(scan(&mut p), [medium("kworker", Kind::NewProgram)]);
        std::fs::write(
            d.join("usr/lib/x86_64-linux-gnu/security/pam_unix.so"),
            "backdoor",
        )
        .unwrap();
        assert_eq!(scan(&mut p), [medium("pam_unix.so", Kind::Program)]);
        // Another rule has this one.
        program(&bin.join("passwd"), "three");
        assert!(scan(&mut p).is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn links_out_of_the_system_and_programs_that_come_first() {
        let d = system("links");
        let mut p = Programs::new(&d, None);
        symlink("curl", d.join("usr/bin/fetch")).unwrap();
        scan(&mut p);
        program(&d.join("tmp/ls"), "x");
        std::fs::remove_file(d.join("usr/bin/ls")).unwrap();
        symlink(d.join("tmp/ls"), d.join("usr/bin/ls")).unwrap();
        let f = scan(&mut p);
        assert_eq!((f.len(), f[0].1), (1, Severity::High), "{:?}", f);
        // An alternative that leads to another program of the system's.
        std::fs::remove_file(d.join("usr/bin/fetch")).unwrap();
        symlink("ssh", d.join("usr/bin/fetch")).unwrap();
        assert!(scan(&mut p).is_empty());
        program(&d.join("usr/local/bin/mytool"), "x");
        assert!(scan(&mut p).is_empty(), "people install things there");
        program(&d.join("usr/local/bin/ssh"), "x");
        assert_eq!(scan(&mut p)[0].0, "ssh");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn what_was_seen_outlives_the_agent() {
        let d = system("saved");
        let state = d.join("etc");
        let mut p = Programs::new(&d, Some(&state));
        scan(&mut p);
        p.save();
        program(&d.join("usr/bin/ssh"), "changed while it was off");
        let f = scan(&mut Programs::new(&d, Some(&state)));
        assert_eq!(f.len(), 1);
        // Nothing was written down: the next one finds it again.
        let mut p = Programs::new(&d, Some(&state));
        assert_eq!(scan(&mut p).len(), 1);
        p.save();
        assert!(scan(&mut Programs::new(&d, Some(&state))).is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn runs_as_root_for_everyone() {
        let s = |mode, uid, gid, caps: &str| Seen {
            mode,
            uid,
            gid,
            caps: caps.into(),
            ..Default::default()
        };
        let groups = powerful_groups("root:x:0:\nshadow:x:42:\nusers:x:100:\nbroken\ndisk:x:y:\n");
        assert_eq!(groups, Groups::from([(42, "shadow".to_string())]));
        let at = |p: &str, old: Option<&Seen>, s: &Seen| {
            privileged(Path::new(p), old, s, &groups).map(|h| h.kind)
        };
        let new = |old: Option<&Seen>, s: &Seen| at("/usr/local/bin/bk", old, s);
        assert_eq!(new(None, &s(0o4755, 0, 0, "")), Some(Kind::Setuid));
        assert_eq!(new(None, &s(0o2755, 0, 0, "")), Some(Kind::Setuid));
        assert_eq!(new(None, &s(0o2755, 0, 42, "")), Some(Kind::Setuid));
        assert_eq!(new(None, &s(0o755, 0, 0, "cap_setuid")), Some(Kind::Setuid));
        assert_eq!(
            new(Some(&s(0o755, 0, 0, "")), &s(0o4755, 0, 0, "")),
            Some(Kind::MadeSetuid)
        );
        assert_eq!(new(Some(&s(0o4755, 0, 0, "")), &s(0o4755, 0, 0, "")), None);
        assert_eq!(new(None, &s(0o4755, 1000, 0, "")), None, "not root's");
        assert_eq!(new(None, &s(0o4644, 0, 0, "")), None, "nobody can run it");
        assert_eq!(new(None, &s(0o2755, 0, 100, "")), None, "another group");
        // A name says nothing by itself: it depends on where the file lies,
        // and on what it may do.
        let caps = |c| s(0o755, 0, 0, c);
        for p in ["/srv/newuidmap", "/usr/local/bin/ping", "/tmp/screen"] {
            assert_eq!(
                at(p, None, &caps("cap_setuid")),
                Some(Kind::Setuid),
                "{}",
                p
            );
        }
        assert_eq!(at("/usr/bin/newuidmap", None, &caps("cap_setuid")), None);
        assert!(at("/usr/bin/newuidmap", None, &caps("cap_sys_admin")).is_some());
        assert!(at("/usr/bin/ping", None, &caps("cap_setuid")).is_some());
    }

    #[test]
    fn capabilities_that_amount_to_root() {
        // cap_net_raw (ping) is nothing; cap_setuid and cap_sys_admin are.
        let of = |version: u8, low: u32, root: &[u8]| {
            powerful(&[&[1, 0, 0, version][..], &low.to_le_bytes(), &[0; 12], root].concat())
        };
        assert!(of(2, 1 << 13, &[]).is_empty() && powerful(&[]).is_empty());
        assert_eq!(
            of(2, 1 << 7 | 1 << 21, &[]),
            ["cap_setuid", "cap_sys_admin"]
        );
        assert_eq!(of(2, 1 << 27, &[]), ["cap_mknod"]);
        // Given out in a user's own namespace: nothing outside of it.
        assert!(of(3, 1 << 7, &1000u32.to_le_bytes()).is_empty());
        assert_eq!(of(3, 1 << 7, &0u32.to_le_bytes()), ["cap_setuid"]);
    }

    #[test]
    fn a_link_is_judged_by_what_it_leads_to() {
        let d = system("leads");
        for s in ["usr/share/x", "etc/alternatives"] {
            std::fs::create_dir_all(d.join(s)).unwrap();
        }
        let bin = d.join("usr/bin");
        for f in ["awk1", "awk2", "pr", "nl", "od"] {
            program(&bin.join(f), "one");
        }
        let relink = |to: &Path, at: &Path| {
            let _ = std::fs::remove_file(at);
            symlink(to, at).unwrap();
        };
        let awk = d.join("etc/alternatives/awk");
        relink(&bin.join("awk1"), &awk);
        relink(&bin.join("awk1"), &d.join("etc/alternatives/unused.1"));
        relink(Path::new("/etc/alternatives/awk"), &bin.join("awk"));
        let mut p = Programs::new(&d, None);
        assert!(scan(&mut p).is_empty());
        // Into a directory that nobody watches, though it is the system's:
        // whether a package has that file decides.
        program(&d.join("usr/share/x/nl"), "two");
        relink(&d.join("usr/share/x/nl"), &bin.join("nl"));
        let h = pass(&mut p, &[], (true, true));
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].file, d.join("usr/share/x/nl"));
        assert_eq!(
            (h[0].kind, h[0].finding.severity),
            (Kind::Program, Severity::High)
        );
        assert!(h[0].finding.title.contains("replaced by a link to "));
        // To nothing, yet.
        relink(&d.join("opt/x/later"), &bin.join("pr"));
        let h = pass(&mut p, &[], (true, true));
        assert_eq!((h.len(), h[0].kind), (1, Kind::Dangling));
        assert!(h[0].finding.title.contains("opt/x/later"));
        // Removed in one pass, a link in the next.
        std::fs::remove_file(bin.join("od")).unwrap();
        assert!(scan(&mut p).is_empty());
        program(&d.join("opt/x/od"), "x");
        relink(&d.join("opt/x/od"), &bin.join("od"));
        assert_eq!(scan(&mut p), [("od".into(), Severity::High, Kind::Program)]);
        // Another of the system's own programs is a choice; one from
        // elsewhere is not. Other links in there are no commands.
        relink(&bin.join("awk2"), &awk);
        relink(&d.join("opt/x/od"), &d.join("etc/alternatives/unused.1"));
        assert!(scan(&mut p).is_empty());
        relink(&d.join("opt/x/od"), &awk);
        assert_eq!(
            scan(&mut p),
            [("awk".into(), Severity::Medium, Kind::Program)]
        );
        // A new name for something that was put there by hand.
        relink(&d.join("opt/x/od"), &bin.join("vendor"));
        assert_eq!(
            scan(&mut p),
            [("vendor".into(), Severity::Low, Kind::NewProgram)]
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn one_directory_deeper() {
        let d = system("deeper");
        for s in ["usr/libexec/openssh", "usr/lib/systemd/system"] {
            std::fs::create_dir_all(d.join(s)).unwrap();
        }
        let session = d.join("usr/libexec/openssh/sshd-session");
        program(&session, "one");
        program(&d.join("usr/lib/systemd/systemd"), "one");
        std::fs::write(d.join("usr/lib/systemd/resolv.conf"), "one").unwrap();
        let mut p = Programs::new(&d, None);
        assert!(scan(&mut p).is_empty());
        program(&session, "changed");
        program(&d.join("usr/lib/systemd/systemd"), "changed");
        std::fs::write(d.join("usr/lib/systemd/resolv.conf"), "changed").unwrap();
        let names: Vec<String> = scan(&mut p).into_iter().map(|f| f.0).collect();
        assert_eq!(names, ["sshd-session", "systemd"]);
        // A directory that was not there before: all in it is new.
        std::fs::create_dir_all(d.join("usr/libexec/sudo")).unwrap();
        program(&d.join("usr/libexec/sudo/sudoers.so"), "x");
        assert_eq!(scan(&mut p).len(), 1);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn what_package_managers_are_writing() {
        let d = system("writing");
        let mut p = Programs::new(&d, None);
        scan(&mut p);
        let bin = d.join("usr/bin");
        for n in [
            "ssh.dpkg-new",
            "curl;5f3c2a1b",
            ".apk.6305bc5c",
            "x.dpkg-tmp",
        ] {
            program(&bin.join(n), "x");
        }
        assert!(scan(&mut p).is_empty());
        program(&bin.join("ssh.dpkg"), "x");
        assert_eq!(scan(&mut p).len(), 1);
        assert!(on_its_way("a;0123abcd") && !on_its_way("a;b") && !on_its_way("sudo"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn what_comes_first_in_usr_local() {
        let d = system("local");
        let lib = d.join("usr/lib/x86_64-linux-gnu");
        std::fs::write(lib.join("libcrypto.so.3"), "one").unwrap();
        for s in ["usr/local/lib/x86_64-linux-gnu", "usr/local/sbin"] {
            std::fs::create_dir_all(d.join(s)).unwrap();
        }
        program(&d.join("usr/local/bin/curl"), "a wrapper");
        program(&d.join("usr/local/bin/tool"), "one");
        let mut p = Programs::new(&d, None);
        assert!(scan(&mut p).is_empty());
        program(&d.join("usr/local/bin/tool"), "another version");
        std::fs::write(d.join("usr/local/lib/libown.so.1"), "x").unwrap();
        assert!(scan(&mut p).is_empty(), "nothing of the system's");
        // Both names lead to the same file: nobody gets another program.
        symlink("../local/bin/tool", d.join("usr/bin/tool")).unwrap();
        let (f, lead) = (scan(&mut p), d.join("usr/local/sbin/tool"));
        assert!(f.iter().all(|f| f.1 == Severity::Low), "{:?}", f);
        symlink("../bin/tool", lead).unwrap();
        assert!(scan(&mut p).is_empty());
        program(&d.join("usr/local/bin/curl"), "another wrapper");
        let evil = d.join("usr/local/lib/x86_64-linux-gnu/libcrypto.so.3");
        std::fs::write(&evil, "x").unwrap();
        let f = pass(&mut p, &[], (true, true));
        let titles: Vec<&str> = f.iter().map(|h| h.finding.title.as_str()).collect();
        assert_eq!(f.len(), 2, "{:?}", titles);
        assert!(titles[0].starts_with("Program that comes before a system program changed: "));
        assert!(titles[1].starts_with("Library put before a system library: "));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn programs_in_a_home_that_ask_for_a_password() {
        let d = system("home");
        let home = d.join("home/ann");
        std::fs::create_dir_all(home.join(".local/bin")).unwrap();
        let homes = [home.clone()];
        let mut p = Programs::new(&d, None);
        pass(&mut p, &homes, (true, true));
        program(&home.join(".local/bin/mytool"), "x");
        symlink(d.join("usr/bin/ssh"), home.join(".local/bin/ssh")).unwrap();
        assert!(pass(&mut p, &homes, (true, true)).is_empty());
        program(&home.join(".local/bin/sudo"), "x");
        let h = pass(&mut p, &homes, (true, true));
        assert_eq!((h.len(), h[0].finding.severity), (1, Severity::Medium));
        // Its owner can change it all day: that is no news.
        program(&home.join(".local/bin/sudo"), "xx");
        assert!(pass(&mut p, &homes, (true, true)).is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn programs_that_root_s_jobs_name() {
        let named = |text: &str, job| -> Vec<(String, bool)> {
            let n = names_in(text, job).into_iter();
            n.map(|n| (n.path.display().to_string(), n.run)).collect()
        };
        let table = "MAILTO=root\nPATH=/usr/bin:/opt/bin/x\n# 1 1 * * * root /opt/no/x\n17 * * * * root cd / && /opt/a/run --log=/var/log/a\n@daily root /usr/bin/python3 -u /opt/b/job\n* * * * * www-data /opt/c/web\n";
        assert_eq!(
            named(table, Job::Table),
            [
                ("/opt/a/run".into(), false),
                ("/var/log/a".into(), false),
                ("/usr/bin/python3".into(), false),
                ("/opt/b/job".into(), true)
            ]
        );
        assert_eq!(
            named("*/5 * * * * /opt/x/own 2>&1\n", Job::OwnTable),
            [("/opt/x/own".to_string(), true)]
        );
        let unit = |user: &str| {
            format!(
                "[Service]\nExecStart=-/opt/s/bin/s --config /etc/s.conf\nUser={}\n",
                user
            )
        };
        assert_eq!(named(&unit("root"), Job::Unit).len(), 2);
        assert_eq!(
            named(&unit("root"), Job::Unit)[0],
            ("/opt/s/bin/s".into(), true)
        );
        assert!(named(&unit("app"), Job::Unit).is_empty());
        let script = "#!/bin/sh\n[ -x /opt/s/tool ] || exit 0\n/opt/s/tool \"$1\" >/var/log/x\n";
        let all = named(script, Job::Script);
        assert!(all.iter().all(|n| !n.1) && all[0].0 == "/opt/s/tool");

        let d = system("jobs");
        std::fs::create_dir_all(d.join("etc/cron.d")).unwrap();
        std::fs::create_dir_all(d.join("srv/data")).unwrap();
        let job = d.join("srv/backup.sh");
        program(&job, "one");
        let log = d.join("srv/data/log");
        std::fs::write(&log, "x").unwrap();
        let line = format!(
            "1 1 * * * root {} >{} 2>&1\n1 2 * * * root {}/srv/later\n",
            job.display(),
            log.display(),
            d.display()
        );
        std::fs::write(d.join("etc/cron.d/backup"), line).unwrap();
        let mut p = Programs::new(&d, None);
        assert!(scan(&mut p).is_empty());
        std::fs::write(&log, "more").unwrap();
        assert!(scan(&mut p).is_empty(), "no program");
        program(&job, "changed");
        assert_eq!(
            scan(&mut p),
            [("backup.sh".into(), Severity::Medium, Kind::Job)]
        );
        program(&d.join("srv/later"), "x");
        assert_eq!(
            scan(&mut p),
            [("later".into(), Severity::Medium, Kind::Job)]
        );
        assert!(scan(&mut p).is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// (As root only: nobody else can make such a file.)
    #[test]
    fn setuid_files_that_are_new_and_within_reach() {
        if !root() {
            return;
        }
        let d = system("setuid");
        mode(&d, 0o755);
        std::fs::create_dir_all(d.join("srv/deep/er")).unwrap();
        std::fs::create_dir_all(d.join("srv/closed")).unwrap();
        mode(&d.join("srv/closed"), 0o700);
        let setuid = |f: &str| {
            program(&d.join(f), "x");
            mode(&d.join(f), 0o4755);
        };
        let state = d.join("etc");
        let started = |p: &mut Programs, f: &str| {
            let f = d.join(f);
            p.started([f.to_str().unwrap()].into_iter()).len()
        };
        // There before the agent: never news, whoever starts it.
        setuid("opt/old");
        setuid("srv/deep/er/old");
        let mut p = Programs::new(&d, Some(&state));
        assert!(pass(&mut p, &[], (true, false)).is_empty());
        assert!(pass(&mut p, &[], (true, true)).is_empty(), "switched on");
        assert_eq!(started(&mut p, "srv/deep/er/old"), 0);
        p.save();
        let mut p = Programs::new(&d, Some(&state));
        assert!(pass(&mut p, &[], (true, true)).is_empty());
        assert_eq!(started(&mut p, "srv/deep/er/old"), 0);
        // New ones.
        setuid("opt/new");
        assert_eq!(pass(&mut p, &[], (true, true)).len(), 1);
        setuid("srv/deep/er/new");
        assert_eq!(started(&mut p, "srv/deep/er/new"), 1);
        assert_eq!(started(&mut p, "srv/deep/er/new"), 0, "once");
        p.urgent = true;
        p.save();
        let mut p = Programs::new(&d, Some(&state));
        assert!(pass(&mut p, &[], (true, true)).is_empty());
        assert_eq!(started(&mut p, "srv/deep/er/new"), 0);
        // Written, where nobody looks.
        setuid("srv/deep/er/written");
        p.note_written(vec![d.join("srv/deep/er/written")]);
        assert_eq!(pass(&mut p, &[], (true, true)).len(), 1);
        // Written under another name first, as installers do. The name it had
        // is all that is heard; the rights can come later.
        setuid("srv/deep/er/whole");
        program(&d.join("srv/deep/er/later"), "later");
        p.note_written(vec![d.join("srv/deep/er/.whole.x1")]);
        let h = pass(&mut p, &[], (true, true));
        assert!(h.len() == 1 && h[0].file.ends_with("whole"), "{:?}", h);
        mode(&d.join("srv/deep/er/later"), 0o4755);
        assert_eq!(pass(&mut p, &[], (true, true)).len(), 1);
        p.note_written(vec![d.join("srv/deep/er/.whole.x2")]);
        assert!(pass(&mut p, &[], (true, true)).is_empty(), "once");
        // Only root can get there. Until the directory is opened.
        setuid("srv/closed/x");
        p.note_written(vec![d.join("srv/closed/x")]);
        assert!(pass(&mut p, &[], (true, true)).is_empty());
        mode(&d.join("srv/closed"), 0o755);
        assert_eq!(pass(&mut p, &[], (true, true)).len(), 1);
        assert!(pass(&mut p, &[], (true, true)).is_empty());
        // One that is known gets other content: here it is started, there it is
        // written. Only looked after (backups make links to it) is no news.
        for f in ["opt/old", "srv/deep/er/old"] {
            std::fs::hard_link(d.join(f), d.join(format!("{}.link", f))).unwrap();
            assert_eq!(started(&mut p, f), 0);
        }
        p.note_written(vec![d.join("srv/deep/er/old")]);
        assert!(pass(&mut p, &[], (true, true)).len() == 1, "opt/old.link");
        for (f, was) in [("srv/deep/er/old", 1), ("opt/old", 1)] {
            std::fs::write(d.join(f), "something else").unwrap();
            mode(&d.join(f), 0o4755);
            assert_eq!(started(&mut p, f), was);
            p.note_written(vec![d.join(f)]);
        }
        let h = pass(&mut p, &[], (true, true));
        assert_eq!(h.len(), 1, "the other name of opt/old: {:?}", h);
        assert!(h[0].finding.detail.contains("had this name before"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn nobody_fills_up_more_than_their_own_list() {
        let mut l = Lately::default();
        for i in 0..1000 {
            l.note(format!("/home/ann/{}", i).into(), OF_A_USER);
        }
        assert_eq!((l.order.len(), l.have.len()), (OF_A_USER, OF_A_USER));
        assert!(l.have.contains(Path::new("/home/ann/999")), "the oldest go");
        l.keep(|p| p.ends_with("998"));
        assert_eq!((l.order.len(), l.have.len()), (1, 1));
        assert!(in_a_store(Path::new(
            "/var/lib/containers/storage/x/bin/su"
        )));
        assert!(!in_a_store(Path::new("/var/lib/containers2/su")));
    }

    #[test]
    fn a_mount_that_does_not_answer_is_left_out() {
        let d = system("hangs");
        let mut p = Programs::new(&d, None);
        let far = Places::of(&format!("x {} fuse.x rw 0 0\n", d.join("opt/x").display()));
        let mut look = |places: &Places| {
            std::thread::sleep(Duration::from_millis(15));
            p.scan(&Look {
                homes: &[],
                covered: &|_| false,
                places,
                programs: true,
                setuid: true,
            })
        };
        look(&far);
        program(&d.join("opt/x/ls"), "x");
        std::fs::remove_file(d.join("usr/bin/ls")).unwrap();
        symlink(d.join("opt/x/ls"), d.join("usr/bin/ls")).unwrap();
        let h = look(&far);
        assert_eq!((h.len(), h[0].kind), (1, Kind::Dangling), "not looked at");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Whatever stands there, it must not stop the agent.
    #[test]
    fn anything_can_be_read() {
        anything::texts(include_str!("programs.rs"), |_, t| {
            for job in [Job::Table, Job::OwnTable, Job::Script, Job::Unit] {
                names_in(t, job);
            }
            on_its_way(t);
            powerful(t.as_bytes());
            powerful_groups(t);
        });
    }
}
