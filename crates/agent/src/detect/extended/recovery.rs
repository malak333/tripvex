//! Snapshots and backups that are destroyed: what comes right before files or
//! guests are encrypted, so that nothing can be restored.
//!
//! Administrators delete snapshots every day, and an intruder looks like one.
//! So what counts is what is left afterwards, and who did it only decides how
//! often it is told. On a Proxmox VE node `guests` knows more.

use super::starts::{self, Source};
use super::{code, sends, shown, without_numbers, Memory, Told};
use crate::detect::procs::{self, norm_name, Captured};
use crate::util::{basename, clip};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use tripvex_common::{Finding, ProcInfo, Severity};

pub const RULE: &str = "backup.destroyed";

/// What belongs together happens within ten minutes (seconds).
pub const WINDOW: u64 = 600;
/// So many deletions are worth a report. A person who tidies up deletes two or
/// three, and what rotates snapshots one or two each time.
const MANY: u32 = 5;
/// From so many of one place on it is asked whether any are left.
const ASK: u32 = 3;
/// It is judged once nothing more was deleted for so long...
const QUIET: u64 = 10;
/// ... on a node, whose log says it later...
const QUIET_NODE: u64 = 20;
/// ... and so long after it became enough at the latest.
const AT_MOST: u64 = 30;
/// So long an answer is waited for.
const PATIENCE: u64 = 20;

const MAX_ITEMS: usize = 4096;
/// Of all others than root, and of one of their commands.
const MAX_OTHERS: usize = 512;
const MAX_OF_OTHERS: usize = 20;
const MAX_WORDS: usize = 200;
const MAX_NAME: usize = 255;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Snapshots,
    Backups,
    /// Whole datasets or volumes, and the disks of guests.
    Disks,
    /// Guests.
    Stopped,
    Destroyed,
}

// ------------------------------------------------------- what a command does

/// Can it be found out what is left there?
#[derive(Clone, Copy, Debug, PartialEq)]
enum Place {
    /// A dataset: `zfs list` knows.
    Zfs,
    /// A directory with a snapshot in each entry.
    Dir,
    /// Only with a lock, a password or over the network.
    Closed,
}

/// One thing that a command takes away.
#[derive(Clone, Debug, PartialEq)]
struct Loss {
    kind: Kind,
    place: Place,
    /// Where it was: a dataset, a directory, a repository.
    of: String,
    name: String,
    weight: u32,
    /// The command says: everything that is there.
    all: bool,
}

/// The program and its arguments. Several of these tools are scripts. (Here a
/// name accuses and excuses nobody, so where the script lies does not count.)
fn command(p: &ProcInfo) -> (String, Vec<&str>) {
    const SCRIPTS: &[&str] = &["borg", "timeshift", "qm", "pct"];
    let (name, args) = (starts::name_of(p), starts::arguments(p));
    if code::interpreter(&name) || procs::is_shell(&norm_name(&name)) {
        let words: Vec<&str> = p.cmdline.split_whitespace().collect();
        let at = words.iter().take(4).position(|w| {
            let n = basename(w);
            SCRIPTS.contains(&n)
        });
        if let Some(i) = at {
            return (basename(words[i]).into(), words[i + 1..].to_vec());
        }
    }
    if name == "lvm" {
        // One file for all of them.
        let argv0 = basename(p.cmdline.split_whitespace().next().unwrap_or(""));
        if argv0 != "lvm" && !argv0.is_empty() {
            return (argv0.into(), args);
        }
        let mut args = args;
        let first = args.first().map_or("", |a| *a).to_string();
        args.drain(..args.len().min(1));
        return (first, args);
    }
    (name, args)
}

/// Does its name say that it holds backups? It only makes things worse.
fn sounds_like_backups(name: &str) -> bool {
    name.to_ascii_lowercase()
        .split(['-', '_', '.', ':'])
        .any(|w| w.starts_with("backup") || matches!(w, "bak" | "bkp" | "borg" | "restic" | "pbs"))
}

/// A whole dataset or volume.
fn disk(path: &str, place: Place) -> Loss {
    Loss {
        kind: Kind::Disks,
        place,
        of: path.into(),
        name: String::new(),
        weight: 1,
        all: false,
    }
}

/// The same, or a whole pool or volume group. All backups, if it is the topmost
/// with such a name: one of many in a pool called "backup" is not.
fn store(path: &str, place: Place) -> Loss {
    let mut above = path.split('/').rev();
    let last = above.next().unwrap_or("");
    let all = sounds_like_backups(last) && !above.any(sounds_like_backups);
    Loss {
        kind: if all { Kind::Backups } else { Kind::Disks },
        all,
        ..disk(path, place)
    }
}

/// `/dev/mapper/pve-vm--100--disk--0` and `/dev/pve/x` as `group/volume`.
fn volume(path: &str) -> String {
    if let Some(m) = path.strip_prefix("/dev/mapper/") {
        const DASH: &str = "\u{1}";
        let m = m.replace("--", DASH);
        let (group, volume) = m.split_once('-').unwrap_or((&m, ""));
        return format!("{}/{}", group, volume)
            .replace(DASH, "-")
            .trim_end_matches('/')
            .into();
    }
    path.strip_prefix("/dev/").unwrap_or(path).into()
}

fn of_zfs(args: &[&str]) -> Vec<Loss> {
    let dry = |a: &&str| a.starts_with('-') && !a.starts_with("--") && a.contains('n');
    if args.first() != Some(&"destroy") || args.iter().skip(1).any(dry) {
        return Vec::new();
    }
    let Some(target) = args.iter().skip(1).find(|a| !a.starts_with('-')) else {
        return Vec::new();
    };
    if target.contains('#') {
        return Vec::new(); // a bookmark
    }
    let Some((set, names)) = target.split_once('@') else {
        // (Layers of Docker's: hundreds of them go when it cleans up.)
        let last = basename(target).trim_end_matches("-init");
        let layer = last.len() == 64 && last.bytes().all(|b| b.is_ascii_hexdigit());
        return if layer {
            Vec::new()
        } else {
            vec![store(target, Place::Zfs)]
        };
    };
    let mut out = Vec::new();
    for n in names.split(',').filter(|n| !n.is_empty()).take(MAX_WORDS) {
        // (Proxmox VE makes and deletes these all day.)
        if n.starts_with("__replicate_") || n == "__migration__" || n == "vzdump" {
            continue;
        }
        // From one to the other: how many is not known.
        let range = n.contains('%');
        out.push(Loss {
            kind: Kind::Snapshots,
            place: Place::Zfs,
            of: set.into(),
            name: n.into(),
            weight: if range { MANY } else { 1 },
            all: n == "%",
        });
    }
    out
}

fn of_lvm(args: &[&str]) -> Vec<Loss> {
    let mut dry = false;
    let mut out = Vec::new();
    let long = [
        "select",
        "config",
        "devices",
        "devicesfile",
        "profile",
        "commandprofile",
        "autobackup",
    ];
    sends::options(args, "SA", &long, |w| {
        match w {
            sends::Word::Option("t" | "test", _) => dry = true,
            sends::Word::Option(..) => {}
            sends::Word::Plain(v) => {
                let v = volume(v);
                // (What a backup of Proxmox VE made for itself.)
                let own = basename(&v).starts_with("snap_vm-") && v.ends_with("_vzdump");
                match v.contains('/') {
                    true if own => {}
                    true => out.push(disk(&v, Place::Closed)),
                    false => out.push(store(&v, Place::Closed)),
                }
            }
        }
        true
    });
    if dry {
        return Vec::new();
    }
    out
}

fn of_btrfs(mut args: &[&str], from: Option<&str>) -> Vec<Loss> {
    // `btrfs -q subvolume delete`
    while let Some(o) = args.first().filter(|a| a.starts_with('-')) {
        let value = usize::from(*o == "--format");
        args = args.get(1 + value..).unwrap_or_default();
    }
    let short = |i: usize, full: &str| {
        args.get(i)
            .is_some_and(|a| !a.is_empty() && full.starts_with(a))
    };
    if !short(0, "subvolume") || !short(1, "delete") {
        return Vec::new();
    }
    let mut out = Vec::new();
    sends::options(&args[2..], "i", &["subvolid"], |w| {
        if let sends::Word::Plain(path) = w {
            let path = path.trim_start_matches("./").trim_end_matches('/');
            let path = match from.filter(|_| !path.starts_with('/')) {
                Some(dir) => format!("{}/{}", dir.trim_end_matches('/'), path),
                None => path.into(),
            };
            // snapper: .snapshots/7/snapshot, timeshift: snapshots/<time>/@home
            let (mut dir, mut name) = path.rsplit_once('/').unwrap_or(("", &path));
            let place = match path.starts_with('/') {
                true => Place::Dir,
                false => Place::Closed,
            };
            if name == "snapshot" || name.starts_with('@') {
                (dir, name) = dir.rsplit_once('/').unwrap_or(("", dir));
            }
            let of_snapshots = dir
                .rsplit('/')
                .take(2)
                .any(|d| d.contains("snapshot") || sounds_like_backups(d));
            out.push(match of_snapshots {
                true => Loss {
                    kind: Kind::Snapshots,
                    name: name.into(),
                    ..disk(dir, place)
                },
                false => disk(&path, Place::Closed),
            });
        }
        out.len() < MAX_WORDS
    });
    out
}

fn of_snapper(args: &[&str]) -> Vec<Loss> {
    // (Where the others are is in their configuration.)
    let mut of = "/.snapshots".to_string();
    let mut words = Vec::new();
    let long = ["config", "root", "csvout-separator", "separator"];
    sends::options(args, "cr", &long, |w| {
        match w {
            sends::Word::Option("c" | "config", c) if c != "root" => {
                of = format!("snapper configuration {}", c)
            }
            sends::Word::Option(..) => {}
            sends::Word::Plain(p) => words.push(p),
        }
        true
    });
    let place = if of.starts_with('/') {
        Place::Dir
    } else {
        Place::Closed
    };
    let loss = |name: &str, weight: u32| Loss {
        kind: Kind::Snapshots,
        name: name.into(),
        weight,
        ..disk(&of, place)
    };
    match words.split_first() {
        Some((&"delete-config", _)) => vec![loss("%", MANY)],
        Some((&("delete" | "remove" | "rm"), numbers)) => numbers
            .iter()
            .filter_map(|n| {
                let (a, b) = n.split_once('-').unwrap_or((n, n));
                let (a, b) = (a.parse::<u32>().ok()?, b.parse::<u32>().ok()?);
                Some(loss(n, b.checked_sub(a)?.saturating_add(1).min(1000)))
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn of_restic(args: &[&str]) -> Vec<Loss> {
    let (mut repo, mut ids, mut words) = (String::new(), Vec::new(), 0);
    let (mut harmless, mut all) = (false, false);
    let long = [
        "repo",
        "password-file",
        "password-command",
        "repository-file",
        "host",
        "tag",
        "path",
        "group-by",
        "option",
        "cache-dir",
        "key-hint",
    ];
    sends::options(args, "rpHo", &long, |w| {
        match w {
            sends::Word::Option("r" | "repo", r) => repo = r.into(),
            sends::Word::Option("n" | "dry-run", _) => harmless = true,
            // A policy always leaves some.
            sends::Word::Option(o, _) if o.starts_with("keep-") => harmless = true,
            sends::Word::Option("unsafe-allow-remove-all", v) => all = v != "false",
            sends::Word::Option(..) => {}
            sends::Word::Plain(p) => {
                words += 1;
                if words == 1 {
                    harmless |= p != "forget";
                } else if (4..=64).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_hexdigit()) {
                    ids.push(p);
                }
            }
        }
        true
    });
    if harmless || words == 0 {
        return Vec::new();
    }
    if all {
        return vec![backups(&repo, "", MANY, true)];
    }
    ids.iter().map(|i| backups(&repo, i, 1, false)).collect()
}

fn backups(of: &str, name: &str, weight: u32, all: bool) -> Loss {
    Loss {
        kind: Kind::Backups,
        name: name.into(),
        weight,
        all,
        ..disk(of, Place::Closed)
    }
}

fn of_borg(args: &[&str]) -> Vec<Loss> {
    let mut repo = String::new();
    let mut words: Vec<&str> = Vec::new();
    // Which archives: all, so many, or not known.
    let (mut harmless, mut every, mut some) = (false, false, 0);
    let long = [
        "repo",
        "glob-archives",
        "match-archives",
        "prefix",
        "first",
        "last",
        "sort-by",
        "lock-wait",
        "remote-path",
        "rsh",
        "umask",
        "checkpoint-interval",
        "older",
        "newer",
        "oldest",
        "newest",
        "debug-topic",
    ];
    sends::options(args, "raPc", &long, |w| {
        match w {
            sends::Word::Option("r" | "repo", r) => repo = r.into(),
            sends::Word::Option("n" | "dry-run" | "cache-only", _) => harmless = true,
            sends::Word::Option("first" | "last", n) => some = n.parse().unwrap_or(1).min(1000),
            sends::Word::Option("a" | "glob-archives" | "match-archives" | "P" | "prefix", v) => {
                match matches!(v, "" | "*" | "sh:*") {
                    true => every = true,
                    false => some = MANY,
                }
            }
            sends::Word::Option("older" | "newer" | "oldest" | "newest", _) => some = MANY,
            sends::Word::Option(..) => {}
            sends::Word::Plain(p) => words.push(p),
        }
        words.len() < MAX_WORDS
    });
    let Some((&first, mut rest)) = words.split_first() else {
        return Vec::new();
    };
    if harmless || !matches!(first, "delete" | "rdelete" | "repo-delete") {
        return Vec::new();
    }
    let mut out = Vec::new();
    // borg 1: `REPO::archive more`, or `REPO more`.
    if let Some((&at, more)) = rest.split_first().filter(|_| repo.is_empty()) {
        let (r, archive) = at.split_once("::").unwrap_or((at, ""));
        repo = r.into();
        if !archive.is_empty() {
            out.push(backups(&repo, archive, 1, false));
        }
        rest = more;
    }
    out.extend(rest.iter().map(|a| backups(&repo, a, 1, false)));
    if first != "delete" || out.is_empty() && some == 0 || every {
        return vec![backups(&repo, "", MANY, true)];
    }
    if out.is_empty() {
        out.push(backups(&repo, "%", some, false));
    }
    out
}

fn of_pbs(name: &str, args: &[&str]) -> Vec<Loss> {
    let mut words = Vec::new();
    let mut repo = String::new();
    let (mut dry, mut data) = (false, false);
    // (`--destroy-data`, `--destroy-data 1`, `--destroy-data=true`)
    let long = ["repository", "ns"];
    sends::options(args, "", &long, |w| {
        match w {
            sends::Word::Option("repository", r) => repo = r.into(),
            sends::Word::Option("dry-run", v) => dry = !matches!(v, "0" | "false"),
            sends::Word::Option("destroy-data" | "delete-groups", v) => {
                data = !matches!(v, "0" | "false")
            }
            sends::Word::Option(..) => {}
            sends::Word::Plain(p) => words.push(p),
        }
        words.len() < 12
    });
    let off = matches!(words.last(), Some(&"0" | &"false"));
    if dry {
        return Vec::new();
    }
    let what = words.get(2).copied().unwrap_or("");
    match (name, words.first().copied(), words.get(1).copied()) {
        ("proxmox-backup-client", Some("snapshot"), Some("forget")) => {
            vec![backups(&repo, what, 1, false)]
        }
        ("proxmox-backup-client", Some("group"), Some("forget")) => {
            vec![backups(&repo, what, 2, false)]
        }
        ("proxmox-backup-client", Some("namespace"), Some("delete")) if data && !off => {
            vec![backups(&format!("{} {}", repo, what), "", MANY, true)]
        }
        ("proxmox-backup-manager", Some("datastore"), Some("remove")) if data && !off => {
            vec![backups(what, "", MANY, true)]
        }
        _ => Vec::new(),
    }
}

/// What this command destroys. `from`: the directory it was started in.
fn takes(name: &str, args: &[&str], from: Option<&str>) -> Vec<Loss> {
    let args = &args[..args.len().min(MAX_WORDS)];
    let mut out = match name {
        "zfs" => of_zfs(args),
        "zpool" if args.first() == Some(&"destroy") => {
            let pool = args.iter().skip(1).find(|a| !a.starts_with('-'));
            pool.map(|p| store(p, Place::Zfs)).into_iter().collect()
        }
        "lvremove" | "vgremove" => of_lvm(args),
        "btrfs" => of_btrfs(args, from),
        "snapper" => of_snapper(args),
        "timeshift" if args.contains(&"--delete-all") => vec![Loss {
            kind: Kind::Snapshots,
            weight: MANY,
            all: true,
            ..disk("timeshift", Place::Closed)
        }],
        "timeshift" if args.contains(&"--delete") => vec![Loss {
            kind: Kind::Snapshots,
            name: args.last().map_or("", |a| *a).into(),
            ..disk("timeshift", Place::Closed)
        }],
        "restic" => of_restic(args),
        "borg" => of_borg(args),
        "proxmox-backup-client" | "proxmox-backup-manager" => of_pbs(name, args),
        _ => Vec::new(),
    };
    for l in &mut out {
        // (A repository can have a password in it, and this is written down.)
        l.of = clip(&shown(&l.of), MAX_NAME);
        l.name = clip(&l.name, MAX_NAME);
    }
    out
}

fn losses(p: &ProcInfo, from: Option<&str>) -> Vec<Loss> {
    let real = starts::behind_loader(p);
    let (name, args) = command(real.as_ref().unwrap_or(p));
    takes(&name, &args, from)
}

/// Commands that root started, as far as that was seen for certain: (process,
/// start time), and in which directory. A user can have a process shown as
/// root's, not its user id.
type Roots = VecDeque<((u32, u64), Option<String>)>;
static ROOTS: Mutex<Roots> = Mutex::new(VecDeque::new());

fn roots() -> std::sync::MutexGuard<'static, Roots> {
    ROOTS.lock().unwrap_or_else(|e| e.into_inner())
}

/// The kernel opens one of these programs to run it. The process is there now.
/// Some are over a millisecond later.
#[cfg(target_os = "linux")]
pub fn opened(program: &str, pid: u32) {
    if !starts::worth_a_wait_for_root(program, "root") || !runs_as_root(pid) {
        return;
    }
    let Some(start) = started_at(pid) else { return };
    let dir = std::fs::read_link(format!("/proc/{}/cwd", pid)).ok();
    let dir = dir.map(|d| d.to_string_lossy().into_owned());
    let mut roots = roots();
    if roots.iter().any(|r| r.0 == (pid, start)) {
        return;
    }
    if roots.len() >= 1024 {
        roots.pop_front();
    }
    roots.push_back(((pid, start), dir));
}

/// As `opened` does, for a process that a test made up.
#[cfg(test)]
pub fn seen_as_roots(p: &ProcInfo) {
    roots().push_back(((p.pid, p.start), Some("/mnt".into())));
}

#[cfg(target_os = "linux")]
fn started_at(pid: u32) -> Option<u64> {
    let stat = crate::util::read_lossy(format!("/proc/{}/stat", pid))?;
    procs::parse_stat(&stat).map(|s| s.2)
}

#[cfg(target_os = "linux")]
fn runs_as_root(pid: u32) -> bool {
    let status = crate::util::read_lossy(format!("/proc/{}/status", pid));
    status.and_then(|s| crate::detect::accounts::real_uid(&s)) == Some(0)
}

/// Such a command is starting. It is over long before it is judged, and its
/// session with it.
#[cfg(target_os = "linux")]
pub fn note(c: &Captured) {
    if losses(&c.p, None).is_empty() && about_guest(&c.p).is_none() {
        return;
    }
    crate::detect::origin::note(&c.p, &c.ancestors);
    // (Where the kernel does not say what it opens.)
    opened(&command(&c.p).0, c.p.pid);
}

/// Did root start this? Not if that is only what it looks like.
fn of_root(p: &ProcInfo) -> bool {
    let noted = || roots().iter().any(|r| r.0 == (p.pid, p.start));
    #[cfg(target_os = "linux")]
    let now = || started_at(p.pid) == Some(p.start) && runs_as_root(p.pid);
    #[cfg(not(target_os = "linux"))]
    let now = || false;
    starts::is_root(p) && (noted() || now())
}

/// `qm stop 100`, `pct destroy 101`: the guest that a command is about.
pub fn about_guest(p: &ProcInfo) -> Option<u32> {
    let (name, args) = command(p);
    let ends = ["stop", "shutdown", "destroy", "suspend"];
    let is =
        matches!(name.as_str(), "qm" | "pct") && args.first().is_some_and(|a| ends.contains(a));
    is.then(|| args.get(1)?.parse().ok()).flatten()
}

/// The guest whose disk this is, by the name that Proxmox VE gives it:
/// `rpool/data/vm-100-disk-0`, `pve/snap_vm-100-disk-0_x`.
pub fn guest_of(volume: &str) -> Option<u32> {
    let last = basename(volume.split('@').next().unwrap_or(volume));
    let last = last.strip_prefix("snap_").unwrap_or(last);
    let number = ["vm-", "subvol-", "base-"]
        .iter()
        .find_map(|k| last.strip_prefix(k))?
        .split('-')
        .next()?;
    number
        .parse()
        .ok()
        .filter(|n| (100..1_000_000_000).contains(n))
}

// --------------------------------------------------------- is anything left?

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Left {
    /// It is there, with so many snapshots.
    Still(u32),
    /// What held them is gone itself.
    Gone,
    /// So is this, and beside it are others with names like backups.
    Others,
    Unknown,
}

/// Can this be asked about? `zfs list` takes it as it is.
fn askable(of: &str) -> bool {
    !of.is_empty()
        && !of.starts_with('-')
        && of
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:/-".contains(&b))
        && (!of.starts_with('/') || !of.split('/').any(|d| d == ".."))
}

/// What `zfs list -d 1 -t filesystem,volume,snapshot` says about a dataset.
fn left_of_zfs(set: &str, ok: bool, out: &str) -> Left {
    let snapshots = out.lines().filter_map(|l| l.split_once('@'));
    let n = snapshots.filter(|(s, _)| *s == set).count() as u32;
    match out.lines().any(|l| l == set) {
        true => Left::Still(n),
        false if ok => Left::Unknown,
        false => Left::Gone,
    }
}

/// `beside`: what is left where the dataset or pool was. One of many is not all
/// backups: some make one for each day, and destroy the oldest.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn gone(beside: &str) -> Left {
    match beside.lines().any(|l| sounds_like_backups(basename(l))) {
        true => Left::Others,
        false => Left::Gone,
    }
}

/// How many snapshots are in this directory. snapper and timeshift make a
/// directory for each, and that stays when only the snapshot is deleted.
#[cfg(target_os = "linux")]
fn left_in(dir: &std::path::Path) -> Option<u32> {
    use super::places;
    /// The top of every btrfs subvolume.
    const TOP: u64 = 256;
    let is_dir = |e: &places::Entry| e.file_type().is_ok_and(|t| t.is_dir());
    let is_one = |e: &places::Entry| {
        let top = places::at_once(&e.path()).is_some_and(|q| q.id.1 == TOP);
        top || places::list(&e.path()).is_ok_and(|l| l.flatten().any(|e| is_dir(&e)))
    };
    let list = places::list(dir).ok()?.take(10_000).flatten();
    Some(list.filter(|e| is_dir(e) && is_one(e)).count() as u32)
}

#[cfg(target_os = "linux")]
fn ask(of: &str) -> Left {
    use super::places::Places;
    use std::path::Path;
    use std::time::Duration;
    if of.starts_with('/') {
        let (root, places) = (Path::new("/"), Places::now());
        let dir = places.real(root, Path::new(of));
        let left = dir.and_then(|d| left_in(&d));
        return left.map_or(Left::Unknown, Left::Still);
    }
    const PROGRAMS: &[&str] = &[
        "/usr/sbin/zfs",
        "/sbin/zfs",
        "/usr/bin/zfs",
        "/usr/local/sbin/zfs",
        "/run/current-system/sw/bin/zfs",
    ];
    let Some(zfs) = PROGRAMS.iter().find(|p| Path::new(p).exists()) else {
        return Left::Unknown;
    };
    let list = |more: &[&str]| {
        let args = [&["list", "-H", "-o", "name", "-d"], more].concat();
        let o = crate::util::run_cmd_capped(zfs, &args, Duration::from_secs(5), 1 << 20);
        o.filter(|o| o.ended)
    };
    let Some(o) = list(&["1", "-t", "filesystem,volume,snapshot", of]) else {
        return Left::Unknown;
    };
    let left = left_of_zfs(of, o.ok, &o.stdout);
    if left != Left::Gone {
        return left;
    }
    // (It fails for other reasons, too: then for any other dataset as well.)
    let above = of.rsplit_once('/').map(|(above, _)| above);
    let beside = above.and_then(|a| list(&["1", "-t", "filesystem,volume", a]));
    let beside = beside.filter(|o| o.ok).or_else(|| list(&["0"]));
    let beside = beside.filter(|o| o.ok);
    beside.map_or(Left::Unknown, |o| gone(&o.stdout))
}

#[cfg(not(target_os = "linux"))]
fn ask(_of: &str) -> Left {
    Left::Unknown
}

/// Asked in a thread of its own, one after the other, and never while one has
/// not returned: on a pool that is suspended `zfs` waits in the kernel.
struct Questions {
    ask: fn(&str) -> Left,
    running: Option<Receiver<(String, Left)>>,
    /// (when it was asked, the answer)
    answers: BTreeMap<String, (u64, Option<Left>)>,
}

impl Questions {
    fn collect(&mut self, now: u64) {
        while let Some(r) = &self.running {
            match r.try_recv() {
                Ok((of, left)) => {
                    if let Some(a) = self.answers.get_mut(&of) {
                        a.1 = Some(left);
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => self.running = None,
            }
        }
        self.answers.retain(|_, a| now.abs_diff(a.0) < 2 * WINDOW);
    }

    /// Ask about those that nobody has asked about since `since`.
    fn about(&mut self, all: BTreeSet<String>, since: u64, now: u64) {
        let new = |of: &String| self.answers.get(of).is_none_or(|a| a.0 < since);
        let new: Vec<String> = all.into_iter().filter(new).take(64).collect();
        if new.is_empty() || self.running.is_some() {
            return;
        }
        for of in &new {
            self.answers.insert(of.clone(), (now, None));
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let ask = self.ask;
        std::thread::spawn(move || {
            for of in new {
                let left = ask(&of);
                if tx.send((of, left)).is_err() {
                    break;
                }
            }
        });
        self.running = Some(rx);
    }

    fn answer(&self, of: &str, since: u64) -> Option<Left> {
        self.answers.get(of).filter(|a| a.0 >= since)?.1
    }
}

// ------------------------------------------------------------------- memory

/// Kept in the agent's state.
#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct Removals {
    pub told: Told,
    pub node: super::guests::Known,
}

impl Removals {
    pub fn take_changed(&mut self) -> bool {
        std::mem::take(&mut self.told.changed) | std::mem::take(&mut self.node.changed)
    }
}

/// Who ran a command.
#[derive(Clone, Debug)]
pub struct Actor {
    pub p: ProcInfo,
    /// What started it.
    pub by: Option<String>,
    source: Source,
    /// For certain. (Others are told of with medium.)
    pub root: bool,
    /// Whose share it counts in: nobody's, if it only looks like root's.
    who: String,
}

impl Actor {
    pub fn of(c: &Captured) -> Actor {
        let above: Vec<&ProcInfo> = c.ancestors.iter().collect();
        let (source, by) = starts::source(&c.p, &above);
        let mut p = c.p.clone();
        p.cmdline = clip(&p.cmdline, 1000);
        let root = of_root(&p);
        let who = match root || !starts::is_root(&p) {
            true => p.user.clone(),
            false => String::new(),
        };
        Actor {
            who,
            by: by.map(|a| clip(&a.cmdline, 300)),
            source,
            root,
            p,
        }
    }
}

struct Item {
    loss: Loss,
    at: u64,
    by: Arc<Actor>,
    /// It was asked what is left there after this.
    asked: bool,
    /// It was judged.
    told: bool,
}

/// One of the items (by its place in the list) as it is judged.
type Took = (usize, Loss, Arc<Actor>);

/// Something to be told, unless it was told before.
pub struct Found {
    pub kind: Kind,
    pub user: String,
    pub key: String,
    /// How much of it, in steps that double: more is told again, less is not.
    pub step: u32,
    /// Can it be more than medium, together with something else?
    pub counts: bool,
    pub f: Finding,
}

pub struct Recovery {
    items: VecDeque<Item>,
    questions: Questions,
    /// By user: when it was asked what is left, and up to when the items count
    /// that are judged with the answer.
    settled: BTreeMap<String, (u64, u64)>,
    /// What was found of each kind: (kind, when, title).
    raised: VecDeque<(Kind, u64, String)>,
}

impl Default for Recovery {
    fn default() -> Recovery {
        Recovery {
            items: VecDeque::new(),
            questions: Questions {
                ask,
                running: None,
                answers: BTreeMap::new(),
            },
            settled: BTreeMap::new(),
            raised: VecDeque::new(),
        }
    }
}

impl Recovery {
    pub fn started(&mut self, c: &Captured, now: u64) {
        let id = (c.p.pid, c.p.start);
        let from = roots().iter().find(|r| r.0 == id).and_then(|r| r.1.clone());
        let losses = losses(&c.p, from.as_deref());
        if losses.is_empty() {
            return;
        }
        let by = Arc::new(Actor::of(c));
        let most = if by.root { MAX_WORDS } else { MAX_OF_OTHERS };
        for loss in losses.into_iter().take(most) {
            // (The kernel reports a script, and then what runs it.)
            let same = |i: &Item| {
                i.by.who == by.who
                    && (i.loss.kind, &i.loss.of, &i.loss.name) == (loss.kind, &loss.of, &loss.name)
            };
            if self.items.iter().any(same) {
                continue;
            }
            self.make_room();
            self.items.push_back(Item {
                loss,
                at: now,
                by: by.clone(),
                asked: false,
                told: false,
            });
        }
    }

    /// Whoever has the most loses the oldest, and never root because of others:
    /// everybody can call a program "zfs".
    fn make_room(&mut self) {
        let others = self.items.iter().filter(|i| !i.by.root);
        let most = match others.clone().count() >= MAX_OTHERS {
            true => super::encryption::most(others.map(|i| (i.by.who.as_str(), 1))),
            false if self.items.len() - others.count() < MAX_ITEMS => return,
            false => None,
        };
        let most = most.map(str::to_string);
        let at = self.items.iter().position(|i| match &most {
            Some(who) => !i.by.root && i.by.who == *who,
            None => i.by.root,
        });
        at.and_then(|i| self.items.remove(i));
    }

    /// Is something being looked into?
    pub fn waits(&self) -> bool {
        self.users().iter().any(|u| self.enough(u).is_some())
    }

    fn users(&self) -> BTreeSet<String> {
        let new = self.items.iter().filter(|i| !i.told);
        new.map(|i| i.by.who.clone()).collect()
    }

    /// When what this user destroyed became enough to be looked into.
    fn enough(&self, user: &str) -> Option<u64> {
        let mut kinds: BTreeMap<Kind, u32> = BTreeMap::new();
        let mut places: BTreeMap<&str, u32> = BTreeMap::new();
        for i in self.items.iter().filter(|i| i.by.who == user) {
            let place = places.entry(&i.loss.of).or_default();
            *place += i.loss.weight;
            if i.told {
                continue;
            }
            let sum = kinds.entry(i.loss.kind).or_default();
            *sum += i.loss.weight;
            let ask = !i.asked && i.loss.kind == Kind::Snapshots && *place >= ASK;
            if i.loss.all || *sum >= MANY || ask {
                return Some(i.at);
            }
        }
        None
    }

    /// Disks of guests that were deleted without Proxmox VE. `explained`: did
    /// it do that itself (this guest, and is it the disk or a snapshot)?
    pub fn guests_disks(
        &mut self,
        now: u64,
        explained: &dyn Fn(u32, bool) -> bool,
    ) -> Vec<(u32, u64, Arc<Actor>)> {
        let mut out = Vec::new();
        self.items.retain(|i| {
            let guest = guest_of(&i.loss.of).filter(|_| !i.told && i.by.root);
            let Some(n) = guest.filter(|_| now.saturating_sub(i.at) >= QUIET_NODE) else {
                return true;
            };
            let disk = i.loss.kind == Kind::Disks;
            if explained(n, disk) {
                return false;
            }
            if disk {
                out.push((n, i.at, i.by.clone()));
            }
            !disk
        });
        out
    }

    /// What can be judged now.
    pub fn judged(&mut self, now: u64, node: bool) -> Vec<Found> {
        let near = |t: u64| now.abs_diff(t) < WINDOW;
        self.items.retain(|i| near(i.at));
        self.raised.retain(|r| near(r.1));
        self.questions.collect(now);
        let users = self.users();
        self.settled.retain(|u, _| users.contains(u));
        let mut out = Vec::new();
        for user in users {
            let Some(since) = self.enough(&user) else {
                continue;
            };
            let mine = |i: &&Item| i.by.who == user;
            let last = self.items.iter().filter(mine).map(|i| i.at).max();
            let (quiet, most) = match node {
                true => (QUIET_NODE, 2 * AT_MOST),
                false => (QUIET, AT_MOST),
            };
            let is = now >= last.unwrap_or(now) + quiet || now >= since + most;
            let (asked, until) = match self.settled.get(&user) {
                Some(t) => *t,
                None if is => {
                    // (On a node it is not known yet who did what came last.)
                    let until = if node { now - QUIET_NODE } else { now };
                    self.settled.insert(user.clone(), (now, until));
                    (now, until)
                }
                None => continue,
            };
            let about = self.to_ask(&user);
            let open = about
                .iter()
                .any(|a| self.questions.answer(a, asked).is_none());
            if open && now < asked + PATIENCE {
                self.questions.about(about, asked, now);
                continue;
            }
            self.settled.remove(&user);
            out.extend(self.judge(&user, asked, until));
        }
        out
    }

    /// Those that lost several, or all. (Of root's alone: others are never told
    /// of with more than medium, and shall not make the agent run something.)
    fn to_ask(&self, user: &str) -> BTreeSet<String> {
        // In a directory they have to be of the same thing: a backup script
        // makes one of each subvolume, and deletes them when it is done.
        let series = |l: &Loss| match l.place {
            Place::Dir => l.name.chars().filter(|c| c.is_alphabetic()).collect(),
            _ => String::new(),
        };
        let mut sums: BTreeMap<(&str, String), (u32, bool)> = BTreeMap::new();
        let mine = |i: &&Item| i.by.who == user && i.by.root;
        for i in self.items.iter().filter(mine) {
            let of_place = i.loss.kind == Kind::Snapshots || i.loss.all;
            if of_place && i.loss.place != Place::Closed && askable(&i.loss.of) {
                let s = sums.entry((&i.loss.of, series(&i.loss))).or_default();
                s.0 += if i.loss.all { ASK } else { i.loss.weight };
                s.1 |= !i.asked;
            }
        }
        let asked = sums.into_iter().filter(|(_, (n, new))| *n >= ASK && *new);
        asked.map(|((of, _), _)| of.to_string()).collect()
    }

    fn judge(&mut self, user: &str, asked: u64, until: u64) -> Vec<Found> {
        let left: BTreeMap<String, Left> = self
            .to_ask(user)
            .into_iter()
            .map(|of| {
                let a = self.questions.answer(&of, asked).unwrap_or(Left::Unknown);
                (of, a)
            })
            .collect();
        // What was destroyed altogether is one thing, whatever was in it:
        // retiring a dataset is no attack.
        let mut gone: BTreeSet<&str> = BTreeSet::new();
        for i in self.items.iter().filter(|i| i.by.who == user) {
            let is_gone = matches!(left.get(&i.loss.of), Some(Left::Gone | Left::Others));
            if i.loss.kind == Kind::Disks || is_gone {
                gone.insert(&i.loss.of);
            }
        }
        let went = |of: &str| {
            let holds = |g: &&&str| {
                let below = of.strip_prefix(**g);
                below.is_some_and(|r| r.is_empty() || r.starts_with('/'))
            };
            gone.iter().find(holds).map(|g| g.to_string())
        };
        let mut out = Vec::new();
        let mut done: BTreeSet<usize> = BTreeSet::new();
        let mut rest: Vec<Took> = Vec::new();
        let new = |i: &Item| !i.told && i.by.who == user && i.at <= until;
        let all = self.items.iter().enumerate().filter(|(_, i)| new(i));
        let took = |n: usize, i: &Item| (n, i.loss.clone(), i.by.clone());
        // Before every excuse.
        let (none, items): (Vec<_>, Vec<_>) = all.partition(|(_, i)| {
            i.loss.kind == Kind::Snapshots && left.get(&i.loss.of) == Some(&Left::Still(0))
        });
        if !none.is_empty() {
            let none: Vec<Took> = none.into_iter().map(|(n, i)| took(n, i)).collect();
            done.extend(none.iter().map(|t| t.0));
            out.push(none_left(&none, gone.len()));
        }
        let mut told: BTreeSet<&str> = BTreeSet::new();
        for (n, i) in items {
            let (loss, by) = (&i.loss, &i.by);
            match (loss.kind, left.get(&loss.of)) {
                (Kind::Snapshots, Some(Left::Still(_))) => rest.push(took(n, i)),
                (Kind::Snapshots, _) if went(&loss.of).is_some() => {
                    let of = went(&loss.of).unwrap_or_default();
                    match rest
                        .iter()
                        .any(|(_, l, _)| l.kind == Kind::Disks && l.of == of)
                    {
                        true => done.insert(n),
                        false => {
                            rest.push((n, disk(&of, loss.place), by.clone()));
                            true
                        }
                    };
                }
                // It is still there: that went wrong.
                (_, Some(Left::Still(_))) => {
                    done.insert(n);
                }
                (_, answer) if loss.all => {
                    done.insert(n);
                    if told.insert(&loss.of) {
                        out.push(all_of(loss, by, answer.copied()));
                    }
                }
                // (The same dataset is not counted twice.)
                (Kind::Disks, _) if rest.iter().any(|(_, l, _)| *l == *loss) => {
                    done.insert(n);
                }
                _ => rest.push(took(n, i)),
            }
        }
        for kind in [Kind::Snapshots, Kind::Backups, Kind::Disks] {
            let of_kind = rest.iter().filter(|r| r.1.kind == kind);
            let of_kind: Vec<Took> = of_kind.cloned().collect();
            if let Some(f) = many(kind, &of_kind, &left) {
                done.extend(of_kind.iter().map(|t| t.0));
                out.push(f);
            }
        }
        for (n, i) in self.items.iter_mut().enumerate() {
            if i.by.who == user && i.at <= until {
                i.asked = true;
                i.told |= done.contains(&n);
            }
        }
        out
    }

    /// Told once, and worse together with something else of the last minutes.
    pub fn tell(&mut self, found: Vec<Found>, memory: &mut Memory, now: u64) -> Vec<Finding> {
        let mut out = Vec::new();
        for Found {
            kind,
            user,
            mut key,
            step,
            counts,
            mut f,
        } in found
        {
            // (A copy of a dataset goes together with the snapshot it was made
            // from: that is one thing.)
            let one = |k: Kind| matches!(k, Kind::Snapshots | Kind::Disks);
            let other =
                self.raised.iter().rev().find(|r| {
                    r.0 != kind && !(one(r.0) && one(kind)) && now.abs_diff(r.1) < WINDOW
                });
            if let Some((_, _, title)) = other.filter(|_| counts) {
                f.evidence.insert("together_with".into(), title.clone());
                if f.severity == Severity::Medium {
                    f.severity = Severity::High;
                    // (That it was told as medium hides nothing.)
                    key.push_str("|high");
                    f.key.push_str("|high");
                    f.detail.push_str(" By itself this could be somebody tidying up. But it comes within ten minutes of something else of that kind (`together_with` in the evidence), and together they are what happens before files or guests are encrypted.");
                }
            }
            let (today, daily) = (now / 86_400, &mut memory.daily);
            let room = || daily.room(&f.rule, f.severity, &user, today);
            let key = |step: u32| format!("{:?}|{}|{}", kind, step, key);
            let told = &mut memory.removals.told;
            if !told.tell_if(&user, &key(step), today, room) {
                continue;
            }
            for less in 0..step {
                told.tell(&user, &key(less), today);
            }
            if counts {
                self.raised.push_back((kind, now, f.title.clone()));
            }
            out.push(f);
        }
        while self.raised.len() > 32 {
            self.raised.pop_front();
        }
        out
    }
}

// ------------------------------------------------------------------- texts

fn names(new: &[Took]) -> String {
    let name = |l: &Loss| {
        let of = &l.of;
        match (l.kind, l.name.as_str()) {
            (_, "") => of.clone(),
            (Kind::Snapshots, n) if !of.starts_with('/') => format!("{}@{}", of, n),
            (_, n) if of.is_empty() => n.to_string(),
            (_, n) => format!("{} {}", of, n),
        }
    };
    let mut lines: Vec<String> = new
        .iter()
        .take(20)
        .map(|(_, l, _)| clip(&name(l), 120))
        .collect();
    if new.len() > lines.len() {
        lines.push(format!("and {} more", new.len() - lines.len()));
    }
    lines.join("\n")
}

/// The finding about what somebody did.
pub fn about(rule: &str, severity: Severity, title: String, by: &Actor) -> Finding {
    procs::base(rule, severity, title, &by.p).ev("started_by", by.by.clone().unwrap_or_default())
}

fn with_commands(f: Finding, new: &[Took]) -> Finding {
    let mut all: Vec<&str> = Vec::new();
    for (_, _, by) in new {
        if !all.contains(&by.p.cmdline.as_str()) {
            all.push(&by.p.cmdline);
        }
    }
    let mut lines: Vec<String> = all.iter().take(10).map(|c| clip(c, 300)).collect();
    if all.len() > lines.len() {
        lines.push(format!("and {} more", all.len() - lines.len()));
    }
    f.ev("commands", lines.join("\n")).ev("what", names(new))
}

/// `gone`: how many datasets were destroyed as well.
fn none_left(new: &[Took], gone: usize) -> Found {
    let by = &new[0].2;
    let places: BTreeSet<&str> = new.iter().map(|(_, l, _)| l.of.as_str()).collect();
    let all: Vec<&str> = places.iter().copied().collect();
    let title = match all.as_slice() {
        [one] => format!("All snapshots of {} were deleted", clip(one, 80)),
        _ => format!(
            "All snapshots of {} datasets were deleted: {}",
            all.len(),
            clip(&all.join(", "), 120)
        ),
    };
    // Tools for containers and test databases make a snapshot for each copy,
    // and delete both together.
    let copies = gone >= new.len() && new.iter().all(|(_, l, _)| l.weight == 1);
    let (severity, detail) = match copies {
        false => (Severity::High, "There is no snapshot left to go back to, and the data itself is still there. Ransomware does this right before it encrypts, so that nothing can be restored. If nobody on your team did it just now, act before you look for the cause: take the host off the network."),
        true => (Severity::Medium, "There is no snapshot left to go back to, and the data itself is still there. As many datasets were destroyed in the same minutes: if those were copies made from these snapshots, somebody tidied up. If nobody did, take the host off the network: ransomware does this right before it encrypts."),
    };
    let key = format!("none|{}", all.join("|"));
    let f = about(RULE, severity, title, by)
        .key(clip(&key, 300))
        .detail(detail)
        .ev("left", "none");
    Found {
        kind: Kind::Snapshots,
        user: by.who.clone(),
        key,
        step: 0,
        counts: by.root,
        f: with_commands(f, new),
    }
}

/// `left`: what was found, if it was checked.
fn all_of(loss: &Loss, by: &Arc<Actor>, left: Option<Left>) -> Found {
    let of = match loss.of.trim() {
        "" => "its repository".to_string(),
        of => clip(of, 80),
    };
    let what = match loss.kind {
        Kind::Snapshots => "snapshots",
        _ => "backups",
    };
    let destroyed = format!("{} was destroyed, with the backups in it", of);
    let (kind, title, detail) = match left {
        Some(Left::Gone) => ("gone", destroyed, "By its name it held backups, and it is gone. Whoever wants a ransom starts with those. If nobody on your team did it just now, act before you look for the cause: take the host off the network."),
        Some(Left::Others) => ("one", destroyed, "By its name it held backups. Others with such names are still there. When old backups make room for new ones, it looks like this. If that was not it, check that the others can be used: whoever wants a ransom starts here."),
        _ => ("all", format!("{} was told to delete all {} in {}", command(&by.p).0, what, of), "The command removes everything, not only what is old. The agent could not check what is left there: look yourself, and find out who ran it. Whoever wants a ransom starts with the backups. Retiring a repository looks the same."),
    };
    let severity = match kind {
        "gone" if by.root => Severity::High,
        _ => Severity::Medium,
    };
    // (One for each day has the date in its name.)
    let key = format!("{}|{}", kind, without_numbers(&loss.of));
    let f = about(RULE, severity, title, by)
        .key(&key)
        .detail(detail)
        .ev(
            "left",
            match kind {
                "gone" => "none",
                "one" => "others",
                _ => "not known",
            },
        );
    Found {
        kind: loss.kind,
        user: by.who.clone(),
        key,
        step: 0,
        // (That one makes room for the next says nothing about other things.)
        counts: by.root && kind != "one",
        f: with_commands(f, &[(0, loss.clone(), by.clone())]),
    }
}

/// Several of one kind, without what a job did that is known for it: that is
/// told with one key for each such job.
fn many(kind: Kind, new: &[Took], left: &BTreeMap<String, Left>) -> Option<Found> {
    let n: u32 = new.iter().map(|(_, l, _)| l.weight).sum();
    let (_, _, by) = new.last().filter(|_| n >= MANY)?;
    let sources: BTreeSet<&str> = new
        .iter()
        .map(|(_, _, a)| match &a.source {
            Source::Job(j) => j.as_str(),
            Source::Prompt(..) => "",
        })
        .collect();
    // Who does it by hand does something else every time: there it is told for
    // each place.
    let places: BTreeSet<String> = new.iter().map(|(_, l, _)| without_numbers(&l.of)).collect();
    let mut key: Vec<&str> = sources.iter().copied().filter(|s| !s.is_empty()).collect();
    if sources.contains("") {
        key.extend(places.iter().map(String::as_str));
    }
    let key = format!("many|{}", key.join("|"));
    let what = match kind {
        Kind::Snapshots => "snapshots",
        Kind::Backups => "backups",
        _ => "datasets or volumes",
    };
    let some: Vec<u32> = left
        .iter()
        .filter(|(of, _)| new.iter().any(|(_, l, _)| l.of == **of))
        .filter_map(|(_, l)| match l {
            Left::Still(n) => Some(*n),
            _ => None,
        })
        .collect();
    let all: BTreeSet<&str> = new.iter().map(|(_, l, _)| l.of.as_str()).collect();
    let known = all.len() == some.len();
    let more = new.iter().any(|(_, l, _)| l.name.contains('%'));
    let more = if more { " or more" } else { "" };
    let f = about(RULE, Severity::Medium, format!("{}{} {} deleted within ten minutes", n, more, what), by)
        .key(format!("many|{}|{}", what, by.p.user))
        .detail("Some are left, or it could not be checked whether any are. When somebody makes room, or retires a system, it looks like this. A job that does it regularly is reported once. If this was neither, look at what is left now: whoever wants a ransom starts here.")
        .ev("left", if known { some.iter().sum::<u32>().to_string() } else { "not known".into() });
    Some(Found {
        kind,
        user: by.who.clone(),
        key,
        // (Far more than usual is something else.)
        step: (n / MANY).ilog2(),
        counts: by.root,
        f: with_commands(f, new),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use Kind::*;

    const T: u64 = 1_798_000_000;

    fn process(user: &str, cmdline: &str) -> ProcInfo {
        static PID: AtomicU32 = AtomicU32::new(4_100_000);
        let program = cmdline.split(' ').next().unwrap();
        ProcInfo {
            pid: PID.fetch_add(1, Ordering::Relaxed),
            ppid: 77,
            start: 5,
            name: basename(program).chars().take(15).collect(),
            exe: match program.starts_with('/') {
                true => program.into(),
                false => format!("/usr/sbin/{}", program),
            },
            cmdline: cmdline.into(),
            user: user.into(),
            ..Default::default()
        }
    }

    /// What such a command takes: how many of what, from where.
    fn taken(cmdline: &str) -> Vec<(Kind, String, u32, bool)> {
        let all = losses(&process("root", cmdline), None);
        all.into_iter()
            .map(|l| (l.kind, l.of, l.weight, l.all))
            .collect()
    }

    #[test]
    fn what_a_command_destroys() {
        for (cmd, kind, of, weight, all) in [
            ("zfs destroy tank/data@a", Snapshots, "tank/data", 1, false),
            ("zfs destroy -r tank/data@a", Snapshots, "tank/data", 1, false),
            ("zfs destroy tank/data@a%d", Snapshots, "tank/data", 5, false),
            ("zfs destroy tank/data@%d", Snapshots, "tank/data", 5, false),
            ("zfs destroy tank/data@%", Snapshots, "tank/data", 5, true),
            ("/lib64/ld-linux-x86-64.so.2 /usr/sbin/zfs destroy tank/data@%", Snapshots, "tank/data", 5, true),
            ("zfs destroy -r tank/www", Disks, "tank/www", 1, false),
            ("zfs destroy -r tank/backup", Backups, "tank/backup", 1, true),
            ("zfs destroy -r backup/tmp-verify", Disks, "backup/tmp-verify", 1, false),
            ("zfs destroy -r tank/vaultwarden", Disks, "tank/vaultwarden", 1, false),
            ("zpool destroy -f backup-pool", Backups, "backup-pool", 1, true),
            ("zpool destroy tank", Disks, "tank", 1, false),
            ("lvremove -f pve/vm-100-disk-0", Disks, "pve/vm-100-disk-0", 1, false),
            ("lvm lvremove -y /dev/vg0/backup", Disks, "vg0/backup", 1, false),
            ("lvremove /dev/mapper/pve-vm--100--disk--0", Disks, "pve/vm-100-disk-0", 1, false),
            ("vgremove --config x backups", Backups, "backups", 1, true),
            ("btrfs subvolume delete /mnt/btrbk_snapshots/home.20261230", Snapshots, "/mnt/btrbk_snapshots", 1, false),
            ("btrfs su de -c /.snapshots/7/snapshot", Snapshots, "/.snapshots", 1, false),
            ("btrfs -q --format text subvolume delete /.snapshots/7/snapshot", Snapshots, "/.snapshots", 1, false),
            ("btrfs subvolume delete /run/timeshift/1/backup/timeshift-btrfs/snapshots/2026-12-30/@home", Snapshots, "/run/timeshift/1/backup/timeshift-btrfs/snapshots", 1, false),
            ("btrfs subvolume delete /srv/machines/web", Disks, "/srv/machines/web", 1, false),
            ("snapper delete 7", Snapshots, "/.snapshots", 1, false),
            ("snapper -c home delete --sync 3-12", Snapshots, "snapper configuration home", 10, false),
            ("snapper delete-config", Snapshots, "/.snapshots", 5, false),
            ("timeshift --delete --snapshot x", Snapshots, "timeshift", 1, false),
            ("timeshift --delete-all --scripted", Snapshots, "timeshift", 5, true),
            ("restic -r /srv/r forget 5f3a99b1", Backups, "/srv/r", 1, false),
            ("restic forget --unsafe-allow-remove-all --tag x --repo=/srv/r", Backups, "/srv/r", 5, true),
            ("borg delete /srv/borg::monday", Backups, "/srv/borg", 1, false),
            ("/usr/bin/python3 /usr/bin/borg delete /srv/borg", Backups, "/srv/borg", 5, true),
            ("borg --lock-wait 5 delete --force /srv/borg", Backups, "/srv/borg", 5, true),
            ("borg delete -a * /srv/borg", Backups, "/srv/borg", 5, true),
            ("borg delete -a web-* /srv/borg", Backups, "/srv/borg", 5, false),
            ("borg delete --last 3 /srv/borg", Backups, "/srv/borg", 3, false),
            ("borg -r /srv/borg repo-delete", Backups, "/srv/borg", 5, true),
            ("proxmox-backup-client snapshot forget host/a/2026-12-30T00:00:00Z --repository b", Backups, "b", 1, false),
            ("proxmox-backup-client group forget host/a", Backups, "", 2, false),
            ("proxmox-backup-client namespace delete n --delete-groups 1", Backups, " n", 5, true),
            ("proxmox-backup-manager datastore remove main --destroy-data", Backups, "main", 5, true),
        ] {
            assert_eq!(taken(cmd), [(kind, of.to_string(), weight, all)], "{}", cmd);
        }
        assert_eq!(taken("zfs destroy tank/data@a,b,c").len(), 3);
        assert_eq!(taken("borg delete /srv/borg mon tue").len(), 2);
        assert_eq!(taken("lvremove -f vg/a vg/b").len(), 2);
        assert_eq!(taken("snapper delete 1 2 5-6").len(), 3);
        let many = format!("zfs destroy tank/data@{}", "x,".repeat(3000));
        assert!(taken(&many).len() <= MAX_WORDS);
    }

    #[test]
    fn what_destroys_nothing_or_leaves_some_by_its_nature() {
        let layer = format!("zfs destroy -r pool/docker/{}", "a1".repeat(32));
        for cmd in [
            "zfs list -t snapshot",
            "zfs destroy",
            "zfs destroy -nv tank/data@%",
            "zfs destroy -rn tank/backup",
            "zfs destroy tank/data#mark",
            "zfs snapshot tank/data@a",
            "zfs destroy rpool/data/vm-100-disk-0@__replicate_100-0_1798000000__",
            "zfs destroy rpool/data/vm-100-disk-0@vzdump",
            "zpool status tank",
            "lvremove -t vg/a",
            "lvremove -f pve/snap_vm-100-disk-0_vzdump",
            "lvcreate -n x vg",
            "btrfs subvolume list /",
            "btrfs -q --format",
            "btrfs subvolume snapshot / /.snapshots/8/snapshot",
            "snapper cleanup number",
            "snapper list",
            "timeshift --check --scripted",
            "restic forget --keep-daily 7 --prune",
            "restic forget --dry-run 5f3a99b1",
            "restic prune",
            "borg prune --keep-daily 7 /srv/borg",
            "borg compact /srv/borg",
            "borg delete --cache-only /srv/borg",
            "borg delete -n /srv/borg",
            "borg create /srv/borg::delete /etc",
            "proxmox-backup-client prune host/a --keep-last 3",
            "proxmox-backup-client namespace delete n",
            "proxmox-backup-manager datastore remove main",
            "proxmox-backup-manager datastore remove main --destroy-data 0",
            "cat /usr/sbin/zfs destroy tank/data@%",
            &layer,
        ] {
            assert_eq!(taken(cmd), [], "{}", cmd);
        }
    }

    #[test]
    fn any_command_line_can_be_read() {
        super::super::anything::texts(include_str!("recovery.rs"), |r, t| {
            let name = r.of(&[
                "zfs",
                "borg",
                "lvremove",
                "btrfs",
                "snapper",
                "restic",
                "proxmox-backup-client",
                "lvm",
                "sh",
            ]);
            let p = super::super::anything::process(r, name, t);
            losses(&p, None);
            losses(&p, Some(t));
            about_guest(&p);
            guest_of(t);
        });
    }

    #[test]
    fn whose_disk_it_is() {
        assert_eq!(guest_of("rpool/data/vm-100-disk-0"), Some(100));
        assert_eq!(guest_of("rpool/data/subvol-101-disk-1@x"), Some(101));
        assert_eq!(guest_of("pve/snap_vm-102-disk-0_x"), Some(102));
        assert_eq!(guest_of("rpool/data/vm-7-disk-0"), None);
        assert_eq!(guest_of("tank/vm-images"), None);
        let about = |c: &str| about_guest(&process("root", c));
        assert_eq!(about("/usr/bin/perl /usr/sbin/qm stop 100"), Some(100));
        assert_eq!(
            about("/usr/bin/perl -T /usr/sbin/pct destroy 101 --purge"),
            Some(101)
        );
        assert_eq!(about("/usr/bin/perl /usr/sbin/qm list"), None);
    }

    #[test]
    fn what_zfs_answers() {
        let out = "tank/data\ntank/data/child\ntank/data@a\ntank/data@b\n";
        assert_eq!(left_of_zfs("tank/data", true, out), Left::Still(2));
        assert_eq!(
            left_of_zfs("tank/data", true, "tank/data\n"),
            Left::Still(0)
        );
        assert_eq!(left_of_zfs("tank/data", false, ""), Left::Gone);
        assert_eq!(gone("tank\ntank/www\n"), Left::Gone);
        assert_eq!(gone("tank\ntank/backup-2026-12-30\n"), Left::Others);
        for bad in ["", "-r", "a b", "a;b", "/srv/../etc", "tank/\u{e9}"] {
            assert!(!askable(bad), "{}", bad);
        }
        assert!(askable("rpool/ROOT/pve-1") && askable("/.snapshots"));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_directory_that_a_snapshot_leaves_behind_is_none() {
        let tmp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let dir = tmp.join(format!("tripvex-snapshots-{}", std::process::id()));
        for n in ["1", "2", "3"] {
            std::fs::create_dir_all(dir.join(n).join("snapshot")).unwrap();
            std::fs::write(dir.join(n).join("info.xml"), "").unwrap();
        }
        assert_eq!(left_in(&dir), Some(3));
        for n in ["1", "2", "3"] {
            std::fs::remove_dir(dir.join(n).join("snapshot")).unwrap();
        }
        assert_eq!(ask(dir.to_str().unwrap()), Left::Still(0));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(ask(dir.to_str().unwrap()), Left::Unknown);
    }

    // -------------------------------------------------------------- the rule

    struct Host {
        r: Recovery,
        m: Memory,
        shell: ProcInfo,
    }

    impl Host {
        fn new(ask: fn(&str) -> Left) -> Host {
            let mut r = Recovery::default();
            r.questions.ask = ask;
            let mut shell = process("root", "/bin/bash");
            shell.cmdline = "-bash".into();
            Host {
                r,
                m: Memory::default(),
                shell,
            }
        }

        /// Below another command than a shell at a prompt.
        fn below(mut self, cmdline: &str) -> Host {
            self.shell = process("root", cmdline);
            self
        }

        fn run(&mut self, user: &str, cmdline: &str, now: u64) {
            let p = process(user.trim_end_matches('?'), cmdline);
            if user == "root" {
                seen_as_roots(&p);
            }
            let c = Captured {
                p,
                opened: false,
                ancestors: vec![self.shell.clone()],
                started_by: Vec::new(),
                program: None,
                socket: None,
                pipe: None,
                memory: Default::default(),
            };
            self.r.started(&c, now);
        }

        /// A pass, once what was asked is answered.
        fn pass(&mut self, now: u64) -> Vec<Finding> {
            let mut found = Vec::new();
            loop {
                found.extend(self.r.judged(now, false));
                match self.r.questions.running {
                    Some(_) => std::thread::sleep(std::time::Duration::from_millis(2)),
                    None => break,
                }
            }
            self.r.tell(found, &mut self.m, now)
        }

        fn told(&mut self, now: u64) -> Vec<(Severity, String)> {
            self.pass(now)
                .into_iter()
                .map(|f| (f.severity, f.title))
                .collect()
        }
    }

    const NONE: fn(&str) -> Left = |_| Left::Still(0);
    const SOME: fn(&str) -> Left = |_| Left::Still(9);
    const GONE: fn(&str) -> Left = |_| Left::Gone;
    const NO_ANSWER: fn(&str) -> Left = |_| Left::Unknown;
    use Severity::{High, Medium};

    #[test]
    fn nothing_is_left() {
        let all = |n: &str| vec![(High, format!("All snapshots of {} were deleted", n))];
        let mut h = Host::new(NONE);
        h.run("root", "zfs destroy tank/data@%", T);
        assert!(h.told(T + 5).is_empty(), "more may follow");
        assert!(h.r.waits());
        let f = h.pass(T + 10);
        assert_eq!((f.len(), f[0].severity), (1, High));
        assert_eq!(f[0].evidence["left"], "none");
        assert_eq!(f[0].evidence["what"], "tank/data@%");
        assert!(!h.r.waits() && h.told(T + 60).is_empty());
        // One after the other. Two were tidying up.
        let mut h = Host::new(NONE);
        for (i, s) in ["a", "b", "c"].iter().enumerate() {
            h.run(
                "root",
                &format!("zfs destroy tank/data@{}", s),
                T + i as u64,
            );
        }
        assert_eq!(h.told(T + 13), all("tank/data"));
        let mut h = Host::new(NONE);
        h.run("root", "zfs destroy tank/data@a,b", T);
        assert!(h.told(T + 99).is_empty());
        // That the dataset is to go as well hides nothing, if it is still there.
        let mut h = Host::new(NONE);
        h.run("root", "zfs destroy tank/data@%", T);
        h.run("root", "zfs destroy tank/data", T);
        assert_eq!(h.told(T + 13), all("tank/data"));
        // Nor does a job that is known for deleting some.
        let mut h = Host::new(SOME).below("/bin/sh /etc/cron.daily/tidy");
        h.run("root", "zfs destroy tank/data@a,b,c,d,e", T);
        assert_eq!(h.told(T + 13).len(), 1);
        h.r.questions.ask = NONE;
        h.run("root", "zfs destroy tank/data@f,g,h,i,j", T + 3600);
        assert_eq!(h.told(T + 3613), all("tank/data"));
    }

    #[test]
    fn retiring_a_dataset_is_no_attack() {
        for ask in [GONE, NO_ANSWER] {
            let mut h = Host::new(ask);
            h.run("root", "zfs destroy tank/old@a,b,c,d,e,f", T);
            h.run("root", "zfs destroy tank/old", T + 2);
            assert!(h.told(T + 40).is_empty());
            // Several, and it is one thing for each.
            for i in 0..5 {
                h.run(
                    "root",
                    &format!("zfs destroy pool/containers/c{}@snap", i),
                    T + 100,
                );
                h.run(
                    "root",
                    &format!("zfs destroy -r pool/containers/c{}", i),
                    T + 100,
                );
            }
            let f = h.told(T + 140);
            assert_eq!(f.len(), 1, "{:?}", f);
            assert_eq!(f[0].0, Medium);
        }
        // (A failed command, and a dataset called like backups.)
        let mut h = Host::new(SOME);
        h.run("root", "zfs destroy -r tank/backup", T);
        assert!(h.told(T + 40).is_empty());
        let mut h = Host::new(GONE);
        h.run("root", "zfs destroy -r tank/backup", T);
        assert_eq!(h.told(T + 40)[0].0, High);
        let mut h = Host::new(NO_ANSWER);
        h.run("root", "zpool destroy backup", T);
        assert_eq!(h.told(T + 40)[0].0, Medium, "not checked");
    }

    #[test]
    fn a_backup_script_deletes_the_snapshots_it_made() {
        // One of each subvolume, every night.
        let mut h = Host::new(NONE).below("/bin/sh /etc/cron.daily/backup");
        for s in ["root", "home", "var"] {
            let cmd = format!("btrfs subvolume delete /mnt/snapshots/{}-2026-12-30", s);
            h.run("root", &cmd, T);
        }
        assert!(h.told(T + 40).is_empty());
        // Several of the same are all there was to go back to.
        for cmd in [
            "btrfs subvolume delete /mnt/snapshots/home.1 /mnt/snapshots/home.2 /mnt/snapshots/home.3",
            "btrfs subvolume delete /.snapshots/7/snapshot /.snapshots/8/snapshot /.snapshots/12/snapshot",
            "snapper delete 1 2 5-6",
            // (In /mnt.)
            "btrfs subvolume delete .snapshots/7/snapshot ./.snapshots/8/snapshot .snapshots/9/snapshot",
        ] {
            let mut h = Host::new(NONE);
            h.run("root", cmd, T);
            assert_eq!(h.told(T + 13)[0].0, High, "{}", cmd);
        }
    }

    /// Incus and LXD, and test databases: a snapshot for each copy.
    #[test]
    fn copies_go_with_their_snapshots() {
        let copies = |ask, n: u32| {
            let mut h = Host::new(ask).below("/usr/sbin/incusd");
            for i in 0..n {
                h.run("root", &format!("zfs destroy -r pool/containers/c{}", i), T);
                h.run(
                    "root",
                    &format!("zfs destroy pool/containers/base@copy-{}", i),
                    T,
                );
            }
            h
        };
        let rated = |f: Vec<(Severity, String)>| f.into_iter().map(|f| f.0).collect::<Vec<_>>();
        assert_eq!(rated(copies(SOME, 6).told(T + 13)), [Medium, Medium]);
        let mut h = copies(NONE, 3);
        assert_eq!(rated(h.told(T + 13)), [Medium]);
        // More snapshots than copies.
        let mut h = copies(NONE, 3);
        h.run("root", "zfs destroy pool/containers/base@daily", T);
        assert_eq!(rated(h.told(T + 13)), [High]);
    }

    #[test]
    fn one_of_many_backups_makes_room() {
        let mut told = Vec::new();
        let mut h = Host::new(|_| Left::Others).below("/bin/sh /etc/cron.daily/backup");
        for d in 1..6 {
            let now = T + d * 86_400;
            h.run(
                "root",
                &format!("zfs destroy -r tank/backup-2026-12-0{}", d),
                now,
            );
            told.extend(h.pass(now + 13));
        }
        assert_eq!((told.len(), told[0].severity), (1, Medium));
        assert_eq!(told[0].evidence["left"], "others");
        // The same night a job deletes old snapshots, for the first time.
        let now = T + 5 * 86_400 + 60;
        h.r.questions.ask = |of| match of {
            "tank/data" => Left::Still(9),
            _ => Left::Others,
        };
        h.run("root", "zfs destroy -r tank/more-backups-1", now);
        h.run("root", "zfs destroy tank/data@a,b,c,d,e", now);
        let f = h.told(now + 13);
        assert_eq!((f.len(), f[0].0, f[1].0), (2, Medium, Medium));
        // The last one.
        h.r.questions.ask = GONE;
        h.run(
            "root",
            "zfs destroy -r tank/backup-2026-12-09",
            T + 9 * 86_400,
        );
        assert_eq!(h.told(T + 9 * 86_400 + 13)[0].0, High);
    }

    /// Whoever deletes everything everywhere is one alert.
    #[test]
    fn many_datasets_at_once() {
        let mut h = Host::new(NONE);
        for i in 0..40 {
            h.run("root", &format!("zfs destroy tank/d{:02}@a,b,c", i), T);
        }
        let f = h.pass(T + 13);
        assert_eq!((f.len(), f[0].severity), (1, High));
        assert!(f[0]
            .title
            .starts_with("All snapshots of 40 datasets were deleted: tank/d00, tank/d01"));
        assert!(f[0].evidence["what"].ends_with("and 100 more"));
    }

    #[test]
    fn some_are_left_or_nobody_knows() {
        let mut h = Host::new(SOME);
        h.run("root", "zfs destroy tank/data@%", T);
        assert_eq!(
            h.told(T + 13),
            [(
                Medium,
                "5 or more snapshots deleted within ten minutes".to_string()
            )]
        );
        let mut h = Host::new(SOME);
        for i in 0..5 {
            h.run("root", &format!("zfs destroy tank/d{}@a", i), T + i);
        }
        let f = h.pass(T + 20);
        assert_eq!((f.len(), f[0].severity), (1, Medium));
        assert_eq!(f[0].evidence["left"], "not known");
        // What needs a password is not asked.
        let mut h = Host::new(NONE);
        let borg = "/usr/bin/python3 /usr/bin/borg delete ssh://ann:abc@example.com/srv/borg";
        h.run("root", borg, T);
        let f = h.pass(T + 13);
        assert_eq!((f.len(), f[0].severity), (1, Medium));
        assert!(f[0].title.starts_with("borg was told"), "{}", f[0].title);
        assert!(f[0].detail.contains("could not check"));
        // (The command line is cleaned with those of all other rules.)
        let texts = [&f[0].title, &f[0].key, &f[0].evidence["what"]];
        assert!(texts.iter().all(|t| !t.contains("abc")), "{:?}", texts);
        assert!(!serde_json::to_string(&h.m).unwrap().contains("abc"));
        // Four are nothing, wherever they were.
        let mut h = Host::new(SOME);
        h.run("root", "zfs destroy tank/data@a,b,c,d", T);
        assert!(h.told(T + 13).is_empty());
        // The fifth, minutes later.
        h.run("root", "zfs destroy tank/data@e", T + 300);
        assert_eq!(h.told(T + 313).len(), 1);
    }

    /// Everybody can call a program so, and in a container be root.
    #[test]
    fn nobody_but_root_makes_it_high() {
        for user in ["ann", "container-uid:0", "100000", ""] {
            let mut h = Host::new(NONE);
            h.run(user, "zfs destroy tank/data@%", T);
            h.run(user, "borg delete /srv/borg", T);
            let f = h.told(T + 13);
            assert_eq!(f.len(), 2);
            assert!(f.iter().all(|f| f.0 == Medium), "{} {:?}", user, f);
        }
        // What only looks like root's, and what it says is gone.
        let mut h = Host::new(NO_ANSWER);
        h.run("root?", "zfs destroy tank/data@%", T);
        h.run("root?", "zfs destroy tank", T);
        assert!(!h.r.items[0].by.root && h.r.items[0].by.who.is_empty());
        h.run("root", "zfs destroy tank/data@%", T);
        assert_eq!(h.told(T + 13).len(), 1, "of the real one");
        h.r.questions.ask = NONE;
        h.run("root?", "zfs destroy tank/more@%", T + 900);
        assert_eq!(h.told(T + 913)[0].0, Medium);
    }

    #[test]
    fn a_job_is_told_once() {
        let mut h = Host::new(SOME).below("/bin/sh /usr/local/bin/tidy --before 2026-12-01");
        let night = |h: &mut Host, d: u64, n: u32| {
            for i in 0..n {
                h.run(
                    "root",
                    &format!("zfs destroy tank/data@auto-{}-{}", d, i),
                    T + d * 86_400,
                );
            }
            h.told(T + d * 86_400 + 13).len()
        };
        assert_eq!(night(&mut h, 0, 6), 1);
        h.shell = process("root", "/bin/sh /usr/local/bin/tidy --before 2026-12-02");
        assert_eq!(night(&mut h, 1, 7), 0, "every night");
        assert_eq!(night(&mut h, 2, 25), 1, "far more than usual");
        assert_eq!(night(&mut h, 3, 12), 0, "less is no news");
        // At a prompt: for each place.
        let mut h = Host::new(SOME);
        assert_eq!(night(&mut h, 0, 6), 1);
        assert_eq!(night(&mut h, 1, 6), 0);
        h.run("root", "zfs destroy tank/other@a,b,c,d,e", T + 200_000);
        assert_eq!(h.told(T + 200_013).len(), 1);
    }

    #[test]
    fn two_kinds_within_ten_minutes() {
        let mut h = Host::new(SOME);
        h.run("root", "zfs destroy tank/data@a,b,c,d,e", T);
        assert_eq!(h.told(T + 13)[0].0, Medium);
        h.run(
            "root",
            "restic -r /srv/r forget 11111111 22222222 33333333 44444444 55555555",
            T + 240,
        );
        let f = h.pass(T + 253);
        assert_eq!((f.len(), f[0].severity), (1, High));
        assert!(f[0].evidence["together_with"].starts_with("5 snapshots deleted"));
        // That one of them is known hides nothing.
        h.run("root", "borg delete /srv/borg", T + 86_400);
        assert_eq!(h.told(T + 86_413)[0].0, Medium);
        h.run("root", "zfs destroy tank/data@f,g,h,i,j", T + 86_460);
        assert_eq!(h.told(T + 86_473)[0].0, High);
        // Not an hour later, and not by two users who are not root.
        let mut h = Host::new(SOME);
        h.run("root", "zfs destroy tank/data@a,b,c,d,e", T);
        assert_eq!(h.told(T + 13)[0].0, Medium);
        h.run("root", "borg delete /srv/borg a b c d e", T + 3600);
        assert_eq!(h.told(T + 3613)[0].0, Medium);
    }

    #[test]
    fn a_slow_trickle_is_told_before_it_ends() {
        let mut h = Host::new(SOME);
        let mut when = Vec::new();
        for i in 0..60 {
            let now = T + 5 * i;
            if i % 2 == 0 {
                h.run("root", &format!("zfs destroy tank/data@s{}", i), now);
            }
            when.extend(h.told(now).iter().map(|_| now - T));
        }
        assert!(when[0] <= 40 + AT_MOST, "{:?}", when);
        assert!(when.len() <= 3, "{:?}", when);
    }

    #[test]
    fn an_answer_that_does_not_come() {
        let mut h = Host::new(|_| {
            std::thread::sleep(std::time::Duration::from_millis(300));
            Left::Still(0)
        });
        h.run("root", "zfs destroy tank/data@%", T);
        assert!(h.r.judged(T + 10, false).is_empty());
        assert!(h.r.judged(T + 20, false).is_empty());
        let f = h.r.judged(T + 10 + PATIENCE, false);
        assert_eq!((f.len(), f[0].f.severity), (1, Medium));
        assert_eq!(f[0].f.evidence["left"], "not known");
    }

    #[test]
    fn nobody_pushes_out_what_root_did() {
        let mut h = Host::new(NONE);
        h.run("root", "zfs destroy tank/data@%", T);
        for i in 0..200 {
            let names: Vec<String> = (0..100).map(|n| format!("{}-{}", i, n)).collect();
            h.run("ann", &format!("zfs destroy x/y@{}", names.join(",")), T);
        }
        assert_eq!(h.r.items.len(), MAX_OTHERS + 1);
        let f = h.told(T + 13);
        assert!(f.iter().any(|f| f.0 == High), "{:?}", f);
        assert!(f.len() <= 2);
    }

    /// Disks of guests on a node: what Proxmox VE deleted is its own affair.
    #[test]
    fn disks_of_guests() {
        let mut h = Host::new(NONE);
        for n in 100..104 {
            h.run(
                "root",
                &format!("zfs destroy -r rpool/data/vm-{}-disk-0", n),
                T,
            );
            h.run(
                "root",
                &format!("zfs destroy rpool/data/vm-{}-disk-1@old", n),
                T,
            );
        }
        let explained = |n: u32, _: bool| n == 100;
        assert!(
            h.r.guests_disks(T + 10, &explained).is_empty(),
            "not known yet"
        );
        let d = h.r.guests_disks(T + 20, &explained);
        assert_eq!(d.iter().map(|d| d.0).collect::<Vec<_>>(), [101, 102, 103]);
        assert_eq!(h.r.items.len(), 3, "the other snapshots");
    }

    #[test]
    fn what_is_kept_of_an_earlier_version_reads() {
        let mut m: Memory = serde_json::from_str(r#"{"learned":true}"#).unwrap();
        assert!(!m.removals.take_changed());
        let m: Memory = serde_json::from_str(r#"{"removals":{"later":1}}"#).unwrap();
        assert!(!m.learned);
    }
}
