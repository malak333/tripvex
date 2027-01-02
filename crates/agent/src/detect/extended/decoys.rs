//! Decoys that others than root can read, where the owner of the machine asks
//! for one (`[[honeytokens.extra]]`).
//!
//! Whoever breaks into a web application has its account, and never sees the
//! decoys in root's home. Which directory that account reaches, what a web
//! server hands out and what a backup does there, only the owner knows: so
//! nothing is planted without being asked for.
//!
//! Root may read these: a backup does, and an intruder who is root meets the
//! other decoys. That needs a kernel that says who opened a file.

use super::places::{self, Places};
use super::secrets::{self, LATEST};
use super::{shown, today, web, Memory};
use crate::config::{Config, ExtraDecoy};
use crate::detect::honeytokens::{self as honey, secs};
use crate::detect::kevents::{self, DecoyOpen};
use crate::detect::procs::{self, Captured};
use crate::state::State;
use crate::util::{basename, clip};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, Instant};
use tripvex_common::{Finding, ProcInfo, Severity};

pub const RULE: &str = "honeytoken.touched";

/// When one was changed, when read, and its size, as last set.
type Times = (u64, u64, u64);

#[derive(Default)]
pub struct Decoys {
    planted: bool,
    /// Opened by somebody who was gone. Their start may still be heard of.
    held: Vec<(DecoyOpen, Instant)>,
    /// When the kernel last told of each.
    heard: BTreeMap<String, Instant>,
    /// Read, and the kernel has not told of it yet.
    unheard: BTreeMap<String, Instant>,
}

// ----------------------------------------------------------------- planting

/// The number of a group. (Only from the file: a directory service that does
/// not answer must not stop the agent.)
fn gid_of(groups: &str, name: &str) -> Option<u32> {
    let fields = groups.lines().map(|l| l.split(':').collect::<Vec<_>>());
    fields
        .filter(|f| f[0] == name)
        .find_map(|f| f.get(2)?.parse().ok())
}

/// (owner, group, mode)
#[cfg(unix)]
fn facts(p: &Path) -> Option<(u32, u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(p).ok()?;
    Some((m.uid(), m.gid(), m.mode()))
}

#[cfg(not(unix))]
fn facts(_p: &Path) -> Option<(u32, u32, u32)> {
    None
}

/// The group that may read a decoy in this directory (`None`: everybody).
/// Nobody but root may be able to change anything on the way there: the agent
/// writes as root. And who is to find it has to get there.
fn reached_by(
    dir: &Path,
    name: &str,
    groups: &str,
    facts: impl Fn(&Path) -> Option<(u32, u32, u32)>,
) -> Result<Option<u32>, String> {
    let gid = match name {
        "everyone" => None,
        g => Some(gid_of(groups, g).ok_or_else(|| format!("/etc/group has no group {}", g))?),
    };
    for d in dir.ancestors() {
        let (uid, group, mode) = facts(d).ok_or_else(|| format!("no directory {}", d.display()))?;
        if uid != 0 || mode & 0o022 != 0 {
            return Err(format!("others than root can change {}", d.display()));
        }
        let pass = if gid == Some(group) { 0o010 } else { 0o001 };
        if mode & pass == 0 {
            return Err(format!("{} cannot get into {}", name, d.display()));
        }
    }
    Ok(gid)
}

/// Which file system, and which file there.
#[cfg(unix)]
fn id_of(path: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some((m.dev(), m.ino()))
}

#[cfg(not(unix))]
fn id_of(_path: &str) -> Option<(u64, u64)> {
    None
}

/// Which of these was opened. (With a bind mount in a namespace of their own
/// anybody can give one another name.)
pub fn which(planted: &BTreeMap<String, Times>) -> impl Fn(&DecoyOpen) -> Option<String> {
    let all: Vec<_> = planted.keys().map(|p| (p.clone(), id_of(p))).collect();
    move |o| {
        let is = |(p, id): &&(String, _)| *p == o.path || o.file.is_some() && *id == o.file;
        all.iter().find(is).map(|(p, _)| p.clone())
    }
}

/// What fits the name: keys of AWS, a private key, or passwords.
fn content(path: &str, seed: &str) -> String {
    let name = basename(path).to_ascii_lowercase();
    let i = if name.contains("aws") || name.contains("credential") {
        0
    } else if name.starts_with("id_") || name.ends_with(".key") || name.ends_with(".pem") {
        1
    } else {
        2
    };
    honey::decoys(seed).swap_remove(i).1
}

#[cfg(unix)]
fn permit(f: &std::fs::File, gid: Option<u32>) -> std::io::Result<()> {
    use std::os::unix::fs::{fchown, PermissionsExt};
    fchown(f, None, gid)?;
    let mode = if gid.is_some() { 0o640 } else { 0o644 };
    f.set_permissions(std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn permit(_f: &std::fs::File, _gid: Option<u32>) -> std::io::Result<()> {
    Ok(())
}

fn write(path: &str, content: &str, gid: Option<u32>) -> Result<Times, String> {
    use std::io::ErrorKind::AlreadyExists;
    let at = Path::new(path);
    let f = match honey::write_new(at, content.as_bytes()) {
        Ok(f) => f,
        // (It can be ours: an older agent forgets that it is there.)
        Err(e) if e.kind() == AlreadyExists => Some(at)
            .filter(|at| places::read(at, 1 << 16).as_deref() == Some(content.as_bytes()))
            .and_then(|at| std::fs::OpenOptions::new().write(true).open(at).ok())
            .ok_or("there is a file with this name, which is left as it is")?,
        // (A full disk: nothing is to stay.)
        Err(e) => {
            let _ = std::fs::remove_file(at);
            return Err(e.to_string());
        }
    };
    let changed = tripvex_common::now().saturating_sub(97 * honey::DAY);
    let done = permit(&f, gid).map_err(|e| e.to_string());
    let times =
        done.and_then(|_| honey::pin_times(at, changed).ok_or("its times cannot be set".into()));
    let (m, a) = times.inspect_err(|_| drop(std::fs::remove_file(at)))?;
    Ok((m, a, content.len() as u64))
}

/// Is it as it was planted?
fn unchanged(path: &str, (changed, _, size): Times) -> bool {
    let m = std::fs::symlink_metadata(path);
    m.is_ok_and(|m| m.is_file() && m.len() == size && secs(m.modified()) == changed)
}

/// Take one away, unless somebody has put something else there.
pub fn remove(path: &str, planted: Times) {
    if unchanged(path, planted) {
        let _ = std::fs::remove_file(path);
    }
}

/// Forget one, and take it away where asking for it cannot take for ever.
/// `false`: there was none.
fn give_up(path: &str, state: &mut State, places: &Places) -> bool {
    let Some(planted) = state.extra_decoys.remove(path) else {
        return false;
    };
    if places.near(Path::new("/"), Path::new(path)) {
        remove(path, planted);
    }
    state.touch();
    true
}

fn plant(e: &ExtraDecoy, state: &mut State, places: &Places) -> Result<(), String> {
    let (top, path) = (Path::new("/"), Path::new(&e.path));
    let dir = path.parent().unwrap_or(top);
    // (The kernel gives the real path.)
    if !places.near(top, path) || places.real(top, dir).as_deref() != Some(dir) {
        return Err(
            "its directory is not there, is reached through a link, or is on another machine"
                .into(),
        );
    }
    let groups = crate::util::read_lossy("/etc/group").unwrap_or_default();
    let gid = reached_by(dir, &e.readable_by, &groups, facts)?;
    if web::served(path) {
        return Err("a web server hands out what is in this directory".into());
    }
    if let Some(planted) = state.extra_decoys.get(&e.path) {
        // The group may be another one now.
        let open = || std::fs::OpenOptions::new().write(true).open(path);
        if unchanged(&e.path, *planted) {
            let done = open().and_then(|f| permit(&f, gid));
            done.map_err(|e| e.to_string())?;
        }
        return Ok(());
    }
    if !kevents::names_readers() {
        return Err("this kernel does not tell the agent who opens a file (fanotify), so every backup would look like an intruder".into());
    }
    let seed = format!(
        "{}|{}|{}",
        crate::util::hostname(),
        state.first_seen_ts,
        e.path
    );
    let times = write(&e.path, &content(&e.path, &seed), gid)?;
    crate::info!(
        "planted a decoy that {} can read: {}",
        e.readable_by,
        e.path
    );
    state.extra_decoys.insert(e.path.clone(), times);
    state.touch();
    Ok(())
}

impl Decoys {
    /// Once in each start of the agent. (The document roots have to be known.)
    pub fn plant(&mut self, cfg: &Config, state: &mut State, places: &Places) {
        // (Not for `check`, which forgets what it did.)
        if !state.is_kept_in(&cfg.agent.state_dir) || std::mem::replace(&mut self.planted, true) {
            return;
        }
        let listed = &cfg.honeytokens.extra;
        let gone = |p: &&String| !listed.iter().any(|e| e.path == **p);
        let gone: Vec<String> = state.extra_decoys.keys().filter(gone).cloned().collect();
        for path in gone.iter().filter(|p| give_up(p, state, places)) {
            crate::info!("took away the decoy {}: it is no longer listed", path);
        }
        for e in listed {
            if let Err(why) = plant(e, state, places) {
                // (One from before is no good there any more either.)
                let had = give_up(&e.path, state, places);
                let what = if had {
                    "the decoy was taken away from"
                } else {
                    "no decoy at"
                };
                crate::warn!("honeytokens.extra: {} {}: {}", what, e.path, why);
            }
        }
    }

    // ------------------------------------------------------------- watching

    /// What happened to them since the last pass. (`stat` alone changes
    /// nothing about them.)
    pub fn judged(
        &mut self,
        cfg: &Config,
        planted: &mut BTreeMap<String, Times>,
        memory: &mut Memory,
        started: &[Captured],
        first: bool,
    ) -> Vec<Finding> {
        if planted.is_empty() {
            return Vec::new();
        }
        kevents::watch_decoys(&planted.keys().cloned().collect::<Vec<_>>());
        let which = which(planted);
        let mut opens = kevents::take_decoy_opens(&|o| which(o).is_some());
        for o in &mut opens {
            o.path = which(o).unwrap_or_default();
        }
        let now = Instant::now();
        self.look(cfg, planted, memory, (opens, started), first, now)
    }

    fn look(
        &mut self,
        cfg: &Config,
        planted: &mut BTreeMap<String, Times>,
        memory: &mut Memory,
        (opens, started): (Vec<DecoyOpen>, &[Captured]),
        first: bool,
        now: Instant,
    ) -> Vec<Finding> {
        let since = |at: Instant| now.saturating_duration_since(at);
        let mut found = Vec::new();
        let new = opens.into_iter().map(|o| (o, now));
        let opened: Vec<_> = std::mem::take(&mut self.held)
            .into_iter()
            .chain(new)
            .collect();
        for (o, at) in opened {
            self.heard.insert(o.path.clone(), now);
            let (p, root) = reader(&o, started);
            if root.is_none() && since(at) < LATEST && self.held.len() < 500 {
                self.held.push((o, at));
            } else if let Some(severity) = rated(&p, root, cfg) {
                // (A document root can be a new one. Then a visitor does it.)
                let served = web::served(Path::new(&o.path));
                let severity = match first || served {
                    true => severity.min(Severity::Medium),
                    false => severity,
                };
                found.push(read(&o, &p, root, served, severity));
            }
        }
        let paths: Vec<String> = planted.keys().cloned().collect();
        for path in paths {
            let (changed, accessed, size) = planted[&path];
            let m = match std::fs::metadata(&path) {
                Ok(m) => m,
                Err(e) if !crate::detect::fim::gone(&e) => continue,
                Err(_) => {
                    found.push(touched(&path, "deleted", Severity::Medium, &ProcInfo::default()).detail(
                        "Only root can do that. A clean-up job is the most likely reason: the file looks three months old. It is planted again when the agent starts.",
                    ));
                    // (Also from what is saved.)
                    planted.remove(&path);
                    memory.changed = true;
                    continue;
                }
            };
            let have = (secs(m.modified()), secs(m.accessed()), m.len());
            if (have.0, have.2) != (changed, size) {
                found.push(
                    touched(&path, "changed", Severity::Medium, &ProcInfo::default()).detail(
                        "Only root can do that. What it held was made up, so nothing is lost.",
                    ),
                );
            } else if have.1 != accessed {
                // (It is opened first and read then.)
                let heard = self.heard.get(&path);
                if !heard.is_some_and(|at| since(*at) < Duration::from_secs(60)) {
                    let at = *self.unheard.entry(path.clone()).or_insert(now);
                    if since(at) < LATEST {
                        continue;
                    }
                    found.push(touched(&path, "read", Severity::Medium, &ProcInfo::default()).detail(
                        "It was read while the agent could not see by whom: as it was starting, or as the kernel had too much to tell. A backup may have done it.",
                    ));
                }
            } else {
                self.unheard.remove(&path);
                continue;
            }
            self.unheard.remove(&path);
            let pinned = honey::pin_times(Path::new(&path), changed);
            let (m, a) = pinned.unwrap_or((have.0, have.1));
            planted.insert(path, (m, a, have.2));
            memory.changed = true;
        }
        let today = today();
        let mut once = BTreeSet::new();
        found.retain(|f| {
            let user = f.evidence.get("user").cloned().unwrap_or_default();
            let key = format!("decoy|{}|{}", f.key, f.severity);
            let daily = &mut memory.daily;
            let room = || daily.room(RULE, f.severity, &user, today);
            once.insert(key.clone()) && memory.told_secrets.tell_if(&user, &key, today, room)
        });
        found
    }
}

/// Who opened it, and was that root? `None`: not known.
fn reader(o: &DecoyOpen, started: &[Captured]) -> (ProcInfo, Option<bool>) {
    let user = match (&o.proc, o.uids.get(1)) {
        (Some(p), _) if !p.user.is_empty() => p.user.clone(),
        (_, Some(uid)) => {
            let names = crate::detect::accounts::uid_names();
            names.get(uid).cloned().unwrap_or(uid.to_string())
        }
        _ => String::new(),
    };
    // (With another account it is what ran before: `setpriv`, then `cat`.)
    let same = |p: &ProcInfo| p.pid == o.pid && (user.is_empty() || p.user == user);
    let start = started.iter().rfind(|c| o.pid != 0 && same(&c.p));
    let mut p = match (&o.proc, start) {
        (Some(p), Some(c)) if c.p.start == p.start => secrets::together(p, &c.p),
        (Some(p), _) => p.clone(),
        (None, start) => start.map(|c| c.p.clone()).unwrap_or_default(),
    };
    p.pid = o.pid;
    if !user.is_empty() {
        p.user = user;
    }
    if !o.uids.is_empty() {
        return (p, Some(o.uids.iter().all(|u| *u == 0)));
    }
    let root = match start.map(|c| c.p.user.as_str()) {
        None | Some("") => None,
        // (Who makes a program unreadable has its processes shown as root's.)
        Some("root" | "container-uid:0") => secrets::of_the_system(&p).then_some(true),
        Some(_) => Some(false),
    };
    (p, root)
}

/// Accounts that packages make for a scanner. (Under another one it is somebody
/// who has it read the file out: `clamscan -f`. And in a namespace of their own
/// anybody can put a program at `/usr/sbin/clamd`.)
const SCANNERS: &[&str] = &["clamav", "clamscan", "mdatp"];

/// `None`: these may.
fn rated(p: &ProcInfo, root: Option<bool>, cfg: &Config) -> Option<Severity> {
    let scanner = SCANNERS.contains(&p.user.as_str()) && secrets::guards(p);
    if scanner || procs::allowed(p, cfg) {
        return None;
    }
    match root {
        Some(true) if p.user.starts_with("container-uid:") => Some(Severity::Medium),
        Some(true) => None,
        Some(false) => Some(Severity::High),
        None => Some(Severity::Medium),
    }
}

fn touched(path: &str, how: &str, severity: Severity, p: &ProcInfo) -> Finding {
    let title = match (how, p.user.as_str()) {
        ("read", user) if !user.is_empty() && !p.name.is_empty() => {
            format!("Decoy file read by {} ({}): {}", user, p.name, path)
        }
        ("read", user) if !user.is_empty() => format!("Decoy file read by {}: {}", user, path),
        _ => format!("Decoy file {}: {}", how, path),
    };
    let f = if p.user.is_empty() && p.name.is_empty() {
        Finding::new(RULE, severity, title)
    } else {
        procs::base(RULE, severity, title, p)
    };
    f.key(format!("{}|{}|{}|{}", path, how, p.user, basename(&p.exe)))
        .ev("path", path)
        .ev("event", how)
}

fn read(
    o: &DecoyOpen,
    p: &ProcInfo,
    root: Option<bool>,
    served: bool,
    severity: Severity,
) -> Finding {
    let by = match p.cmdline.is_empty() {
        true => "Somebody".to_string(),
        false => format!("'{}'", clip(&shown(&p.cmdline), 300)),
    };
    let who = match root {
        None => " Whoever opened it was gone before it could be looked at. That can have been a backup as well.",
        Some(true) => " This is root inside a container: a backup that runs in one does that.",
        Some(false) if served => " A web server hands out what lies there now, so a visitor or a search engine may have fetched it. Move the decoy to another directory.",
        Some(false) => " An account that is not root and reads it is most likely looking for passwords, on behalf of an intruder.",
    };
    touched(&o.path, "read", severity, p)
        .detail(format!("{} opened {}. Tripvex put this file there as a decoy: the passwords in it are made up, and no application knows of it.{}", by, o.path, who))
        .ev("detected_by", o.source)
}

#[cfg(test)]
mod tests {
    use super::super::starts::tests::{captured, p};
    use super::*;

    const AT: &str = "/var/backups/site.env";

    fn by(user: &str, exe: &str, cmd: &str) -> ProcInfo {
        ProcInfo {
            user: user.into(),
            ..p(70, 1, exe, cmd)
        }
    }

    fn open(p: Option<ProcInfo>, uids: &[u32]) -> DecoyOpen {
        DecoyOpen {
            path: AT.into(),
            proc: p,
            source: "fanotify",
            pid: 70,
            uids: uids.into(),
            file: None,
        }
    }

    #[test]
    fn who_may_read_it() {
        let cat = |user: &str| by(user, "/usr/bin/cat", &format!("cat {}", AT));
        let mut cfg = Config::default();
        cfg.allow.process_paths = vec!["/usr/bin/borg".into()];
        let judged = |o: DecoyOpen, started: &[ProcInfo]| {
            let started: Vec<_> = started.iter().map(|p| captured(p.clone(), &[])).collect();
            let (p, root) = reader(&o, &started);
            (root, rated(&p, root, &cfg))
        };
        let (high, medium) = (Some(Severity::High), Some(Severity::Medium));
        let (root, www) = ([0; 4], [33; 4]);
        for (o, want) in [
            (open(Some(cat("root")), &root), None),
            (open(Some(cat("www-data")), &www), high),
            // The number was read, and then it was gone.
            (open(None, &root), None),
            (open(None, &www), high),
            // A program that runs as root for somebody else.
            (open(Some(cat("root")), &[33, 0, 0, 0]), high),
            // A container's own root: perhaps a backup.
            (open(Some(cat("container-uid:0")), &root), medium),
            (open(Some(cat("container-uid:33")), &www), high),
            // A scanner with an account of its own, and one that is allowed.
            (
                open(Some(by("clamav", "/usr/sbin/clamd", "clamd")), &[101; 4]),
                None,
            ),
            (
                open(Some(by("clamav", "/tmp/clamd", "clamd")), &[101; 4]),
                high,
            ),
            (
                open(
                    Some(by("www-data", "/usr/bin/clamscan", "clamscan -f x")),
                    &www,
                ),
                high,
            ),
            (
                open(Some(by("backup", "/usr/bin/borg", "borg")), &[34; 4]),
                None,
            ),
        ] {
            assert_eq!(judged(o.clone(), &[]).1, want, "{:?}", o);
        }
        // Gone before anything was read. Its start may have been heard of.
        let gone = || open(None, &[]);
        assert_eq!(judged(gone(), &[]), (None, medium));
        assert_eq!(judged(gone(), &[cat("root")]), (Some(true), None));
        assert_eq!(judged(gone(), &[cat("www-data")]), (Some(false), high));
        let hidden = by("root", "/tmp/x", "x");
        assert_eq!(judged(gone(), &[hidden]), (None, medium));
        let other = ProcInfo {
            pid: 71,
            ..cat("root")
        };
        assert_eq!(judged(gone(), &[other]), (None, medium));
        // `setpriv` ran as root, and became `cat` as somebody else.
        let before = [captured(by("root", "/usr/bin/setpriv", "setpriv"), &[])];
        let (p, _) = reader(&open(None, &[65533; 4]), &before);
        assert_eq!((p.user.as_str(), p.name.as_str()), ("65533", ""));
    }

    #[test]
    fn where_one_can_be() {
        let groups = "root:x:0:\nwww-data:x:33:\nbroken\napp:x:900:ann,bob\n";
        assert_eq!(gid_of(groups, "app"), Some(900));
        assert_eq!(gid_of(groups, "broken"), None);
        let at = |mode: u32, group: u32, uid: u32, who: &str| {
            let facts = |p: &Path| match p.to_str() {
                Some("/var/x") => Some((uid, group, 0o40000 | mode)),
                Some("/var" | "/") => Some((0, 0, 0o40755)),
                _ => None,
            };
            reached_by(Path::new("/var/x"), who, groups, facts).map_err(|_| ())
        };
        assert_eq!(at(0o755, 0, 0, "www-data"), Ok(Some(33)));
        assert_eq!(at(0o755, 0, 0, "everyone"), Ok(None));
        assert_eq!(at(0o750, 33, 0, "www-data"), Ok(Some(33)));
        assert!(at(0o750, 33, 0, "app").is_err(), "cannot get there");
        assert!(at(0o750, 0, 0, "everyone").is_err());
        assert!(at(0o775, 0, 0, "www-data").is_err(), "others can write");
        assert!(at(0o1777, 0, 0, "www-data").is_err());
        assert!(at(0o755, 0, 33, "www-data").is_err(), "not root's");
        assert!(at(0o755, 0, 0, "nobody-here").is_err());
        assert!(reached_by(Path::new("/x"), "everyone", groups, |_| None).is_err());

        assert!(content("/x/aws-old", "s").contains("aws_access_key_id"));
        assert!(content("/x/id_deploy", "s").contains("PRIVATE KEY"));
        assert!(content(AT, "s").contains("PGPASSWORD"));
        assert_ne!(content(AT, "s"), content(AT, "t"));
    }

    /// A decoy in a directory of its own, and what is seen of it.
    struct Try {
        dir: std::path::PathBuf,
        path: String,
        planted: BTreeMap<String, Times>,
        memory: Memory,
        decoys: Decoys,
        now: Instant,
    }

    impl Try {
        fn new(name: &str) -> Try {
            Try::below(name, "")
        }

        fn below(name: &str, folder: &str) -> Try {
            // (A Mac's lies behind a link.)
            let temp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
            let dir = temp.join(format!("tripvex-extra-{}-{}", name, std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let at = dir.join(folder);
            std::fs::create_dir_all(&at).unwrap();
            let path = at.join("site.env").to_string_lossy().into_owned();
            let times = write(&path, "secret", None).unwrap();
            Try {
                planted: [(path.clone(), times)].into(),
                memory: Default::default(),
                decoys: Default::default(),
                now: Instant::now(),
                dir,
                path,
            }
        }

        fn pass(&mut self, opens: &[DecoyOpen], first: bool) -> Vec<(Severity, String)> {
            let of = |o: &DecoyOpen| DecoyOpen {
                path: self.path.clone(),
                ..o.clone()
            };
            let opens = (opens.iter().map(of).collect(), &[][..]);
            let cfg = Config::default();
            let (planted, memory) = (&mut self.planted, &mut self.memory);
            let f = self
                .decoys
                .look(&cfg, planted, memory, opens, first, self.now);
            let what = |f: Finding| (f.severity, f.evidence["event"].clone());
            f.into_iter().map(what).collect()
        }

        /// As if it had been read.
        fn read(&self) {
            let f = std::fs::OpenOptions::new()
                .write(true)
                .open(&self.path)
                .unwrap();
            let t = std::fs::FileTimes::new().set_accessed(std::time::SystemTime::now());
            f.set_times(t).unwrap();
        }

        fn later(&mut self, secs: u64) {
            self.now += Duration::from_secs(secs);
        }
    }

    impl Drop for Try {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn what_is_reported() {
        let one = |s: Severity, what: &str| vec![(s, what.to_string())];
        let cat = |user: &str| Some(by(user, "/usr/bin/cat", "cat"));
        let (root, www) = (open(cat("root"), &[0; 4]), open(cat("www-data"), &[33; 4]));

        let mut t = Try::new("read");
        assert!(t.pass(&[], false).is_empty());
        t.read();
        assert!(
            t.pass(std::slice::from_ref(&root), false).is_empty(),
            "a backup"
        );
        t.later(100);
        assert!(t.pass(&[], false).is_empty(), "set back");
        // Root's reading does not hide the other one.
        t.read();
        assert_eq!(
            t.pass(&[root.clone(), www.clone()], false),
            one(Severity::High, "read")
        );
        t.read();
        assert!(
            t.pass(std::slice::from_ref(&www), false).is_empty(),
            "told once"
        );

        // The kernel tells of it a moment later, or not at all.
        let mut t = Try::new("late");
        t.read();
        assert!(t.pass(&[], false).is_empty());
        t.later(1);
        assert!(t.pass(&[root], false).is_empty());
        t.later(100);
        t.read();
        assert!(t.pass(&[], false).is_empty());
        t.later(4);
        assert_eq!(t.pass(&[], false), one(Severity::Medium, "read"));

        // Nobody known: waited for, then medium.
        let mut t = Try::new("gone");
        assert!(t.pass(&[open(None, &[])], false).is_empty());
        t.later(4);
        assert_eq!(t.pass(&[], false), one(Severity::Medium, "read"));
        assert_eq!(
            t.pass(std::slice::from_ref(&www), true),
            one(Severity::Medium, "read"),
            "first pass"
        );
        assert_eq!(t.pass(&[www], false), one(Severity::High, "read"));

        let mut t = Try::new("changed");
        std::fs::write(&t.path, "something else").unwrap();
        assert_eq!(t.pass(&[], false), one(Severity::Medium, "changed"));
        assert!(t.pass(&[], false).is_empty());
        std::fs::remove_file(&t.path).unwrap();
        assert_eq!(t.pass(&[], false), one(Severity::Medium, "deleted"));
        assert!(t.planted.is_empty());
    }

    /// Whoever asks a web server for a file must not be able to have the host
    /// cut off.
    #[test]
    #[cfg(unix)]
    fn a_visitor_makes_nothing_high() {
        let www = open(Some(by("www-data", "/usr/sbin/nginx", "nginx")), &[33; 4]);
        for (folder, severity) in [("", Severity::High), ("htdocs", Severity::Medium)] {
            let mut t = Try::below("served", folder);
            let got = t.pass(std::slice::from_ref(&www), false);
            assert_eq!(got, [(severity, "read".to_string())], "{}", folder);
        }
    }

    #[test]
    #[cfg(unix)]
    fn one_that_is_there_already() {
        let t = Try::new("again");
        // Ours, and nobody remembers.
        let times = write(&t.path, "secret", None);
        assert_eq!(times.map(|t| t.2), Ok(6));
        assert!(write(&t.path, "another", None).is_err());
        assert_eq!(std::fs::read_to_string(&t.path).unwrap(), "secret");

        let places = Places::of("/dev/sda1 / ext4 rw 0 0\n");
        let mut state = State::default();
        assert!(!give_up(&t.path, &mut state, &places));
        state.extra_decoys = t.planted.clone();
        assert!(give_up(&t.path, &mut state, &places));
        assert!(state.extra_decoys.is_empty() && !Path::new(&t.path).exists());
        // Nothing is asked for on another machine.
        write(&t.path, "secret", None).unwrap();
        let far = Places::of(&format!("nas:/x {} nfs4 rw 0 0\n", t.dir.display()));
        state.extra_decoys = t.planted.clone();
        assert!(give_up(&t.path, &mut state, &far) && Path::new(&t.path).exists());
    }

    #[test]
    #[cfg(unix)]
    fn one_file_by_any_name() {
        let t = Try::new("names");
        let other = t.dir.join("other").to_string_lossy().into_owned();
        std::fs::hard_link(&t.path, &other).unwrap();
        std::fs::write(t.dir.join("x"), "x").unwrap();
        let which = which(&t.planted);
        let by = |path: &str, id: &str| {
            which(&DecoyOpen {
                path: path.into(),
                file: id_of(id),
                ..Default::default()
            })
        };
        assert_eq!(by(&t.path, ""), Some(t.path.clone()));
        assert_eq!(by("/mnt/site.env", &other), Some(t.path.clone()));
        assert_eq!(
            by("/mnt/site.env", &t.dir.join("x").to_string_lossy()),
            None
        );
        assert_eq!(by("/mnt/site.env", ""), None);
    }

    #[test]
    fn only_what_was_planted_is_taken_away() {
        let t = Try::new("remove");
        std::fs::write(t.dir.join("other"), "x").unwrap();
        let mut state = State::default();
        state.extra_decoys = t.planted.clone();
        honey::remove_all(&mut state);
        assert!(!Path::new(&t.path).exists());
        assert!(state.extra_decoys.is_empty());

        // Somebody's own file has its place now.
        std::fs::write(&t.path, "mine").unwrap();
        state.extra_decoys = t.planted.clone();
        honey::remove_all(&mut state);
        assert_eq!(std::fs::read_to_string(&t.path).unwrap(), "mine");
    }
}
