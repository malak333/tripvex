//! Programs that run from memory (memfd).
//!
//! Container tools start themselves again from a copy in memory, so that no
//! container can overwrite the program. Intruders run theirs from there to
//! leave no file behind. What such a file is called says nothing: whoever
//! makes it chooses the name. So its content is compared, byte for byte, with
//! the programs it may be a copy of: those of the processes above it, a few
//! tools where only root can have put them, and what the same process ran
//! before if that is root's too.
//!
//! A copy *is* the program on disk: `ProcInfo::exe` names that, and every rule
//! judges it as if it had been started from there, for as long as it is there.
//! Everything else in memory is reported, and so is what could not be compared.

#[cfg(unix)]
use super::extended::places::Quick;
use super::procs::{allowed, base};
use crate::config::Config;
use std::collections::HashMap;
use tripvex_common::{Finding, ProcInfo, Severity};

#[cfg(target_os = "linux")]
pub use linux::*;

pub const RULE: &str = "proc.fileless";

/// Does this process run from memory, and from no copy that is known?
/// (`/proc/<pid>/exe` always reads like this then.)
pub fn is(exe: &str) -> bool {
    exe.starts_with("/memfd:")
}

/// A program on disk that something in memory is a copy of.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct OnDisk {
    path: String,
    /// `None`: it is on this host under that name.
    #[cfg(unix)]
    view: Option<Box<View>>,
    /// The file that was compared. `updated`: root has put another in its
    /// place since, so this one is there no more.
    #[cfg(unix)]
    file: Quick,
    updated: bool,
}

/// The files as those in a container see them, or in a namespace of their own.
#[cfg(unix)]
#[derive(Clone, Debug, Default, PartialEq)]
struct View {
    /// The directory that all of them are below.
    root: (u64, u64),
    mounts: Option<std::path::PathBuf>,
    /// Where the program is for them. (They can have a part of what is there
    /// as their root.)
    path: std::path::PathBuf,
    /// The process that ran the program, and those above it that see the same.
    /// The first one of a container lives as long as that does. None: it cannot
    /// be looked for.
    pids: Vec<u32>,
}

impl OnDisk {
    /// The path as the kernel gives it for a program that runs from disk.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn shown(&self) -> String {
        match self.updated {
            true => format!("{} (deleted)", self.path),
            false => self.path.clone(),
        }
    }
}

/// What was found out about a program as it started.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Start {
    /// Its path says it all: it was not in memory, or is no copy.
    #[default]
    Known,
    /// It is in memory, and was not compared with all it could be a copy of.
    Unsure,
    /// It is a copy. What it is called in memory, and the program.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Copy(String, OnDisk),
}

impl Start {
    /// Nothing but its path was seen.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn of(exe: &str) -> Start {
        match is(exe) {
            true => Start::Unsure,
            false => Start::Known,
        }
    }
}

/// The same for one that is running.
#[derive(Clone, Copy, Debug, PartialEq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub enum Now {
    Disk,
    Copy,
    /// In memory, and no copy of anything.
    Alone,
    Unsure,
}

#[cfg(not(target_os = "linux"))]
pub fn now(_: &ProcInfo) -> Now {
    Now::Disk
}

// ---------------------------------------------------------------- reported

pub fn fileless(p: &ProcInfo) -> Finding {
    base(RULE, Severity::High, format!("Fileless execution: {} (pid {})", p.name, p.pid), p)
        .detail("The process runs from an anonymous in-memory file (memfd), a technique for leaving no binary on disk. Container tools do this too, but with a copy of a program that is on disk, and this is not a copy of one that was found there, or that program is gone. Its name says nothing: whoever made it chose it.")
}

/// The same where nobody can say whether it is a copy. That is never rated
/// high: a host can start more containers than there is time to compare.
fn unchecked(mut f: Finding) -> Finding {
    let of = |k: &str| f.evidence.get(k).cloned().unwrap_or_default();
    let (name, pid, user) = (of("process"), of("pid"), of("user"));
    f.severity = Severity::Medium;
    f.title = format!(
        "Program in memory that could not be checked: {} (pid {})",
        name, pid
    );
    f.detail = "The process runs from an anonymous in-memory file (memfd). Container tools do this with a copy of themselves, and intruders to leave no binary on disk. Which of the two this is could not be found out: too much was started from memory at once, it ended too soon, or the program it may be a copy of lies where the agent does not look. The command line and the parent process in the evidence tell more.".into();
    // On a busy host this is one alert per `alert.dedup_secs`, not one for
    // every such program; the log has them all.
    f.key = format!("unchecked|{}", user);
    f.ev("compared", "no")
}

/// One that is still to be judged.
#[derive(Debug)]
struct Open {
    finding: Finding,
    unsure: bool,
    /// It was asked again once.
    asked: bool,
    /// The other rules that reported it at its start.
    rules: Vec<String>,
}

/// Which programs in memory were reported, and which are still to be.
#[derive(Default)]
pub struct Judged {
    open: HashMap<(u32, u64), Open>,
    told: HashMap<(u32, u64), Severity>,
    /// Copies that ran at the last pass.
    #[cfg(target_os = "linux")]
    copies: HashMap<(u32, u64), (ProcInfo, Start)>,
}

impl Judged {
    /// Take what the rules found about a start. What there is to say about
    /// memory waits for `settle`.
    pub fn note(&mut self, id: (u32, u64), found: &mut Vec<Finding>, unsure: bool) {
        let Some(at) = found.iter().position(|f| f.rule == RULE) else {
            return;
        };
        let finding = found.remove(at);
        let rules: Vec<String> = found.iter().map(|f| f.rule.clone()).collect();
        match self.open.get_mut(&id) {
            // (A process can run several, one after the other.)
            Some(o) => {
                if o.unsure && !unsure {
                    (o.finding, o.unsure) = (finding, false);
                }
                o.rules.extend(rules);
            }
            None => {
                let asked = false;
                self.open.insert(
                    id,
                    Open {
                        finding,
                        unsure,
                        asked,
                        rules,
                    },
                );
            }
        }
    }

    /// Remember one that started as a copy. While it runs its program is looked
    /// at on every pass, but it can remove that and end between two of them.
    #[cfg(target_os = "linux")]
    pub fn started(&mut self, p: &ProcInfo, start: &Start) {
        if matches!(start, Start::Copy(..)) {
            let copy = (p.clone(), start.clone());
            self.copies.insert((p.pid, p.start), copy);
        }
    }

    /// Of those that have ended since the last pass, or went on to another
    /// program: which had none on disk any more, or one that nobody can look
    /// for?
    #[cfg(target_os = "linux")]
    fn ended(&mut self, cfg: &Config, procs: &[ProcInfo]) -> Vec<Finding> {
        if self.copies.is_empty() {
            return Vec::new();
        }
        let running: HashMap<_, _> = procs.iter().map(|p| ((p.pid, p.start), &p.exe)).collect();
        let mut out = Vec::new();
        self.copies.retain(|id, (p, start)| {
            let exe = running.get(id).map(|exe| exe.as_str());
            // (Anything else in memory is judged as that.)
            if let Some(exe) = exe.filter(|exe| *exe == p.exe || is(exe)) {
                return exe == p.exe;
            }
            check_again(p, start);
            let found = match start {
                // Its first thread can end alone: then it has no path either.
                Start::Copy(..) => return exe == Some("") && goes_on(p.pid),
                Start::Known => fileless(p),
                // (All that saw the same files has ended with it.)
                Start::Unsure => unchecked(fileless(p)),
            };
            if !allowed(p, cfg) {
                out.push(found);
            }
            false
        });
        out
    }

    /// Judge what started, and all that runs from memory by now: a program can
    /// be a copy at first, and its file go later. Each is reported once, and
    /// once more if one that could not be checked turns out to be no copy.
    ///
    /// `again`: the rules for a process (by its place in `procs`) that is known
    /// to be a program on disk after all.
    pub fn settle(
        &mut self,
        cfg: &Config,
        procs: &[ProcInfo],
        now: impl Fn(&ProcInfo) -> Now,
        again: impl Fn(usize) -> Vec<Finding>,
    ) -> Vec<Finding> {
        let me = std::process::id();
        let mut running = HashMap::new();
        for (i, p) in procs.iter().enumerate() {
            let id = (p.pid, p.start);
            let known = self.open.contains_key(&id) || self.told.contains_key(&id);
            if !is(&p.exe) && !known {
                continue;
            }
            running.insert(id, i);
            let told = self.told.get(&id) == Some(&Severity::High);
            let ours = p.pid == me || p.ppid == me;
            if is(&p.exe) && !told && !ours && !allowed(p, cfg) {
                match now(p) {
                    Now::Alone => self.note(id, &mut vec![fileless(p)], false),
                    Now::Unsure => self.note(id, &mut vec![fileless(p)], true),
                    // It was compared, or went on, since `procs` was read.
                    Now::Copy | Now::Disk => {}
                }
            }
        }
        let mut out = Vec::new();
        #[cfg(target_os = "linux")]
        out.extend(self.ended(cfg, procs));
        for (id, mut o) in std::mem::take(&mut self.open) {
            let at = running.get(&id).copied();
            let p = at.and_then(|i| Some((i, procs.get(i)?)));
            let finding = match p.map(|(i, p)| (i, is(&p.exe), now(p))) {
                _ if !o.unsure => o.finding,
                Some((_, _, Now::Unsure)) if !o.asked => {
                    o.asked = true;
                    self.open.insert(id, o);
                    continue;
                }
                // (The next pass has its path.)
                Some((_, true, Now::Copy)) => {
                    self.open.insert(id, o);
                    continue;
                }
                // It is a program on disk, and not judged as that so far.
                Some((i, false, Now::Copy)) => {
                    let new = |f: &Finding| f.rule != RULE && !o.rules.contains(&f.rule);
                    out.extend(again(i).into_iter().filter(new));
                    continue;
                }
                Some((_, _, Now::Alone)) => o.finding,
                // It is gone, or went on to another program: nobody will know.
                None | Some((_, _, Now::Unsure | Now::Disk)) => unchecked(o.finding),
            };
            if self.told.get(&id).is_some_and(|t| *t >= finding.severity) {
                continue;
            }
            self.told.insert(id, finding.severity);
            out.push(finding);
        }
        self.told.retain(|id, _| running.contains_key(id));
        out
    }
}

// ---------------------------------------------------------------- compared

#[cfg(any(target_os = "linux", test))]
mod compare {
    use std::io::Read;
    use std::time::{Duration, Instant};

    const PIECE: usize = 64 * 1024;
    const WINDOW: Duration = Duration::from_secs(10);

    fn fill(from: &mut impl Read, buf: &mut [u8]) -> Option<usize> {
        let mut n = 0;
        while n < buf.len() {
            match from.read(&mut buf[n..]) {
                Ok(0) => break,
                Ok(more) => n += more,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
        Some(n)
    }

    /// Have both of them this content, and are they `size` bytes long? `None`:
    /// that could not be read to its end (in time).
    pub fn same(a: impl Read, b: impl Read, size: u64, until: Instant) -> Option<bool> {
        let (mut a, mut b) = (a.take(size + 1), b.take(size + 1));
        let (mut x, mut y) = (vec![0; PIECE], vec![0; PIECE]);
        let mut all = 0;
        loop {
            let n = fill(&mut a, &mut x)?;
            if fill(&mut b, &mut y)? != n || x[..n] != y[..n] {
                return Some(false);
            }
            all += n as u64;
            if n < PIECE {
                return Some(all == size);
            }
            if Instant::now() > until {
                return None;
            }
        }
    }

    /// How much time of the last ten seconds went into comparing.
    #[derive(Clone, Copy)]
    pub struct Purse {
        pub most: Duration,
        /// Nothing of it is spent while there is something more urgent.
        #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
        pub waits: bool,
        spent: Duration,
        since: Option<Instant>,
    }

    impl Purse {
        pub const fn new(most: Duration) -> Purse {
            Purse {
                most,
                waits: false,
                spent: Duration::ZERO,
                since: None,
            }
        }

        #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
        pub const fn waits(mut self) -> Purse {
            self.waits = true;
            self
        }

        pub fn has_some(&mut self, now: Instant) -> bool {
            if self
                .since
                .is_none_or(|t| now.saturating_duration_since(t) >= WINDOW)
            {
                (self.since, self.spent) = (Some(now), Duration::ZERO);
            }
            self.spent < self.most
        }

        pub fn spend(&mut self, time: Duration) {
            self.spent += time;
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::compare::{same, Purse};
    use super::{is, Now, OnDisk, Start, View};
    use crate::detect::extended::places::{self, at_once, held_below, same_root, Held};
    use crate::detect::extended::places::{Places, Quick};
    use crate::detect::{accounts, fim, kevents, procs};
    use crate::serverhost::only_root_put_it_there;
    use std::cell::{Cell, LazyCell};
    use std::collections::{BTreeSet, HashMap};
    use std::io::Seek;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
    use std::time::{Duration, Instant};
    use tripvex_common::ProcInfo;

    /// No tool that does this is larger, so nothing that is larger is taken for
    /// a copy: comparing would take too long, and who is asked to believe that
    /// has made it so. (runc has 10 to 20 MB, podman 40 to 70, incusd and lxd
    /// less than 100.)
    const MOST: u64 = 256 << 20;
    /// So long one comparison may take. (Whoever made the copy has just read
    /// the program from disk.)
    const LONGEST: Duration = Duration::from_millis(500);
    /// Of ten seconds. What root of this host starts has its own time: nobody
    /// else can use that up.
    const FOR_ROOT: Duration = Duration::from_secs(3);
    const FOR_OTHERS: Duration = Duration::from_secs(1);
    /// So many programs that ended wait to be compared.
    const KEPT: usize = 64;
    /// F_SEAL_SEAL, _SHRINK, _GROW and _WRITE: nobody can change it any more.
    const SEALED: i32 = 0xF;
    /// Answers about programs that have ended are kept up to this number.
    const ENDED: usize = 256;
    /// No more is noted between two passes.
    const AT_MOST: usize = 16_384;
    /// Nobody has a program with a longer path for a good reason.
    const LONGEST_PATH: usize = 1024;
    /// How many of those above a process are asked what it sees.
    const ABOVE: usize = 16;
    /// Whether the file is still there is asked again after this long ...
    const AGAIN: Duration = Duration::from_secs(1);
    /// ... and if there was no time for that for so long, it is not known.
    const UNSEEN: Duration = Duration::from_secs(60);

    /// Tools that run from a copy of themselves which is not started by the
    /// same program, or only after that has ended: crun and lxc-attach (with it
    /// Proxmox's `pct exec`) start themselves again in the same process, and
    /// NVIDIA's tools start the host's ldconfig.
    const TOOLS: &[&str] = &[
        "runc",
        "crun",
        "lxc-attach",
        "ldconfig",
        "ldconfig.real",
        "podman",
        "buildah",
        "skopeo",
    ];
    const DIRS: &[&str] = &[
        "/usr/bin",
        "/usr/sbin",
        "/bin",
        "/sbin",
        "/usr/local/bin",
        "/usr/local/sbin",
        "/usr/libexec/crio",
        "/var/lib/rancher/k3s/data/current/bin",
        "/var/lib/rancher/rke2/bin",
        "/snap/docker/current/bin",
        "/snap/microk8s/current/bin",
        "/run/current-system/sw/bin",
    ];

    /// A file in memory. (Sealed, its content stays what it is.)
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    struct Key {
        id: (u64, u64),
        ctime: (i64, i64),
        size: u64,
    }

    #[derive(Clone, Debug, PartialEq)]
    enum Answer {
        Copy(OnDisk),
        Alone,
        /// These have its size, and could not be compared.
        Unsure(Vec<OnDisk>),
    }

    struct Noted {
        answer: Answer,
        seen: Instant,
        /// When it was last looked whether the file is still there.
        looked: Instant,
    }

    /// What is known of each file in memory that a program runs from. Those of
    /// running ones all stay, however many there are: what such an answer
    /// rests on may be gone by the time it is asked for again.
    static NOTED: Mutex<Option<HashMap<Key, Noted>>> = Mutex::new(None);
    static ROOTS: Mutex<Purse> = Mutex::new(Purse::new(FOR_ROOT));
    static OTHERS: Mutex<Purse> = Mutex::new(Purse::new(FOR_OTHERS).waits());

    /// Programs that were not compared as they started, with the one above them
    /// and since when. Held here, they can be even if they have ended.
    static LATER: Mutex<Vec<(Running, u32, Instant)>> = Mutex::new(Vec::new());

    thread_local! {
        static HEARS: Cell<bool> = const { Cell::new(false) };
    }

    /// This thread hears of programs as they start. Some end within a
    /// millisecond, so it must not spend time on what others start: whoever
    /// starts many could hide one among them.
    pub fn no_time_for_others() {
        HEARS.with(|h| h.set(true));
    }

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn noted<R>(f: impl FnOnce(&mut HashMap<Key, Noted>) -> R) -> R {
        f(lock(&NOTED).get_or_insert_with(HashMap::new))
    }

    /// Where the kernel keeps files that are in memory only. A file with such a
    /// name can also lie in a file system that a user made, and that never
    /// answers.
    fn memory() -> Option<u64> {
        static MEMORY: OnceLock<Option<u64>> = OnceLock::new();
        *MEMORY.get_or_init(|| {
            // SAFETY: a name that ends in a NUL byte; the new descriptor is
            // owned by the File alone.
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_memfd_create,
                    c"tripvex".as_ptr(),
                    libc::MFD_CLOEXEC,
                )
            };
            let f = (fd >= 0).then(|| unsafe { std::fs::File::from_raw_fd(fd as i32) })?;
            let f = at_once(format!("/proc/self/fd/{}", f.as_raw_fd()).as_ref())?;
            Some(f.id.0)
        })
    }

    fn link(p: &Path) -> Option<String> {
        Some(std::fs::read_link(p).ok()?.to_string_lossy().into_owned())
    }

    fn key(q: &Quick) -> Key {
        Key {
            id: q.id,
            ctime: q.ctime,
            size: q.size,
        }
    }

    /// The program a process runs, held on to: it can end or become another
    /// one before there is time to compare.
    #[derive(Clone)]
    pub struct Running {
        pid: u32,
        exe: String,
        held: Option<(Arc<Held>, Quick)>,
        purse: &'static Mutex<Purse>,
        /// (Only of one that is in memory.)
        missed: bool,
    }

    /// Takes no time. `before`: what it was a moment ago.
    pub fn running(pid: u32, before: Option<&Running>) -> Option<Running> {
        let path = format!("/proc/{}/exe", pid);
        if let Some((_, q)) = before.and_then(|b| b.held.as_ref()) {
            if at_once(path.as_ref()).is_some_and(|now| key(&now) == key(q)) {
                return before.cloned();
            }
        }
        let exe = link(path.as_ref())?;
        let mut out = Running {
            pid,
            exe,
            held: None,
            purse: &OTHERS,
            missed: false,
        };
        if !is(&out.exe) {
            return Some(out);
        }
        let held = Held::top(&path).ok();
        out.held = held.and_then(|h| h.quick().map(|q| (Arc::new(h), q)));
        out.missed = out.held.is_none();
        if let Some((held, q)) = &out.held {
            // It can be another program by now: `runc init` becomes that of
            // the container.
            out.exe = link(held.path())?;
            match is(&out.exe) && Some(q.id.0) == memory() {
                true => out.purse = purse_of(pid),
                false => out.held = None,
            }
        }
        Some(out)
    }

    impl Running {
        pub fn in_memory(&self) -> bool {
            is(&self.exe)
        }

        /// Of what was seen of one process, the first that goes by this path.
        /// Better one that could be held than one that could not any more.
        pub fn called(exe: &str, seen: [Option<Running>; 3]) -> Option<Running> {
            let of_it = seen.into_iter().flatten().filter(|r| r.exe == exe);
            of_it.min_by_key(|r| r.missed)
        }

        /// This, or the same as it could be held a moment before.
        pub fn or_held(self, before: Option<Running>) -> Running {
            match before.filter(|b| self.missed && !b.missed && b.exe == self.exe) {
                Some(b) => b,
                None => self,
            }
        }

        /// Its path, and for a copy in memory that of the program on disk.
        pub fn judge(&self, ppid: u32) -> (String, Start) {
            let exe = self.exe.clone();
            let Some((held, q)) = &self.held else {
                let start = match self.missed {
                    true => Start::Unsure,
                    false => Start::Known,
                };
                return (exe, start);
            };
            let _hangs = crate::util::at_work();
            match look(held, q, self.pid, ppid, self.purse) {
                Answer::Copy(of) => (of.shown(), Start::Copy(exe, of)),
                Answer::Alone => (exe, Start::Known),
                Answer::Unsure(_) => (exe, Start::Unsure),
            }
        }

        /// The same for a start. What was not compared is with the next pass
        /// (see `check_again`), and that is soon.
        pub fn judge_start(self, ppid: u32) -> (String, Start) {
            let (exe, start) = self.judge(ppid);
            if start == Start::Unsure && self.held.is_some() {
                let mut later = lock(&LATER);
                later.retain(|(_, _, since)| since.elapsed() < UNSEEN);
                if later.len() < KEPT {
                    later.push((self, ppid, Instant::now()));
                    kevents::wake();
                }
            }
            (exe, start)
        }
    }

    /// What is known of a running process.
    pub fn now(p: &ProcInfo) -> Now {
        let exe = format!("/proc/{}/exe", p.pid);
        let Some(q) = at_once(exe.as_ref()) else {
            return Now::Unsure;
        };
        if Some(q.id.0) != memory() {
            // (In huge pages, say, which no container tool uses.)
            return match link(exe.as_ref()).is_some_and(|l| is(&l)) {
                true => Now::Alone,
                false => Now::Disk,
            };
        }
        noted(|all| match all.get(&key(&q)).map(|n| &n.answer) {
            Some(Answer::Copy(_)) => Now::Copy,
            Some(Answer::Alone) => Now::Alone,
            _ => Now::Unsure,
        })
    }

    /// All that runs has been looked at, from `began` on. What was not among it
    /// has ended, and can be forgotten.
    pub fn looked_at_all(began: Instant) {
        noted(|all| forget(all, began));
    }

    fn forget(all: &mut HashMap<Key, Noted>, began: Instant) {
        let ended = all.iter().filter(|(_, n)| n.seen < began);
        let mut ended: Vec<(Instant, Key)> = ended.map(|(k, n)| (n.seen, *k)).collect();
        ended.sort_by_key(|(seen, _)| *seen);
        for (_, k) in ended.iter().rev().skip(ENDED) {
            all.remove(k);
        }
    }

    /// Whose time is spent on this process? In a container root is not root of
    /// this host. (Not by the owner of /proc/<pid>, see `accounts::real_uid`.)
    fn purse_of(pid: u32) -> &'static Mutex<Purse> {
        let status = crate::util::read_lossy(format!("/proc/{}/status", pid));
        let uid = status.and_then(|s| accounts::real_uid(&s));
        match uid == Some(0) && same_root(pid) {
            true => &ROOTS,
            false => &OTHERS,
        }
    }

    fn has_time(purse: &Mutex<Purse>) -> bool {
        let mut purse = lock(purse);
        purse.has_some(Instant::now()) && !(purse.waits && HEARS.with(Cell::get))
    }

    fn look(held: &Held, q: &Quick, pid: u32, ppid: u32, purse: &Mutex<Purse>) -> Answer {
        let began = Instant::now();
        let known = noted(|all| {
            let n = all.get_mut(&key(q))?;
            n.seen = began;
            Some((n.answer.clone(), n.looked.elapsed()))
        });
        let was_copy = matches!(known, Some((Answer::Copy(_), _)));
        let answer = match known {
            Some((Answer::Alone, _)) => return Answer::Alone,
            Some((Answer::Copy(of), age)) if age < AGAIN => return Answer::Copy(of),
            // (Somebody can have so many of them that there is no time for each
            // of them each time, but not for ever.)
            Some((Answer::Copy(of), age)) if !has_time(purse) => match age < UNSEEN {
                true => return Answer::Copy(of),
                false => Answer::Unsure(vec![of]),
            },
            Some((Answer::Copy(of), _)) => still(of, held, q, pid, purse),
            Some((unsure, _)) if !has_time(purse) => return unsure,
            Some((Answer::Unsure(of), _)) => copy_of(held, q, pid, ppid, of, purse),
            None => copy_of(held, q, pid, ppid, Vec::new(), purse),
        };
        lock(purse).spend(began.elapsed());
        let now = Instant::now();
        noted(|all| {
            if let Some(n) = all.get_mut(&key(q)) {
                // (Two can ask at once, and one of them have the time.)
                let known = !matches!(n.answer, Answer::Unsure(_));
                if !was_copy && known && matches!(answer, Answer::Unsure(_)) {
                    return n.answer.clone();
                }
                (n.answer, n.looked) = (answer.clone(), now);
            } else if all.len() < AT_MOST {
                let new = Noted {
                    answer: answer.clone(),
                    seen: began,
                    looked: now,
                };
                all.insert(key(q), new);
            }
            answer
        })
    }

    // ------------------------------------------------- is it still there?

    enum There {
        File(Held, Quick),
        Gone,
        /// It cannot be asked for without the danger to wait for ever, or the
        /// process it was seen by has ended.
        Unknown,
    }

    fn find(of: &OnDisk, pid: u32) -> There {
        let found = match &of.view {
            None => {
                let path = Path::new(&of.path);
                let near = Places::now().near(Path::new("/"), path);
                near.then(|| held_below("/", path))
            }
            Some(view) if view.pids.is_empty() => None,
            Some(view) => {
                // (The process itself last: a container starts among the files
                // of whoever starts it, and anybody can leave them.)
                let sees = |p: u32| view.is_of(p) || p == pid && root_of(p) == Some(view.root);
                let who = view.pids.iter().copied().chain([pid]).find(|p| sees(*p));
                who.and_then(|p| places::held_by(p, &view.path).filter(|_| sees(p)))
            }
        };
        match found.map(|r| r.map(|h| h.quick().map(|q| (h, q)))) {
            Some(Ok(Some((h, q)))) if q.is_file() => There::File(h, q),
            Some(Ok(Some(_))) => There::Gone, // something else has its name
            Some(Err(e)) if fim::gone(&e) => There::Gone,
            _ => There::Unknown,
        }
    }

    fn root_of(pid: u32) -> Option<(u64, u64)> {
        Some(at_once(format!("/proc/{}/root/", pid).as_ref())?.id)
    }

    fn mounts_of(pid: u32) -> Option<PathBuf> {
        std::fs::read_link(format!("/proc/{}/ns/mnt", pid)).ok()
    }

    /// Has it a thread that still runs?
    pub fn goes_on(pid: u32) -> bool {
        let tasks = std::fs::read_dir(format!("/proc/{}/task", pid));
        let mut tasks = tasks.into_iter().flatten().flatten();
        tasks.any(|t| link(&t.path().join("exe")).is_some())
    }

    /// The process above this one.
    fn above(pid: u32) -> Option<u32> {
        let stat = crate::util::read_lossy(format!("/proc/{}/stat", pid))?;
        Some(procs::parse_stat(&stat)?.1)
    }

    /// A path as those see it who have this directory as their root.
    fn below(root: &Path, path: &Path) -> PathBuf {
        Path::new("/").join(path.strip_prefix(root).unwrap_or(path))
    }

    impl View {
        /// `path`: the program of this process, as this one here sees it.
        fn of(pid: u32, path: &Path, file: &Quick) -> View {
            let root = std::fs::read_link(format!("/proc/{}/root", pid)).unwrap_or_default();
            let mut view = View {
                root: root_of(pid).unwrap_or_default(),
                mounts: mounts_of(pid),
                path: below(&root, path),
                pids: Vec::new(),
            };
            let there = places::held_by(pid, &view.path).and_then(|h| h.ok()?.quick());
            let is_it = there.is_some_and(|t| t.id == file.id);
            let mut next = is_it.then_some(pid);
            while let Some(p) = next.filter(|p| view.pids.len() < ABOVE && view.is_of(*p)) {
                view.pids.push(p);
                next = above(p);
            }
            view
        }

        fn is_of(&self, pid: u32) -> bool {
            root_of(pid) == Some(self.root) && mounts_of(pid) == self.mounts
        }
    }

    impl OnDisk {
        /// This is there now, on this host, and root alone can have put it there.
        fn is_roots(&self, now: &Quick) -> bool {
            self.view.is_none() && only_root(Path::new(&self.path), now)
        }
    }

    fn unchanged(a: &Quick, b: &Quick) -> bool {
        (a.id, a.size, a.ctime) == (b.id, b.size, b.ctime)
    }

    /// Is the program on disk still the one that this is a copy of? A program
    /// can continue in memory and remove its file: then it is no better than
    /// one that never had any.
    fn still(of: OnDisk, held: &Held, q: &Quick, pid: u32, purse: &Mutex<Purse>) -> Answer {
        let (there, file) = match find(&of, pid) {
            There::File(_, f) if unchanged(&f, &of.file) => return Answer::Copy(of),
            There::File(h, f) => (h, f),
            There::Gone => return Answer::Alone,
            There::Unknown => return Answer::Unsure(vec![of]),
        };
        let equal = match file.size == q.size {
            true => held.open().and_then(|f| compare(&f, &there, q.size, purse)),
            false => Some(false),
        };
        match equal {
            Some(false) if !of.is_roots(&file) => Answer::Alone,
            // (An update, as with any program that is running.)
            Some(same) => Answer::Copy(OnDisk {
                file,
                updated: !same,
                ..of
            }),
            None => Answer::Unsure(vec![of]),
        }
    }

    /// The same for one that has started since the last pass, and may have
    /// ended by now. Without its content only what became of the file tells,
    /// if that can still be seen.
    pub fn check_again(p: &mut ProcInfo, start: &mut Start) {
        if *start == Start::Unsure {
            let kept = {
                let mut later = lock(&LATER);
                let is = |r: &Running| r.pid == p.pid && r.exe == p.exe;
                let at = later.iter().position(|(r, ..)| is(r));
                at.map(|i| later.remove(i))
            };
            if let Some((r, ppid, _)) = kept {
                (p.exe, *start) = r.judge(ppid);
            }
        }
        let Start::Copy(name, of) = &*start else {
            return;
        };
        let now = match find(of, p.pid) {
            There::Gone => Start::Known,
            There::File(_, f) if !unchanged(&f, &of.file) => {
                if of.is_roots(&f) {
                    return;
                }
                match f.size == of.file.size {
                    true => Start::Unsure,
                    false => Start::Known,
                }
            }
            There::File(..) => return,
            There::Unknown => Start::Unsure,
        };
        if p.exe == of.shown() {
            p.exe.clone_from(name);
            *start = now;
        }
    }

    // -------------------------------------------- what is it a copy of?

    /// The file, and every directory above it, are root's alone.
    fn only_root(path: &Path, file: &Quick) -> bool {
        only_root_put_it_there(&path.to_string_lossy(), (file.uid, file.mode), |d| {
            let q = places::held(d).ok()?.quick()?;
            // (Those who build for the store can add to it, and not change what
            // is there: that is root's, and the directory is sticky.)
            let store = d == Path::new("/nix/store") || d == Path::new("/gnu/store");
            let others = match store && q.mode & 0o1000 != 0 {
                true => 0o020,
                false => 0,
            };
            Some((q.uid, q.mode & !others))
        })
    }

    struct Candidate {
        held: Held,
        of: OnDisk,
        /// It can be read without waiting for anybody.
        answers: bool,
    }

    /// The program of a process above it: whosever file that is, it is on disk,
    /// and is judged by where it lies.
    fn program_of(pid: u32, size: u64, here: &Places) -> Option<Candidate> {
        let held = Held::top(&format!("/proc/{}/exe", pid)).ok()?;
        let file = held.quick().filter(|f| f.size == size)?;
        let path = link(held.path())?;
        if !path.starts_with('/') || path.len() > LONGEST_PATH {
            return None;
        }
        let near = here.near(Path::new("/"), path.as_ref());
        let there = near.then(|| held_below("/", path.as_ref()).ok()?.quick());
        let host = there.flatten().is_some_and(|t| t.id == file.id);
        let view = (!host).then(|| Box::new(View::of(pid, path.as_ref(), &file)));
        let found = view.as_ref().is_none_or(|v| !v.pids.is_empty());
        let answers = found || places::answers(pid, file.id.0);
        let of = OnDisk {
            path,
            view,
            file,
            updated: false,
        };
        Some(Candidate { held, of, answers })
    }

    /// One that root alone can have put there.
    fn of_root(path: &Path, size: u64, here: &Places) -> Option<Candidate> {
        if !here.near(Path::new("/"), path) {
            return None;
        }
        let held = places::held(path).ok()?;
        let file = held.quick().filter(|f| f.size == size)?;
        let of = OnDisk {
            path: path.to_string_lossy().into_owned(),
            view: None,
            file,
            updated: false,
        };
        let answers = true;
        only_root(path, &file).then_some(Candidate { held, of, answers })
    }

    /// Those of `TOOLS` that are here, with their size.
    fn tools(here: &Places) -> Arc<Vec<(PathBuf, u64)>> {
        type Known = Option<(Instant, Arc<Vec<(PathBuf, u64)>>)>;
        static TOOLS_HERE: Mutex<Known> = Mutex::new(None);
        let mut known = lock(&TOOLS_HERE);
        if let Some((_, t)) = known.as_ref().filter(|(at, _)| at.elapsed() < AGAIN) {
            return t.clone();
        }
        let root = Path::new("/");
        let dirs = DIRS.iter().filter_map(|d| here.real(root, d.as_ref()));
        let mut out = BTreeSet::new();
        for d in dirs.collect::<BTreeSet<PathBuf>>() {
            for t in TOOLS {
                let real = here.real(root, &d.join(t));
                let file = real.and_then(|p| Some((places::held(&p).ok()?.quick()?.size, p)));
                out.extend(file.map(|(size, p)| (p, size)));
            }
        }
        let out = Arc::new(out.into_iter().collect());
        *known = Some((Instant::now(), Arc::clone(&out)));
        out
    }

    /// `None`: there was no time for it, or it cannot be read.
    fn compare(
        memory: &std::fs::File,
        disk: &Held,
        size: u64,
        purse: &Mutex<Purse>,
    ) -> Option<bool> {
        if !has_time(purse) {
            return None;
        }
        let mut memory = memory;
        memory.rewind().ok()?;
        same(memory, disk.open()?, size, Instant::now() + LONGEST)
    }

    /// `before`: what it could not be compared with so far.
    fn copy_of(
        held: &Held,
        q: &Quick,
        pid: u32,
        ppid: u32,
        before: Vec<OnDisk>,
        purse: &Mutex<Purse>,
    ) -> Answer {
        let Some(file) = held.open() else {
            return Answer::Unsure(before);
        };
        // All that do this for a good reason seal it. If it is not, its content
        // can be another one a moment later. (Some old kernels can't tell.)
        // SAFETY: asks for flags of an open descriptor.
        let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
        if seals >= 0 && seals & SEALED != SEALED || !(1..=MOST).contains(&q.size) {
            return Answer::Alone;
        }
        let here = LazyCell::new(Places::now);
        let mut unsure = Vec::new();
        let mut tried = BTreeSet::new();
        let mut same_as = |c: Candidate, unsure: &mut Vec<OnDisk>| {
            let f = &c.of.file;
            let is_one = f.is_file() && f.links > 0 && f.size == q.size;
            if !is_one || Some(f.id.0) == memory() || !tried.insert(f.id) {
                return None;
            }
            let equal = match c.answers {
                true => compare(&file, &c.held, q.size, purse),
                false => None,
            };
            match equal {
                Some(true) => return Some(Answer::Copy(c.of)),
                Some(false) => {}
                None => unsure.push(c.of),
            }
            None
        };
        for of in before {
            match find(&of, pid) {
                There::File(_, f) if f.id != of.file.id && of.is_roots(&f) => unsure.push(of),
                There::File(held, file) => {
                    let (of, answers) = (OnDisk { file, ..of }, true);
                    if let Some(copy) = same_as(Candidate { held, of, answers }, &mut unsure) {
                        return copy;
                    }
                }
                // Whether or not it was a copy of that: it is one no more.
                There::Gone => {}
                There::Unknown => unsure.push(of),
            }
        }
        let mut by = ppid;
        for _ in 0..3 {
            let Some(next) = above(by) else {
                break;
            };
            let c = program_of(by, q.size, &here);
            if let Some(copy) = c.and_then(|c| same_as(c, &mut unsure)) {
                return copy;
            }
            by = next;
        }
        let tools = tools(&here);
        let tools = tools.iter().filter(|(_, size)| *size == q.size);
        for path in tools.map(|(path, _)| path) {
            let c = of_root(path, q.size, &here);
            if let Some(copy) = c.and_then(|c| same_as(c, &mut unsure)) {
                return copy;
            }
        }
        // (Wherever that is: on NixOS all programs are in directories of
        // their own.)
        let ran = kevents::ran_before(pid, has_time(purse));
        let told = ran.is_some();
        let c = ran.flatten();
        let c = c.and_then(|p| of_root(p.as_ref(), q.size, &here));
        if let Some(copy) = c.and_then(|c| same_as(c, &mut unsure)) {
            return copy;
        }
        match told && unsure.is_empty() {
            true => Answer::Alone,
            false => Answer::Unsure(unsure),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::Write;
        use std::os::unix::process::CommandExt;
        use std::process::{Child, Command, Stdio};
        use tripvex_common::Severity;

        /// A file in memory, as one can be run from: open for reading only.
        /// `None` where the kernel refuses that.
        fn in_memory(name: &str, content: &[u8], seals: i32) -> Option<std::fs::File> {
            let name = std::ffi::CString::new(name).unwrap();
            let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
            // SAFETY: a name that ends in a NUL byte; the new descriptor is
            // owned by the File alone.
            let fd = unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), flags) };
            let f = (fd >= 0).then(|| unsafe { std::fs::File::from_raw_fd(fd as i32) });
            let Some(mut f) = f else {
                eprintln!("skipped: no memfd");
                return None;
            };
            f.write_all(content).unwrap();
            // SAFETY: a descriptor that is open.
            let rc = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_ADD_SEALS, seals) };
            assert_eq!(rc, 0);
            Some(std::fs::File::open(format!("/proc/self/fd/{}", f.as_raw_fd())).unwrap())
        }

        fn held(f: &std::fs::File) -> (Held, Quick) {
            let held = Held::top(&format!("/proc/self/fd/{}", f.as_raw_fd())).unwrap();
            let q = held.quick().unwrap();
            (held, q)
        }

        fn purse(most: Duration) -> Mutex<Purse> {
            Mutex::new(Purse::new(most))
        }

        /// As if it had been looked at this long ago.
        fn earlier(q: &Quick, by: Duration) {
            noted(|all| {
                let n = all.get_mut(&key(q)).unwrap();
                n.looked = n.looked.checked_sub(by).unwrap();
            });
        }

        struct Dir(PathBuf);

        impl Dir {
            fn new(below: &Path, name: &str) -> Dir {
                let d = below.join(format!("tvx-memory-{}-{}", name, std::process::id()));
                let _ = std::fs::remove_dir_all(&d);
                std::fs::create_dir_all(&d).unwrap();
                Dir(d.canonicalize().unwrap())
            }

            fn temp(name: &str) -> Dir {
                Dir::new(&std::env::temp_dir(), name)
            }
        }

        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        struct Runs(Child);

        impl Runs {
            fn new(program: &Path) -> Runs {
                loop {
                    let mut c = Command::new(program);
                    // (The same program for all goes by this name.)
                    c.arg0("sh").stdin(Stdio::piped());
                    // (Another test can have forked while it was written.)
                    match c.spawn() {
                        Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {}
                        c => return Runs(c.unwrap()),
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }

        impl Drop for Runs {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        /// A shell in another place, which waits for its first line. (Where
        /// `sleep` is one program with many others, it ends at once under a
        /// name it does not know, such as that of a file in memory.)
        fn app(d: &Dir) -> (PathBuf, Vec<u8>, Runs) {
            let shells = ["/bin/dash", "/bin/bash", "/bin/sh"].iter();
            let content = shells.clone().find_map(|p| std::fs::read(p).ok()).unwrap();
            let path = d.0.join("sh");
            put(&path, &content);
            let runs = Runs::new(&path);
            (path, content, runs)
        }

        fn put(path: &Path, content: &[u8]) {
            let _ = std::fs::remove_file(path);
            std::fs::write(path, content).unwrap();
            let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
            std::fs::set_permissions(path, mode).unwrap();
        }

        fn copy_of_app(answer: &Answer, app: &Path) -> bool {
            matches!(answer, Answer::Copy(of) if Path::new(&of.shown()) == app)
        }

        #[test]
        fn a_copy_is_the_program_and_nothing_else_is() {
            let d = Dir::temp("copy");
            let (path, content, parent) = app(&d);
            let purse = purse(Duration::from_secs(60));
            let me = std::process::id();
            let of = |content: &[u8], seals: i32, parent: u32| {
                let f = in_memory("runc_cloned:/proc/self/exe", content, seals)?;
                let (held, q) = held(&f);
                Some(look(&held, &q, me, parent, &purse))
            };
            let Some(copy) = of(&content, SEALED, parent.0.id()) else {
                return;
            };
            assert!(copy_of_app(&copy, &path), "{copy:?}");
            let mut other = content.clone();
            *other.last_mut().unwrap() ^= 1;
            let mut longer = content.clone();
            longer.push(0);
            let write = libc::F_SEAL_WRITE;
            for (what, content, seals, parent) in [
                ("one byte", &other[..], SEALED, parent.0.id()),
                ("longer", &longer, SEALED, parent.0.id()),
                ("shorter", &content[1..], SEALED, parent.0.id()),
                ("empty", b"", SEALED, parent.0.id()),
                ("can be changed", &content, 0, parent.0.id()),
                ("can grow", &content, write, parent.0.id()),
                ("somebody else's", &content, SEALED, 1),
            ] {
                assert_eq!(of(content, seals, parent), Some(Answer::Alone), "{what}");
            }
            // One that runs, seen as every process is.
            let f = in_memory("x", &content, SEALED).unwrap();
            let child = Runs::new(format!("/proc/{}/fd/{}", me, f.as_raw_fd()).as_ref());
            let (exe, start) = running(child.0.id(), None).unwrap().judge(parent.0.id());
            assert_eq!(Path::new(&exe), path);
            assert!(matches!(start, Start::Copy(name, _) if name == "/memfd:x (deleted)"));
            let p = ProcInfo {
                pid: child.0.id(),
                ..Default::default()
            };
            assert_eq!(now(&p), Now::Copy);
            // A parent in memory proves nothing.
            let f = in_memory("y", &content, SEALED).unwrap();
            let (held, q) = held(&f);
            let answer = look(&held, &q, me, child.0.id(), &purse);
            assert_eq!(answer, Answer::Alone);
            // Nor does one whose file is gone.
            std::fs::remove_file(&path).unwrap();
            let gone = of(&content, SEALED, parent.0.id());
            assert_eq!(gone, Some(Answer::Alone));
        }

        #[test]
        fn for_as_long_as_the_program_is_there() {
            let d = Dir::temp("there");
            let (path, content, parent) = app(&d);
            let (rich, poor) = (purse(Duration::from_secs(60)), purse(Duration::ZERO));
            let me = std::process::id();
            let copy = || {
                let f = in_memory("x", &content, SEALED)?;
                let (held, q) = held(&f);
                let answer = look(&held, &q, me, parent.0.id(), &rich);
                assert!(copy_of_app(&answer, &path));
                Some((f, held, q))
            };
            let Some((_f, held, q)) = copy() else {
                return;
            };
            let again = |purse| look(&held, &q, me, 1, purse);
            // It is compared once, and the parent can end.
            assert!(copy_of_app(&again(&poor), &path));
            earlier(&q, AGAIN);
            assert!(copy_of_app(&again(&rich), &path));
            // Nobody gets by for ever because there is no time left.
            earlier(&q, AGAIN);
            assert!(copy_of_app(&again(&poor), &path));
            earlier(&q, UNSEEN);
            assert!(matches!(again(&poor), Answer::Unsure(_)));
            assert!(copy_of_app(&again(&rich), &path), "asked again");
            // Another file with the same content, and one with another.
            put(&path, &content);
            earlier(&q, AGAIN);
            assert!(copy_of_app(&again(&rich), &path));
            let mut other = content.clone();
            other[content.len() / 2] ^= 1;
            put(&path, &other);
            earlier(&q, AGAIN);
            assert_eq!(again(&rich), Answer::Alone);
            // Gone, on this host and for a process in a container.
            for contained in [false, true] {
                put(&path, &content);
                let runs = Runs::new(&path);
                let f = in_memory("x", &content, SEALED).unwrap();
                let (held, q) = super::tests::held(&f);
                let look = |purse| look(&held, &q, me, runs.0.id(), purse);
                assert!(copy_of_app(&look(&rich), &path));
                let see_from = |pid: u32| {
                    let file = at_once(&path).unwrap();
                    let view = View::of(pid, &path, &file);
                    assert_eq!((view.pids[0], &view.path), (pid, &path));
                    noted(|all| match &mut all.get_mut(&key(&q)).unwrap().answer {
                        Answer::Copy(of) => of.view = Some(view.into()),
                        a => panic!("{a:?}"),
                    });
                };
                if contained {
                    see_from(me);
                    earlier(&q, AGAIN);
                    assert!(copy_of_app(&look(&rich), &path));
                }
                std::fs::remove_file(&path).unwrap();
                earlier(&q, AGAIN);
                assert_eq!(look(&rich), Answer::Alone, "{contained}");
            }
            // It sees other files than those the program was found among.
            std::fs::write(&path, &content).unwrap();
            let mut of = OnDisk {
                path: path.to_string_lossy().into_owned(),
                view: Some(View::of(me, &path, &at_once(&path).unwrap()).into()),
                ..Default::default()
            };
            assert!(matches!(find(&of, me), There::File(..)));
            of.view.as_mut().unwrap().root = (0, 1);
            assert!(matches!(find(&of, me), There::Unknown));
        }

        #[test]
        fn not_compared_is_not_another_program() {
            let d = Dir::temp("later");
            let (path, content, parent) = app(&d);
            let (rich, poor) = (purse(Duration::from_secs(60)), purse(Duration::ZERO));
            let me = std::process::id();
            let start = |content: &[u8]| {
                let f = in_memory("x", content, SEALED)?;
                let (held, q) = held(&f);
                let answer = look(&held, &q, me, parent.0.id(), &poor);
                assert!(matches!(answer, Answer::Unsure(_)), "{answer:?}");
                Some((f, held, q))
            };
            let Some((_f, held, q)) = start(&content) else {
                return;
            };
            let mut other = content.clone();
            other[content.len() / 2] ^= 1;
            let (_g, held_other, q_other) = start(&other).unwrap();
            // The parent has ended since. What it ran is known.
            drop(parent);
            assert!(matches!(look(&held, &q, me, 1, &poor), Answer::Unsure(_)));
            assert!(copy_of_app(&look(&held, &q, me, 1, &rich), &path));
            let answer = look(&held_other, &q_other, me, 1, &rich);
            assert_eq!(answer, Answer::Alone);
            // Whether it was one or not: the file is gone.
            let parent = Runs::new(&path);
            let f = in_memory("x", &content, SEALED).unwrap();
            let (held, q) = super::tests::held(&f);
            let answer = look(&held, &q, me, parent.0.id(), &poor);
            assert!(matches!(answer, Answer::Unsure(_)));
            std::fs::remove_file(&path).unwrap();
            assert_eq!(look(&held, &q, me, 1, &rich), Answer::Alone);
        }

        #[test]
        fn tools_that_only_root_can_have_put_there() {
            let here = Places::now();
            let all = tools(&here);
            let root = |(path, size): &&(PathBuf, u64)| {
                *size > 0 && of_root(path, *size, &here).is_some_and(|c| c.held.open().is_some())
            };
            let Some((path, _)) = all.iter().find(root) else {
                return eprintln!("skipped: none of these tools is here");
            };
            // (Nothing of it is running.)
            let content = std::fs::read(path).unwrap();
            let Some(f) = in_memory("liblxc", &content, SEALED) else {
                return;
            };
            let (held, q) = held(&f);
            let purse = purse(Duration::from_secs(60));
            let answer = look(&held, &q, std::process::id(), 1, &purse);
            assert!(
                matches!(&answer, Answer::Copy(of) if of.view.is_none()),
                "{answer:?}"
            );
            // The same file where anybody can put one.
            let d = Dir::temp("tools");
            let path = d.0.join("runc");
            std::fs::write(&path, &content).unwrap();
            assert!(of_root(&path, content.len() as u64, &here).is_none());
        }

        #[test]
        fn a_path_below_another_root() {
            for (root, path, seen) in [
                ("/", "/opt/x", "/opt/x"),
                ("/mnt/a", "/mnt/a/opt/x", "/opt/x"),
                ("/mnt/a", "/mnt/ab/x", "/mnt/ab/x"),
                ("", "/opt/x", "/opt/x"),
            ] {
                assert_eq!(below(root.as_ref(), path.as_ref()), Path::new(seen));
            }
        }

        #[test]
        fn too_large_for_a_tool() {
            let d = Dir::temp("large");
            let path = d.0.join("sh");
            let (_, content, _) = app(&Dir::temp("large-sh"));
            put(&path, &content);
            // (Nothing of the rest is on the disk, or in memory.)
            let large = |f: &std::fs::File| f.set_len(MOST + 1).unwrap();
            large(&std::fs::OpenOptions::new().write(true).open(&path).unwrap());
            let parent = Runs::new(&path);
            let Some(f) = in_memory("x", &content, 0) else {
                return;
            };
            let fd = format!("/proc/self/fd/{}", f.as_raw_fd());
            let writes = std::fs::OpenOptions::new().write(true).open(fd).unwrap();
            large(&writes);
            // SAFETY: a descriptor that is open.
            let rc = unsafe { libc::fcntl(writes.as_raw_fd(), libc::F_ADD_SEALS, SEALED) };
            assert_eq!(rc, 0);
            let (held, q) = held(&f);
            assert_eq!(q.size, MOST + 1);
            let me = std::process::id();
            for time in [Duration::ZERO, Duration::from_secs(60)] {
                let answer = look(&held, &q, me, parent.0.id(), &purse(time));
                assert_eq!(answer, Answer::Alone);
            }
        }

        #[test]
        fn what_others_start_is_compared_by_the_next_pass() {
            let d = Dir::temp("kept");
            let (path, content, parent) = app(&d);
            let mut other = content.clone();
            *other.last_mut().unwrap() ^= 1;
            let me = std::process::id();
            for content in [&content, &other] {
                let Some(f) = in_memory("kept", content, SEALED) else {
                    return;
                };
                let child = Runs::new(format!("/proc/{}/fd/{}", me, f.as_raw_fd()).as_ref());
                let (pid, ppid) = (child.0.id(), parent.0.id());
                let mut r = running(pid, None).unwrap();
                r.purse = &OTHERS;
                let hears = move || {
                    no_time_for_others();
                    r.judge_start(ppid)
                };
                let (exe, mut start) = std::thread::spawn(hears).join().unwrap();
                assert_eq!(exe, "/memfd:kept (deleted)");
                assert_eq!(start, Start::Unsure);
                // It is over by then.
                drop((child, f));
                let mut p = ProcInfo {
                    pid,
                    exe,
                    ..Default::default()
                };
                check_again(&mut p, &mut start);
                if content == &other {
                    assert_eq!(start, Start::Known);
                    assert_eq!(p.exe, "/memfd:kept (deleted)");
                } else {
                    assert_eq!(Path::new(&p.exe), path);
                    assert!(matches!(start, Start::Copy(..)));
                }
                assert!(lock(&LATER).iter().all(|(r, ..)| r.pid != pid));
            }
        }

        #[test]
        fn one_that_could_be_held() {
            let d = Dir::temp("held");
            let (_, content, _) = app(&d);
            let Some(f) = in_memory("bash", &content, SEALED) else {
                return;
            };
            let me = std::process::id();
            let child = Runs::new(format!("/proc/{}/fd/{}", me, f.as_raw_fd()).as_ref());
            let r = running(child.0.id(), None).unwrap();
            assert!(r.in_memory() && !r.missed);
            let exe = r.exe.clone();
            let gone = || {
                let mut r = r.clone();
                (r.held, r.missed) = (None, true);
                Some(r)
            };
            let other = running(me, None);
            assert!(!other.as_ref().unwrap().in_memory());
            // What was seen last had ended by then.
            let seen = [gone(), other.clone(), Some(r.clone())];
            assert!(Running::called(&exe, seen).unwrap().held.is_some());
            let seen = [None, other.clone(), gone()];
            assert!(Running::called(&exe, seen).unwrap().missed);
            assert!(Running::called(&exe, [None, other.clone(), None]).is_none());
            let last = gone().unwrap();
            assert!(last.clone().or_held(Some(r.clone())).held.is_some());
            // It was another program before.
            assert!(last.or_held(other).missed);
            // Not opened once more while it is the same.
            let again = running(child.0.id(), Some(&r)).unwrap();
            let same = |a: &Running, b: &Running| {
                Arc::ptr_eq(&a.held.as_ref().unwrap().0, &b.held.as_ref().unwrap().0)
            };
            assert!(same(&again, &r));
            assert!(!same(&running(child.0.id(), None).unwrap(), &r));
        }

        #[test]
        fn a_copy_that_ended_between_two_passes() {
            let d = Dir::temp("ended");
            let path = d.0.join("app");
            let name = "/memfd:x (deleted)";
            let p = ProcInfo {
                pid: u32::MAX,
                start: 7,
                exe: path.to_string_lossy().into_owned(),
                ..Default::default()
            };
            let as_other = |exe: &str| ProcInfo {
                exe: exe.into(),
                ..p.clone()
            };
            let (other, ended, alone) = (as_other("/usr/bin/nginx"), as_other(""), as_other(name));
            use Severity::{High, Medium};
            // (Is its file gone by the last pass, can it be looked for, did it
            // run at the one before, what runs at the last one, and how is it
            // reported?)
            for (gone, seen, before, last, reported) in [
                (true, true, true, None, Some(High)),
                (true, true, false, None, Some(High)),
                (false, true, true, None, None),
                (true, true, true, Some(&other), Some(High)),
                (false, true, true, Some(&other), None),
                (true, true, true, Some(&ended), Some(High)),
                (false, true, true, Some(&ended), None),
                (true, true, true, Some(&alone), None),
                (true, true, true, Some(&p), None),
                (false, false, true, None, Some(Medium)),
            ] {
                std::fs::write(&path, "one").unwrap();
                let of = OnDisk {
                    path: p.exe.clone(),
                    view: (!seen).then(Box::default),
                    file: at_once(&path).unwrap(),
                    ..Default::default()
                };
                let mut judged = super::super::Judged::default();
                let mut pass = |runs: Option<&ProcInfo>, started: bool| {
                    if started {
                        judged.started(&p, &Start::Copy(name.into(), of.clone()));
                    }
                    let (cfg, procs) = (crate::config::Config::default(), runs.cloned());
                    judged.settle(&cfg, procs.as_slice(), |_| Now::Copy, |_| Vec::new())
                };
                if before {
                    assert!(pass(Some(&p), true).is_empty());
                }
                if gone {
                    std::fs::remove_file(&path).unwrap();
                }
                let found = pass(last, !before);
                let rated: Vec<Severity> = found.iter().map(|f| f.severity).collect();
                assert_eq!(rated, Vec::from_iter(reported), "{gone} {seen} {last:?}");
                assert!(found.iter().all(|f| f.evidence["exe"] == name));
                assert!(last.is_some() || pass(None, false).is_empty(), "once");
            }
        }

        #[test]
        fn a_program_whose_first_thread_has_ended() {
            assert!(goes_on(std::process::id()));
            // (One that has ended, and that nobody has waited for.)
            let mut c = Command::new("/bin/true").spawn().unwrap();
            let exe = format!("/proc/{}/exe", c.id());
            while std::fs::read_link(&exe).is_ok() {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(!goes_on(c.id()));
            c.wait().unwrap();

            let d = Dir::temp("threads");
            let path = d.0.join("app");
            std::fs::write(&path, "one").unwrap();
            let of = OnDisk {
                path: path.to_string_lossy().into_owned(),
                file: at_once(&path).unwrap(),
                ..Default::default()
            };
            let copy = ProcInfo {
                pid: std::process::id(),
                exe: of.path.clone(),
                ..Default::default()
            };
            let mut judged = super::super::Judged::default();
            judged.started(&copy, &Start::Copy("/memfd:x (deleted)".into(), of));
            let now = [ProcInfo {
                exe: String::new(),
                ..copy
            }];
            let cfg = crate::config::Config::default();
            let mut pass = || judged.settle(&cfg, &now, |_| Now::Unsure, |_| Vec::new());
            for _ in 0..2 {
                assert!(pass().is_empty());
            }
            std::fs::remove_file(&path).unwrap();
            assert_eq!(pass().len(), 1);
            assert!(pass().is_empty());
        }

        #[test]
        fn an_update_of_the_program() {
            // SAFETY: always succeeds.
            if unsafe { libc::geteuid() } != 0 {
                return eprintln!("skipped: only root can make such a file");
            }
            let d = Dir::new("/run".as_ref(), "update");
            let (path, content, parent) = app(&d);
            let Some(f) = in_memory("x", &content, SEALED) else {
                return;
            };
            let (held, q) = held(&f);
            let purse = purse(Duration::from_secs(60));
            let look = || look(&held, &q, std::process::id(), parent.0.id(), &purse);
            assert!(copy_of_app(&look(), &path));
            let new = d.0.join("new");
            std::fs::write(&new, "the next version").unwrap();
            std::fs::rename(&new, &path).unwrap();
            // As the kernel shows it for a program that was not in memory.
            let old = PathBuf::from(format!("{} (deleted)", path.display()));
            for _ in 0..2 {
                earlier(&q, AGAIN);
                assert!(copy_of_app(&look(), &old));
            }
            std::fs::remove_file(&path).unwrap();
            earlier(&q, AGAIN);
            assert_eq!(look(), Answer::Alone);
        }

        #[test]
        fn a_start_is_looked_at_once_more() {
            let d = Dir::temp("start");
            let path = d.0.join("app");
            std::fs::write(&path, "one").unwrap();
            let file = at_once(&path).unwrap();
            let name = "/memfd:x (deleted)";
            let start = || {
                let of = OnDisk {
                    path: path.to_string_lossy().into_owned(),
                    file,
                    ..Default::default()
                };
                let p = ProcInfo {
                    pid: u32::MAX, // it has ended
                    exe: of.path.clone(),
                    ..Default::default()
                };
                (p, Start::Copy(name.into(), of))
            };
            let look = || {
                let (mut p, mut s) = start();
                check_again(&mut p, &mut s);
                (p.exe, s)
            };
            let (p, s) = start();
            assert_eq!(look(), (p.exe.clone(), s));
            std::fs::remove_file(&path).unwrap();
            assert_eq!(look(), (name.into(), Start::Known));
            std::fs::write(&path, "two").unwrap();
            assert_eq!(look(), (name.into(), Start::Unsure));
            std::fs::write(&path, "another").unwrap();
            assert_eq!(look(), (name.into(), Start::Known));
            // Whoever could see it has ended too.
            let (mut p, mut s) = start();
            let Start::Copy(_, of) = &mut s else {
                panic!("{s:?}");
            };
            of.view = Some(Default::default());
            check_again(&mut p, &mut s);
            assert_eq!((p.exe, s), (name.into(), Start::Unsure));
        }

        #[test]
        fn whose_time_it_is() {
            // SAFETY: always succeeds.
            let root = unsafe { libc::geteuid() } == 0;
            let own = purse_of(std::process::id());
            assert!(std::ptr::eq(own, if root { &ROOTS } else { &OTHERS }));
            if root {
                let mut c = Command::new("sleep");
                let c = Runs(c.arg("60").uid(65534).spawn().unwrap());
                assert!(std::ptr::eq(purse_of(c.0.id()), &OTHERS));
            }
        }

        #[test]
        fn what_runs_is_never_forgotten() {
            let t = Instant::now();
            let at = |s: u64| t + Duration::from_secs(s);
            let mut all = HashMap::new();
            for n in 0..3000u64 {
                let key = Key {
                    id: (1, n),
                    ctime: (0, 0),
                    size: 1,
                };
                // Every third is still running.
                let seen = if n % 3 == 0 { at(5000) } else { at(n) };
                let new = Noted {
                    answer: Answer::Alone,
                    seen,
                    looked: seen,
                };
                all.insert(key, new);
            }
            forget(&mut all, at(4000));
            assert_eq!(all.len(), 1000 + ENDED);
            let left = |n: u64| all.keys().any(|k| k.id.1 == n);
            assert!((0..1000).all(|n| left(3 * n)));
            assert!(left(2999) && !left(1), "the last ones");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::compare::{same, Purse};
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn the_same_content() {
        let later = Instant::now() + Duration::from_secs(60);
        let a: Vec<u8> = (0..200_000u32).map(|n| (n % 251) as u8).collect();
        let n = a.len() as u64;
        assert_eq!(same(&a[..], &a[..], n, later), Some(true));
        for at in [0, 70_000, a.len() - 1] {
            let mut b = a.clone();
            b[at] ^= 1;
            assert_eq!(same(&a[..], &b[..], n, later), Some(false), "{at}");
        }
        assert_eq!(same(&a[..], &a[1..], n, later), Some(false));
        assert_eq!(same(&a[1..], &a[1..], n, later), Some(false), "less");
        assert_eq!(same(&a[..], &a[..], n - 1, later), Some(false), "more");
        let whole = &a[..64 * 1024];
        assert_eq!(same(whole, whole, 64 * 1024, later), Some(true));
        // Not in time.
        let before = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        assert_eq!(same(&a[..], &a[..], n, before), None);
        struct Broken;
        impl std::io::Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::Other.into())
            }
        }
        assert_eq!(same(&a[..], Broken, n, later), None);
    }

    #[test]
    fn a_share_of_the_time() {
        let t = Instant::now();
        let ms = Duration::from_millis;
        let mut p = Purse::new(ms(100));
        assert!(p.has_some(t));
        p.spend(ms(60));
        assert!(p.has_some(t + ms(500)));
        p.spend(ms(60));
        assert!(!p.has_some(t + ms(9_999)));
        assert!(p.has_some(t + ms(10_000)));
    }

    fn p(pid: u32, exe: &str) -> ProcInfo {
        ProcInfo {
            pid,
            ppid: 1,
            start: 7,
            name: "x".into(),
            exe: exe.into(),
            user: "www-data".into(),
            ..Default::default()
        }
    }

    const MEMORY: &str = "/memfd:x (deleted)";

    struct Passes(Judged);

    impl Passes {
        fn started(&mut self, p: &ProcInfo, unsure: bool) {
            let mut found = vec![fileless(p)];
            self.0.note((p.pid, p.start), &mut found, unsure);
            assert!(found.is_empty(), "it waits");
        }

        /// What is reported of this process, as (rule, severity).
        fn pass(&mut self, p: Option<&ProcInfo>, now: Now) -> Vec<(String, Severity)> {
            let all: Vec<ProcInfo> = p.into_iter().cloned().collect();
            let again = |_| {
                let f = |rule: &str| Finding::new(rule, Severity::High, "x");
                vec![f("proc.suspicious_path"), f("proc.lolbin")]
            };
            let found = self.0.settle(&Config::default(), &all, |_| now, again);
            found.into_iter().map(|f| (f.rule, f.severity)).collect()
        }
    }

    fn passes() -> Passes {
        Passes(Judged::default())
    }

    #[test]
    fn what_is_no_copy_is_reported_once() {
        let mut m = passes();
        let p = p(500, MEMORY);
        m.started(&p, false);
        let high = [(RULE.to_string(), Severity::High)];
        assert_eq!(m.pass(Some(&p), Now::Alone), high);
        assert!(m.pass(Some(&p), Now::Alone).is_empty());
        // It started and ended between two passes.
        let next = ProcInfo {
            start: 8,
            ..p.clone()
        };
        m.started(&next, false);
        assert_eq!(m.pass(None, Now::Disk), high);
        // Nobody reported its start; and one whose file has gone since.
        let mut m = passes();
        assert_eq!(m.pass(Some(&p), Now::Alone), high);
        let mut m = passes();
        let copy = super::tests::p(500, "/opt/x/app");
        assert!(m.pass(Some(&copy), Now::Copy).is_empty());
        assert_eq!(m.pass(Some(&p), Now::Alone), high);
        assert!(m.pass(Some(&p), Now::Alone).is_empty());
    }

    #[test]
    fn what_could_not_be_compared_is_never_high() {
        let medium = [(RULE.to_string(), Severity::Medium)];
        let p = p(500, MEMORY);
        // It has ended, or is another program by now.
        let other = super::tests::p(500, "/usr/bin/id");
        for left in [None, Some(&p), Some(&other)] {
            let mut m = passes();
            m.started(&p, true);
            assert_eq!(m.pass(left, Now::Disk), medium);
        }
        // Asked again, then told once, whatever comes.
        let mut m = passes();
        m.started(&p, true);
        assert!(m.pass(Some(&p), Now::Unsure).is_empty());
        assert_eq!(m.pass(Some(&p), Now::Unsure), medium);
        for _ in 0..5 {
            assert!(m.pass(Some(&p), Now::Unsure).is_empty());
        }
        // Compared at last.
        let high = [(RULE.to_string(), Severity::High)];
        assert_eq!(m.pass(Some(&p), Now::Alone), high);
        assert!(m.pass(Some(&p), Now::Alone).is_empty());
        // It ends at any moment.
        for passes in 1..6 {
            let mut m = self::passes();
            m.started(&p, true);
            let mut told = 0;
            for _ in 0..passes {
                told += m.pass(Some(&p), Now::Unsure).len();
            }
            told += m.pass(None, Now::Disk).len();
            assert_eq!(told, 1, "after {passes}");
            assert!(m.0.told.is_empty() && m.0.open.is_empty());
        }
        let f = unchecked(fileless(&p));
        assert!(f.detail.contains("could not be found out"));
        assert_eq!(f.evidence["compared"], "no");
        assert_eq!(f.evidence["pid"], "500");
    }

    #[test]
    fn a_copy_found_out_later_is_judged_as_the_program() {
        let mut m = passes();
        let started = p(500, MEMORY);
        let mut found = vec![
            fileless(&started),
            Finding::new("proc.lolbin", Severity::High, "x"),
        ];
        m.0.note((500, 7), &mut found, true);
        assert_eq!(found.len(), 1, "that needs no path");
        assert!(m.pass(Some(&started), Now::Unsure).is_empty());
        // (Compared just after the processes were read.)
        assert!(m.pass(Some(&started), Now::Copy).is_empty());
        let copy = p(500, "/tmp/x");
        let path = [("proc.suspicious_path".to_string(), Severity::High)];
        assert_eq!(m.pass(Some(&copy), Now::Copy), path);
        assert!(m.pass(Some(&copy), Now::Copy).is_empty());
    }

    #[test]
    fn allowed_programs_and_the_agent() {
        let mut cfg = Config::default();
        cfg.allow.process_paths = vec!["/memfd:x".into()];
        let settle = |cfg: &Config, p: ProcInfo| {
            let found = Judged::default().settle(cfg, &[p], |_| Now::Alone, |_| Vec::new());
            found.len()
        };
        assert_eq!(settle(&cfg, p(500, MEMORY)), 0);
        assert_eq!(settle(&cfg, p(500, "/memfd:y (deleted)")), 1);
        assert_eq!(settle(&Config::default(), p(500, MEMORY)), 1);
        assert_eq!(settle(&Config::default(), p(std::process::id(), MEMORY)), 0);
    }
}
