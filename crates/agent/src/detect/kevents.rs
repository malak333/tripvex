//! Kernel event sources on Linux, so that what happens between two passes
//! is not missed:
//!
//! - **Process starts**, from the kernel's process-events connector (a
//!   netlink socket, Linux 2.6.15 and later; no eBPF, no kernel headers, so
//!   it also works on CentOS 5 and 6). Every new program is captured the
//!   moment it starts, before a short-lived one can exit unseen.
//! - **Changes to the files the integrity monitor watches** (inotify), which
//!   bring its next pass forward instead of waiting `fim_interval_secs`.
//! - **Opens of the decoy credential files** (fanotify, which also names the
//!   process; otherwise inotify), which work where the filesystem does not
//!   record access times (`noatime`).
//! - **New listeners, kernel module loads and ptrace**, from the kernel's
//!   audit subsystem (see `audit.rs`).
//!
//! Every source is optional: where the kernel, a container or a security
//! policy refuses one, the agent polls as before, and `check` says which
//! sources are in use.

use std::sync::atomic::{AtomicBool, Ordering};

static WAKE: AtomicBool = AtomicBool::new(false);
static FIM_DIRTY: AtomicBool = AtomicBool::new(false);
/// First and latest change to a watched file since the last pass.
static FIM_CHANGES: std::sync::Mutex<Option<(std::time::Instant, std::time::Instant)>> =
    std::sync::Mutex::new(None);

/// Something happened that the next pass should not wait for.
pub fn wake() {
    WAKE.store(true, Ordering::SeqCst);
}

/// Was a pass asked for since the last call?
pub fn take_wake() -> bool {
    WAKE.swap(false, Ordering::SeqCst)
}

/// A watched file changed since the integrity monitor last ran.
pub fn fim_dirty() -> bool {
    FIM_DIRTY.load(Ordering::SeqCst)
}

pub fn clear_fim_dirty() {
    FIM_DIRTY.store(false, Ordering::SeqCst);
    *FIM_CHANGES.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn fim_changed() {
    let now = std::time::Instant::now();
    let mut c = FIM_CHANGES.lock().unwrap_or_else(|e| e.into_inner());
    *c = Some((c.map_or(now, |(first, _)| first), now));
}

/// Have watched files been left alone for `quiet` (or been changing for
/// `max`)? A tool writing a temporary file, checking it and renaming it
/// into place is then seen once, finished.
pub fn fim_settled(quiet: std::time::Duration, max: std::time::Duration) -> bool {
    FIM_CHANGES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_none_or(|(first, last)| last.elapsed() >= quiet || first.elapsed() >= max)
}

/// One open of a decoy, as the kernel reported it.
#[derive(Clone, Debug, Default)]
pub struct DecoyOpen {
    pub path: String,
    /// Who opened it: known with fanotify; with inotify only if the file is
    /// still open when the agent looks.
    pub proc: Option<tripvex_common::ProcInfo>,
    /// "fanotify" or "inotify".
    pub source: &'static str,
    /// Of the process, and all four of its user ids. Not known with inotify,
    /// and no ids if it was gone already.
    pub pid: u32,
    pub uids: Vec<u32>,
    /// Which file it is, whatever name it was opened by: its file system, and
    /// its number there. Not known with inotify.
    pub file: Option<(u64, u64)>,
}

/// One report for each decoy and account in a pass: a loop that opens a decoy
/// must not grow memory or keep the agent busy, and a backup by root must not
/// hide somebody else. Of those who were gone at once a few, and not many of
/// all: whoever has a container has thousands of accounts.
#[cfg(target_os = "linux")]
fn is_waiting(q: &[DecoyOpen], o: &DecoyOpen) -> bool {
    let file = |x: &&DecoyOpen| x.path == o.path || o.file.is_some() && x.file == o.file;
    let same = q.iter().filter(file);
    if same.clone().count() >= 16 {
        return true;
    }
    let mut same = same.filter(|x| x.uids == o.uids);
    if o.pid == 0 || !o.uids.is_empty() {
        return same.next().is_some();
    }
    same.clone().any(|x| x.pid == o.pid) || same.count() >= 8
}

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(not(target_os = "linux"))]
mod other {
    use super::DecoyOpen;
    use crate::config::Config;

    pub fn start(cfg: &Config) -> Vec<String> {
        crate::detect::windows::told_by_check(cfg, true)
    }
    pub fn probe() -> Vec<String> {
        Vec::new()
    }
    pub fn take_execs(_: &crate::config::Config) -> Vec<crate::detect::procs::Captured> {
        Vec::new()
    }
    pub fn watch_dirs(_dirs: &[(std::path::PathBuf, Option<Vec<String>>)]) {}
    pub fn watch_decoys(_paths: &[String]) {}
    pub fn take_decoy_opens(_wanted: &dyn Fn(&DecoyOpen) -> bool) -> Vec<DecoyOpen> {
        Vec::new()
    }
    pub fn names_readers() -> bool {
        false
    }
    pub fn self_touch(_path: &str) {}
    pub fn started_by(_pid: u32) -> Option<(u32, u32)> {
        None
    }
}

#[cfg(not(target_os = "linux"))]
pub use other::*;

#[cfg(target_os = "linux")]
mod linux {
    use super::{is_waiting, wake, DecoyOpen, FIM_DIRTY};
    use crate::config::Config;
    use crate::detect::procs::{self, Captured};
    use crate::detect::{memory, origin, proc_size, shells, Backlog};
    use std::collections::{HashMap, HashSet, VecDeque};
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    /// Captured process starts not yet looked at by a pass. Bounded: a fork
    /// storm must not exhaust memory; what does not fit is still seen by the
    /// next poll if it lives that long.
    const MAX_EXECS: usize = 4096;
    const MAX_EXEC_BYTES: usize = 32 << 20;
    static EXECS: Mutex<Backlog<Captured>> = Mutex::new(Backlog::new());
    static EXECS_DROPPED: AtomicU64 = AtomicU64::new(0);
    static EXEC_RUNNING: AtomicBool = AtomicBool::new(false);
    /// The connector reports process ids as the initial PID namespace sees
    /// them. An agent in another one (a WSL distribution, a container)
    /// would look up unrelated processes by them, so they are trusted only
    /// once a child of the agent has been seen under its own id.
    static CONNECTOR_TRUSTED: AtomicBool = AtomicBool::new(false);
    static CONNECTOR_SEEN: Mutex<VecDeque<u32>> = Mutex::new(VecDeque::new());

    /// Start a short-lived child and watch for its exec event.
    fn connector_pids_are_ours() -> bool {
        let Ok(exe) = std::env::current_exe() else {
            return false;
        };
        let Ok(mut child) = std::process::Command::new(exe)
            .arg("version")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        else {
            return false;
        };
        let pid = child.id();
        let _ = child.wait();
        let t = Instant::now();
        while t.elapsed() < Duration::from_millis(1500) {
            if CONNECTOR_SEEN
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&pid)
            {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// Shells whose command could not be read, mostly because they were gone
    /// within a millisecond: note what the files opened to be run tell about
    /// them. Those reports can be a moment behind, so give them one, once for
    /// all of these shells.
    pub fn note_programs<'a>(
        started: impl Iterator<Item = &'a mut tripvex_common::ProcInfo>,
        cfg: &Config,
    ) {
        let fd = EXEC_FILES.load(Ordering::Relaxed);
        let unread: Vec<&mut tripvex_common::ProcInfo> = started
            .filter(|p| procs::is_shell_name(&p.name) && shells::unclear(p))
            .collect();
        if unread.is_empty() {
            return;
        }
        if fd < 0 {
            for p in unread.into_iter().filter(|p| p.shell.is_none()) {
                p.shell = Some(Box::new(tripvex_common::ShellStart {
                    ended_after: shells::NOT_TOLD.into(),
                    ..Default::default()
                }));
            }
            return;
        }
        let mailer = procs::leads_to(shells::SENDMAIL);
        let names = shells::Names::new(mailer, cfg, procs::leads_to);
        let began = Instant::now();
        loop {
            std::thread::sleep(Duration::from_millis(20));
            let waiting = left(fd);
            // Asked for after that: what was taken by then keeps it busy.
            let idle = EXEC_FILES_IDLE.load(Ordering::SeqCst);
            if waiting.is_none()
                || (idle && waiting == Some(0))
                || began.elapsed() > Duration::from_secs(1)
            {
                break;
            }
        }
        let q = OPENED.lock().unwrap_or_else(|e| e.into_inner());
        for p in unread {
            if let Some(t) = shells::trace(q.iter(), p.pid, p.start) {
                shells::explain(p, &t, &names);
            }
        }
    }

    /// Shells judged by the last passes, to know a second report of one.
    static JUDGED: Mutex<VecDeque<Captured>> = Mutex::new(VecDeque::new());
    const MAX_JUDGED: usize = 256;

    /// Say so when starts were lost, at most once a minute: someone may be
    /// making noise to hide one.
    fn report_lost() {
        static LAST: Mutex<Option<Instant>> = Mutex::new(None);
        let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
            return;
        }
        let lost = EXECS_DROPPED.swap(0, Ordering::Relaxed);
        if lost > 0 {
            *last = Some(Instant::now());
            crate::warn!(
                "process starts: more programs started than could be read, at least {} \
                 were lost. Those still running are checked all the same",
                lost
            );
        }
    }

    pub fn take_execs(cfg: &Config) -> Vec<Captured> {
        report_lost();
        report_leased();
        let drained: Vec<Captured> = { EXECS.lock().unwrap_or_else(|e| e.into_inner()).take() };
        let mut execs: Vec<Captured> = drained
            .into_iter()
            .filter_map(|mut c| {
                memory::check_again(&mut c.p, &mut c.memory);
                if c.p.exe.is_empty() {
                    c.p.exe = exec_path(c.p.pid).unwrap_or_default();
                }
                if c.p.name.is_empty() {
                    c.p.name = crate::util::basename(&c.p.exe).to_string();
                }
                // Captured as its program was opened, before the command line
                // changed: take it now if the process still runs.
                if c.p.cmdline.is_empty() {
                    if let Some(now) = procs::read_proc(c.p.pid, &HashMap::new()) {
                        if now.start == c.p.start && now.exe == c.p.exe {
                            c.p.cmdline = now.cmdline;
                        }
                    }
                }
                procs::fill_shell(&mut c.p);
                (!c.p.name.is_empty()).then_some(c)
            })
            .collect();
        note_programs(execs.iter_mut().map(|c| &mut c.p), cfg);
        let mut judged = JUDGED.lock().unwrap_or_else(|e| e.into_inner());
        let execs = procs::one_report_each(execs, judged.iter());
        for c in execs.iter().filter(|c| procs::is_shell_name(&c.p.name)) {
            if judged.len() >= MAX_JUDGED {
                judged.pop_front();
            }
            judged.push_back(Captured {
                ancestors: Vec::new(),
                started_by: Vec::new(),
                ..c.clone()
            });
        }
        execs
    }

    // ------------------------------------------------- executed files (5.0+)

    /// The files processes executed, by pid, as fanotify reported them. The
    /// process-events connector says only that a process started a program;
    /// one that exits within a millisecond is gone before /proc can say
    /// which. fanotify hands over the file itself, which outlives it.
    static EXEC_PATHS: Mutex<VecDeque<(u32, String, Instant)>> = Mutex::new(VecDeque::new());
    const MAX_EXEC_PATHS: usize = 8192;

    /// The programs opened to be run lately, and by whom: enough for all that
    /// a busy host starts between two passes.
    static OPENED: Mutex<VecDeque<shells::Opened>> = Mutex::new(VecDeque::new());
    const MAX_OPENED: usize = 8192;
    /// The descriptor these reports are read from, or -1.
    static EXEC_FILES: AtomicI32 = AtomicI32::new(-1);
    /// All reports read from it have been dealt with.
    static EXEC_FILES_IDLE: AtomicBool = AtomicBool::new(false);

    /// Does the kernel say which program a process starts (Linux 5.0)?
    pub fn names_programs() -> bool {
        EXEC_FILES.load(Ordering::Relaxed) >= 0
    }

    /// The program this process started most recently (last 30 seconds).
    pub(crate) fn exec_path(pid: u32) -> Option<String> {
        let q = EXEC_PATHS.lock().unwrap_or_else(|e| e.into_inner());
        q.iter()
            .rev()
            .find(|(p, _, at)| *p == pid && at.elapsed() < Duration::from_secs(30))
            .map(|(_, path, _)| path.clone())
    }

    /// The same for one that has turned into something the kernel did not name:
    /// the report of what it ran before can be a moment behind. `None`: it may
    /// still come, and there was no time to `wait` for it.
    pub(crate) fn ran_before(pid: u32, wait: bool) -> Option<Option<String>> {
        let fd = EXEC_FILES.load(Ordering::Relaxed);
        let began = Instant::now();
        // (In this order, as in `note_programs`.)
        while fd >= 0
            && !(left(fd) == Some(0) && EXEC_FILES_IDLE.load(Ordering::SeqCst))
            && began.elapsed() < Duration::from_millis(5)
        {
            if !wait {
                return None;
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        Some(exec_path(pid))
    }

    /// The dynamic loader is opened for execution too; it is not the program,
    /// unless it was started by itself.
    pub(crate) use crate::detect::extended::is_loader;

    /// Processes that opened a program to run, whose loader is opened next.
    #[derive(Default)]
    pub(crate) struct Loaders {
        due: VecDeque<u32>,
        doubles: procs::Doubles,
    }

    impl Loaders {
        pub(crate) fn program(&mut self, pid: u32, needs_loader: bool) {
            self.due.retain(|p| *p != pid);
            if needs_loader {
                if self.due.len() >= 256 {
                    self.due.pop_front();
                }
                self.due.push_back(pid);
            }
        }

        /// The loader was opened: for no program that was opened before?
        pub(crate) fn alone(&mut self, pid: u32, dev: u64, path: &str) -> bool {
            if self.doubles.second(pid, dev, path) {
                return false;
            }
            let due = self.due.iter().position(|p| *p == pid);
            due.and_then(|i| self.due.remove(i)).is_none()
        }
    }

    /// Does the kernel open a loader for this file? Not for a script (what
    /// runs that is opened first), nor for a program that needs none. `head`:
    /// its first 256 bytes. Where they don't say, it does.
    pub(crate) fn needs_loader(head: &[u8]) -> bool {
        if !head.starts_with(b"\x7fELF") {
            return false;
        }
        let little = head.get(5) != Some(&2);
        let number = |at: usize, len: usize| {
            let b = head.get(at..at + len)?;
            let add = |n: u64, b: &u8| n << 8 | u64::from(*b);
            Some(match little {
                true => b.iter().rev().fold(0, add),
                false => b.iter().fold(0, add),
            })
        };
        // Where the list of parts begins, how long each is, and how many.
        let wide = head.get(4) == Some(&2);
        let (first, size, count) = match wide {
            true => (number(32, 8), number(54, 2), number(56, 2)),
            false => (number(28, 4), number(42, 2), number(44, 2)),
        };
        let (Some(first), Some(size), Some(count)) = (first, size, count) else {
            return true;
        };
        for i in 0..count.min(64) {
            let at = first.saturating_add(i * size).min(1 << 20) as usize;
            match number(at, 4) {
                Some(3) => return true,  // names its loader
                Some(1) => return false, // that would have come before this
                Some(_) => {}
                None => return true,
            }
        }
        false
    }

    const PSEUDO_FS: &[&str] = &[
        "proc",
        "sysfs",
        "cgroup",
        "cgroup2",
        "devpts",
        "mqueue",
        "debugfs",
        "tracefs",
        "securityfs",
        "pstore",
        "bpf",
        "configfs",
        "fusectl",
        "binfmt_misc",
        "autofs",
        "hugetlbfs",
        "efivarfs",
        "rpc_pipefs",
        "nsfs",
    ];

    /// A fanotify descriptor reporting every file opened for execution on
    /// every real filesystem. The filesystem is marked, not the mount: a
    /// service with mounts of its own (systemd's PrivateTmp, which Debian's
    /// Apache has) would not be seen through the mounts of the agent.
    fn exec_fanotify() -> Result<(i32, usize), String> {
        let fd = fanotify()?;
        let mounts = crate::util::read_lossy("/proc/self/mounts").unwrap_or_default();
        let mut marked = 0;
        let mut err = String::new();
        let mut seen = HashSet::new();
        for l in mounts.lines() {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (Some(dir), Some(ty)) = (f.get(1), f.get(2)) else {
                continue;
            };
            if PSEUDO_FS.contains(ty) || !seen.insert(dir.to_string()) {
                continue;
            }
            let dir = dir.replace("\\040", " ");
            let Ok(c) = CString::new(dir.as_bytes()) else {
                continue;
            };
            let mark = |what: libc::c_uint| {
                // SAFETY: a NUL-terminated path on a descriptor owned here.
                unsafe {
                    libc::fanotify_mark(
                        fd,
                        libc::FAN_MARK_ADD | what,
                        libc::FAN_OPEN_EXEC,
                        libc::AT_FDCWD,
                        c.as_ptr(),
                    )
                }
            };
            let mut rc = mark(libc::FAN_MARK_FILESYSTEM);
            if rc != 0 {
                rc = mark(libc::FAN_MARK_MOUNT);
            }
            if rc == 0 {
                marked += 1;
            } else if err.is_empty() {
                err = std::io::Error::last_os_error().to_string();
            }
        }
        if marked == 0 {
            // SAFETY: closing the descriptor opened above.
            unsafe { libc::close(fd) };
            return Err(if err.is_empty() {
                "no mounts".into()
            } else {
                err
            });
        }
        Ok((fd, marked))
    }

    /// How many starts are taken from the kernel at a time, where the extended
    /// rules have a first look at them: each is an open file.
    const AT_ONCE: usize = 16;

    fn exec_fanotify_thread(fd: i32, cfg: Config) {
        memory::no_time_for_others();
        let me = std::process::id() as i32;
        EXEC_FILES.store(fd, Ordering::Relaxed);
        let mut users = crate::detect::accounts::uid_names();
        let mut users_at = Instant::now();
        let mut trail = procs::Trail::default();
        let mut doubles = procs::Doubles::default();
        let mut loaders = Loaders::default();
        // The rules of the extended profile ask for these as well.
        let asked = crate::detect::extended::RULES
            .iter()
            .any(|r| crate::detect::rule_active(&cfg, r));
        let at_once = if asked { AT_ONCE } else { 1 };
        let mut taken: VecDeque<(OwnedFd, u32, String)> = VecDeque::new();
        loop {
            if taken.is_empty() {
                // Idle only while nothing waits: the flag is taken back before
                // the reports are, so none is ever out of sight.
                EXEC_FILES_IDLE.store(true, Ordering::SeqCst);
                if !ready(fd, -1) {
                    continue;
                }
                EXEC_FILES_IDLE.store(false, Ordering::SeqCst);
                loop {
                    match next(fd) {
                        Next::File(file, pid) if pid != me && pid > 0 => {
                            let path =
                                std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
                                    .map(|p| p.to_string_lossy().into_owned())
                                    .unwrap_or_default();
                            if !path.is_empty() {
                                taken.push_back((file, pid as u32, path));
                            }
                        }
                        Next::File(..) | Next::Nothing => {}
                        Next::Lost => {
                            EXECS_DROPPED.fetch_add(1, Ordering::Relaxed);
                        }
                        Next::End(e) => {
                            crate::warn!("fanotify exec events stopped: {}", e);
                            EXEC_FILES.store(-1, Ordering::Relaxed);
                            return;
                        }
                    }
                    if taken.len() >= at_once || !ready(fd, 0) {
                        break;
                    }
                }
                if asked {
                    let all = taken.iter().map(|(_, pid, path)| (*pid, path.as_str()));
                    crate::detect::extended::opening(all);
                }
            }
            let Some((file, pid, path)) = taken.pop_front() else {
                continue;
            };
            let mut head = [0u8; 256];
            // SAFETY: into a buffer of the given length and a live record,
            // from an open descriptor.
            let (n, dev) = unsafe {
                let n = libc::pread(file.as_raw_fd(), head.as_mut_ptr() as *mut _, head.len(), 0);
                let mut st: libc::stat = std::mem::zeroed();
                let known = libc::fstat(file.as_raw_fd(), &mut st) == 0;
                (n.max(0) as usize, if known { st.st_dev as u64 } else { 0 })
            };
            drop(file);
            let interpreter = shells::interpreter(&head[..n]);
            if is_loader(&path) {
                // It can start a program too: then that is no exec of its own.
                if !loaders.alone(pid, dev, &path) || !asked {
                    continue;
                }
            } else if doubles.second(pid, dev, &path) {
                continue;
            } else {
                loaders.program(pid, needs_loader(&head[..n]));
            }
            let connector = CONNECTOR_TRUSTED.load(Ordering::Relaxed);
            if connector || asked {
                let mut q = EXEC_PATHS.lock().unwrap_or_else(|e| e.into_inner());
                if q.len() >= MAX_EXEC_PATHS {
                    q.pop_front();
                }
                q.push_back((pid, path.clone(), Instant::now()));
            }
            if users_at.elapsed() > Duration::from_secs(60) {
                users = crate::detect::accounts::uid_names();
                users_at = Instant::now();
            }
            // Without the connector, all starts are captured from here.
            // With it, only shells: this comes first, and they are gone,
            // or something else, so soon.
            if let Some((opened, c)) = procs::capture_opened(
                pid,
                &path,
                interpreter,
                &users,
                me as u32,
                &mut trail,
                connector,
            ) {
                let mut q = OPENED.lock().unwrap_or_else(|e| e.into_inner());
                if q.len() >= MAX_OPENED {
                    q.pop_front();
                }
                q.push_back(opened);
                drop(q);
                if let Some(c) = c {
                    queue(c, &cfg);
                }
            }
        }
    }

    fn queue(mut c: Captured, cfg: &Config) {
        crate::detect::extended::starting(&c);
        c.ask_who_started(cfg);
        // An allowed command is only recorded: that can wait.
        // So can what is to be asked again anyway.
        let unsure = c.memory == memory::Start::Unsure;
        let urgent = |f: &tripvex_common::Finding| {
            f.rule != shells::ALLOWED_RULE && !(unsure && f.rule == memory::RULE)
        };
        let found = procs::evaluate_captured(&c, cfg);
        if c.socket.is_some() || found.iter().any(urgent) {
            wake();
        }
        let high = |f: &tripvex_common::Finding| f.severity >= tripvex_common::Severity::High;
        if c.socket.is_some() || found.iter().any(high) {
            origin::note(&c.p, &c.ancestors);
        }
        if let Some((p, ancestors)) = procs::named_later(&c) {
            origin::note(p, ancestors);
        }
        if cfg.detect.file_writers {
            origin::started(&c.p, &c.ancestors);
        }
        let size = proc_size(&c.p) + c.ancestors.iter().map(proc_size).sum::<usize>();
        let mut q = EXECS.lock().unwrap_or_else(|e| e.into_inner());
        let dropped = q.push(c, size, MAX_EXECS, MAX_EXEC_BYTES);
        EXECS_DROPPED.fetch_add(dropped, Ordering::Relaxed);
    }

    // ------------------------------------------------ process-events connector

    const NETLINK_CONNECTOR: i32 = 11;
    const CN_IDX_PROC: u32 = 1;
    const CN_VAL_PROC: u32 = 1;
    const PROC_CN_MCAST_LISTEN: u32 = 1;
    const PROC_EVENT_FORK: u32 = 0x1;
    const PROC_EVENT_EXEC: u32 = 0x2;
    const NLMSG_HDR: usize = 16;
    const CN_MSG: usize = 20;

    #[repr(C)]
    struct SockaddrNl {
        nl_family: u16,
        nl_pad: u16,
        nl_pid: u32,
        nl_groups: u32,
    }

    fn proc_connector() -> Result<i32, String> {
        // SAFETY: plain system calls on a socket this function owns; every
        // pointer passed points to a live, correctly sized local.
        unsafe {
            let fd = libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                NETLINK_CONNECTOR,
            );
            if fd < 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let addr = SockaddrNl {
                nl_family: libc::AF_NETLINK as u16,
                nl_pad: 0,
                nl_pid: 0,
                nl_groups: CN_IDX_PROC,
            };
            if libc::bind(
                fd,
                &addr as *const SockaddrNl as *const libc::sockaddr,
                std::mem::size_of::<SockaddrNl>() as libc::socklen_t,
            ) != 0
            {
                let e = std::io::Error::last_os_error().to_string();
                libc::close(fd);
                return Err(e);
            }
            let rcvbuf: libc::c_int = 4 << 20;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &rcvbuf as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let msg = listen_message(libc::getpid() as u32);
            if libc::send(fd, msg.as_ptr() as *const libc::c_void, msg.len(), 0) < 0 {
                let e = std::io::Error::last_os_error().to_string();
                libc::close(fd);
                return Err(e);
            }
            Ok(fd)
        }
    }

    /// nlmsghdr + cn_msg + PROC_CN_MCAST_LISTEN.
    fn listen_message(pid: u32) -> Vec<u8> {
        let total = NLMSG_HDR + CN_MSG + 4;
        let mut m = Vec::with_capacity(total);
        m.extend_from_slice(&(total as u32).to_ne_bytes());
        m.extend_from_slice(&(libc::NLMSG_DONE as u16).to_ne_bytes());
        m.extend_from_slice(&0u16.to_ne_bytes());
        m.extend_from_slice(&0u32.to_ne_bytes());
        m.extend_from_slice(&pid.to_ne_bytes());
        m.extend_from_slice(&CN_IDX_PROC.to_ne_bytes());
        m.extend_from_slice(&CN_VAL_PROC.to_ne_bytes());
        m.extend_from_slice(&0u32.to_ne_bytes()); // seq
        m.extend_from_slice(&0u32.to_ne_bytes()); // ack
        m.extend_from_slice(&4u16.to_ne_bytes()); // len
        m.extend_from_slice(&0u16.to_ne_bytes()); // flags
        m.extend_from_slice(&PROC_CN_MCAST_LISTEN.to_ne_bytes());
        m
    }

    fn u32_at(b: &[u8], i: usize) -> Option<u32> {
        b.get(i..i + 4)
            .map(|s| u32::from_ne_bytes([s[0], s[1], s[2], s[3]]))
    }

    /// The process events in one datagram.
    fn proc_events(buf: &[u8]) -> impl Iterator<Item = &[u8]> {
        let mut off = 0;
        std::iter::from_fn(move || loop {
            let len = u32_at(buf, off)? as usize;
            if len < NLMSG_HDR || off + len > buf.len() {
                return None;
            }
            let msg = &buf[off + NLMSG_HDR..off + len];
            off += (len + 3) & !3;
            if msg.len() >= CN_MSG
                && u32_at(msg, 0) == Some(CN_IDX_PROC)
                && u32_at(msg, 4) == Some(CN_VAL_PROC)
            {
                return Some(&msg[CN_MSG..]);
            }
        })
    }

    /// The process that turned into another program, if this event says that.
    fn execd(ev: &[u8]) -> Option<u32> {
        if u32_at(ev, 0) != Some(PROC_EVENT_EXEC) {
            return None;
        }
        // what, cpu, timestamp (u64) and then the event. Kernels from before
        // 2.6.19 had a struct timespec there, which is 16 bytes on 64-bit: an
        // exec'd process is its own thread-group leader (pid == tgid), which
        // tells them apart.
        [16, 24].into_iter().find_map(|at| {
            let (pid, tgid) = (u32_at(ev, at)?, u32_at(ev, at + 4)?);
            (pid != 0 && pid == tgid).then_some(tgid)
        })
    }

    /// (process, the one that started it), if this event says that. Not of a
    /// new thread, and not before 2.6.19.
    fn forked(ev: &[u8]) -> Option<(u32, u32)> {
        if u32_at(ev, 0) != Some(PROC_EVENT_FORK) {
            return None;
        }
        let (parent, child, tgid) = (u32_at(ev, 20)?, u32_at(ev, 24)?, u32_at(ev, 28)?);
        (parent != 0 && child != 0 && child == tgid).then_some((child, parent))
    }

    /// The last few thousand processes: (process, who started it, how many
    /// programs of its own it ran since, when).
    #[derive(Default)]
    struct Forks(VecDeque<(u32, u32, u32, Instant)>);

    impl Forks {
        const MOST: usize = 8192;
        const FOR: Duration = Duration::from_secs(60);

        fn note(&mut self, pid: u32, parent: u32, now: Instant) {
            if self.0.len() >= Self::MOST {
                self.0.pop_front();
            }
            self.0.push_back((pid, parent, 0, now));
        }

        fn runs(&mut self, pid: u32) {
            if let Some(f) = self.0.iter_mut().rfind(|f| f.0 == pid) {
                f.2 += 1;
            }
        }

        /// Some reports were lost. What is known of these may be wrong.
        fn forget(&mut self) {
            self.0.clear();
        }

        fn of(&self, pid: u32, now: Instant) -> Option<(u32, u32)> {
            let (_, parent, runs, at) = self.0.iter().rfind(|f| f.0 == pid)?;
            (now.saturating_duration_since(*at) < Self::FOR).then_some((*parent, *runs))
        }
    }

    static FORKS: Mutex<Forks> = Mutex::new(Forks(VecDeque::new()));

    /// The process that started this one, and how many programs this one ran
    /// since: with none, it is the same program as that one. Both may be gone.
    pub fn started_by(pid: u32) -> Option<(u32, u32)> {
        let forks = FORKS.lock().unwrap_or_else(|e| e.into_inner());
        forks.of(pid, Instant::now())
    }

    fn exec_thread(fd: i32, cfg: Config) {
        memory::no_time_for_others();
        let me = std::process::id();
        let mut users = crate::detect::accounts::uid_names();
        let mut users_at = Instant::now();
        let mut buf = vec![0u8; 64 * 1024];
        let forks = || FORKS.lock().unwrap_or_else(|e| e.into_inner());
        // Reports were lost, and more may be until all that waits is read.
        let mut lossy = false;
        loop {
            lossy = lossy && ready(fd, 0);
            // SAFETY: reading into a buffer of the given length.
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
            if n < 0 {
                match std::io::Error::last_os_error().raw_os_error() {
                    Some(libc::EINTR) => continue,
                    // The socket buffer overflowed: some starts were lost.
                    // The next poll still sees whatever is running.
                    Some(libc::ENOBUFS) => {
                        EXECS_DROPPED.fetch_add(1, Ordering::Relaxed);
                        lossy = true;
                        forks().forget();
                        continue;
                    }
                    _ => {
                        crate::warn!(
                            "process events stopped: {}",
                            std::io::Error::last_os_error()
                        );
                        EXEC_RUNNING.store(false, Ordering::SeqCst);
                        // SAFETY: closing the socket this thread owns.
                        unsafe { libc::close(fd) };
                        return;
                    }
                }
            }
            if users_at.elapsed() > Duration::from_secs(60) {
                users = crate::detect::accounts::uid_names();
                users_at = Instant::now();
            }
            for ev in proc_events(&buf[..n as usize]) {
                let (fork, exec) = (forked(ev), execd(ev));
                if CONNECTOR_TRUSTED.load(Ordering::Relaxed) && !lossy {
                    if let Some((pid, parent)) = fork {
                        forks().note(pid, parent, Instant::now());
                    }
                    if let Some(pid) = exec {
                        forks().runs(pid);
                    }
                }
                let Some(pid) = exec else {
                    continue;
                };
                if !CONNECTOR_TRUSTED.load(Ordering::Relaxed) {
                    let mut seen = CONNECTOR_SEEN.lock().unwrap_or_else(|e| e.into_inner());
                    if seen.len() >= 256 {
                        seen.pop_front();
                    }
                    seen.push_back(pid);
                    continue;
                }
                if pid == me {
                    continue;
                }
                if let Some(c) = procs::capture(pid, &users, me) {
                    queue(c, &cfg);
                }
            }
        }
    }

    // ---------------------------------------------------------------- inotify

    const FIM_MASK: u32 = libc::IN_MODIFY
        | libc::IN_ATTRIB
        | libc::IN_CLOSE_WRITE
        | libc::IN_MOVED_FROM
        | libc::IN_MOVED_TO
        | libc::IN_CREATE
        | libc::IN_DELETE
        | libc::IN_DELETE_SELF
        | libc::IN_MOVE_SELF;

    /// What one watch is for: the path, and the names of interest in it
    /// (None: all).
    type WatchFor = (PathBuf, Option<HashSet<String>>);

    /// One inotify instance and what each of its watches is for.
    struct Inotify {
        fd: i32,
        wds: Mutex<HashMap<i32, WatchFor>>,
    }

    impl Inotify {
        fn new() -> Result<Inotify, String> {
            // inotify_init (2.6.13), not inotify_init1 (2.6.27).
            // SAFETY: no arguments; the descriptor is owned here.
            let fd = unsafe { libc::inotify_init() };
            if fd < 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            // SAFETY: setting a flag on a descriptor this function owns.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
            Ok(Inotify {
                fd,
                wds: Mutex::new(HashMap::new()),
            })
        }

        fn add(&self, path: &std::path::Path, mask: u32, names: Option<HashSet<String>>) {
            use std::os::fd::AsRawFd;
            let at = match super::super::fim::hold_outside(libc::AT_FDCWD, path, 0) {
                Some(Err(_)) => return,
                at => at.and_then(Result::ok),
            };
            let by = at.as_ref().map_or_else(
                || path.to_path_buf(),
                |f| format!("/proc/self/fd/{}", f.as_raw_fd()).into(),
            );
            let Ok(c) = CString::new(by.as_os_str().as_encoded_bytes()) else {
                return;
            };
            // SAFETY: a NUL-terminated path.
            let wd = unsafe { libc::inotify_add_watch(self.fd, c.as_ptr(), mask) };
            if wd >= 0 {
                let mut w = self.wds.lock().unwrap_or_else(|e| e.into_inner());
                w.insert(wd, (path.to_path_buf(), names));
            }
        }

        /// Read events forever, calling `f(watched path, name, mask)`.
        fn run(&self, f: impl Fn(&std::path::Path, &str, u32)) {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                // SAFETY: reading into a buffer of the given length.
                let n = unsafe {
                    libc::read(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                };
                if n < 0 {
                    if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    crate::warn!("inotify stopped: {}", std::io::Error::last_os_error());
                    return;
                }
                let n = n as usize;
                let mut off = 0;
                while off + 16 <= n {
                    let wd = u32_at(&buf, off).unwrap_or(0) as i32;
                    let mask = u32_at(&buf, off + 4).unwrap_or(0);
                    let len = u32_at(&buf, off + 12).unwrap_or(0) as usize;
                    let name_end = (off + 16 + len).min(n);
                    let raw = &buf[off + 16..name_end];
                    let name =
                        String::from_utf8_lossy(raw.split(|b| *b == 0).next().unwrap_or(&[]))
                            .into_owned();
                    off += 16 + len;
                    if mask & libc::IN_Q_OVERFLOW != 0 {
                        f(std::path::Path::new(""), "", mask);
                        continue;
                    }
                    let entry = {
                        let mut w = self.wds.lock().unwrap_or_else(|e| e.into_inner());
                        if mask & libc::IN_IGNORED != 0 {
                            w.remove(&wd)
                        } else {
                            w.get(&wd).cloned()
                        }
                    };
                    let Some((path, names)) = entry else {
                        continue;
                    };
                    if name.is_empty() || names.as_ref().is_none_or(|s| s.contains(&name)) {
                        f(&path, &name, mask);
                    }
                }
            }
        }
    }

    static FIM: OnceLock<Inotify> = OnceLock::new();

    /// Watch these directories, each for all entries or for some names only.
    /// Idempotent; called after every integrity pass so that directories
    /// created since are added.
    pub fn watch_dirs(dirs: &[(PathBuf, Option<Vec<String>>)]) {
        let Some(ino) = FIM.get() else {
            return;
        };
        for (dir, names) in dirs {
            if super::super::fim::look(dir).is_ok_and(|m| m.is_dir()) {
                ino.add(
                    dir,
                    FIM_MASK,
                    names.as_ref().map(|v| v.iter().cloned().collect()),
                );
            }
        }
    }

    // ----------------------------------------------------------- decoy opens

    static OPENS: Mutex<Vec<DecoyOpen>> = Mutex::new(Vec::new());
    static DECOYS: OnceLock<DecoyWatch> = OnceLock::new();
    /// Decoys the agent itself is about to open (re-pinning their times),
    /// for inotify, which cannot say who opened a file.
    static SELF_TOUCH: Mutex<Vec<(String, Instant)>> = Mutex::new(Vec::new());

    enum DecoyWatch {
        Fanotify(AtomicI32, Mutex<HashSet<String>>),
        Inotify(Inotify, Mutex<HashSet<String>>),
    }

    pub fn self_touch(path: &str) {
        let mut t = SELF_TOUCH.lock().unwrap_or_else(|e| e.into_inner());
        t.retain(|(_, at)| at.elapsed() < Duration::from_secs(5));
        t.push((path.to_string(), Instant::now()));
    }

    fn touched_by_self(path: &str) -> bool {
        let t = SELF_TOUCH.lock().unwrap_or_else(|e| e.into_inner());
        t.iter()
            .any(|(p, at)| p == path && at.elapsed() < Duration::from_secs(3))
    }

    /// Those of the decoys that are `wanted`. The others wait.
    pub fn take_decoy_opens(wanted: &dyn Fn(&DecoyOpen) -> bool) -> Vec<DecoyOpen> {
        let mut q = OPENS.lock().unwrap_or_else(|e| e.into_inner());
        let (out, rest) = std::mem::take(&mut *q).into_iter().partition(wanted);
        *q = rest;
        out
    }

    /// Does the kernel say who opens a decoy?
    pub fn names_readers() -> bool {
        matches!(DECOYS.get(), Some(DecoyWatch::Fanotify(..)))
    }

    /// Watch these decoy files for opens. Idempotent.
    pub fn watch_decoys(paths: &[String]) {
        let Some(w) = DECOYS.get() else {
            return;
        };
        match w {
            DecoyWatch::Fanotify(fd, done) => {
                let mut done = done.lock().unwrap_or_else(|e| e.into_inner());
                for p in paths {
                    if done.contains(p) {
                        continue;
                    }
                    let Ok(c) = CString::new(p.as_bytes()) else {
                        continue;
                    };
                    // SAFETY: a NUL-terminated path; the mark follows the
                    // file, which stays marked until it is deleted.
                    let rc = unsafe {
                        libc::fanotify_mark(
                            fd.load(Ordering::SeqCst),
                            libc::FAN_MARK_ADD,
                            libc::FAN_OPEN,
                            libc::AT_FDCWD,
                            c.as_ptr(),
                        )
                    };
                    if rc == 0 {
                        done.insert(p.clone());
                    }
                }
                // A decoy deleted and planted again is a new file to mark.
                done.retain(|p| std::path::Path::new(p).exists());
            }
            DecoyWatch::Inotify(ino, done) => {
                let mut done = done.lock().unwrap_or_else(|e| e.into_inner());
                let live: HashSet<String> = {
                    let w = ino.wds.lock().unwrap_or_else(|e| e.into_inner());
                    w.values()
                        .map(|(p, _)| p.to_string_lossy().into_owned())
                        .collect()
                };
                done.retain(|p| live.contains(p));
                for p in paths {
                    if !done.contains(p) && std::path::Path::new(p).exists() {
                        ino.add(std::path::Path::new(p), libc::IN_OPEN, None);
                        done.insert(p.clone());
                    }
                }
            }
        }
    }

    fn push_open(o: DecoyOpen) {
        if let Some(p) = &o.proc {
            origin::note(p, &[]);
        }
        let mut q = OPENS.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() < 256 && !is_waiting(&q, &o) {
            q.push(o);
        }
        drop(q);
        wake();
    }

    fn already_pending(o: &DecoyOpen) -> bool {
        is_waiting(&OPENS.lock().unwrap_or_else(|e| e.into_inner()), o)
    }

    /// The kernel opens each file it reports for us. That must not show
    /// (another agent's decoys count as read once their access time moves),
    /// and must not wait: for the owner of the file to give up a lease on it,
    /// or for somebody at the other end of a FIFO.
    const OPENED_WITH: &[libc::c_int] = &[
        libc::O_NOATIME | libc::O_NONBLOCK,
        libc::O_NONBLOCK,
        libc::O_NOATIME,
        0,
    ];

    pub(crate) fn fanotify() -> Result<i32, String> {
        fanotify_with(OPENED_WITH)
    }

    /// For the decoys it waits: who reads one and holds a lease on it is
    /// reported later, and not lost.
    fn fanotify_for_decoys() -> Result<i32, String> {
        fanotify_with(&[0])
    }

    fn fanotify_with(ways: &[libc::c_int]) -> Result<i32, String> {
        let mut last = std::io::Error::from_raw_os_error(libc::EINVAL);
        for more in ways {
            let flags = libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC | more;
            // SAFETY: plain system call; the descriptor is owned by the caller.
            let fd = unsafe {
                libc::fanotify_init(
                    libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC,
                    flags as libc::c_uint,
                )
            };
            if fd >= 0 {
                return Ok(fd);
            }
            last = std::io::Error::last_os_error();
            if !matches!(last.raw_os_error(), Some(libc::EINVAL | libc::EPERM)) {
                break;
            }
        }
        // (Each program that listens like this counts, also in containers.)
        Err(match last.raw_os_error() {
            Some(libc::EMFILE) => format!("{}, or fs.fanotify.max_user_groups reached", last),
            _ => last.to_string(),
        })
    }

    /// Is there something to read, or will there be within `ms` (-1: wait for
    /// ever)?
    pub(crate) fn ready(fd: i32, ms: i32) -> bool {
        let mut p = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one live pollfd.
        unsafe { libc::poll(&mut p, 1, ms) > 0 }
    }

    /// How many bytes are left to read.
    fn left(fd: i32) -> Option<usize> {
        let mut n: libc::c_int = 0;
        // SAFETY: asks for a number, into a live integer.
        let rc = unsafe { libc::ioctl(fd, libc::FIONREAD as _, &mut n) };
        (rc == 0).then_some(n.max(0) as usize)
    }

    /// How many events were not read yet.
    pub(crate) fn waiting(fd: i32) -> usize {
        left(fd).unwrap_or(0) / EVENT
    }

    const EVENT: usize = std::mem::size_of::<libc::fanotify_event_metadata>();

    /// What reading from a fanotify descriptor gave.
    #[derive(Debug)]
    pub(crate) enum Next {
        /// A file, open for us, and the process.
        File(OwnedFd, i32),
        /// The kernel had no more room: some were lost.
        Lost,
        /// Nothing that can be looked at. There may be more.
        Nothing,
        /// There will be no more.
        End(std::io::Error),
    }

    /// The next event. One at a time: each brings an open file, of which
    /// there may not be many, and the kernel says that it could not open one
    /// only if that is the first it was asked for.
    pub(crate) fn next(fd: i32) -> Next {
        // SAFETY: plain numbers, for which zero is a value.
        let mut ev: libc::fanotify_event_metadata = unsafe { std::mem::zeroed() };
        // SAFETY: reading into a live record of the given length.
        let n = unsafe { libc::read(fd, std::ptr::addr_of_mut!(ev).cast(), EVENT) };
        if n < 0 {
            return not_opened(std::io::Error::last_os_error());
        }
        if ev.mask & libc::FAN_Q_OVERFLOW != 0 {
            return Next::Lost;
        }
        if n as usize != EVENT || ev.fd < 0 {
            return Next::Nothing;
        }
        // SAFETY: the kernel handed us this descriptor to close.
        Next::File(unsafe { OwnedFd::from_raw_fd(ev.fd) }, ev.pid)
    }

    /// Files that could not be looked at because of a lease on them.
    static LEASED: AtomicU64 = AtomicU64::new(0);

    /// An event is gone once it was asked for, whatever came of it. So one
    /// file that cannot be opened is no reason to stop.
    fn not_opened(e: std::io::Error) -> Next {
        match e.raw_os_error() {
            Some(libc::EBADF) => Next::End(e),
            Some(libc::EAGAIN) => {
                LEASED.fetch_add(1, Ordering::Relaxed);
                Next::Nothing
            }
            // Too many open files, or no memory: that passes. (EINVAL: not
            // expected, and not to be asked for again and again.)
            Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM | libc::EINVAL) => {
                std::thread::sleep(Duration::from_secs(1));
                Next::Lost
            }
            _ => Next::Nothing,
        }
    }

    /// Say so when files were left out for a lease, at most once an hour.
    fn report_leased() {
        static LAST: Mutex<Option<Instant>> = Mutex::new(None);
        let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|t| t.elapsed() < Duration::from_secs(3600)) {
            return;
        }
        let n = LEASED.swap(0, Ordering::Relaxed);
        if n > 0 {
            *last = Some(Instant::now());
            crate::warn!(
                "kernel events: {} files that were written, opened or started could not be \
                 looked at, because a program holds a lease on them. File servers do that, \
                 and so can somebody who has something to hide: `grep LEASE /proc/locks` \
                 shows the process ids. (This is said at most once an hour.)",
                n
            );
        }
    }

    fn fanotify_thread(fd: i32) {
        let me = std::process::id() as i32;
        let users = crate::detect::accounts::uid_names();
        loop {
            if !ready(fd, -1) {
                continue;
            }
            let (file, pid) = match next(fd) {
                Next::File(file, pid) => (file, pid),
                Next::Lost | Next::Nothing => continue,
                Next::End(e) => {
                    crate::warn!("fanotify stopped: {}", e);
                    return;
                }
            };
            let path = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            if pid == me || path.is_empty() {
                continue;
            }
            // (Asked for first: a moment later it can be gone.)
            let status = crate::util::read_lossy(format!("/proc/{}/status", pid));
            let m = std::fs::File::from(file).metadata().ok();
            let mut o = DecoyOpen {
                path,
                proc: None,
                source: "fanotify",
                pid: pid as u32,
                uids: crate::detect::accounts::uids(&status.unwrap_or_default()),
                file: m.map(|m| (m.dev(), m.ino())),
            };
            if !already_pending(&o) {
                o.proc = procs::read_proc(o.pid, &users);
                push_open(o);
            }
        }
    }

    // ---------------------------------------------------------------- status

    /// Start every source the kernel allows; one line per source for the log.
    pub fn start(cfg: &Config) -> Vec<String> {
        let mut status = Vec::new();
        match proc_connector() {
            Ok(fd) => {
                EXEC_RUNNING.store(true, Ordering::SeqCst);
                // Started first, so the file is known by the time the start is.
                let files = exec_fanotify();
                if let Ok((efd, _)) = files {
                    let c = cfg.clone();
                    std::thread::spawn(move || exec_fanotify_thread(efd, c));
                }
                let c = cfg.clone();
                std::thread::spawn(move || exec_thread(fd, c));
                let ours = connector_pids_are_ours();
                CONNECTOR_TRUSTED.store(ours, Ordering::SeqCst);
                status.push(match (ours, files) {
                    (true, Ok((_, n))) => format!(
                        "process starts: kernel events (process-events connector; program files on {} mounts via fanotify)",
                        n
                    ),
                    (true, Err(e)) => format!(
                        "process starts: kernel events (process-events connector; fanotify exec events unavailable: {})",
                        e
                    ),
                    (false, Ok((_, n))) => format!(
                        "process starts: kernel events (fanotify, {} mounts; the process-events connector reports another PID namespace's ids)",
                        n
                    ),
                    (false, Err(e)) => format!(
                        "process starts: polling every {}s (the process-events connector reports another PID namespace's ids; fanotify exec events unavailable: {})",
                        cfg.agent.interval_secs, e
                    ),
                });
            }
            // A container with a network of its own, or a kernel built without
            // the connector: fanotify can do it alone.
            Err(e) => status.push(match exec_fanotify() {
                Ok((efd, n)) => {
                    let c = cfg.clone();
                    std::thread::spawn(move || exec_fanotify_thread(efd, c));
                    format!(
                        "process starts: kernel events (fanotify, {} mounts; process-events connector unavailable: {})",
                        n, e
                    )
                }
                Err(f) => format!(
                    "process starts: polling every {}s (process-events connector unavailable: {}; fanotify exec events unavailable: {})",
                    cfg.agent.interval_secs, e, f
                ),
            }),
        }
        match Inotify::new() {
            Ok(ino) => {
                let ino = FIM.get_or_init(|| ino);
                std::thread::spawn(move || {
                    ino.run(|dir, name, _| {
                        // A user can do that all day long.
                        if crate::detect::extended::changed_at_home(dir, name) {
                            return;
                        }
                        super::fim_changed();
                        FIM_DIRTY.store(true, Ordering::SeqCst);
                        wake();
                    })
                });
                status.push("watched files: kernel events (inotify)".to_string());
            }
            Err(e) => status.push(format!(
                "watched files: every {}s (inotify unavailable: {})",
                cfg.detect.fim_interval_secs, e
            )),
        }
        if cfg.honeytokens.enabled {
            match fanotify_for_decoys() {
                Ok(fd) => {
                    let w = DECOYS.get_or_init(|| {
                        DecoyWatch::Fanotify(AtomicI32::new(fd), Mutex::new(HashSet::new()))
                    });
                    if let DecoyWatch::Fanotify(fd, _) = w {
                        let fd = fd.load(Ordering::SeqCst);
                        std::thread::spawn(move || fanotify_thread(fd));
                    }
                    status.push("decoy reads: kernel events (fanotify)".to_string());
                }
                Err(fe) => match Inotify::new() {
                    Ok(ino) => {
                        let w = DECOYS
                            .get_or_init(|| DecoyWatch::Inotify(ino, Mutex::new(HashSet::new())));
                        if let DecoyWatch::Inotify(ino, _) = w {
                            std::thread::spawn(move || {
                                let users = crate::detect::accounts::uid_names();
                                let last_walk: Mutex<Option<Instant>> = Mutex::new(None);
                                ino.run(|path, _, mask| {
                                    if mask & libc::IN_OPEN == 0 {
                                        return;
                                    }
                                    let mut o = DecoyOpen {
                                        path: path.to_string_lossy().into_owned(),
                                        source: "inotify",
                                        ..Default::default()
                                    };
                                    if touched_by_self(&o.path) || already_pending(&o) {
                                        return;
                                    }
                                    // Who has it open: a walk of /proc, so at
                                    // most once a second.
                                    o.proc = {
                                        let mut last =
                                            last_walk.lock().unwrap_or_else(|e| e.into_inner());
                                        if last.is_none_or(|t: Instant| {
                                            t.elapsed() >= Duration::from_secs(1)
                                        }) {
                                            *last = Some(Instant::now());
                                            procs::holder_of(path)
                                                .and_then(|pid| procs::read_proc(pid, &users))
                                        } else {
                                            None
                                        }
                                    };
                                    push_open(o);
                                })
                            });
                        }
                        status.push(format!(
                            "decoy reads: kernel events (inotify; fanotify unavailable: {})",
                            fe
                        ));
                    }
                    Err(e) => status.push(format!(
                        "decoy reads: access times only (fanotify: {}; inotify: {})",
                        fe, e
                    )),
                },
            }
        }
        status.extend(crate::detect::extended::start(cfg));
        status.extend(crate::detect::audit::start(cfg));
        status
    }

    /// What `start` would get, without starting anything.
    pub fn probe() -> Vec<String> {
        let mut out = Vec::new();
        out.push(match proc_connector() {
            Ok(fd) => {
                // SAFETY: closing the probe socket.
                unsafe { libc::close(fd) };
                "process starts: kernel events available".to_string()
            }
            Err(e) => match exec_fanotify() {
                Ok((efd, _)) => {
                    // SAFETY: closing the probe descriptor.
                    unsafe { libc::close(efd) };
                    format!(
                        "process starts: kernel events available from fanotify (connector: {})",
                        e
                    )
                }
                Err(f) => format!("process starts: polling only ({}; fanotify: {})", e, f),
            },
        });
        out.push(match fanotify_for_decoys() {
            Ok(fd) => {
                // SAFETY: closing the probe descriptor.
                unsafe { libc::close(fd) };
                "decoy reads: fanotify available".to_string()
            }
            Err(e) => format!("decoy reads: inotify fallback (fanotify: {})", e),
        });
        out.extend(crate::detect::audit::probe());
        out
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_backup_hides_nobody_who_opens_a_decoy() {
            let open = |pid: u32, uids: &[u32]| DecoyOpen {
                path: "/x".into(),
                pid,
                uids: uids.into(),
                ..Default::default()
            };
            let mut q = vec![open(1, &[0; 4])];
            assert!(is_waiting(&q, &open(2, &[0; 4])), "root again");
            assert!(!is_waiting(&q, &open(2, &[33; 4])));
            let y = |file: Option<(u64, u64)>| DecoyOpen {
                path: "/y".into(),
                file,
                ..open(2, &[0; 4])
            };
            assert!(!is_waiting(&q, &y(None)) && !is_waiting(&q, &y(Some((1, 7)))));
            q[0].file = Some((1, 7));
            assert!(is_waiting(&q, &y(Some((1, 7)))), "by another name");
            // Gone before it could be looked at: a few of those.
            for pid in 10..18 {
                assert!(!is_waiting(&q, &open(pid, &[])));
                q.push(open(pid, &[]));
                assert!(is_waiting(&q, &open(pid, &[])));
            }
            assert!(is_waiting(&q, &open(18, &[])));
            // (inotify names nobody.)
            assert!(!is_waiting(&[], &open(0, &[])));
            assert!(is_waiting(&[open(0, &[])], &open(0, &[])));
            // One who has thousands of accounts leaves room for other decoys.
            for uid in 100_000..101_000 {
                let o = open(1, &[uid; 4]);
                if !is_waiting(&q, &o) {
                    q.push(o);
                }
            }
            assert_eq!(q.len(), 16);
        }

        fn exec_pids(buf: &[u8]) -> Vec<u32> {
            proc_events(buf).filter_map(execd).collect()
        }

        fn exec_datagram(pid: u32, at: usize) -> Vec<u8> {
            let mut ev = vec![0u8; at + 8];
            ev[0..4].copy_from_slice(&PROC_EVENT_EXEC.to_ne_bytes());
            ev[at..at + 4].copy_from_slice(&pid.to_ne_bytes());
            ev[at + 4..at + 8].copy_from_slice(&pid.to_ne_bytes());
            let total = NLMSG_HDR + CN_MSG + ev.len();
            let mut m = Vec::new();
            m.extend_from_slice(&(total as u32).to_ne_bytes());
            m.extend_from_slice(&[0u8; 12]);
            m.extend_from_slice(&CN_IDX_PROC.to_ne_bytes());
            m.extend_from_slice(&CN_VAL_PROC.to_ne_bytes());
            m.extend_from_slice(&[0u8; 8]);
            m.extend_from_slice(&(ev.len() as u16).to_ne_bytes());
            m.extend_from_slice(&[0u8; 2]);
            m.extend_from_slice(&ev);
            m
        }

        #[test]
        fn a_loader_that_was_started_by_itself() {
            let mut l = Loaders::default();
            let ld = "/lib/ld-linux-x86-64.so.2";
            // A program and its loader; then the loader alone.
            l.program(7, true);
            assert!(!l.alone(7, 1, ld));
            assert!(l.alone(7, 1, ld));
            assert!(l.alone(8, 1, ld), "the first that is heard of it");
            // A script: what runs it needs one, and only that.
            l.program(9, false);
            l.program(9, true);
            assert!(!l.alone(9, 1, ld));
            // A program that needs none, and then the loader.
            l.program(9, false);
            assert!(l.alone(9, 1, ld));
            // On an overlay each is reported twice.
            l.program(10, true);
            assert!(!l.alone(10, 1, ld) && !l.alone(10, 2, ld));
            assert!(l.alone(11, 1, ld) && !l.alone(11, 2, ld));
            for pid in 100..5000 {
                l.program(pid, true);
            }
            assert_eq!(l.due.len(), 256);
        }

        #[test]
        fn which_programs_need_a_loader() {
            let elf = |wide: bool, big: bool, kinds: &[u32]| {
                let mut h = vec![0u8; 256];
                h[..4].copy_from_slice(b"\x7fELF");
                h[4] = 1 + u8::from(wide);
                h[5] = 1 + u8::from(big);
                let mut put = |at: usize, len: usize, n: u64| {
                    let b = n.to_be_bytes()[8 - len..].to_vec();
                    let b: Vec<u8> = if big {
                        b
                    } else {
                        b.into_iter().rev().collect()
                    };
                    h[at..at + len].copy_from_slice(&b);
                };
                let (first, size) = if wide { (64, 56) } else { (52, 32) };
                match wide {
                    true => put(32, 8, first),
                    false => put(28, 4, first),
                }
                put(if wide { 54 } else { 42 }, 2, size);
                put(if wide { 56 } else { 44 }, 2, kinds.len() as u64);
                for (i, k) in kinds.iter().enumerate() {
                    put((first + i as u64 * size) as usize, 4, (*k).into());
                }
                h
            };
            for (wide, big) in [(true, false), (false, false), (false, true), (true, true)] {
                assert!(needs_loader(&elf(wide, big, &[6, 3, 1])));
                assert!(!needs_loader(&elf(wide, big, &[1, 1, 4])));
                assert!(!needs_loader(&elf(wide, big, &[0x7000_0003, 1])));
            }
            // The list lies elsewhere, or the file is cut: taken for one.
            let mut far = elf(true, false, &[6, 3]);
            far[34] = 9;
            assert!(needs_loader(&far) && needs_loader(&far[..20]));
            assert!(!needs_loader(b"#!/bin/sh\n") && !needs_loader(b""));
        }

        #[test]
        fn exec_events_old_and_new_layouts() {
            assert_eq!(exec_pids(&exec_datagram(4242, 16)), vec![4242]);
            assert_eq!(
                exec_pids(&exec_datagram(4243, 24)),
                vec![4243],
                "pre-2.6.19 timespec"
            );
            let mut two = exec_datagram(7, 16);
            two.extend(exec_datagram(8, 16));
            assert_eq!(exec_pids(&two), vec![7, 8]);
            assert!(exec_pids(&[1, 2, 3]).is_empty());
            let mut fork = exec_datagram(9, 16);
            fork[NLMSG_HDR + CN_MSG] = 1; // PROC_EVENT_FORK
            assert!(exec_pids(&fork).is_empty());
        }

        #[test]
        fn who_started_a_process_that_runs_nothing_of_its_own() {
            let event = |parent: [u32; 2], child: [u32; 2]| {
                let mut ev = vec![0u8; 32];
                ev[..4].copy_from_slice(&PROC_EVENT_FORK.to_ne_bytes());
                for (i, v) in parent.iter().chain(&child).enumerate() {
                    ev[16 + 4 * i..20 + 4 * i].copy_from_slice(&v.to_ne_bytes());
                }
                ev
            };
            // Started by a thread of 100.
            assert_eq!(forked(&event([101, 100], [200, 200])), Some((200, 100)));
            assert_eq!(forked(&event([100, 100], [201, 100])), None, "a thread");
            assert_eq!(forked(&event([5, 0], [100, 100])), None, "before 2.6.19");
            assert_eq!(forked(&event([1, 1], [2, 2])[..28]), None);
            assert_eq!(forked(&[]), None);

            let (mut f, t) = (Forks::default(), Instant::now());
            f.note(200, 100, t);
            f.note(201, 200, t);
            assert_eq!(f.of(200, t), Some((100, 0)));
            assert_eq!(f.of(201, t), Some((200, 0)));
            assert_eq!(f.of(100, t), None);
            assert_eq!(f.of(200, t + Forks::FOR), None, "long ago");
            f.runs(200);
            f.runs(100);
            assert_eq!(f.of(200, t), Some((100, 1)), "its own program now");
            f.note(200, 300, t);
            assert_eq!(f.of(200, t), Some((300, 0)), "the number came round");
            f.forget();
            assert_eq!(f.of(200, t), None);
            for n in 0..2 * Forks::MOST as u32 {
                f.note(1000 + n, 1, t);
            }
            assert_eq!(f.0.len(), Forks::MOST);
        }

        /// (Only where the kernel lets the test listen: as root with
        /// CAP_SYS_ADMIN.)
        #[test]
        fn looking_at_a_file_neither_shows_nor_waits() {
            let Ok(fd) = fanotify() else {
                return;
            };
            let d = std::env::temp_dir().join(format!("tripvex-next-{}", std::process::id()));
            std::fs::create_dir_all(&d).unwrap();
            let c = CString::new(d.to_str().unwrap()).unwrap();
            let what = libc::FAN_CLOSE_WRITE | libc::FAN_EVENT_ON_CHILD;
            // SAFETY: a NUL-terminated path on a descriptor owned here.
            let rc = unsafe {
                libc::fanotify_mark(fd, libc::FAN_MARK_ADD, what, libc::AT_FDCWD, c.as_ptr())
            };
            assert_eq!(rc, 0);
            let read = || match next(fd) {
                Next::File(f, pid) => {
                    assert_eq!(pid, std::process::id() as i32);
                    let mut b = [0u8; 8];
                    // SAFETY: into a buffer of the given length.
                    let n = unsafe { libc::pread(f.as_raw_fd(), b.as_mut_ptr().cast(), 8, 0) };
                    Some(b[..n as usize].to_vec())
                }
                Next::Nothing => None,
                other => panic!("{:?}", other),
            };
            // A decoy: its access time is how its own agent notices a reader.
            let decoy = d.join("decoy");
            std::fs::write(&decoy, "one").unwrap();
            let long_ago = std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
            let day = Duration::from_secs(86_400);
            let times = std::fs::FileTimes::new()
                .set_accessed(long_ago)
                .set_modified(long_ago + day);
            let f = std::fs::File::options().write(true).open(&decoy).unwrap();
            f.set_times(times).unwrap();
            drop(f);
            assert!(ready(fd, 1000));
            assert_eq!(read().as_deref(), Some(&b"one"[..]));
            let read_at = std::fs::metadata(&decoy).unwrap().accessed().unwrap();
            assert_eq!(read_at, long_ago);
            // Somebody holds a lease on the next, and one more comes after it.
            let leased = std::fs::File::create(d.join("leased")).unwrap();
            drop(leased);
            let leased = std::fs::File::open(d.join("leased")).unwrap();
            // SAFETY: on a descriptor that stays open.
            let rc = unsafe {
                libc::signal(libc::SIGIO, libc::SIG_IGN);
                libc::fcntl(leased.as_raw_fd(), libc::F_SETLEASE, libc::F_WRLCK)
            };
            assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
            std::fs::write(d.join("after"), "two").unwrap();
            let began = Instant::now();
            let before = LEASED.load(Ordering::Relaxed);
            assert_eq!(read(), None);
            assert_eq!(LEASED.load(Ordering::Relaxed), before + 1);
            assert_eq!(read().as_deref(), Some(&b"two"[..]));
            assert!(began.elapsed() < Duration::from_secs(5));
            assert!(!ready(fd, 0));
            // SAFETY: closing what was opened above.
            unsafe { libc::close(fd) };
            std::fs::remove_dir_all(&d).unwrap();
        }

        #[test]
        fn the_loader_is_not_the_program() {
            assert!(is_loader("/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"));
            assert!(is_loader("/lib/ld-musl-x86_64.so.1"));
            assert!(is_loader("/lib/ld.so.1"));
            assert!(!is_loader("/dev/shm/ld-helper"));
            assert!(!is_loader("/usr/bin/bash"));
        }

        #[test]
        fn listen_message_layout() {
            let m = listen_message(1);
            assert_eq!(m.len(), 40);
            assert_eq!(u32_at(&m, 0), Some(40));
            assert_eq!(u32_at(&m, 16), Some(CN_IDX_PROC));
            assert_eq!(u32_at(&m, 36), Some(PROC_CN_MCAST_LISTEN));
        }
    }
}
