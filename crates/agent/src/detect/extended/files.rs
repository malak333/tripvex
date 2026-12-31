//! What the kernel says about files as they are written and opened
//! (fanotify), and by whom.
//!
//! Every file that is closed after writing is reported here, from every local
//! file system. That can be thousands a second, so the thread that hears of
//! them decides at once, by the name and the first few kilobytes, whether a
//! file is of any interest.

use super::places::{self, Places, LOCAL};
use super::{encryption, secrets, web};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Something the next pass should look at.
#[derive(Debug)]
pub enum Event {
    Script(web::Written),
    Scrambled(encryption::Item),
    /// A program was written.
    Program(PathBuf),
    Secret(secrets::Opened),
}

/// Mount points to listen on, from /proc/self/mounts.
fn mounts(text: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        let (Some(dir), Some(ty)) = (f.get(1), f.get(2)) else {
            continue;
        };
        let dir = PathBuf::from(places::unescaped(dir));
        // The layers of containers lie on a file system of the host, which
        // reports the same files.
        let layer = *ty == "overlay" && dir != Path::new("/") && dir.starts_with("/var/lib")
            || dir.to_string_lossy().contains("/containers/");
        let own = ["/proc", "/sys", "/dev", "/run"]
            .iter()
            .any(|d| dir.starts_with(d));
        if LOCAL.contains(ty)
            && !layer
            && (!own || dir == Path::new("/dev/shm"))
            && !out.contains(&dir)
        {
            out.push(dir);
        }
    }
    out
}

/// The mounts as they were a moment ago: they are asked for with every event
/// of some kinds.
fn places() -> Places {
    static LAST: Mutex<Option<(Instant, Places)>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    match &*last {
        Some((at, p)) if at.elapsed() < Duration::from_secs(10) => p.clone(),
        _ => {
            let p = Places::now();
            *last = Some((Instant::now(), p.clone()));
            p
        }
    }
}

const GONE: &[u8] = b" (deleted)";

/// The path of an open file or a running program, from what its link below
/// /proc says. `None`: it has none any more.
///
/// The kernel adds " (deleted)" to the name of a file that is gone. Anyone can
/// give a file a name that ends like that, so what counts is whether this very
/// file is there under it. `of`: its device and inode, from the descriptor or
/// from `metadata` of the link.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn real_name(link: &Path, of: (u64, u64)) -> Option<PathBuf> {
    if !link.is_absolute() {
        return None;
    }
    if !link.as_os_str().as_encoded_bytes().ends_with(GONE) {
        return Some(link.to_path_buf());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if places().near(Path::new("/"), link) {
            let m = places::stat(link).ok()?;
            return ((m.dev(), m.ino()) == of).then(|| link.to_path_buf());
        }
    }
    let _ = of;
    None
}

/// Whose share of a queue something is. A user with a range of ids to hand
/// out (/etc/subuid), or root in a container, can pose as thousands of others:
/// so of those, some share one.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn share(user: &str) -> String {
    let (inside, id) = match user.strip_prefix("container-uid:") {
        Some(id) => (true, id),
        None => (false, user),
    };
    match id.parse::<u32>() {
        Ok(n) if inside => format!("container {}", n % 64),
        Ok(n) if n >= 1 << 16 => format!("{}-{}", n >> 16, n % 64),
        _ => user.into(),
    }
}

/// Events of one kind that wait for the next pass, bounded in memory (and so
/// in number: see `EACH`). When there is no more room, the user with the most
/// in it gives up something: the oldest from the program with the most. So
/// nobody can push out what others did.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct Queue<T> {
    max: usize,
    bytes: usize,
    /// How many there were, ever: their order.
    came: u64,
    /// By user and program.
    waiting: BTreeMap<(String, String), Share<T>>,
}

struct Share<T> {
    bytes: usize,
    items: VecDeque<(u64, usize, T)>,
}

/// What an event counts for, besides its size.
const EACH: usize = 1024;
/// Programs that are told apart per user: a user can make up any number.
const PROGRAMS: usize = 16;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl<T> Queue<T> {
    const fn new(max: usize) -> Self {
        Queue {
            max,
            bytes: 0,
            came: 0,
            waiting: BTreeMap::new(),
        }
    }

    /// Returns how many had to go.
    fn push(&mut self, user: &str, program: &str, item: T, size: usize) -> u64 {
        let size = size + EACH;
        let mut key = (share(user), program.to_string());
        if !self.waiting.contains_key(&key) {
            let of_user = self.waiting.range((key.0.clone(), String::new())..);
            if of_user.take_while(|(k, _)| k.0 == key.0).count() >= PROGRAMS {
                key.1 = String::new();
            }
        }
        let to = self.waiting.entry(key).or_insert_with(|| Share {
            bytes: 0,
            items: VecDeque::new(),
        });
        to.items.push_back((self.came, size, item));
        to.bytes += size;
        self.came += 1;
        self.bytes += size;
        let mut dropped = 0;
        while self.bytes > self.max {
            let Some(key) = self.most() else {
                break;
            };
            let Some(from) = self.waiting.get_mut(&key) else {
                break;
            };
            if let Some((_, size, _)) = from.items.pop_front() {
                from.bytes -= size;
                self.bytes -= size;
                dropped += 1;
            }
            if from.items.is_empty() {
                self.waiting.remove(&key);
            }
        }
        dropped
    }

    /// Of the user with the most in it, the program with the most.
    fn most(&self) -> Option<(String, String)> {
        // (user, all of the user's, the largest share, whose that is)
        let mut users: Vec<(&str, usize, usize, &(String, String))> = Vec::new();
        for (k, s) in &self.waiting {
            match users.last_mut().filter(|u| u.0 == k.0) {
                Some(u) => {
                    u.1 += s.bytes;
                    if s.bytes > u.2 {
                        (u.2, u.3) = (s.bytes, k);
                    }
                }
                None => users.push((&k.0, s.bytes, s.bytes, k)),
            }
        }
        users.iter().max_by_key(|u| u.1).map(|u| u.3.clone())
    }

    /// All of it, in the order it came.
    fn take(&mut self) -> Vec<T> {
        self.bytes = 0;
        let mut all: Vec<(u64, usize, T)> = std::mem::take(&mut self.waiting)
            .into_values()
            .flat_map(|s| s.items)
            .collect();
        all.sort_unstable_by_key(|(n, _, _)| *n);
        all.into_iter().map(|(_, _, i)| i).collect()
    }
}

/// So many events that wait in the kernel are more than usual. (It has room
/// for 16384, and then drops what comes next, whoever did it.)
const BEHIND: usize = 4096;

/// While more comes in than can be looked at, only every so many of the files
/// of the user who owns most of them is looked at: that is quick, and leaves
/// time for what others do. All of root's are.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Default)]
struct Crowd {
    /// Lately, by owner.
    seen: BTreeMap<u32, u32>,
    all: u32,
    until_asked: u32,
    behind: bool,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl Crowd {
    /// Is there no time for this file? `waiting`: events not read yet.
    fn skip(&mut self, owner: u32, waiting: impl FnOnce() -> usize) -> bool {
        if self.until_asked == 0 {
            self.until_asked = 256;
            self.behind = waiting() > BEHIND;
        }
        self.until_asked -= 1;
        if self.all >= 4096 {
            self.seen.retain(|_, n| {
                *n /= 2;
                *n > 0
            });
            self.all = self.seen.values().sum();
        }
        self.all += 1;
        // (A range of ids can be one user's: see `share`.)
        let whose = match owner >> 16 {
            0 => owner,
            range => (1 << 16) + range,
        };
        let n = self.seen.entry(whose).or_default();
        *n += 1;
        self.behind && owner != 0 && *n > self.all / 2 && !n.is_multiple_of(16)
    }
}

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(not(target_os = "linux"))]
mod other {
    use super::*;

    pub fn take() -> Vec<Event> {
        Vec::new()
    }
    pub fn lost() -> u64 {
        0
    }
    pub fn covers(_dir: &Path) -> bool {
        false
    }
    pub fn mark_file_systems() -> Result<usize, String> {
        Err("not available".into())
    }
    pub fn mark_secrets(_files: &[std::sync::Arc<secrets::Watched>]) {}
    pub fn hears_opens() -> bool {
        false
    }
    pub fn listening() -> bool {
        false
    }
    pub fn program_of(_pid: u32) -> String {
        String::new()
    }
    pub fn account_check(_pid: u32) -> Option<String> {
        None
    }
}

#[cfg(not(target_os = "linux"))]
pub use other::*;

#[cfg(target_os = "linux")]
mod linux {
    use super::super::places::{at_once, held};
    use super::super::programs;
    use super::*;
    use crate::config::Config;
    use crate::detect::{kevents, proc_size, procs};
    use std::cell::Cell;
    use std::collections::HashMap;
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
    use std::sync::{Arc, OnceLock};
    use tripvex_common::ProcInfo;

    use secrets::Watched;

    /// One for each kind, so that many of one kind cost the others nothing.
    struct Queues {
        scripts: Queue<Event>,
        scrambled: Queue<Event>,
        programs: Queue<Event>,
        secrets: Queue<Event>,
        hashes: Queue<Event>,
    }

    static EVENTS: Mutex<Queues> = Mutex::new(Queues {
        scripts: Queue::new(16 << 20),
        scrambled: Queue::new(8 << 20),
        programs: Queue::new(4 << 20),
        secrets: Queue::new(4 << 20),
        hashes: Queue::new(4 << 20),
    });
    static LOST: AtomicU64 = AtomicU64::new(0);
    static WRITES: AtomicI32 = AtomicI32::new(-1);
    static OPENS: AtomicI32 = AtomicI32::new(-1);
    /// Mount points whose file system is reported on whole, also as other
    /// mount namespaces see it (Linux 4.20 and later).
    static WHOLE: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    /// As many as the service is given by its unit.
    const OPEN_FILES: u64 = 65536;

    pub fn take() -> Vec<Event> {
        let mut q = EVENTS.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = q.scripts.take();
        out.extend(q.scrambled.take());
        out.extend(q.programs.take());
        out.extend(q.secrets.take());
        // Last, so that none of the others takes their place after this.
        out.extend(q.hashes.take());
        drop(q);
        // The report of a start can come after that of what the program did.
        out.iter_mut()
            .rev()
            .filter_map(by_of)
            .filter(|p| p.exe.is_empty())
            .take(1000)
            .for_each(name);
        out
    }

    fn by_of(e: &mut Event) -> Option<&mut ProcInfo> {
        match e {
            Event::Script(w) => Some(&mut w.by),
            Event::Scrambled(i) => Some(&mut i.by),
            Event::Secret(o) => Some(&mut o.by),
            Event::Program(_) => None,
        }
    }

    /// What a process that is gone had started, if anybody was told.
    fn name(p: &mut ProcInfo) {
        p.exe = kevents::exec_path(p.pid).unwrap_or_default();
        p.name = crate::util::basename(&p.exe).to_string();
    }

    /// Events there was no more room for, here or in the kernel, since the
    /// last call.
    pub fn lost() -> u64 {
        LOST.swap(0, Ordering::Relaxed)
    }

    thread_local! {
        /// The event this thread is looking at: which process it was, and who
        /// owns the file.
        static ABOUT: Cell<(u32, u32)> = const { Cell::new((0, 0)) };
    }

    fn push(e: Event) {
        let mut size = 0;
        let by = match &e {
            Event::Script(w) => {
                size += w.size();
                Some(&w.by)
            }
            Event::Scrambled(i) => {
                size += i.size();
                Some(&i.by)
            }
            Event::Program(p) => {
                size += p.as_os_str().len();
                None
            }
            Event::Secret(o) => {
                size += o.other.len();
                Some(&o.by)
            }
        };
        if by.is_some_and(own_program) {
            return;
        }
        size += by.map_or(0, proc_size);
        let (pid, owner) = ABOUT.get();
        let user = match by {
            Some(p) if !p.user.is_empty() => p.user.clone(),
            // It is gone. People mostly write and read what is theirs.
            Some(_) => format!("file of {}", share(&owner.to_string())),
            None => user_of(pid).unwrap_or_else(|| owner.to_string()),
        };
        let program = by.map(|p| p.exe.clone()).unwrap_or_default();
        let mut q = EVENTS.lock().unwrap_or_else(|e| e.into_inner());
        let to = match &e {
            Event::Script(_) => &mut q.scripts,
            Event::Scrambled(_) => &mut q.scrambled,
            Event::Program(_) => &mut q.programs,
            // Nobody but root and the programs that check passwords can open
            // these, so nobody else can fill their queue.
            Event::Secret(o) if o.file.kind == "hashes" => &mut q.hashes,
            Event::Secret(_) => &mut q.secrets,
        };
        let dropped = to.push(&user, &program, e, size);
        drop(q);
        LOST.fetch_add(dropped, Ordering::Relaxed);
    }

    /// As in `procs::read_proc`, but for the one thing.
    fn user_of(pid: u32) -> Option<String> {
        static OWN: OnceLock<Option<PathBuf>> = OnceLock::new();
        let ns = |pid: &str| std::fs::read_link(format!("/proc/{}/ns/pid", pid)).ok();
        let pid = pid.to_string();
        let uid = std::fs::metadata(format!("/proc/{}", pid)).ok()?.uid();
        let inside = ns(&pid).is_some_and(|n| Some(n) != *OWN.get_or_init(|| ns("self")));
        Some(if inside {
            format!("container-uid:{}", uid)
        } else {
            uid.to_string()
        })
    }

    /// Is this the agent's own program, such as `tripvex-agent check` next to
    /// the service? By the file: anyone can take the name.
    fn own_program(p: &ProcInfo) -> bool {
        static OWN: OnceLock<Option<((u64, u64), String)>> = OnceLock::new();
        let own = OWN.get_or_init(|| {
            let exe = std::fs::read_link("/proc/self/exe").ok()?;
            let name = crate::util::basename(&exe.to_string_lossy()).to_string();
            Some((at_once(Path::new("/proc/self/exe"))?.id, name))
        });
        let Some((own, name)) = own else {
            return false;
        };
        // The name first: asking for the file costs more.
        let running = || at_once(Path::new(&format!("/proc/{}/exe", p.pid)));
        let named = || held(Path::new(&p.exe)).ok()?.quick();
        crate::util::basename(&p.exe) == name
            && places().near(Path::new("/"), Path::new(&p.exe))
            && running().or_else(named).is_some_and(|f| f.id == *own)
    }

    /// Are writes below this directory reported, whoever makes them?
    pub fn covers(dir: &Path) -> bool {
        let whole = WHOLE.lock().unwrap_or_else(|e| e.into_inner());
        if whole.is_empty() || WRITES.load(Ordering::Relaxed) < 0 {
            return false;
        }
        let text = crate::util::read_lossy("/proc/self/mounts").unwrap_or_default();
        let on = text
            .lines()
            .filter_map(|l| l.split(' ').nth(1))
            .map(|d| PathBuf::from(places::unescaped(d)))
            .filter(|m| dir.starts_with(m))
            .max_by_key(|m| m.components().count());
        on.is_some_and(|m| whole.contains(&m))
    }

    /// Listen on every local file system, also those mounted since the last
    /// call. Returns how many there are.
    pub fn mark_file_systems() -> Result<usize, String> {
        let fd = WRITES.load(Ordering::Relaxed);
        if fd < 0 {
            return Err("not available".into());
        }
        let text = crate::util::read_lossy("/proc/self/mounts").unwrap_or_default();
        let mut whole = Vec::new();
        let (mut n, mut err) = (0, String::from("no local file system"));
        for dir in mounts(&text) {
            let Ok(c) = CString::new(dir.as_os_str().as_bytes()) else {
                continue;
            };
            let mark = |what: libc::c_uint| {
                // SAFETY: a NUL-terminated path on a descriptor kept open.
                unsafe {
                    libc::fanotify_mark(
                        fd,
                        libc::FAN_MARK_ADD | what,
                        libc::FAN_CLOSE_WRITE,
                        libc::AT_FDCWD,
                        c.as_ptr(),
                    )
                }
            };
            if mark(libc::FAN_MARK_FILESYSTEM) == 0 {
                whole.push(dir);
                n += 1;
            } else if mark(libc::FAN_MARK_MOUNT) == 0 {
                n += 1;
            } else {
                err = std::io::Error::last_os_error().to_string();
            }
        }
        *WHOLE.lock().unwrap_or_else(|e| e.into_inner()) = whole;
        if n == 0 {
            return Err(err);
        }
        Ok(n)
    }

    /// Is anything told when a credential file is opened?
    pub fn hears_opens() -> bool {
        OPENS.load(Ordering::Relaxed) >= 0
    }

    /// The program that this process was, as far as that is known by now.
    pub fn program_of(pid: u32) -> String {
        kevents::exec_path(pid).unwrap_or_default()
    }

    /// Older kernels do not say which program a process starts, and those that
    /// look up accounts are gone too soon to be asked. But whoever starts one
    /// opens its file.
    fn account_checks() -> Vec<Arc<Watched>> {
        if kevents::names_programs() {
            return Vec::new();
        }
        let dirs = ["/usr/sbin", "/sbin", "/usr/bin"].iter().map(Path::new);
        dirs.flat_map(|d| secrets::ACCOUNT_CHECKS.iter().map(|n| d.join(n)))
            .filter_map(|path| {
                let real = std::fs::canonicalize(&path).ok()?;
                let m = std::fs::symlink_metadata(&real).ok()?;
                let roots = m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0;
                roots.then(|| {
                    Arc::new(Watched {
                        path,
                        id: (m.dev(), m.ino()),
                        real,
                        kind: ACCOUNT_CHECK,
                    })
                })
            })
            .collect()
    }
    const ACCOUNT_CHECK: &str = "account check";

    /// Who opened one of these lately.
    static CHECKED: Mutex<VecDeque<(u32, String, Instant)>> = Mutex::new(VecDeque::new());

    /// The program for looking up accounts that this process opened just now.
    pub fn account_check(pid: u32) -> Option<String> {
        let all = CHECKED.lock().unwrap_or_else(|e| e.into_inner());
        let new = |at: &Instant| at.elapsed() < Duration::from_secs(10);
        let of_it = all.iter().rfind(|(p, _, at)| *p == pid && new(at));
        of_it.map(|(_, path, _)| path.clone())
    }

    /// The files whose opening is reported, by device and inode.
    static SECRETS: Mutex<Option<Arc<Listed>>> = Mutex::new(None);
    /// Files that left the list and could not be found any more: gone, or only
    /// moved, and still marked then.
    static STRAY: AtomicU64 = AtomicU64::new(0);
    type Id = (u64, u64);
    type Listed = HashMap<Id, Arc<Watched>>;

    fn listed() -> Arc<Listed> {
        let all = SECRETS.lock().unwrap_or_else(|e| e.into_inner());
        all.clone().unwrap_or_default()
    }

    /// Report when one of these is opened, and no longer when others are. The
    /// mark is on the file: one that takes its place has to be marked again.
    /// (Marking one twice does no harm.)
    pub fn mark_secrets(files: &[Arc<Watched>]) {
        static WARNED: Mutex<Option<Instant>> = Mutex::new(None);
        let fd = OPENS.load(Ordering::Relaxed);
        if fd < 0 {
            return;
        }
        let checks = account_checks();
        let files = || files.iter().chain(&checks);
        let new: Listed = files().map(|f| (f.id, f.clone())).collect();
        let old = listed();
        for (_, f) in old.iter().filter(|(id, _)| !new.contains_key(id)) {
            if !matches!(mark_file(fd, libc::FAN_MARK_REMOVE, f), Ok(true)) {
                STRAY.fetch_add(1, Ordering::Relaxed);
            }
        }
        *SECRETS.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(new));
        // The kernel allows only so many marks. Whoever moves files about in
        // their home must not use them up.
        if STRAY.load(Ordering::Relaxed) > 200 {
            STRAY.store(0, Ordering::Relaxed);
            // SAFETY: a NUL-terminated path on a descriptor kept open.
            unsafe {
                libc::fanotify_mark(
                    fd,
                    libc::FAN_MARK_FLUSH,
                    libc::FAN_OPEN,
                    libc::AT_FDCWD,
                    c"/".as_ptr(),
                )
            };
        }
        let mut failed: Vec<(&Path, std::io::Error)> = Vec::new();
        for f in files() {
            match mark_file(fd, libc::FAN_MARK_ADD, f) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => failed.push((&f.path, e)),
                _ => {}
            }
        }
        let mut warned = WARNED.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((path, e)) = failed.first() {
            if warned.is_none_or(|t| t.elapsed() > Duration::from_secs(3600)) {
                *warned = Some(Instant::now());
                crate::warn!(
                    "credential reads: {} files cannot be watched, {} among them ({}). See fs.fanotify.max_user_marks if there is no space",
                    failed.len(),
                    path.display(),
                    e
                );
            }
        }
    }

    /// Set or take away a mark, if this file is still where it was found.
    fn mark_file(fd: i32, what: libc::c_uint, f: &Watched) -> std::io::Result<bool> {
        // Between looking and marking, the owner of the directory can put a
        // link there. So take hold of the file first, without opening it.
        let held = held(&f.real)?;
        let m = held.metadata()?;
        if (m.dev(), m.ino()) != f.id {
            return Ok(false);
        }
        let path = CString::new(held.path().as_os_str().as_bytes())?;
        let what = match held.is_open() {
            true => what,
            false => what | libc::FAN_MARK_DONT_FOLLOW,
        };
        // SAFETY: a NUL-terminated path on a descriptor kept open.
        let r =
            unsafe { libc::fanotify_mark(fd, what, libc::FAN_OPEN, libc::AT_FDCWD, path.as_ptr()) };
        if r != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(true)
    }

    /// Does one of the listeners here run? Only with rules of the extended
    /// profile.
    pub fn listening() -> bool {
        [&WRITES, &OPENS]
            .iter()
            .any(|fd| fd.load(Ordering::Relaxed) >= 0)
    }

    pub fn start_writes(cfg: &Config, want: Want) -> String {
        crate::util::allow_open_files(OPEN_FILES);
        let fd = match kevents::fanotify() {
            Ok(fd) => fd,
            Err(e) => return format!("written files: not watched (fanotify unavailable: {})", e),
        };
        WRITES.store(fd, Ordering::Relaxed);
        match mark_file_systems() {
            Ok(n) => {
                let cfg = cfg.clone();
                std::thread::spawn(move || writes(fd, &cfg, want));
                let whole = WHOLE.lock().unwrap_or_else(|e| e.into_inner()).len();
                let part = if whole == n {
                    ""
                } else {
                    "; not those a service writes in a mount namespace of its own"
                };
                format!(
                    "written files: kernel events (fanotify, {} file systems{})",
                    n, part
                )
            }
            Err(e) => {
                WRITES.store(-1, Ordering::Relaxed);
                // SAFETY: closing the descriptor opened above.
                unsafe { libc::close(fd) };
                format!("written files: not watched (fanotify: {})", e)
            }
        }
    }

    pub fn start_opens() -> String {
        crate::util::allow_open_files(OPEN_FILES);
        match kevents::fanotify() {
            Ok(fd) => {
                OPENS.store(fd, Ordering::Relaxed);
                std::thread::spawn(move || opens(fd));
                "credential reads: kernel events (fanotify)".into()
            }
            Err(e) => format!(
                "credential reads: not watched (fanotify unavailable: {})",
                e
            ),
        }
    }

    /// Which rules need what is written.
    #[derive(Clone, Copy, Debug)]
    pub struct Want {
        pub scripts: bool,
        pub encryption: bool,
        pub programs: bool,
    }

    /// Read events for ever. `each` gets the open file (always a regular one)
    /// and who did it. While something waits, `pause` says how many
    /// milliseconds it can (else -1), and `each` is called without a file
    /// about that often, however many events there are.
    fn listen(
        fd: i32,
        mut each: impl FnMut(Option<(OwnedFd, u32)>),
        mut pause: impl FnMut() -> i32,
    ) {
        let me = std::process::id() as i32;
        let mut looked = Instant::now();
        let mut crowd = Crowd::default();
        loop {
            let wait = pause();
            let ready = kevents::ready(fd, wait);
            if wait >= 0 {
                let often = Duration::from_millis(wait.min(100) as u64);
                if !ready || looked.elapsed() >= often {
                    looked = Instant::now();
                    let _hangs = crate::util::at_work();
                    each(None);
                }
            }
            if !ready {
                continue;
            }
            let (file, pid) = match kevents::next(fd) {
                kevents::Next::File(file, pid) => (file, pid),
                kevents::Next::Lost => {
                    LOST.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                kevents::Next::Nothing => continue,
                kevents::Next::End(e) => {
                    crate::warn!("fanotify stopped: {}", e);
                    return;
                }
            };
            if pid == me || pid <= 0 {
                continue;
            }
            let _hangs = crate::util::at_work();
            let Some(s) = stat(&file).filter(|s| s.st_mode & libc::S_IFMT == libc::S_IFREG) else {
                continue;
            };
            if crowd.skip(s.st_uid, || kevents::waiting(fd)) {
                LOST.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            ABOUT.set((pid as u32, s.st_uid));
            each(Some((file, pid as u32)));
        }
    }

    fn stat(f: &impl AsRawFd) -> Option<libc::stat> {
        // SAFETY: plain numbers, for which zero is a value.
        let mut s: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: an open descriptor and a live record.
        (unsafe { libc::fstat(f.as_raw_fd(), &mut s) } == 0).then_some(s)
    }

    /// Where an open file is now, if it still has a name.
    fn path_of(f: &impl AsRawFd) -> Option<PathBuf> {
        let p = std::fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd())).ok()?;
        if !p.as_os_str().as_bytes().ends_with(GONE) {
            return p.is_absolute().then_some(p);
        }
        let s = stat(f).filter(|s| s.st_nlink > 0)?;
        real_name(&p, (s.st_dev, s.st_ino))
    }

    /// Who did it, read now or a moment ago: it can be gone already.
    struct Who {
        users: HashMap<u32, String>,
        at: Instant,
        last: VecDeque<Known>,
    }

    struct Known {
        p: ProcInfo,
        exe: Option<PathBuf>,
        at: Instant,
    }

    impl Who {
        fn new() -> Who {
            Who {
                users: crate::detect::accounts::uid_names(),
                at: Instant::now(),
                last: VecDeque::new(),
            }
        }

        fn is(&mut self, pid: u32) -> ProcInfo {
            if self.at.elapsed() > Duration::from_secs(60) {
                self.users = crate::detect::accounts::uid_names();
                self.at = Instant::now();
            }
            // (It can have become another program since.)
            let exe = std::fs::read_link(format!("/proc/{}/exe", pid)).ok();
            let known = |k: &&Known| {
                k.p.pid == pid
                    && k.at.elapsed() < Duration::from_secs(1)
                    && (exe.is_none() || k.exe == exe)
            };
            if let Some(k) = self.last.iter().rev().find(known) {
                return k.p.clone();
            }
            let p = procs::read_proc(pid, &self.users)
                .filter(|p| !p.exe.is_empty())
                .unwrap_or_else(|| {
                    let mut p = ProcInfo {
                        pid,
                        ..Default::default()
                    };
                    name(&mut p);
                    p
                });
            if self.last.len() >= 32 {
                self.last.pop_front();
            }
            self.last.push_back(Known {
                p: p.clone(),
                exe,
                at: Instant::now(),
            });
            p
        }
    }

    fn head(f: &OwnedFd, n: usize) -> Vec<u8> {
        let mut b = vec![0u8; n];
        // SAFETY: into a buffer of the given length, from an open descriptor.
        let got = unsafe { libc::pread(f.as_raw_fd(), b.as_mut_ptr() as *mut _, n, 0) };
        b.truncate(got.max(0) as usize);
        b
    }

    /// A file of a web service in a temp directory. PHP keeps an upload there
    /// until the application moves it, and the open file says where to.
    struct Upload {
        file: std::fs::File,
        id: web::FileId,
        from: PathBuf,
        by: ProcInfo,
        service: Option<Box<ProcInfo>>,
        at: Instant,
        told: bool,
    }

    /// As long as a request can take: its sender decides how long that is.
    const FOLLOW: Duration = Duration::from_secs(900);
    const MAX_UPLOADS: usize = 256;

    /// Who wrote it, whether that is for a web service, and for which one if
    /// it is not the service itself.
    type By = (ProcInfo, bool, Option<Box<ProcInfo>>);

    /// The scripts among the written files.
    struct Scripts {
        uploads: Vec<Upload>,
        looked: Instant,
        /// Whoever writes one file often writes the next.
        last: Option<(u32, By, Instant)>,
        /// Reading scripts took so long since then.
        spent: (Instant, Duration),
        /// The next ones, when it took too long. (By their paths: there are
        /// only so many files an agent can hold open.)
        later: VecDeque<Script>,
    }

    struct Script {
        path: PathBuf,
        file: Option<std::fs::File>,
        by: ProcInfo,
        service: Option<Box<ProcInfo>>,
        unsure: bool,
    }

    /// So much out of each second. Whatever a web service writes, the kernel
    /// does not wait for ever with what it has to say about the others.
    const READING: Duration = Duration::from_millis(600);
    const MAX_LATER: usize = 8192;

    impl Scripts {
        /// How long to wait for more before the uploads are looked at, in
        /// milliseconds. Most are moved at once.
        fn pause(&self) -> i32 {
            let young = |u: &Upload| u.at.elapsed() < Duration::from_secs(60);
            if !self.later.is_empty() {
                50
            } else if self.uploads.is_empty() {
                -1
            } else if self.uploads.iter().any(young) {
                300
            } else {
                3000
            }
        }

        fn has_time(&mut self) -> bool {
            if self.spent.0.elapsed() >= Duration::from_secs(1) {
                self.spent = (Instant::now(), Duration::ZERO);
            }
            self.spent.1 < READING
        }

        /// Is it a script? Tells the next pass, now or when there is time.
        fn look(&mut self, mut s: Script) -> bool {
            if self.has_time() {
                let from = Instant::now();
                let is = script(&s);
                self.spent.1 += from.elapsed();
                return is;
            }
            if self.later.iter().rev().take(8).any(|o| o.path == s.path) {
                return false;
            }
            if self.later.len() >= MAX_LATER {
                LOST.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            s.file = None;
            self.later.push_back(s);
            false
        }

        /// Some of those that had to wait.
        fn catch_up(&mut self) {
            for _ in 0..64 {
                if !self.has_time() {
                    break;
                }
                let Some(s) = self.later.pop_front() else {
                    break;
                };
                self.look(s);
            }
        }

        /// Where are the uploads now?
        fn follow(&mut self) {
            let since = self.looked.elapsed();
            if self.uploads.is_empty()
                || since < Duration::from_millis(300)
                || since < Duration::from_millis(self.pause().max(0) as u64)
            {
                return;
            }
            self.looked = Instant::now();
            let mut uploads = std::mem::take(&mut self.uploads);
            uploads.retain_mut(|u| {
                let Some(path) = path_of(&u.file) else {
                    return false;
                };
                let moved = path != u.from;
                // (One that stays there is no upload.)
                let stays = !u.told && u.at.elapsed() >= Duration::from_secs(15);
                u.from = path.clone();
                let on = u.at.elapsed() < FOLLOW && (!moved || web::on_its_way(&path));
                if moved || stays {
                    u.told = true;
                    if let Ok(file) = u.file.try_clone() {
                        self.look(Script {
                            path,
                            file: Some(file),
                            by: u.by.clone(),
                            service: u.service.clone(),
                            unsure: false,
                        });
                    }
                }
                on
            });
            self.uploads = uploads;
        }

        /// Keep an eye on this one.
        fn keep(&mut self, u: Upload) {
            if let Some(old) = self.uploads.iter_mut().find(|o| o.id.same(&u.id)) {
                *old = u;
                return;
            }
            if self.uploads.len() >= MAX_UPLOADS {
                // Nobody is to push out what others have there.
                let service = |u: &Upload| (u.by.name.clone(), u.by.user.clone());
                let mut each: HashMap<(String, String), usize> = HashMap::new();
                for u in &self.uploads {
                    *each.entry(service(u)).or_default() += 1;
                }
                let most = each.into_iter().max_by_key(|(_, n)| *n).map(|(s, _)| s);
                let oldest = |u: &Upload| most.as_ref() == Some(&service(u));
                if let Some(i) = self.uploads.iter().position(oldest) {
                    self.uploads.remove(i);
                }
            }
            self.uploads.push(u);
        }

        /// (`above`: also if a web service started who wrote it.)
        fn by(&mut self, pid: u32, who: &mut Who, cfg: &Config, above: bool) -> By {
            if let Some((last, by, at)) = &self.last {
                if *last == pid && at.elapsed() < Duration::from_secs(1) {
                    return by.clone();
                }
            }
            let by = who.is(pid);
            let mut service = None;
            let mut web = web::service(&by, cfg);
            if !web && !above {
                return (by, false, None);
            }
            if !web {
                let first = parent(pid).map(|p| who.is(p));
                let next = first.as_ref().and_then(|p| parent(p.pid));
                let next = next.map(|p| who.is(p));
                let mut both = first.into_iter().chain(next);
                service = both
                    .find(|p| web::service(p, cfg))
                    .map(|p| Box::new(web::named_only(&p)));
                web = service.is_some();
            }
            let by = (web::named_only(&by), web, service);
            self.last = Some((pid, by.clone(), Instant::now()));
            by
        }

        /// A file was written. Was that a script, by a web service?
        fn written(
            &mut self,
            path: &Path,
            file: &OwnedFd,
            pid: u32,
            who: &mut Who,
            cfg: &Config,
        ) -> bool {
            let concern = web::concern(path);
            let temp = web::on_its_way(path);
            if concern.is_none() && !temp {
                return false;
            }
            // (What a program that it started has in a temp directory is
            // looked at when it gets to the web root.)
            let (by, web, service) = self.by(pid, who, cfg, concern.is_some());
            let web = web && (concern.is_some() || service.is_none());
            // It was gone before it could be looked at.
            let unsure = !web && by.start == 0 && web::served(path);
            let Ok(file) = file.try_clone().map(std::fs::File::from) else {
                return false;
            };
            let Ok(id) = file.metadata().map(|m| web::file_id(&m)) else {
                return false;
            };
            if !web && !unsure {
                if concern == Some(web::Concern::Named) {
                    let by = match by.user.as_str() {
                        "root" => web::Writer::Other,
                        _ => web::Writer::User,
                    };
                    web::heard(id, path, by);
                }
                return false;
            }
            if temp {
                self.keep(Upload {
                    file,
                    id,
                    from: path.to_path_buf(),
                    by,
                    service,
                    at: Instant::now(),
                    told: false,
                });
                return false;
            }
            self.look(Script {
                path: path.to_path_buf(),
                file: Some(file),
                by,
                service,
                unsure,
            })
        }
    }

    /// Tell the next pass, if it is one.
    fn script(s: &Script) -> bool {
        if web::concern(&s.path).is_none() {
            return false;
        }
        let read = match &s.file {
            Some(f) => web::content(&s.path, f),
            None => web::read_file(&s.path),
        };
        let Some((content, id)) = read else {
            return false;
        };
        if !web::counts(&s.path, &content) {
            if !s.unsure {
                web::heard(id, &s.path, web::Writer::Web);
            }
            return false;
        }
        // (The others count as reported when the report arrives. One that is
        // lost on the way is found by the look at the directories.)
        push(Event::Script(web::Written {
            path: s.path.clone(),
            by: s.by.clone(),
            service: s.service.clone(),
            unsure: s.unsure,
            content,
            id,
            ..Default::default()
        }));
        kevents::wake();
        true
    }

    /// (Also of one that is over, and that nobody asked about yet.)
    fn parent(pid: u32) -> Option<u32> {
        let stat = crate::util::read_lossy(format!("/proc/{}/stat", pid))?;
        procs::parse_stat(&stat).map(|(_, ppid, _)| ppid)
    }

    fn writes(fd: i32, cfg: &Config, want: Want) {
        let who = std::cell::RefCell::new(Who::new());
        let scripts = std::cell::RefCell::new(Scripts {
            uploads: Vec::new(),
            looked: Instant::now(),
            last: None,
            spent: (Instant::now(), Duration::ZERO),
            later: VecDeque::new(),
        });
        let mut watch = encryption::Watch::new();
        // Files that were encrypted, until enough of them call for a pass.
        let mut pressing = 0;
        let mut pace = programs::Pace::new();
        let wake_at: std::cell::Cell<Option<Instant>> = Default::default();
        let each = |ev: Option<(OwnedFd, u32)>| {
            if wake_at.get().is_some_and(|t| t <= Instant::now()) {
                wake_at.set(None);
                kevents::wake();
            }
            scripts.borrow_mut().follow();
            let Some((file, pid)) = ev else {
                scripts.borrow_mut().catch_up();
                return;
            };
            let Some(path) = path_of(&file) else {
                return;
            };
            let head = head(&file, encryption::HEAD);
            if head.is_empty() {
                return;
            }
            let told = want.scripts
                && scripts
                    .borrow_mut()
                    .written(&path, &file, pid, &mut who.borrow_mut(), cfg);
            // (A site that is encrypted through itself is looked at below as
            // well.)
            if told && !(want.encryption && encryption::content(&path, &head, Vec::new).is_some()) {
                return;
            }
            if want.programs && head.starts_with(b"\x7fELF") {
                let m = std::fs::File::from(file).metadata();
                if !programs::in_a_store(&path) && m.is_ok_and(|m| pace.lets(&m)) {
                    push(Event::Program(path));
                }
                return;
            }
            if want.encryption {
                let by = || Some(who.borrow_mut().is(pid)).filter(|p| !procs::allowed(p, cfg));
                if let Some(item) = watch.written(file.into(), &path, &head, pid, by) {
                    push(Event::Scrambled(item));
                    pressing += 1;
                    if pressing >= encryption::MANY && wake_at.get().is_none() {
                        pressing = 0;
                        let soon = encryption::SETTLED + Duration::from_millis(100);
                        wake_at.set(Some(Instant::now() + soon));
                    }
                }
            }
        };
        listen(fd, each, || {
            let soon = wake_at
                .get()
                .map(|t| t.saturating_duration_since(Instant::now()).as_millis() as i32 + 1);
            match (scripts.borrow().pause(), soon) {
                (p, Some(s)) if p >= 0 => p.min(s),
                (_, Some(s)) => s,
                (p, None) => p,
            }
        });
    }

    /// How many reads of one user's files are looked at in a second, and how
    /// many of them are passed on: nobody can fill the queue with their own.
    const MAX_READS: (u32, u32) = (1000, 300);

    fn opens(fd: i32) {
        let users = crate::detect::accounts::uid_names;
        let mut names = (users(), Instant::now());
        let mut last: VecDeque<(Id, ProcInfo, Instant)> = VecDeque::new();
        let mut second = Instant::now();
        let mut reads: HashMap<u32, (u32, u32)> = HashMap::new();
        let mut said: Option<Instant> = None;
        let mut too_many = |uid: u32| {
            if said.is_none_or(|t| t.elapsed() > Duration::from_secs(3600)) {
                said = Some(Instant::now());
                crate::warn!(
                    "credential reads: the keys of user {} are opened so often that not every one is looked at",
                    uid
                );
            }
        };
        let each = |ev: Option<(OwnedFd, u32)>| {
            let Some((file, pid)) = ev else {
                return;
            };
            let file = std::fs::File::from(file);
            let Ok(m) = file.metadata() else {
                return;
            };
            let files = listed();
            // (On some file systems a file gets another number when it is
            // changed: it is still the one by that name.)
            let by_name = || {
                let name = path_of(&file)?;
                files.values().find(|f| f.real == name)
            };
            let id = (m.dev(), m.ino());
            let Some(f) = files.get(&id).or_else(by_name) else {
                return;
            };
            if f.kind == ACCOUNT_CHECK {
                let mut all = CHECKED.lock().unwrap_or_else(|e| e.into_inner());
                if all.len() >= 1024 {
                    all.pop_front();
                }
                let path = f.path.to_string_lossy().into_owned();
                all.push_back((pid, path, Instant::now()));
                return;
            }
            if second.elapsed() >= Duration::from_secs(1) {
                second = Instant::now();
                reads.clear();
            }
            // (What only root can open, nobody else can make noise with.)
            let roots = f.kind == "hashes" || m.uid() == 0 && m.mode() & 0o077 == 0;
            let n = reads.entry(m.uid()).or_default();
            n.0 += 1;
            if !roots && n.0 > MAX_READS.0 {
                too_many(m.uid());
                return;
            }
            if names.1.elapsed() > Duration::from_secs(60) {
                names = (users(), Instant::now());
            }
            // Read anew every time: the process can have become another
            // program (`su` becomes `cp`), or be gone in a moment.
            last.retain(|(_, _, at)| at.elapsed() < Duration::from_secs(5));
            let mut by = procs::read_proc(pid, &names.0).unwrap_or_default();
            let gone = by.exe.is_empty();
            if gone {
                let exe = kevents::exec_path(pid).unwrap_or_default();
                let is = |p: &ProcInfo| p.pid == pid && (exe.is_empty() || p.exe == exe);
                by = match last.iter().rev().find(|(_, p, _)| is(p)) {
                    Some((_, p, _)) => p.clone(),
                    // (Without a start: this is what it was once, and the next
                    // pass may know better.)
                    None => ProcInfo {
                        pid,
                        start: 0,
                        name: crate::util::basename(&exe).to_string(),
                        exe,
                        ..by
                    },
                };
            }
            // Some programs open a file many times over.
            let same = |p: &ProcInfo| p.pid == pid && p.exe == by.exe && p.cmdline == by.cmdline;
            if last.iter().any(|(i, p, _)| *i == id && same(p))
                || !gone && secrets::meant_for(&by, f)
            {
                return;
            }
            let name = path_of(&file);
            let written = only_to_write(pid, name.as_deref());
            if written != Some(true) {
                if last.len() >= 256 {
                    last.pop_front();
                }
                last.push_back((id, by.clone(), Instant::now()));
            }
            n.1 += 1;
            if !roots && n.1 > MAX_READS.1 {
                too_many(m.uid());
                return;
            }
            // (Asked now: `> file` empties it only after it was opened.)
            let changed = file.metadata().and_then(|m| m.modified()).ok();
            let other = name.filter(|n| *n != f.real && *n != f.path);
            push(Event::Secret(secrets::Opened {
                file: f.clone(),
                other: other.map_or(String::new(), |n| {
                    crate::util::clip(&n.to_string_lossy(), 300)
                }),
                by,
                at: Instant::now(),
                written,
                changed: changed.and_then(|t| t.elapsed().ok()),
            }));
        };
        listen(fd, each, || -1);
    }

    /// Has the process this file open only to write to it? `None`: it is
    /// closed again, or not to be found among very many.
    fn only_to_write(pid: u32, name: Option<&Path>) -> Option<bool> {
        let name = name?;
        let fds = std::fs::read_dir(format!("/proc/{}/fd", pid)).ok()?;
        let mut writes = None;
        for e in fds.flatten().take(64) {
            if std::fs::read_link(e.path()).is_ok_and(|p| p == name) {
                let n = e.file_name();
                let info = format!("/proc/{}/fdinfo/{}", pid, n.to_string_lossy());
                let info = crate::util::read_capped(info, 1024)?;
                let info = String::from_utf8_lossy(&info);
                let flags = info.lines().find_map(|l| l.strip_prefix("flags:"))?;
                let flags = i32::from_str_radix(flags.trim(), 8).ok()?;
                if flags & libc::O_ACCMODE != libc::O_WRONLY {
                    return Some(false);
                }
                writes = Some(true);
            }
        }
        writes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn gone_is_what_is_not_there() {
        use std::os::unix::fs::MetadataExt;
        let d = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("tripvex-gone-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let id = |p: &Path| {
            let m = std::fs::symlink_metadata(p).unwrap();
            (m.dev(), m.ino())
        };
        let (plain, odd) = (d.join("a.csv"), d.join("b.csv (deleted)"));
        std::fs::write(&plain, "a").unwrap();
        std::fs::write(&odd, "b").unwrap();
        // It only looks deleted.
        assert_eq!(real_name(&plain, id(&plain)), Some(plain.clone()));
        assert_eq!(real_name(&odd, id(&odd)), Some(odd.clone()));
        // Deleted: nothing there, or something else by the name it would have.
        let gone = d.join("a.csv (deleted)");
        assert_eq!(real_name(&gone, id(&plain)), None);
        let was = id(&plain);
        std::fs::write(&gone, "bait").unwrap();
        assert_eq!(real_name(&gone, was), None);
        std::os::unix::fs::symlink(&plain, d.join("l (deleted)")).unwrap();
        assert_eq!(real_name(&d.join("l (deleted)"), was), None);
        // (Deleted itself: the kernel says it twice.)
        assert_eq!(
            real_name(&d.join("b.csv (deleted) (deleted)"), id(&odd)),
            None
        );
        for no_file in ["pipe:[123]", "", "socket:[1] (deleted)"] {
            assert_eq!(real_name(Path::new(no_file), was), None);
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Room for this many small events.
    fn room<T>(n: usize) -> Queue<T> {
        Queue::new(n * EACH)
    }

    #[test]
    fn a_flood_pushes_out_only_what_its_own_user_did() {
        let mut q = room(100);
        q.push("root", "/usr/bin/cp", "shadow", 0);
        q.push("bob", "/usr/bin/cat", "key", 0);
        let mut dropped = 0;
        for i in 0..10_000 {
            // (Whatever it calls itself.)
            dropped += q.push("alice", &format!("/home/alice/{}", i), "own", 0);
        }
        q.push("carol", "/usr/bin/cat", "late", 0);
        let got = q.take();
        assert_eq!(got.len(), 100);
        assert_eq!((got[0], got[1], got[99]), ("shadow", "key", "late"));
        assert_eq!(dropped, 10_002 - 100);
        assert!(q.take().is_empty() && q.bytes == 0);
    }

    #[test]
    fn a_flood_by_one_program_leaves_the_others_of_that_user() {
        let mut q = room(50);
        q.push("root", "/usr/bin/cp", 1, 0);
        (0..1000).for_each(|_| {
            q.push("root", "/usr/sbin/unix_chkpwd", 0, 0);
        });
        assert_eq!(q.take()[0], 1);
    }

    #[test]
    fn many_ids_of_one_user_are_not_many_users() {
        let mut q = room(1000);
        q.push("root", "/usr/bin/cp", 1, 0);
        for i in (0..65_536).step_by(7) {
            q.push(&format!("{}", 100_000 + i), "/bin/x", 0, 0);
        }
        for i in (0..200_000).step_by(7) {
            q.push(&format!("container-uid:{}", i), "/bin/x", 0, 0);
        }
        assert!(q.waiting.len() <= 1 + 3 * 64);
        assert_eq!(q.take()[0], 1);
        for own in ["root", "alice", "33", "1000", "file of 1000"] {
            assert_eq!(share(own), own);
        }
        assert_ne!(share("1234600500"), share("1234600501"));
    }

    #[test]
    fn a_queue_is_bounded_in_memory() {
        let mut q = Queue::new(64 << 10);
        for i in 0..100 {
            q.push("www-data", "/usr/sbin/apache2", i, 20 << 10);
            assert!(q.bytes <= q.max);
        }
        // Small ones of others do not suffer from that.
        q.push("alice", "/usr/bin/vi", 1000, 0);
        q.push("www-data", "/usr/sbin/apache2", 1001, 20 << 10);
        assert_eq!(q.take(), [98, 99, 1000, 1001]);
        // One that is larger than all the room there is.
        assert_eq!(q.push("a", "b", 1, 1 << 20), 1);
        assert!(q.take().is_empty());
    }

    /// An ordinary user can put a file with any name where a rule keeps it in
    /// mind.
    #[cfg(unix)]
    #[test]
    fn no_file_name_keeps_the_state_from_being_saved() {
        use crate::state::{Arming, State};
        use std::os::unix::ffi::OsStrExt;
        let d = std::env::temp_dir().join(format!("tripvex-odd-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let mut s = State::load(&d);
        s.arming = Some(Arming::Armed);
        s.extended.held.push(super::super::Held {
            finding: tripvex_common::Finding::new("x", tripvex_common::Severity::Low, "x"),
            file: PathBuf::from(std::ffi::OsStr::from_bytes(b"/home/a/u\xfe1")),
            kind: super::super::ask::Kind::Hook,
            told: false,
        });
        s.touch();
        s.save();
        assert!(!s.unsaved());
        assert_eq!(s.extended.held.len(), 1, "still waits here");
        assert_eq!(State::load(&d).arming, Some(Arming::Armed));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn in_a_crowd_the_others_are_still_seen() {
        let (alice, bob) = (1000, 1001);
        let mut c = Crowd::default();
        // As long as there is time, nothing is left out.
        assert!((0..50_000).all(|_| !c.skip(alice, || BEHIND)));
        let mut seen = 0;
        for i in 0..50_000 {
            seen += u32::from(!c.skip(alice, || BEHIND + 1));
            if i > 256 && i % 100 == 0 {
                assert!(!c.skip(bob, || BEHIND + 1) && !c.skip(0, || BEHIND + 1));
            }
        }
        assert!((3000..4000).contains(&seen), "{}", seen);
        // Root's own work is not left out, however much it is.
        assert!((0..50_000).all(|_| !c.skip(0, || BEHIND + 1)));
        // It does not last.
        let mut c = Crowd::default();
        (0..5000).for_each(|_| {
            c.skip(alice, || BEHIND + 1);
        });
        (0..256).for_each(|_| {
            c.skip(alice, || 0);
        });
        assert!((0..5000).all(|_| !c.skip(alice, || 0)));
        // Many ids of one range are not many owners.
        let mut c = Crowd::default();
        let seen = (0..50_000)
            .filter(|i| !c.skip(100_000 + i % 30_000, || BEHIND + 1))
            .count();
        assert!(seen < 4000, "{}", seen);
        assert!((0..100).all(|_| !c.skip(bob, || BEHIND + 1)));
        // One entry for each owner of late, not for all there ever were.
        (0..100_000).for_each(|i| {
            c.skip(i, || BEHIND + 1);
        });
        assert!(c.seen.len() <= 4096);
    }

    #[test]
    fn where_to_listen() {
        let text = "\
overlay / overlay rw 0 0
proc /proc proc rw 0 0
tmpfs /dev tmpfs rw 0 0
shm /dev/shm tmpfs rw 0 0
tmpfs /run tmpfs rw 0 0
/dev/sda1 /srv/my\\040data ext4 rw 0 0
nas:/x /mnt/nas nfs4 rw 0 0
overlay /var/lib/docker/overlay2/ab/merged overlay rw 0 0
/dev/sda1 /srv/my\\040data ext4 rw 0 0
sshfs /mnt/s fuse.sshfs rw 0 0
";
        let got = mounts(text);
        let want = ["/", "/dev/shm", "/srv/my data"].map(PathBuf::from);
        assert_eq!(got, want);
    }
}
