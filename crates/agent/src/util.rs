//! Small platform helpers: logging, running commands, host facts.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

static LOG_FILE: Mutex<Option<(PathBuf, File)>> = Mutex::new(None);
const LOG_MAX_BYTES: u64 = 10 * 1024 * 1024;

/// Also append log lines to `<dir>/agent.log` (rotated once at 10 MiB).
pub fn log_to_dir(dir: &Path) {
    let path = dir.join("agent.log");
    if let Ok(f) = OpenOptions::new().create(true).append(true).open(&path) {
        restrict_permissions(&path);
        if let Ok(mut g) = LOG_FILE.lock() {
            *g = Some((path, f));
        }
    }
}

pub fn log(level: &str, msg: &str) {
    let line = format!("{} [{}] {}\n", timestamp(tripvex_common::now()), level, msg);
    // Not eprint!: it panics when stderr is gone.
    let _ = std::io::stderr().write_all(line.as_bytes());
    if let Ok(mut g) = LOG_FILE.lock() {
        let mut rotate = false;
        if let Some((_, f)) = g.as_mut() {
            let _ = f.write_all(line.as_bytes());
            rotate = f
                .metadata()
                .map(|m| m.len() > LOG_MAX_BYTES)
                .unwrap_or(false);
        }
        if rotate {
            if let Some((path, _)) = g.take() {
                let _ = std::fs::rename(&path, path.with_extension("log.1"));
                if let Ok(f) = OpenOptions::new().create(true).append(true).open(&path) {
                    restrict_permissions(&path);
                    *g = Some((path, f));
                }
            }
        }
    }
}

#[macro_export]
macro_rules! info { ($($a:tt)*) => { $crate::util::log("info", &format!($($a)*)) } }
#[macro_export]
macro_rules! warn { ($($a:tt)*) => { $crate::util::log("warn", &format!($($a)*)) } }
#[macro_export]
macro_rules! error { ($($a:tt)*) => { $crate::util::log("error", &format!($($a)*)) } }

/// RFC 3339 UTC timestamp from Unix seconds.
pub fn timestamp(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    // Civil-from-days (Howard Hinnant).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

pub struct CmdOutput {
    pub ok: bool,
    /// Not by the timeout, after which `stdout` can be empty or cut off.
    pub ended: bool,
    pub stdout: String,
}

/// Run a command with a hard timeout. Never inherits stdin; stderr is dropped.
pub fn run_cmd(prog: &str, args: &[&str], timeout: Duration) -> Option<CmdOutput> {
    run_cmd_capped(prog, args, timeout, u64::MAX)
}

/// `run_cmd`, for output whose size someone else controls: reading stops
/// after `max` bytes, which ends the command (usually as failed).
pub fn run_cmd_capped(prog: &str, args: &[&str], timeout: Duration, max: u64) -> Option<CmdOutput> {
    run_capped(Command::new(prog).args(args), timeout, max)
}

/// The same, for a command that needs more than arguments.
pub fn run_capped(cmd: &mut Command, timeout: Duration, max: u64) -> Option<CmdOutput> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let out = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out.take(max).read_to_end(&mut buf);
        let _ = tx.send(buf);
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let buf = rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
    Some(CmdOutput {
        ok: status.map(|s| s.success()).unwrap_or(false),
        ended: status.is_some(),
        stdout: String::from_utf8_lossy(&buf).to_string(),
    })
}

/// A program for a test to run.
#[cfg(all(test, unix))]
pub fn write_script(path: &Path, script: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(
        path,
        format!("#!/bin/sh\n[ \"$1\" = ready ] && exit\n{}\n", script),
    )
    .unwrap();
    // (A test that runs as root starts some of them without root's rights.)
    let tmp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let below = |p: &&Path| p.starts_with(&tmp) && **p != tmp;
    for p in path.ancestors().take_while(below) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    // Another test may just have forked with this file still open for writing,
    // and then it cannot be run (ETXTBSY) until that one has started.
    for _ in 0..1000 {
        if Command::new(path).arg("ready").status().is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("cannot run {}", path.display());
}

/// Convenience: stdout of a successful command.
pub fn cmd_stdout(prog: &str, args: &[&str]) -> Option<String> {
    run_cmd(prog, args, Duration::from_secs(10))
        .filter(|o| o.ok)
        .map(|o| o.stdout)
}

static STARTED: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
static PROGRESS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The detection loop (or the response it is carrying out) is moving.
pub fn alive() {
    let t = STARTED.get_or_init(Instant::now).elapsed().as_secs();
    PROGRESS.store(t, std::sync::atomic::Ordering::Relaxed);
}

/// Since when each of the threads that hear of events has been at the same
/// one: in seconds and one more. 0: at none.
static AT_WORK: std::sync::Mutex<Vec<std::sync::Arc<std::sync::atomic::AtomicU64>>> =
    std::sync::Mutex::new(Vec::new());

/// This thread is at something, until this is dropped.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct AtWork(std::sync::Arc<std::sync::atomic::AtomicU64>);

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn at_work() -> AtWork {
    thread_local! {
        static OWN: std::sync::Arc<std::sync::atomic::AtomicU64> = {
            let own = std::sync::Arc::<std::sync::atomic::AtomicU64>::default();
            AT_WORK.lock().unwrap_or_else(|e| e.into_inner()).push(own.clone());
            own
        };
    }
    let own = OWN.with(std::sync::Arc::clone);
    let t = STARTED.get_or_init(Instant::now).elapsed().as_secs();
    own.store(t + 1, std::sync::atomic::Ordering::Relaxed);
    AtWork(own)
}

impl Drop for AtWork {
    fn drop(&mut self) {
        self.0.store(0, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Seconds since the last `alive`, or for as long as another thread hangs.
pub fn idle_secs() -> u64 {
    let t = STARTED.get_or_init(Instant::now).elapsed().as_secs();
    let of = |since: u64| t.saturating_sub(since);
    let all = AT_WORK.lock().unwrap_or_else(|e| e.into_inner());
    all.iter()
        .map(|a| a.load(std::sync::atomic::Ordering::Relaxed))
        .filter(|since| *since > 0)
        .map(|since| of(since - 1))
        .chain([of(PROGRESS.load(std::sync::atomic::Ordering::Relaxed))])
        .max()
        .unwrap_or(0)
}

/// Run `f` on its own thread and wait at most `limit`. `None` = still
/// running (it finishes in the background). Nothing on the network may hold
/// up detection or containment.
pub fn within<T: Send + 'static>(
    limit: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(limit).ok()
}

/// A text file with any invalid bytes replaced: one bad byte in
/// /etc/passwd must not switch account checks off.
pub fn read_lossy(path: impl AsRef<Path>) -> Option<String> {
    use std::io::Read;
    let mut b = Vec::with_capacity(AT_ONCE);
    std::fs::File::open(path).ok()?.read_to_end(&mut b).ok()?;
    Some(String::from_utf8_lossy(&b).into_owned())
}

/// For how long this host has been up.
pub fn up_for() -> std::time::Duration {
    #[cfg(unix)]
    {
        // SAFETY: an all-zero timespec is valid, and the call only writes it.
        let mut t: libc::timespec = unsafe { std::mem::zeroed() };
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
        std::time::Duration::from_secs(t.tv_sec.max(0) as u64)
    }
    // SAFETY: a plain call.
    #[cfg(windows)]
    std::time::Duration::from_millis(unsafe {
        windows_sys::Win32::System::SystemInformation::GetTickCount64()
    })
}

/// Files below /proc don't say how long they are. With no room to begin with
/// they are read a few bytes at a time, several of them for each program that
/// starts.
const AT_ONCE: usize = 4096;

/// At most `max` bytes of a file whose size someone else controls.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn read_capped(path: impl AsRef<Path>, max: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::with_capacity(AT_ONCE);
    std::fs::File::open(path)
        .ok()?
        .take(max)
        .read_to_end(&mut out)
        .ok()?;
    out.shrink_to_fit();
    Some(out)
}

/// True when the command ran and exited successfully.
pub fn cmd_ok(prog: &str, args: &[&str]) -> bool {
    run_cmd(prog, args, Duration::from_secs(15))
        .map(|o| o.ok)
        .unwrap_or(false)
}

pub fn hostname() -> String {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: buf is valid for buf.len() bytes; gethostname NUL-terminates on success.
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len() - 1) };
        if rc == 0 {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            let h = String::from_utf8_lossy(&buf[..end]).to_string();
            if !h.is_empty() {
                return h;
            }
        }
    }
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown-host".to_string())
}

pub fn os_version() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = std::fs::read_to_string("/etc/os-release") {
            for l in s.lines() {
                if let Some(v) = l.strip_prefix("PRETTY_NAME=") {
                    return v.trim_matches('"').to_string();
                }
            }
        }
        for f in ["/etc/redhat-release", "/etc/issue"] {
            if let Ok(s) = std::fs::read_to_string(f) {
                if let Some(l) = s.lines().next() {
                    return l.trim().to_string();
                }
            }
        }
        String::new()
    }
    #[cfg(target_os = "macos")]
    {
        cmd_stdout("/usr/bin/sw_vers", &["-productVersion"])
            .map(|s| format!("macOS {}", s.trim()))
            .unwrap_or_default()
    }
    #[cfg(windows)]
    {
        cmd_stdout("cmd", &["/c", "ver"])
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        String::new()
    }
}

/// True when running with full administrative rights.
pub fn is_admin() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(windows)]
    {
        cmd_ok("net", &["session"])
    }
}

/// Allow this process `most` open files, or as many as it may have if that is
/// less. (Not simply the highest limit there is: programs that the agent runs
/// inherit it, and some close every number up to it.)
#[cfg(target_os = "linux")]
pub fn allow_open_files(most: u64) {
    let mut l = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: a live record, written here and only read below.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) == 0 {
            let want = l.rlim_max.min(most);
            if l.rlim_cur < want {
                l.rlim_cur = want;
                libc::setrlimit(libc::RLIMIT_NOFILE, &l);
            }
        }
    }
}

/// Make a file readable by its owner only (no-op on Windows, where the
/// ProgramData ACLs applied at install time do the job).
pub fn restrict_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if path.is_dir() { 0o700 } else { 0o600 };
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Write a file atomically (temp file + rename) with owner-only permissions.
pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    // Private from the first byte, and a name of its own: two processes of
    // this agent may be writing at once.
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = path.with_extension(format!(
        "{}-{}.tmp",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let done = (|| {
        let mut f = o.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

/// Ask whoever is at the terminal. Only "y" or "yes" is a yes.
pub fn ask(question: &str) -> Result<bool, String> {
    use std::io::BufRead;
    print!("{} [y/N] ", question);
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// File name component of a path, for both `/` and `\` separators.
pub fn basename(p: &str) -> &str {
    p.rsplit(['/', '\\']).next().unwrap_or(p)
}

/// Truncate a string to at most `max` characters.
pub fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max).collect();
        t.push_str("...");
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_has_been_up_for_a_while() {
        let up = up_for();
        assert!(up > Duration::ZERO && up < Duration::from_secs(20 * 365 * 86_400));
        #[cfg(target_os = "linux")]
        {
            let text = read_lossy("/proc/uptime").unwrap();
            let there: f64 = text.split(' ').next().unwrap().parse().unwrap();
            assert!(there + 1.0 >= up.as_secs_f64(), "{} {:?}", there, up);
        }
    }

    #[test]
    fn a_thread_that_hangs_is_noticed() {
        let w = at_work();
        std::thread::sleep(Duration::from_millis(1100));
        // (Whatever the detection loop does meanwhile.)
        alive();
        assert!(idle_secs() >= 1);
        drop(w);
        alive();
        assert_eq!(idle_secs(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn a_command_that_writes_without_end_is_cut_off() {
        let o = run_cmd_capped("yes", &[], Duration::from_secs(10), 100_000).unwrap();
        assert!(!o.ok);
        assert_eq!(o.stdout.len(), 100_000);
        let o = run_cmd_capped("echo", &["hi"], Duration::from_secs(10), 100_000).unwrap();
        assert!(o.ok && o.stdout == "hi\n");
    }

    #[test]
    fn timestamps() {
        assert_eq!(timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(timestamp(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(timestamp(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn private_writes_replace_and_leave_nothing_behind() {
        let d = std::env::temp_dir().join(format!("tripvex-wp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("state.json");
        let hs: Vec<_> = (0..8)
            .map(|i| {
                let f = f.clone();
                std::thread::spawn(move || {
                    let body = vec![b'0' + i; 5000];
                    for _ in 0..20 {
                        write_private(&f, &body).unwrap();
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        let got = std::fs::read(&f).unwrap();
        assert!(
            got.len() == 5000 && got.iter().all(|b| *b == got[0]),
            "mixed"
        );
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(&f).unwrap().permissions().mode();
            assert_eq!(m & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn waiting_has_an_end() {
        let t = std::time::Instant::now();
        let slow = within(Duration::from_millis(100), || {
            std::thread::sleep(Duration::from_secs(5));
            1
        });
        assert_eq!(slow, None);
        assert!(t.elapsed() < Duration::from_secs(3));
        assert_eq!(within(Duration::from_secs(5), || 1), Some(1));
    }

    #[test]
    fn capped_reads_stop() {
        let f = std::env::temp_dir().join(format!("tripvex-cap-{}", std::process::id()));
        std::fs::write(&f, [b'x'; 1000]).unwrap();
        assert_eq!(read_capped(&f, 10).unwrap().len(), 10);
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn names() {
        assert_eq!(basename("/usr/bin/ssh"), "ssh");
        assert_eq!(basename("C:\\Windows\\cmd.exe"), "cmd.exe");
        assert_eq!(clip("abcdef", 3), "abc...");
    }
}

/// `base` shifted by a random amount of up to `pct` percent either way.
pub fn jitter(base: std::time::Duration, pct: u64) -> std::time::Duration {
    let mut b = [0u8; 8];
    if getrandom::getrandom(&mut b).is_err() {
        return base;
    }
    let ms = base.as_millis() as u64;
    let span = ms * pct / 100;
    if span == 0 {
        return base;
    }
    let r = u64::from_le_bytes(b) % (2 * span + 1);
    std::time::Duration::from_millis(ms - span + r)
}

#[cfg(test)]
mod jitter_tests {
    #[test]
    fn jitter_stays_in_range() {
        let base = std::time::Duration::from_secs(60);
        for _ in 0..100 {
            let j = super::jitter(base, 10).as_millis();
            assert!((54_000..=66_000).contains(&j), "{}", j);
        }
        assert_eq!(
            super::jitter(std::time::Duration::from_millis(5), 10).as_millis(),
            5
        );
    }
}
