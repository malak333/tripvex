//! Listening-socket monitoring: a new listener is how bind shells and
//! unauthorised services show up.

use crate::config::Config;
use crate::state::State;
use std::collections::BTreeSet;
use std::time::{Duration, Instant};
use tripvex_common::{Finding, Listener, ProcInfo, Severity};

/// Ports popular with bind shells, implants and IRC bots.
const BACKDOOR_PORTS: &[u16] = &[
    1337, 4444, 4445, 5555, 6666, 6667, 6697, 9001, 12345, 31337, 54321,
];

/// How long a port that opened after the baseline may be closed before it is
/// forgotten, so that it is reported again when it opens. For a backdoor port,
/// longer than a service usually needs to restart or to be upgraded; for
/// others, longer than the break between two runs of a nightly job.
const FORGET_BACKDOOR_SECS: u64 = 600;
const FORGET_SECS: u64 = 26 * 3600;

/// So long, the agent must also have seen the port closed itself: at a boot, a
/// service gets this time to come up, however long the host was off and
/// whatever the clock said first. (One that is open by the first pass is judged
/// by the clock alone, see `scan`: that never contains the host.)
const WATCHED_CLOSED: Duration = Duration::from_secs(600);

fn is_loopback(addr: &str) -> bool {
    addr.starts_with("127.") || addr == "::1" || addr == "localhost"
}

/// What a pass knows besides the listeners it found.
pub struct Pass {
    /// Those are all there are. When they could not be read, one that is
    /// missing says nothing about its port.
    pub complete: bool,
    /// The ports open in other network namespaces (containers), if this pass
    /// looked there: see `Elsewhere`.
    pub elsewhere: Option<BTreeSet<String>>,
    /// The first pass of this run, whose findings never contain the host.
    pub first: bool,
    pub now: u64,
    pub at: Instant,
}

fn key_of(cfg: &Config, l: &Listener) -> Option<String> {
    let skip = is_loopback(&l.addr) && !cfg.detect.include_loopback;
    (!skip).then(|| format!("{}:{}", l.proto, l.port))
}

pub fn scan(cfg: &Config, state: &mut State, listeners: &[Listener], pass: Pass) -> Vec<Finding> {
    let mut out = Vec::new();
    let open: BTreeSet<String> = listeners.iter().filter_map(|l| key_of(cfg, l)).collect();
    let learning = !state.listeners_learned;
    if pass.first {
        // Closed when the agent last looked, long ago, and open now.
        let back = |key: &String, closed: u64| {
            let long = pass.now.saturating_sub(closed) >= forget_after(cfg, key);
            closed != 0 && long && open.contains(key)
        };
        let later = std::mem::take(&mut state.later_listeners);
        for (key, closed) in later {
            if back(&key, closed) {
                state.listeners.remove(&key);
            } else {
                state.later_listeners.insert(key, closed);
            }
        }
    }
    for l in listeners {
        let Some(key) = key_of(cfg, l) else {
            continue;
        };
        if state.listeners.contains(&key) {
            continue;
        }
        state.listeners.insert(key.clone());
        if !learning {
            state.later_listeners.insert(key.clone(), 0);
        }
        state.touch();
        if learning || cfg.allow.listen_ports.contains(&l.port) {
            continue;
        }
        let who = if l.process.is_empty() {
            "unknown process".to_string()
        } else {
            format!("{} (pid {})", l.process, l.pid)
        };
        let f = if BACKDOOR_PORTS.contains(&l.port) {
            Finding::new(
                "net.backdoor_port",
                Severity::High,
                format!(
                    "Listener on backdoor port {}/{} by {}",
                    l.port, l.proto, who
                ),
            )
            .detail(
                "A process started listening on a port commonly used by bind shells and implants.",
            )
        } else {
            Finding::new("net.new_listener", Severity::Medium, format!("New listening port {}/{} by {}", l.port, l.proto, who))
                .detail("A process started accepting network connections on a port that was not open when the baseline was learned.")
        };
        out.push(
            f.key(&key)
                .ev("port", l.port)
                .ev("proto", &l.proto)
                .ev("address", &l.addr)
                .ev("pid", l.pid)
                .ev("process", &l.process),
        );
    }
    if learning {
        state.listeners_learned = true;
        state.listeners_sorted = true;
        state.touch();
    }
    forget_closed(cfg, state, &open, &pass);
    out
}

/// Keep track of which of the ports that opened after the baseline are closed,
/// and forget those that have been for long enough. The ports of the baseline
/// are never forgotten: they belong to this host.
fn forget_closed(cfg: &Config, state: &mut State, open: &BTreeSet<String>, pass: &Pass) {
    // The port of a container is not among this host's: only a pass that
    // looked there too can tell that a port is closed.
    let there = pass.elsewhere.as_ref().filter(|_| pass.complete);
    let is_open = |key: &String| open.contains(key) || there.is_some_and(|t| t.contains(key));
    let now = pass.now.max(1);
    let mut changed = false;
    if there.is_some() && !state.listeners_sorted {
        // Written by a version that never forgot a port, nor noted which ones
        // are the baseline's: those that are closed now may not be.
        for key in state.listeners.iter().filter(|k| !is_open(k)) {
            state.later_listeners.entry(key.clone()).or_insert(0);
        }
        state.listeners_sorted = true;
        changed = true;
    }
    let mut gone = Vec::new();
    for (key, closed) in state.later_listeners.iter_mut() {
        if is_open(key) {
            state.watched_closed.remove(key);
            changed |= std::mem::take(closed) != 0;
            continue;
        }
        if there.is_none() {
            continue;
        }
        let watched = *state.watched_closed.entry(key.clone()).or_insert(pass.at);
        if *closed == 0 || *closed > now {
            // (Later than now: the clock was put back.)
            *closed = now;
            changed = true;
        } else if now - *closed >= forget_after(cfg, key)
            && pass.at.saturating_duration_since(watched) >= WATCHED_CLOSED
        {
            gone.push(key.clone());
        }
    }
    for key in gone {
        state.later_listeners.remove(&key);
        state.watched_closed.remove(&key);
        state.listeners.remove(&key);
        changed = true;
    }
    if changed {
        state.touch();
    }
}

/// (Not before `alert.dedup_secs` is over: until then the finding would be
/// dropped as a repeat, and the port be known again.)
fn forget_after(cfg: &Config, key: &str) -> u64 {
    let port = key.rsplit(':').next().and_then(|p| p.parse().ok());
    let secs = match port {
        Some(p) if BACKDOOR_PORTS.contains(&p) => FORGET_BACKDOOR_SECS,
        _ => FORGET_SECS,
    };
    secs.max(cfg.alert.dedup_secs)
}

/// Looks for open ports in the other network namespaces. Kernel audit reports
/// a listener in a container, but the host's own list never shows it.
#[derive(Default)]
pub struct Elsewhere {
    next: Option<Instant>,
    /// Looks in a row that could not read everything.
    failed: u32,
}

impl Elsewhere {
    const EVERY: Duration = Duration::from_secs(60);
    /// No further namespace is read after this: anybody can start any number.
    const AT_MOST: Duration = Duration::from_secs(2);

    /// The ports open there, if that decides whether one is closed. `None`:
    /// did not look this time, or could not read all of them.
    pub fn look(
        &mut self,
        cfg: &Config,
        state: &State,
        listeners: &[Listener],
    ) -> Option<BTreeSet<String>> {
        let start = Instant::now();
        if self.next.is_some_and(|t| start < t) {
            return None;
        }
        // (Nobody would hear of a port that is forgotten.)
        if !["net.backdoor_port", "net.new_listener"]
            .iter()
            .any(|r| super::rule_active(cfg, r))
        {
            return None;
        }
        let open: BTreeSet<String> = listeners.iter().filter_map(|l| key_of(cfg, l)).collect();
        let to_sort = state.listeners_learned && !state.listeners_sorted;
        if !to_sort && state.later_listeners.keys().all(|k| open.contains(k)) {
            return None;
        }
        let found = elsewhere(cfg, start + Self::AT_MOST);
        // At most a hundredth of the time goes into this.
        self.next = Some(Instant::now() + Self::EVERY.max(start.elapsed() * 100));
        self.failed = if found.is_some() { 0 } else { self.failed + 1 };
        if self.failed == 5 {
            crate::warn!(
                "the listening ports of this host's containers could not all be read (too many of \
                 them, or no permission): until they can be, a port that was reported before is \
                 not reported again when it reopens. New ports are still reported"
            );
        }
        found
    }
}

/// (Containers elsewhere run in a virtual machine of their own.)
#[cfg(not(target_os = "linux"))]
fn elsewhere(_cfg: &Config, _deadline: Instant) -> Option<BTreeSet<String>> {
    Some(BTreeSet::new())
}

#[cfg(target_os = "linux")]
fn elsewhere(cfg: &Config, deadline: Instant) -> Option<BTreeSet<String>> {
    elsewhere_in(std::path::Path::new("/proc"), cfg, deadline)
}

/// The ports open in every network namespace but the agent's own, read
/// through one process in each.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn elsewhere_in(
    proc: &std::path::Path,
    cfg: &Config,
    deadline: Instant,
) -> Option<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    let complete = namespaces(proc, deadline, &mut |found| {
        out.extend(found.into_iter().filter_map(|(addr, port, _)| {
            let l = Listener {
                proto: "tcp".into(),
                addr,
                port,
                pid: 0,
                process: String::new(),
            };
            key_of(cfg, &l)
        }));
    });
    complete.then_some(out)
}

/// Hands `each` the listeners of one network namespace after the other, but
/// for the agent's own. False: not all of them could be read.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn namespaces(
    proc: &std::path::Path,
    deadline: Instant,
    each: &mut dyn FnMut(Vec<(String, u16, u64)>),
) -> bool {
    use std::os::unix::fs::MetadataExt;
    // Each namespace has a table, and so an inode, of its own. (The links in
    // ns/ say the same, but kernels before 3.8 have none.)
    let namespace = |net: &std::path::Path| std::fs::metadata(net.join("tcp")).map(|m| m.ino());
    let own = match namespace(&proc.join("self/net")) {
        Ok(ns) => ns,
        // Before 2.6.25 there were no namespaces.
        Err(e) => return e.kind() == std::io::ErrorKind::NotFound,
    };
    let mut read = BTreeSet::from([own]);
    let mut failed = BTreeSet::new();
    let Ok(all) = std::fs::read_dir(proc) else {
        return false;
    };
    for e in all.flatten() {
        let name = e.file_name();
        if !name.as_encoded_bytes().iter().all(u8::is_ascii_digit) {
            continue;
        }
        let net = e.path().join("net");
        // (An error: gone by now, or a zombie.)
        let Ok(ns) = namespace(&net) else { continue };
        if read.contains(&ns) {
            continue;
        }
        if Instant::now() >= deadline {
            return false;
        }
        let (found, complete) = tables(&net);
        // (If the process ended meanwhile, a table may have been missing.)
        if !complete || namespace(&net).ok() != Some(ns) {
            failed.insert(ns);
            continue;
        }
        each(found);
        failed.remove(&ns);
        read.insert(ns);
    }
    failed.is_empty()
}

/// The TCP listeners in the network namespaces of containers, with the
/// processes that have them open. None is read after `deadline`.
#[cfg(target_os = "linux")]
pub fn in_containers(deadline: Instant) -> Vec<Listener> {
    let mut found = Vec::new();
    namespaces(std::path::Path::new("/proc"), deadline, &mut |l| {
        found.extend(l)
    });
    if found.is_empty() {
        return Vec::new();
    }
    // (A socket's number is one of the whole host.)
    let owners = socket_owners();
    let listener = |(addr, port, inode)| {
        Some(Listener {
            proto: "tcp".into(),
            addr,
            port,
            pid: owners.get(&inode).copied()?,
            process: String::new(),
        })
    };
    found.into_iter().filter_map(listener).collect()
}

/// The ports this process takes TCP connections on.
#[cfg(target_os = "linux")]
pub fn listens(pid: u32) -> Vec<(String, u16)> {
    let of = |f: &str| std::path::PathBuf::from(format!("/proc/{}/{}", pid, f));
    let open = std::fs::read_dir(of("fd")).into_iter().flatten().flatten();
    let own: BTreeSet<u64> = open
        .take(4096)
        .filter_map(|fd| socket(&fd.path()))
        .collect();
    if own.is_empty() {
        return Vec::new();
    }
    let all = tables(&of("net")).0.into_iter();
    all.filter(|(_, _, inode)| own.contains(inode))
        .map(|(addr, port, _)| (addr, port))
        .collect()
}

/// The listeners in the TCP tables of one network namespace (address, port,
/// inode), and whether these are all there are.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn tables(net: &std::path::Path) -> (Vec<(String, u16, u64)>, bool) {
    use std::io::BufRead;
    let mut out = Vec::new();
    let mut complete = true;
    for (file, v6) in [("tcp", false), ("tcp6", true)] {
        let table = match std::fs::File::open(net.join(file)) {
            Ok(f) => std::io::BufReader::new(f),
            Err(e) => {
                // (Without IPv6 there is no tcp6.)
                complete &= v6 && e.kind() == std::io::ErrorKind::NotFound;
                continue;
            }
        };
        // (Line by line: a busy host has very many connections in it.)
        for line in table.lines().skip(1) {
            match line {
                Ok(l) => out.extend(parse_proc_net_line(&l, v6)),
                Err(_) => {
                    complete = false;
                    break;
                }
            }
        }
    }
    out.sort();
    out.dedup();
    (out, complete)
}

/// TCP listeners the kernel reported as they opened (audit).
pub fn heard(events: &[super::audit::Event]) -> Vec<Listener> {
    events
        .iter()
        .filter_map(|e| match &e.kind {
            super::audit::Kind::Listen { addr, port } => Some(Listener {
                proto: "tcp".into(),
                addr: addr.clone(),
                port: *port,
                pid: e.proc.pid,
                process: e.proc.name.clone(),
            }),
            _ => None,
        })
        .collect()
}

/// The TCP listeners, and whether these are all there are (false: they could
/// not be read, or not all of them).
#[cfg(target_os = "linux")]
pub fn list(procs: &[ProcInfo]) -> (Vec<Listener>, bool) {
    let (out, complete) = tables(std::path::Path::new("/proc/net"));
    // One pass over /proc for all of them: a user with thousands of
    // listeners must not be able to slow every detection pass down.
    let owners = socket_owners();
    let names: std::collections::HashMap<u32, &str> =
        procs.iter().map(|p| (p.pid, p.name.as_str())).collect();
    let out = out
        .into_iter()
        .map(|(addr, port, inode)| {
            let pid = owners.get(&inode).copied().unwrap_or(0);
            let process = names
                .get(&pid)
                .filter(|_| pid != 0)
                .map(|n| n.to_string())
                .unwrap_or_default();
            Listener {
                proto: "tcp".into(),
                addr,
                port,
                pid,
                process,
            }
        })
        .collect();
    (out, complete)
}

/// Parse one `/proc/net/tcp{,6}` row; returns listeners only.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn parse_proc_net_line(line: &str, v6: bool) -> Option<(String, u16, u64)> {
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() < 10 || f[3] != "0A" {
        return None;
    }
    let (ip, port) = f[1].rsplit_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let addr = if v6 {
        if ip.chars().all(|c| c == '0') {
            "::".to_string()
        } else if ip == "00000000000000000000000001000000" {
            "::1".to_string()
        } else {
            ip.to_string()
        }
    } else {
        let n = u32::from_str_radix(ip, 16).ok()?;
        let b = n.to_le_bytes();
        format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
    };
    Some((addr, port, f[9].parse().unwrap_or(0)))
}

/// The number of the socket behind a descriptor, if it is one.
#[cfg(target_os = "linux")]
fn socket(fd: &std::path::Path) -> Option<u64> {
    let l = std::fs::read_link(fd).ok()?;
    let l = l.to_str()?;
    l.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

#[cfg(target_os = "linux")]
fn socket_owners() -> std::collections::HashMap<u64, u32> {
    let mut m = std::collections::HashMap::new();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return m;
    };
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(e.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Some(i) = socket(&fd.path()) {
                m.entry(i).or_insert(pid);
            }
        }
    }
    m
}

#[cfg(target_os = "macos")]
pub fn list(_procs: &[ProcInfo]) -> (Vec<Listener>, bool) {
    let args = ["-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"];
    match crate::util::run_cmd("/usr/sbin/lsof", &args, std::time::Duration::from_secs(10)) {
        Some(o) if o.ok => (parse_lsof(&o.stdout), true),
        // It also fails when there is nothing to list.
        Some(o) => (Vec::new(), o.ended && o.stdout.trim().is_empty()),
        None => (Vec::new(), false),
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn parse_lsof(text: &str) -> Vec<Listener> {
    let mut out: Vec<Listener> = Vec::new();
    let (mut pid, mut name) = (0u32, String::new());
    for l in text.lines() {
        if let Some(v) = l.strip_prefix('p') {
            pid = v.parse().unwrap_or(0);
        } else if let Some(v) = l.strip_prefix('c') {
            name = v.to_string();
        } else if let Some(v) = l.strip_prefix('n') {
            if let Some((addr, port)) = v.rsplit_once(':') {
                if let Ok(port) = port.parse::<u16>() {
                    let addr = addr.trim_matches(['[', ']']).to_string();
                    if !out.iter().any(|x| x.port == port && x.addr == addr) {
                        out.push(Listener {
                            proto: "tcp".into(),
                            addr,
                            port,
                            pid,
                            process: name.clone(),
                        });
                    }
                }
            }
        }
    }
    out
}

#[cfg(windows)]
pub fn list(procs: &[ProcInfo]) -> (Vec<Listener>, bool) {
    let mut out = Vec::new();
    let mut complete = true;
    for proto in ["TCP", "TCPv6"] {
        match crate::util::cmd_stdout("netstat", &["-ano", "-p", proto]) {
            Some(text) => out.extend(parse_netstat(&text)),
            None => complete = false,
        }
    }
    for l in &mut out {
        if let Some(p) = procs.iter().find(|p| p.pid == l.pid) {
            l.process = p.name.clone();
        }
    }
    (out, complete)
}

/// Parse `netstat -ano`. The state column is localised, so listeners are
/// recognised by their all-zero remote address instead.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_netstat(text: &str) -> Vec<Listener> {
    let mut out = Vec::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 4 || !f[0].eq_ignore_ascii_case("tcp") {
            continue;
        }
        if f[2] != "0.0.0.0:0" && f[2] != "[::]:0" {
            continue;
        }
        let Some((addr, port)) = f[1].rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        let pid = f.last().and_then(|p| p.parse().ok()).unwrap_or(0);
        out.push(Listener {
            proto: "tcp".into(),
            addr: addr.trim_matches(['[', ']']).to_string(),
            port,
            pid,
            process: String::new(),
        });
    }
    out
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn list(_procs: &[ProcInfo]) -> (Vec<Listener>, bool) {
    (Vec::new(), false)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_800_000_000;

    /// A later pass at `now` that read everything; no containers.
    fn pass(now: u64) -> Pass {
        static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        let start = *START.get_or_init(Instant::now);
        Pass {
            complete: true,
            elsewhere: Some(BTreeSet::new()),
            first: false,
            now,
            at: start + Duration::from_secs(now.saturating_sub(T)),
        }
    }

    fn scan(cfg: &Config, state: &mut State, listeners: &[Listener]) -> Vec<Finding> {
        super::scan(cfg, state, listeners, pass(T))
    }

    /// The rules that fire in this pass.
    fn rules(st: &mut State, ls: &[Listener], pass: Pass) -> Vec<String> {
        let found = super::scan(&Config::default(), st, ls, pass);
        found.into_iter().map(|f| f.rule).collect()
    }

    fn at(st: &mut State, now: u64, ls: &[Listener]) -> Vec<String> {
        rules(st, ls, pass(now))
    }

    #[test]
    fn proc_net() {
        let l = "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0";
        assert_eq!(
            parse_proc_net_line(l, false),
            Some(("0.0.0.0".into(), 22, 12345))
        );
        let l = "   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 777 1 0 100 0 0 10 0";
        assert_eq!(
            parse_proc_net_line(l, false),
            Some(("127.0.0.1".into(), 3306, 777))
        );
        let est = "   2: 0100007F:0CEA 0100007F:D431 01 00000000:00000000 00:00000000 00000000   999        0 778 1 0 100 0 0 10 0";
        assert_eq!(parse_proc_net_line(est, false), None);
        let l6 = "   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 55 1 0 100 0 0 10 0";
        assert_eq!(parse_proc_net_line(l6, true), Some(("::".into(), 443, 55)));
    }

    #[test]
    fn lsof_and_netstat() {
        let v = parse_lsof("p410\ncsshd\nn*:22\nn[::1]:631\np500\ncnode\nn127.0.0.1:3000\n");
        assert_eq!(v.len(), 3);
        assert_eq!(
            (
                v[0].port,
                v[0].pid,
                v[0].process.as_str(),
                v[0].addr.as_str()
            ),
            (22, 410, "sshd", "*")
        );
        assert_eq!(v[1].addr, "::1");
        let v = parse_netstat(
            "  Proto  Local Address  Foreign Address  State  PID\n  TCP    0.0.0.0:135   0.0.0.0:0   LISTENING   888\n  TCP    10.0.0.5:49200  1.2.3.4:443  ESTABLISHED  4\n  TCP    [::]:445   [::]:0   ABH\u{d6}REN   4\n",
        );
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].port, v[0].pid), (135, 888));
        assert_eq!((v[1].port, v[1].addr.as_str()), (445, "::"));
    }

    #[test]
    fn baseline_then_alert_once() {
        let cfg = Config::default();
        let mut st = State::default();
        let ssh = Listener {
            proto: "tcp".into(),
            addr: "0.0.0.0".into(),
            port: 22,
            pid: 1,
            process: "sshd".into(),
        };
        let bd = Listener {
            proto: "tcp".into(),
            addr: "0.0.0.0".into(),
            port: 4444,
            pid: 9,
            process: "nc".into(),
        };
        let lo = Listener {
            proto: "tcp".into(),
            addr: "127.0.0.1".into(),
            port: 8000,
            pid: 9,
            process: "dev".into(),
        };
        assert!(
            scan(&cfg, &mut st, std::slice::from_ref(&ssh)).is_empty(),
            "first pass learns"
        );
        let f = scan(&cfg, &mut st, &[ssh.clone(), bd.clone(), lo]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule, "net.backdoor_port");
        assert!(scan(&cfg, &mut st, &[ssh, bd]).is_empty());
    }

    fn l(addr: &str, port: u16, pid: u32, process: &str) -> Listener {
        Listener {
            proto: "tcp".into(),
            addr: addr.into(),
            port,
            pid,
            process: process.into(),
        }
    }
    const TAIL: &str = "00000000:00000000 00:00000000 00000000   101        0 4242 1 0000000000000000 100 0 0 10 0";

    #[test]
    fn proc_net_ipv4_addresses_and_ports() {
        let row = |local: &str, st: &str| format!("   3: {} 00000000:0000 {} {}", local, st, TAIL);
        assert_eq!(
            parse_proc_net_line(&row("0500000A:1F90", "0A"), false),
            Some(("10.0.0.5".into(), 8080, 4242))
        );
        assert_eq!(
            parse_proc_net_line(&row("00000000:FFFF", "0A"), false),
            Some(("0.0.0.0".into(), 65535, 4242))
        );
        // Every state other than LISTEN (0A) is ignored.
        for st in ["01", "02", "06", "07", "08", "0B", "0a"] {
            assert_eq!(
                parse_proc_net_line(&row("00000000:0016", st), false),
                None,
                "{}",
                st
            );
        }
    }

    #[test]
    fn proc_net_ipv6_listeners() {
        let row = |local: &str| {
            format!(
                "   0: {}:0050 00000000000000000000000000000000:0000 0A {}",
                local, TAIL
            )
        };
        assert_eq!(
            parse_proc_net_line(&row("00000000000000000000000001000000"), true),
            Some(("::1".into(), 80, 4242))
        );
        assert_eq!(
            parse_proc_net_line(&row("00000000000000000000000000000000"), true),
            Some(("::".into(), 80, 4242))
        );
        // Other IPv6 addresses are kept in kernel hex form (still not
        // loopback, so they are reported).
        let (addr, port, _) =
            parse_proc_net_line(&row("B80D0120000000000000000001000000"), true).unwrap();
        assert_eq!(
            (addr.as_str(), port),
            ("B80D0120000000000000000001000000", 80)
        );
        assert!(!is_loopback(&addr));
    }

    #[test]
    fn proc_net_rejects_headers_and_garbage() {
        let header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";
        assert_eq!(parse_proc_net_line(header, false), None);
        assert_eq!(parse_proc_net_line("", false), None);
        assert_eq!(
            parse_proc_net_line("   0: 00000000:0016 00000000:0000 0A", false),
            None
        );
        let bad_port = format!("   0: 00000000:ZZZZ 00000000:0000 0A {}", TAIL);
        assert_eq!(parse_proc_net_line(&bad_port, false), None);
        let bad_ip = format!("   0: XYZ:0016 00000000:0000 0A {}", TAIL);
        assert_eq!(parse_proc_net_line(&bad_ip, false), None);
        let no_colon = format!("   0: 000000000016 00000000:0000 0A {}", TAIL);
        assert_eq!(parse_proc_net_line(&no_colon, false), None);
        // An unparsable inode still yields the listener, without a pid link.
        let l =
            "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 x 1";
        assert_eq!(
            parse_proc_net_line(l, false),
            Some(("0.0.0.0".into(), 22, 0))
        );
    }

    #[test]
    fn lsof_realistic_output() {
        // `lsof -nP -iTCP -sTCP:LISTEN -F pcn` on macOS: lsof adds fd ('f')
        // lines on its own, and dual-stack daemons appear twice.
        let text = "p1\nclaunchd\nf8\nn*:22\nf9\nn*:22\n\
                    p402\ncrapportd\nf4\nn127.0.0.1:49152\n\
                    p733\ncControlCenter\nf10\nn*:7000\nf11\nn[::]:7000\n\
                    p901\ncpostgres\nf7\nn[::1]:5432\nf8\nn127.0.0.1:5432\n\
                    p950\ncweird\nf3\nnnot-an-address\nf4\nn*:*\n";
        let v = parse_lsof(text);
        let got: Vec<(u32, &str, &str, u16)> = v
            .iter()
            .map(|x| (x.pid, x.process.as_str(), x.addr.as_str(), x.port))
            .collect();
        assert_eq!(
            got,
            vec![
                (1, "launchd", "*", 22),
                (402, "rapportd", "127.0.0.1", 49152),
                (733, "ControlCenter", "*", 7000),
                (733, "ControlCenter", "::", 7000),
                (901, "postgres", "::1", 5432),
                (901, "postgres", "127.0.0.1", 5432),
            ]
        );
        assert!(v.iter().all(|x| x.proto == "tcp"));
        assert!(parse_lsof("").is_empty());
    }

    #[test]
    fn netstat_realistic_output() {
        let text = "\r\nActive Connections\r\n\r\n  Proto  Local Address          Foreign Address        State           PID\r\n  \
            TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1044\r\n  \
            TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       1312\r\n  \
            TCP    127.0.0.1:5354         0.0.0.0:0              LISTENING       3920\r\n  \
            TCP    10.0.0.7:49702         52.1.2.3:443           ESTABLISHED     6044\r\n  \
            TCP    10.0.0.7:49703         52.1.2.3:443           TIME_WAIT       0\r\n  \
            TCP    [::]:445               [::]:0                 LISTENING       4\r\n  \
            TCP    [::1]:5357             [::]:0                 ABH\u{d6}REN         4\r\n  \
            TCP    [fe80::1%5]:139        [::]:0                 LISTENING       4\r\n  \
            UDP    0.0.0.0:123            *:*                                    1500\r\n";
        let v = parse_netstat(text);
        let got: Vec<(&str, u16, u32)> =
            v.iter().map(|x| (x.addr.as_str(), x.port, x.pid)).collect();
        assert_eq!(
            got,
            vec![
                ("0.0.0.0", 135, 1044),
                ("0.0.0.0", 3389, 1312),
                ("127.0.0.1", 5354, 3920),
                ("::", 445, 4),
                ("::1", 5357, 4),
                ("fe80::1%5", 139, 4),
            ]
        );
        assert!(parse_netstat("").is_empty());
        assert!(parse_netstat("  TCP 0.0.0.0:x 0.0.0.0:0 LISTENING 1\n").is_empty());
    }

    #[test]
    fn new_listener_evidence_and_severity() {
        let cfg = Config::default();
        let mut st = State::default();
        assert!(scan(&cfg, &mut st, &[l("0.0.0.0", 22, 1, "sshd")]).is_empty());
        assert!(st.listeners_learned);
        let f = scan(
            &cfg,
            &mut st,
            &[l("0.0.0.0", 22, 1, "sshd"), l("::", 8443, 77, "java")],
        );
        assert_eq!(f.len(), 1);
        let x = &f[0];
        assert_eq!(
            (x.rule.as_str(), x.severity),
            ("net.new_listener", Severity::Medium)
        );
        assert_eq!(x.key, "net.new_listener|tcp:8443");
        assert_eq!(x.evidence["port"], "8443");
        assert_eq!(x.evidence["address"], "::");
        assert_eq!(x.evidence["pid"], "77");
        assert_eq!(x.evidence["process"], "java");
        assert!(x.title.contains("java (pid 77)"));
        let f = scan(&cfg, &mut st, &[l("0.0.0.0", 31337, 0, "")]);
        assert_eq!(
            (f[0].rule.as_str(), f[0].severity),
            ("net.backdoor_port", Severity::High)
        );
        assert!(f[0].title.contains("unknown process"));
        assert!(!f[0].evidence.contains_key("process"));
    }

    #[test]
    fn allowed_ports_are_learned_without_alerting() {
        let mut cfg = Config::default();
        cfg.allow.listen_ports = vec![8080, 4444];
        let mut st = State::default();
        scan(&cfg, &mut st, &[]);
        let f = scan(
            &cfg,
            &mut st,
            &[
                l("0.0.0.0", 8080, 5, "node"),
                l("0.0.0.0", 4444, 6, "nc"),
                l("0.0.0.0", 9090, 7, "x"),
            ],
        );
        assert_eq!(f.len(), 1, "allow-list beats the backdoor list too");
        assert_eq!(f[0].evidence["port"], "9090");
        assert!(st.listeners.contains("tcp:8080") && st.listeners.contains("tcp:4444"));
        // Taking a port off the allow-list later does not alert for it.
        cfg.allow.listen_ports.clear();
        assert!(scan(&cfg, &mut st, &[l("0.0.0.0", 8080, 5, "node")]).is_empty());
    }

    #[test]
    fn loopback_listeners_are_skipped_unless_asked_for() {
        let mut cfg = Config::default();
        let mut st = State::default();
        scan(&cfg, &mut st, &[]);
        let lo = [
            l("127.0.0.1", 6379, 3, "redis-server"),
            l("::1", 5432, 4, "postgres"),
            l("127.0.0.53", 53, 5, "systemd-resolve"),
        ];
        assert!(scan(&cfg, &mut st, &lo).is_empty());
        assert!(st.listeners.is_empty(), "skipped listeners are not learned");
        // The same port opening to the network is new.
        let f = scan(&cfg, &mut st, &[l("0.0.0.0", 6379, 3, "redis-server")]);
        assert_eq!(f.len(), 1);
        // With include_loopback, loopback-only ports are reported as well.
        cfg.detect.include_loopback = true;
        let f = scan(&cfg, &mut st, &lo);
        let ports: Vec<&str> = f.iter().map(|x| x.evidence["port"].as_str()).collect();
        assert_eq!(ports, vec!["5432", "53"], "6379 is already known");
        assert!(is_loopback("localhost") && !is_loopback("0.0.0.0") && !is_loopback("*"));
    }

    #[test]
    fn same_port_on_both_families_alerts_once() {
        let cfg = Config::default();
        let mut st = State::default();
        scan(&cfg, &mut st, &[]);
        let f = scan(
            &cfg,
            &mut st,
            &[
                l("0.0.0.0", 9000, 8, "php-fpm"),
                l("::", 9000, 8, "php-fpm"),
            ],
        );
        assert_eq!(f.len(), 1);
        assert!(
            scan(&cfg, &mut st, &[l("10.0.0.5", 9000, 99, "other")]).is_empty(),
            "keyed by port, not address"
        );
    }

    #[test]
    fn everything_seen_while_learning_is_quiet_including_backdoor_ports() {
        let cfg = Config::default();
        let mut st = State::default();
        assert!(scan(
            &cfg,
            &mut st,
            &[l("0.0.0.0", 4444, 1, "nc"), l("0.0.0.0", 80, 2, "nginx")]
        )
        .is_empty());
        assert_eq!(st.listeners.len(), 2);
        assert!(scan(&cfg, &mut st, &[l("0.0.0.0", 4444, 1, "nc")]).is_empty());
    }

    #[test]
    fn a_closed_port_is_reported_again_when_it_opens() {
        let ssh = l("0.0.0.0", 22, 1, "sshd");
        for (port, rule, after) in [
            (4444, "net.backdoor_port", FORGET_BACKDOOR_SECS),
            (8443, "net.new_listener", FORGET_SECS),
        ] {
            let mut st = State::default();
            let p = l("0.0.0.0", port, 9, "nc");
            let both = [ssh.clone(), p.clone()];
            assert!(at(&mut st, T, std::slice::from_ref(&ssh)).is_empty());
            assert_eq!(at(&mut st, T + 10, &both), [rule]);
            // Open for long: reported once.
            assert!(at(&mut st, T + 10 + 2 * after, &both).is_empty());
            // Closed for less than it takes: a restart, not reported, and the
            // time starts again.
            let t = T + 20 + 2 * after;
            assert!(at(&mut st, t, std::slice::from_ref(&ssh)).is_empty());
            assert!(at(&mut st, t + after - 1, &both).is_empty());
            let t = t + after;
            assert!(at(&mut st, t, std::slice::from_ref(&ssh)).is_empty());
            assert!(at(&mut st, t + after - 1, std::slice::from_ref(&ssh)).is_empty());
            assert!(st.listeners.contains(&format!("tcp:{}", port)));
            assert!(at(&mut st, t + after, std::slice::from_ref(&ssh)).is_empty());
            assert!(!st.listeners.contains(&format!("tcp:{}", port)));
            assert!(st.later_listeners.is_empty());
            assert_eq!(at(&mut st, t + after + 5, &both), [rule]);
        }
    }

    #[test]
    fn a_port_open_for_a_moment_is_reported_again_too() {
        let mut st = State::default();
        at(&mut st, T, &[]);
        // Heard from the kernel, closed again by the next pass.
        let p = [l("0.0.0.0", 31337, 9, "nc")];
        assert_eq!(at(&mut st, T + 1, &p), ["net.backdoor_port"]);
        at(&mut st, T + 2, &[]);
        at(&mut st, T + 2 + FORGET_BACKDOOR_SECS, &[]);
        assert_eq!(
            at(&mut st, T + 3 + FORGET_BACKDOOR_SECS, &p),
            ["net.backdoor_port"]
        );
    }

    #[test]
    fn the_ports_of_the_baseline_are_never_forgotten() {
        let mut st = State::default();
        let base = [l("0.0.0.0", 9001, 1, "minio"), l("::", 80, 2, "nginx")];
        assert!(at(&mut st, T, &base).is_empty());
        at(&mut st, T + 1, &[]);
        at(&mut st, T + 10 * FORGET_SECS, &[]);
        assert!(at(&mut st, T + 20 * FORGET_SECS, &base).is_empty());
        assert!(st.later_listeners.is_empty());
    }

    #[test]
    fn a_failed_reading_closes_no_port() {
        let unread = |now: u64| Pass {
            complete: false,
            ..pass(now)
        };
        let mut st = State::default();
        let p = [l("0.0.0.0", 5555, 9, "adb")];
        at(&mut st, T, &[]);
        assert_eq!(at(&mut st, T + 1, &p).len(), 1);
        for n in 2..10 {
            rules(&mut st, &[], unread(T + n * FORGET_SECS));
        }
        assert_eq!(st.later_listeners["tcp:5555"], 0);
        // Nor does it end the time a closed one has been closed for.
        let t = T + 10 * FORGET_SECS;
        at(&mut st, t, &[]);
        rules(&mut st, &[], unread(t + FORGET_BACKDOOR_SECS));
        assert!(st.listeners.contains("tcp:5555"));
        at(&mut st, t + FORGET_BACKDOOR_SECS + 1, &[]);
        assert!(st.listeners.is_empty());
    }

    #[test]
    fn a_port_open_in_a_container_is_not_closed() {
        // Heard as it opens, but never among the listeners of the host.
        let there = |now: u64, ports: &[&str]| Pass {
            elsewhere: Some(ports.iter().map(|p| p.to_string()).collect()),
            ..pass(now)
        };
        let not_looked = |now: u64| Pass {
            elsewhere: None,
            ..pass(now)
        };
        let mut st = State::default();
        let p = [l("0.0.0.0", 9001, 9, "minio")];
        at(&mut st, T, &[]);
        assert_eq!(rules(&mut st, &p, not_looked(T + 1)).len(), 1);
        for n in 1..50 {
            let t = T + n * FORGET_BACKDOOR_SECS;
            assert!(rules(&mut st, &[], not_looked(t)).is_empty());
            assert!(rules(&mut st, &[], there(t + 60, &["tcp:9001"])).is_empty());
            assert_eq!(st.later_listeners["tcp:9001"], 0, "open");
        }
        // Started again: known. Also by the first pass after a reboot.
        let t = T + 50 * FORGET_BACKDOOR_SECS;
        assert!(rules(&mut st, &p, not_looked(t)).is_empty());
        let mut again: State = serde_json::from_str(&serde_json::to_string(&st).unwrap()).unwrap();
        let boot = Pass {
            first: true,
            ..not_looked(t + 9 * FORGET_SECS)
        };
        assert!(rules(&mut again, &p, boot).is_empty());
        // Gone for long, but nobody looked: still known, and the time starts
        // only with the first look that does not find it.
        rules(&mut st, &[], not_looked(t + 1));
        rules(&mut st, &[], not_looked(t + FORGET_SECS));
        let t = t + FORGET_SECS + 1;
        rules(&mut st, &[], there(t, &["tcp:80"]));
        rules(&mut st, &[], not_looked(t + FORGET_BACKDOOR_SECS));
        assert!(st.listeners.contains("tcp:9001"));
        rules(&mut st, &[], there(t + FORGET_BACKDOOR_SECS, &["tcp:80"]));
        assert!(st.listeners.is_empty());
        let t = t + FORGET_BACKDOOR_SECS + 1;
        assert_eq!(rules(&mut st, &p, not_looked(t)), ["net.backdoor_port"]);
    }

    #[test]
    fn a_service_has_time_to_come_up_after_a_boot() {
        let p = [l("0.0.0.0", 9001, 9, "minio")];
        let mut st = State::default();
        at(&mut st, T, &[]);
        at(&mut st, T + 1, &p);
        // Stopped, then the host was off for a day.
        at(&mut st, T + 2, &[]);
        let saved = serde_json::to_string(&st).unwrap();
        let t = T + 86_400;
        let boot = |now: u64| Pass {
            first: true,
            ..pass(now)
        };
        let mut st: State = serde_json::from_str(&saved).unwrap();
        assert!(rules(&mut st, &[], boot(t)).is_empty());
        assert!(at(&mut st, t + 5, &[]).is_empty());
        assert!(at(&mut st, t + 300, &p).is_empty(), "came up");
        // One that stays closed is forgotten once the agent has watched it.
        let mut st: State = serde_json::from_str(&saved).unwrap();
        rules(&mut st, &[], boot(t));
        at(&mut st, t + 599, &[]);
        assert!(st.listeners.contains("tcp:9001"));
        at(&mut st, t + 600, &[]);
        assert_eq!(at(&mut st, t + 601, &p), ["net.backdoor_port"]);
    }

    #[test]
    fn a_port_that_came_back_while_the_agent_was_stopped_is_reported() {
        let p = [l("0.0.0.0", 4444, 9, "nc"), l("::", 80, 2, "nginx")];
        for (gone_for, reports) in [(FORGET_BACKDOOR_SECS, 1), (FORGET_BACKDOOR_SECS - 1, 0)] {
            let mut st = State::default();
            at(&mut st, T, &p[1..]);
            assert_eq!(at(&mut st, T + 1, &p).len(), 1);
            at(&mut st, T + 2, &[]);
            let start = Pass {
                first: true,
                ..pass(T + 2 + gone_for)
            };
            // (Not port 80: that one is in the baseline.)
            assert_eq!(rules(&mut st, &p, start).len(), reports);
            assert_eq!(st.later_listeners["tcp:4444"], 0);
            assert!(at(&mut st, T + 3 + gone_for, &p).is_empty(), "once");
        }
    }

    #[test]
    fn a_clock_step_does_not_forget_or_keep_a_port() {
        let p = [l("0.0.0.0", 6666, 9, "nc")];
        let step = |now: u64, real: u64| Pass { now, ..pass(real) };
        for clock in [T + 90 * 86_400, T - 90 * 86_400] {
            let mut st = State::default();
            at(&mut st, T, &[]);
            at(&mut st, T + 1, &p);
            at(&mut st, T + 2, &[]);
            rules(&mut st, &[], step(clock, T + 3));
            assert!(st.listeners.contains("tcp:6666"), "closed for a second");
            rules(&mut st, &[], step(clock + 600, T + 603));
            assert!(st.listeners.is_empty());
        }
    }

    #[test]
    fn a_port_is_not_forgotten_while_its_finding_would_be_a_repeat() {
        let mut cfg = Config::default();
        cfg.alert.dedup_secs = 3600;
        let mut st = State::default();
        let p = [l("0.0.0.0", 4444, 9, "nc")];
        super::scan(&cfg, &mut st, &[], pass(T));
        super::scan(&cfg, &mut st, &p, pass(T + 1));
        super::scan(&cfg, &mut st, &[], pass(T + 2));
        super::scan(&cfg, &mut st, &[], pass(T + 3601));
        assert!(st.listeners.contains("tcp:4444"));
        super::scan(&cfg, &mut st, &[], pass(T + 3602));
        assert!(st.listeners.is_empty());
    }

    #[test]
    fn what_was_forgotten_stays_forgotten_after_a_restart() {
        let d = std::env::temp_dir().join(format!("tripvex-ports-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = [l("0.0.0.0", 4444, 9, "nc")];
        let mut st = State::load(&d);
        at(&mut st, T, &[]);
        for (t, ls, known, closed) in [
            (T + 1, &p[..], true, Some(0)),
            (T + 2, &[][..], true, Some(T + 2)),
            (T + 2 + FORGET_BACKDOOR_SECS, &[][..], false, None),
        ] {
            at(&mut st, t, ls);
            st.save();
            let saved = State::load(&d);
            assert_eq!(saved.listeners.contains("tcp:4444"), known);
            assert_eq!(saved.later_listeners.get("tcp:4444").copied(), closed);
        }
        // A new baseline starts from nothing.
        at(&mut st, T + 5000, &p);
        at(&mut st, T + 5001, &[]);
        assert!(!st.watched_closed.is_empty());
        st.reset_baseline();
        assert!(st.listeners.is_empty() && st.later_listeners.is_empty());
        assert!(st.watched_closed.is_empty() && !st.listeners_sorted);
        at(&mut st, T + 5002, &p);
        at(&mut st, T + 5003, &[]);
        at(&mut st, T + 5003 + FORGET_SECS, &[]);
        assert!(st.listeners.contains("tcp:4444"), "in the baseline now");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_ports_of_containers_are_read_through_one_process_each() {
        let d = std::env::temp_dir().join(format!("tripvex-netns-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let row = |addr: &str| format!("  sl\n   0: {} 00000000:0000 0A {}\n", addr, TAIL);
        let process = |pid: &str, tcp: Option<&str>, tcp6: Option<&str>| {
            std::fs::create_dir_all(d.join(pid).join("net")).unwrap();
            for (name, text) in [("net/tcp", tcp), ("net/tcp6", tcp6)] {
                if let Some(t) = text {
                    std::fs::write(d.join(pid).join(name), row(t)).unwrap();
                }
            }
        };
        // Processes in one namespace see the same table.
        let same = |pid: &str, of: &str| {
            std::fs::create_dir_all(d.join(pid).join("net")).unwrap();
            std::fs::hard_link(d.join(of).join("net/tcp"), d.join(pid).join("net/tcp")).unwrap();
        };
        let look = |cfg: &Config, wait: u64| {
            elsewhere_in(&d, cfg, Instant::now() + Duration::from_secs(wait))
        };
        let mut cfg = Config::default();
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(look(&cfg, 60), Some(BTreeSet::new()), "an old kernel");
        process("self", Some("00000000:0016"), None);
        same("1", "self");
        assert_eq!(look(&cfg, 60), Some(BTreeSet::new()), "no containers");
        let any6 = "00000000000000000000000000000000:115C";
        process("20", Some("00000000:2329"), Some(any6));
        same("21", "20");
        std::fs::hard_link(d.join("20/net/tcp6"), d.join("21/net/tcp6")).unwrap();
        process("30", Some("0100007F:1F90"), None);
        std::fs::create_dir_all(d.join("99")).unwrap(); // just ended
        process("net", Some("00000000:0050"), None); // not a process
        let ports = |p: &[&str]| Some(p.iter().map(|p| p.to_string()).collect::<BTreeSet<_>>());
        assert_eq!(look(&cfg, 60), ports(&["tcp:4444", "tcp:9001"]));
        cfg.detect.include_loopback = true;
        assert_eq!(look(&cfg, 60), ports(&["tcp:4444", "tcp:8080", "tcp:9001"]));
        assert_eq!(look(&cfg, 0), None, "took too long");
        // One whose tables cannot be read: these are not all.
        process("40", Some("00000000:0051"), None);
        std::fs::create_dir_all(d.join("40/net/tcp6")).unwrap();
        assert_eq!(look(&cfg, 60), None);
        // (Unless another process shows them.)
        same("41", "40");
        assert!(look(&cfg, 60).unwrap().contains("tcp:81"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn other_namespaces_are_looked_at_only_when_it_matters() {
        let mut cfg = Config::default();
        cfg.detect.profile = crate::config::Profile::Extended;
        let mut st = State::default();
        let mut e = Elsewhere::default();
        let p = [l("0.0.0.0", 4444, 9, "nc")];
        at(&mut st, T, &[l("::", 80, 2, "nginx")]);
        assert!(e.look(&cfg, &st, &[]).is_none(), "nothing to forget");
        at(&mut st, T + 1, &p);
        assert!(e.look(&cfg, &st, &p).is_none(), "it is open here");
        assert!(e.look(&Config::default(), &st, &[]).is_none());
        assert!(e.next.is_none(), "with the rules off, nobody looks");
        let _ = e.look(&cfg, &st, &[]);
        assert!(e.next.is_some());
        assert!(e.look(&cfg, &st, &[]).is_none(), "looked just now");
        // The first pass after an upgrade.
        let mut e = Elsewhere::default();
        st.later_listeners.clear();
        st.listeners_sorted = false;
        let _ = e.look(&cfg, &st, &p);
        assert!(e.next.is_some());
    }

    #[test]
    fn ports_an_earlier_version_learned_are_sorted_once() {
        // As 0.6.3 leaves it: 80 and 4445 are open, 4444 and 28579 are not.
        let mut st: State = serde_json::from_str(
            r#"{"listeners":["tcp:80","tcp:4444","tcp:4445","tcp:28579"],"listeners_learned":true}"#,
        )
        .unwrap();
        let open = [l("::", 80, 2, "nginx"), l("0.0.0.0", 4445, 3, "app")];
        // (Not while they cannot be read, here or in containers.)
        let unread = Pass {
            complete: false,
            ..pass(T)
        };
        rules(&mut st, &[], unread);
        let not_looked = Pass {
            elsewhere: None,
            ..pass(T)
        };
        rules(&mut st, &open, not_looked);
        assert!(!st.listeners_sorted && st.later_listeners.is_empty());
        assert!(at(&mut st, T, &open).is_empty(), "the upgrade is quiet");
        assert_eq!(st.later_listeners.len(), 2);
        at(&mut st, T + FORGET_BACKDOOR_SECS, &open);
        let known: Vec<&str> = st.listeners.iter().map(|k| k.as_str()).collect();
        assert_eq!(known, ["tcp:28579", "tcp:4445", "tcp:80"]);
        at(&mut st, T + FORGET_SECS, &open);
        assert_eq!(st.listeners.len(), 2);
        // What was open belongs to the host from then on, like the baseline.
        at(&mut st, T + 2 * FORGET_SECS, &[]);
        at(&mut st, T + 9 * FORGET_SECS, &[]);
        assert_eq!(st.listeners.len(), 2);
        assert!(at(&mut st, T + 9 * FORGET_SECS + 1, &open).is_empty());
    }

    #[test]
    fn a_container_that_runs_at_the_upgrade_is_the_hosts_own() {
        let mut st: State = serde_json::from_str(
            r#"{"listeners":["tcp:4444","tcp:9001"],"listeners_learned":true}"#,
        )
        .unwrap();
        let there = Pass {
            first: true,
            elsewhere: Some(BTreeSet::from(["tcp:9001".to_string()])),
            ..pass(T)
        };
        rules(&mut st, &[], there);
        at(&mut st, T + FORGET_SECS, &[]);
        at(&mut st, T + 2 * FORGET_SECS, &[]);
        assert_eq!(st.listeners, BTreeSet::from(["tcp:9001".to_string()]));
    }

    #[test]
    fn an_allowed_port_stays_quiet_when_it_was_forgotten() {
        let mut cfg = Config::default();
        cfg.allow.listen_ports = vec![4444];
        let mut st = State::default();
        let p = [l("0.0.0.0", 4444, 9, "grid")];
        for (t, ls) in [
            (0, &[][..]),
            (1, &p[..]),
            (2, &[][..]),
            (2 + FORGET_BACKDOOR_SECS, &[][..]),
            (3 + FORGET_BACKDOOR_SECS, &p[..]),
        ] {
            assert!(super::scan(&cfg, &mut st, ls, pass(T + t)).is_empty());
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn the_listeners_of_this_machine_are_read_completely() {
        let here = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = here.local_addr().unwrap().port();
        let (all, complete) = list(&[]);
        assert!(complete);
        assert!(all.iter().any(|x| x.port == port));
        #[cfg(target_os = "linux")]
        {
            let own = listens(std::process::id());
            assert!(own.contains(&("127.0.0.1".into(), port)), "{:?}", own);
            assert!(listens(u32::MAX).is_empty());
        }
    }
}
