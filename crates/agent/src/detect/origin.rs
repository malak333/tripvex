//! Where a process came from: the address of the SSH client whose session it
//! runs in, as the kernel has it.
//!
//! From the process up to the first ancestor that is root's sshd, and then
//! the other end of the connection that sshd accepted. Never from
//! `SSH_CONNECTION` or a process title: whoever is being reported can write
//! those. Where it cannot be told for certain, nothing is said: the server
//! may ban this address.

use super::procs::TcpRow;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use tripvex_common::ProcInfo;

/// Parents looked at above one process.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MAX_STEPS: usize = 64;
/// The same in the threads that have to keep up with the kernel's events: any
/// user can start programs under a long chain of shells.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MAX_STEPS_AT_START: usize = 16;

/// One process as a step on the way up.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Link {
    pub ppid: u32,
    /// Start time: tells one use of a process id from the next.
    pub start: u64,
    /// It ran a network service.
    pub service: bool,
}

/// Processes the kernel reported, some of which are gone by now.
pub type Links = HashMap<u32, Vec<Link>>;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn remember(links: &mut Links, p: &ProcInfo) {
    let l = Link {
        ppid: p.ppid,
        start: p.start,
        service: super::procs::network_service(p),
    };
    if l.ppid == 0 || l.start == 0 {
        return; // gone before anything could be read
    }
    let known = links.entry(p.pid).or_default();
    if !known.contains(&l) {
        known.push(l);
    }
}

/// The ancestors of a process, nearest first, as (pid, start). Empty where
/// the process id stands for more than one process.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn climb(
    pid: u32,
    links: &Links,
    steps: usize,
    live: impl Fn(u32) -> Option<Link>,
) -> Vec<(u32, u64)> {
    let all = |pid: u32| -> Vec<Link> {
        let known = links.get(&pid).cloned().unwrap_or_default();
        known.into_iter().chain(live(pid)).collect()
    };
    let mut out = Vec::new();
    let first = all(pid);
    // The parent it was started by comes first: a process whose parent has
    // ended is given to init.
    let Some(mut at) = first.first().copied() else {
        return out;
    };
    if first.iter().any(|l| l.start != at.start) {
        return out;
    }
    while at.ppid > 1 && out.len() < steps {
        // A parent is older than its child. One that is not only has the
        // process id of the parent, which is gone.
        let parent = all(at.ppid)
            .into_iter()
            .filter(|l| l.start <= at.start)
            .reduce(|a, b| if b.start > a.start { b } else { a });
        let Some(parent) = parent else { break };
        out.push((at.ppid, parent.start));
        at = parent;
    }
    out
}

/// Is this the program that serves an SSH connection? By its file, not by
/// its name or title, which a process chooses.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn is_sshd(exe: &str) -> bool {
    let exe = exe.strip_suffix(" (deleted)").unwrap_or(exe);
    // "sshd-session": OpenSSH 9.8 and later.
    exe.starts_with('/') && matches!(crate::util::basename(exe), "sshd" | "sshd-session")
}

/// The real user id in `/proc/<pid>/status`. Not the effective one, which a
/// setuid program started by anyone has too.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn real_uid(status: &str) -> Option<u32> {
    let ids = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    ids.split_whitespace().next()?.parse().ok()
}

/// The other end of the one connection among these sockets that was accepted
/// on a port someone else (the listening sshd, or systemd) listens on. Not
/// one the session made (a forwarded port, a directory lookup), nor one it
/// accepted on a port it forwards.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn accepted_peer(rows: &[TcpRow], mine: &HashSet<u64>) -> Option<IpAddr> {
    const LISTEN: u8 = 0x0A;
    let ports = |own: bool| -> HashSet<u16> {
        rows.iter()
            .filter(|r| r.state == LISTEN && mine.contains(&r.inode) == own)
            .map(|r| r.local.1)
            .collect()
    };
    let (own, others) = (ports(true), ports(false));
    let end = |(ip, port): (IpAddr, u16)| (ip.to_canonical(), port);
    let ends: Vec<_> = rows
        .iter()
        .filter(|r| r.inode != 0 && mine.contains(&r.inode) && r.state != LISTEN)
        .filter(|r| r.remote.1 != 0)
        .filter(|r| others.contains(&r.local.1) && !own.contains(&r.local.1))
        .map(|r| (end(r.local), end(r.remote)))
        .collect();
    let ip = ends.first()?.1 .0;
    if ends.iter().any(|(_, there)| there.0 != ip) {
        return None;
    }
    // From this host itself, by whichever of its addresses: `ssh localhost`,
    // or a tunnel's end. The client's end is then in the table too.
    let from_here = ends.iter().any(|&(here, there)| {
        let client = |r: &TcpRow| (end(r.local), end(r.remote)) == (there, here);
        ip == here.0 || rows.iter().any(client)
    });
    #[cfg(test)]
    let from_here = from_here && !tests::HERE_IS_ELSEWHERE.get();
    (!from_here && !ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::detect::procs::{self, Captured};
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    use tripvex_common::{Finding, Severity};

    /// Findings of one pass that are looked into.
    const MAX_FINDINGS: usize = 64;
    /// The socket tables of a host with very many connections are cut here.
    const MAX_TABLE: u64 = 32 << 20;

    /// (process, its start, address, when). For processes that may be gone,
    /// with their whole session, by the time they are reported. No address: a
    /// network service, of which nothing is said.
    type Noted = VecDeque<(u32, u64, Option<IpAddr>, Instant)>;
    static NOTED: Mutex<Noted> = Mutex::new(VecDeque::new());
    const MAX_NOTED: usize = 1024;
    const NOTED_FOR: Duration = Duration::from_secs(60);

    /// The sshd processes looked at: (process, start) and what was found. A
    /// session's client does not change, and a shell can start programs by
    /// the thousand.
    type Asked = VecDeque<((u32, u64), Option<IpAddr>, Instant)>;
    static ASKED: Mutex<Asked> = Mutex::new(VecDeque::new());
    const MAX_ASKED: usize = 256;

    fn live(pid: u32) -> Option<Link> {
        let stat = crate::util::read_lossy(format!("/proc/{}/stat", pid))?;
        procs::parse_stat(&stat).map(|(_, ppid, start)| Link {
            ppid,
            start,
            service: false, // not looked at here
        })
    }

    /// A container's sshd: its root is not this host's, and what it calls the
    /// client may be the container host's own bridge. (No, if it is gone.)
    pub fn in_container(pid: u32) -> bool {
        let of = |p: &str, n: &str| std::fs::read_link(format!("/proc/{}/{}", p, n)).ok();
        let gone = std::fs::symlink_metadata(format!("/proc/{}", pid)).is_err();
        !gone
            && ["ns/net", "ns/pid"]
                .iter()
                .any(|n| of(&pid.to_string(), n) != of("self", n))
    }

    /// None if this process is not root's sshd, or is gone. Otherwise its
    /// client, where that can be told.
    fn client_of(pid: u32, start: u64) -> Option<Option<IpAddr>> {
        let link = |what: &str| std::fs::read_link(format!("/proc/{}/{}", pid, what)).ok();
        if !is_sshd(&link("exe")?.to_string_lossy())
            || real_uid(&crate::util::read_lossy(format!("/proc/{}/status", pid))?) != Some(0)
        {
            return None;
        }
        if in_container(pid) {
            return Some(None);
        }
        let known = {
            let q = ASKED.lock().unwrap_or_else(|e| e.into_inner());
            q.iter()
                .find(|(id, peer, at)| {
                    *id == (pid, start) && (peer.is_some() || at.elapsed() < Duration::from_secs(5))
                })
                .map(|(_, peer, _)| *peer)
        };
        if known.is_some() {
            return known;
        }
        let mut inodes = HashSet::new();
        let fds = std::fs::read_dir(format!("/proc/{}/fd", pid)).ok();
        for fd in fds.into_iter().flatten().flatten().take(4096) {
            let Ok(l) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let l = l.to_string_lossy();
            let inode = l
                .strip_prefix("socket:[")
                .and_then(|r| r.strip_suffix(']'))
                .and_then(|i| i.parse::<u64>().ok());
            inodes.extend(inode);
        }
        let mut rows = Vec::new();
        for t in ["tcp", "tcp6"] {
            // The host's table before 2.6.25.
            let text = crate::util::read_capped(format!("/proc/{}/net/{}", pid, t), MAX_TABLE)
                .or_else(|| crate::util::read_capped(format!("/proc/net/{}", t), MAX_TABLE));
            if let Some(text) = text {
                rows.extend(procs::parse_tcp_table(&String::from_utf8_lossy(&text)));
            }
        }
        let peer = accepted_peer(&rows, &inodes);
        // Still the same process after all that.
        if live(pid).map(|l| l.start) != Some(start) {
            return Some(None);
        }
        let mut q = ASKED.lock().unwrap_or_else(|e| e.into_inner());
        q.retain(|(id, _, _)| *id != (pid, start));
        if q.len() >= MAX_ASKED {
            q.pop_front();
        }
        q.push_back(((pid, start), peer, Instant::now()));
        Some(peer)
    }

    /// An sshd that has ended since can only be known from before.
    fn session_client(pid: u32, start: u64) -> Option<Option<IpAddr>> {
        client_of(pid, start).or_else(|| {
            let q = ASKED.lock().unwrap_or_else(|e| e.into_inner());
            q.iter()
                .find(|(id, _, _)| *id == (pid, start))
                .map(|(_, peer, _)| *peer)
        })
    }

    /// Is this a network service, or was it when it was captured?
    fn service(pid: u32, start: u64, links: &Links) -> bool {
        let known = links.get(&pid).into_iter().flatten();
        known.clone().any(|l| l.start == start && l.service)
            || procs::read_proc(pid, &HashMap::new())
                .is_some_and(|p| p.start == start && procs::network_service(&p))
    }

    /// Up to the first sshd and no further. That one, or a network service on
    /// the way (or the process itself), can have been started by hand in a
    /// session: whoever did that is not who is using it now.
    fn find(pid: u32, start: u64, links: &Links, steps: usize) -> Option<IpAddr> {
        if service(pid, start, links) {
            return None;
        }
        for (pid, start) in climb(pid, links, steps, live) {
            if let Some(client) = session_client(pid, start) {
                return client;
            }
            if service(pid, start, links) {
                return None;
            }
        }
        None
    }

    /// Look now, while the session is there, for a process that a finding
    /// will name: `ssh host 'cat file'` is over before the next pass.
    pub fn note(p: &ProcInfo, ancestors: &[ProcInfo]) {
        if p.pid == 0 || p.start == 0 {
            return;
        }
        let same = |n: &(u32, u64, Option<IpAddr>, Instant)| (n.0, n.1) == (p.pid, p.start);
        if NOTED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(same)
        {
            return;
        }
        let mut links = Links::new();
        for a in std::iter::once(p).chain(ancestors) {
            remember(&mut links, a);
        }
        let ip = find(p.pid, p.start, &links, MAX_STEPS_AT_START);
        if ip.is_some() || procs::network_service(p) {
            let mut q = NOTED.lock().unwrap_or_else(|e| e.into_inner());
            if q.len() >= MAX_NOTED {
                q.pop_front();
            }
            q.push_back((p.pid, p.start, ip, Instant::now()));
        }
    }

    /// Sessions that have just begun: the sshd processes above each.
    static BEGUN: Mutex<VecDeque<Vec<(u32, u64)>>> = Mutex::new(VecDeque::new());
    const MAX_BEGUN: usize = 64;
    static LOOKING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    /// A program has started. If it is the first of an SSH session, look up
    /// its client now: `ssh host 'command'` has closed the connection by the
    /// time the kernel reports what the command wrote. Not in this thread,
    /// which has the next starts to read.
    pub fn session_began(ancestors: &[ProcInfo]) {
        use std::sync::atomic::Ordering::SeqCst;
        let above: Vec<(u32, u64)> = ancestors
            .iter()
            .take_while(|a| is_sshd(&a.exe) && a.start != 0)
            .map(|a| (a.pid, a.start))
            .collect();
        if above.is_empty() {
            return;
        }
        let next = || BEGUN.lock().unwrap_or_else(|e| e.into_inner()).pop_front();
        {
            let mut q = BEGUN.lock().unwrap_or_else(|e| e.into_inner());
            if q.len() >= MAX_BEGUN {
                return;
            }
            q.push_back(above);
        }
        if LOOKING.swap(true, SeqCst) {
            return;
        }
        let started = std::thread::Builder::new()
            .name("sessions".into())
            .spawn(move || loop {
                while let Some(above) = next() {
                    // The first of root's: it has the connection.
                    above.iter().find_map(|(p, s)| client_of(*p, *s));
                }
                LOOKING.store(false, SeqCst);
                // One that came in just now found this thread still here.
                let more = !BEGUN.lock().unwrap_or_else(|e| e.into_inner()).is_empty();
                if !more || LOOKING.swap(true, SeqCst) {
                    break;
                }
            });
        if started.is_err() {
            LOOKING.store(false, SeqCst);
        }
    }

    /// The SSH client in whose session a process runs that the kernel has
    /// just reported. It may have ended since; its parents not yet.
    pub fn client(p: &ProcInfo, ancestors: &[ProcInfo]) -> Option<IpAddr> {
        let mut links = Links::new();
        let all = || std::iter::once(p).chain(ancestors);
        all().for_each(|a| remember(&mut links, a));
        let first = all().find(|a| a.pid != 0 && a.start != 0)?;
        // The process itself is gone, and this is one above it: for root,
        // whose sessions have one sshd less, the one with the connection.
        if first.pid != p.pid {
            if let Some(client) = session_client(first.pid, first.start) {
                return client;
            }
        }
        find(first.pid, first.start, &links, MAX_STEPS_AT_START)
    }

    /// What is known of the processes that started since the last pass.
    pub fn links(started: &[Captured]) -> Links {
        let mut out = Links::new();
        for c in started {
            for p in std::iter::once(&c.p).chain(&c.ancestors) {
                remember(&mut out, p);
            }
        }
        out
    }

    /// Add `session_source` to the serious findings that name a process.
    pub fn attach(findings: &mut [Finding], links: &Links) {
        let mut noted: Links = Links::new();
        let mut known: HashMap<(u32, u64), Option<IpAddr>> = HashMap::new();
        {
            let mut q = NOTED.lock().unwrap_or_else(|e| e.into_inner());
            q.retain(|n| n.3.elapsed() < NOTED_FOR);
            for (pid, start, ip, _) in q.iter() {
                known.insert((*pid, *start), *ip);
                let l = Link {
                    ppid: 0,
                    start: *start,
                    service: false,
                };
                noted.entry(*pid).or_default().push(l);
            }
        }
        let serious = findings.iter_mut().filter(|f| {
            f.severity >= Severity::High
                // Started by a service: whoever started that service in a
                // terminal is not who is using it now.
                && !f.evidence.contains_key("service_pid")
        });
        for f in serious.take(MAX_FINDINGS) {
            let Some(pid) = f.evidence.get("pid").and_then(|p| p.parse::<u32>().ok()) else {
                continue;
            };
            let empty = Vec::new();
            let mut starts: Vec<u64> = noted
                .get(&pid)
                .unwrap_or(&empty)
                .iter()
                .chain(links.get(&pid).unwrap_or(&empty))
                .chain(live(pid).iter())
                .map(|l| l.start)
                .collect();
            starts.sort_unstable();
            starts.dedup();
            // More than one process had this id: which one is meant is not
            // certain.
            let [start] = starts[..] else { continue };
            let ip = known
                .get(&(pid, start))
                .copied()
                .unwrap_or_else(|| find(pid, start, links, MAX_STEPS));
            if let Some(ip) = ip {
                f.evidence.insert("session_source".into(), ip.to_string());
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod other {
    use super::*;

    pub fn links(_started: &[crate::detect::procs::Captured]) -> Links {
        Links::new()
    }
    pub fn attach(_findings: &mut [tripvex_common::Finding], _links: &Links) {}
}

#[cfg(not(target_os = "linux"))]
pub use other::*;

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// A test that connects to itself has no other address to come from.
        pub static HERE_IS_ELSEWHERE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    fn link(ppid: u32, start: u64) -> Link {
        Link {
            ppid,
            start,
            service: false,
        }
    }

    fn proc(pid: u32, ppid: u32, start: u64) -> ProcInfo {
        ProcInfo {
            pid,
            ppid,
            start,
            ..Default::default()
        }
    }

    fn pids(v: Vec<(u32, u64)>) -> Vec<u32> {
        v.into_iter().map(|(p, _)| p).collect()
    }

    #[test]
    fn up_through_the_living() {
        let live = |p: u32| match p {
            50 => Some(link(40, 500)),
            40 => Some(link(30, 400)),
            30 => Some(link(20, 300)),
            20 => Some(link(1, 200)),
            _ => None,
        };
        assert_eq!(
            climb(50, &Links::new(), MAX_STEPS, live),
            [(40, 400), (30, 300), (20, 200)]
        );
        assert!(climb(99, &Links::new(), MAX_STEPS, live).is_empty());
    }

    /// `ssh host 'cat file'`: the process has ended, its parents not yet.
    #[test]
    fn up_from_a_process_that_is_gone() {
        let mut l = Links::new();
        remember(&mut l, &proc(50, 40, 500));
        remember(&mut l, &proc(40, 30, 400));
        let live = |p: u32| (p == 30).then_some(link(1, 300));
        assert_eq!(pids(climb(50, &l, MAX_STEPS, live)), [40, 30]);
        // Given to init when its parent ended: the first parent counts.
        let live = |p: u32| match p {
            50 => Some(link(1, 500)),
            30 => Some(link(1, 300)),
            _ => None,
        };
        assert_eq!(pids(climb(50, &l, MAX_STEPS, live)), [40, 30]);
        // Nothing could be read of it.
        let mut l = Links::new();
        remember(&mut l, &proc(60, 0, 0));
        assert!(l.is_empty());
    }

    /// An nginx that is gone is still known to have been one.
    #[test]
    fn a_service_is_remembered_as_one() {
        let mut l = Links::new();
        let nginx = ProcInfo {
            exe: "/usr/sbin/nginx (deleted)".into(),
            ..proc(50, 40, 500)
        };
        remember(&mut l, &nginx);
        remember(&mut l, &proc(40, 30, 400));
        assert!(l[&50][0].service && !l[&40][0].service);
    }

    /// A process id that was used again must not lead to someone else.
    #[test]
    fn reused_process_ids() {
        let mut l = Links::new();
        remember(&mut l, &proc(50, 40, 500));
        let live = |p: u32| match p {
            40 => Some(link(7, 900)), // younger than its "child"
            7 => Some(link(1, 10)),
            _ => None,
        };
        assert!(climb(50, &l, MAX_STEPS, live).is_empty());
        let live = |p: u32| (p == 50).then_some(link(7, 900));
        assert!(
            climb(50, &l, MAX_STEPS, live).is_empty(),
            "which of the two?"
        );
        // A circle ends.
        let live = |p: u32| Some(link(if p == 5 { 6 } else { 5 }, 1));
        assert_eq!(climb(5, &Links::new(), MAX_STEPS, live).len(), MAX_STEPS);
    }

    #[test]
    fn only_sshd_by_its_file_run_by_root() {
        for yes in [
            "/usr/sbin/sshd",
            "/usr/sbin/sshd (deleted)",
            "/usr/lib/openssh/sshd-session",
            "/nix/store/abc-openssh-10.0/bin/sshd",
        ] {
            assert!(is_sshd(yes), "{}", yes);
        }
        for no in ["", "sshd", "/usr/bin/bash", "/tmp/sshd-x", "/tmp/sshd/run"] {
            assert!(!is_sshd(no), "{}", no);
        }
        // A user's own program called sshd, and a setuid one.
        assert_eq!(
            real_uid("Name:\tsshd\nUid:\t1000\t1000\t1000\t1000\n"),
            Some(1000)
        );
        assert_eq!(real_uid("Name:\tsshd\nUid:\t1000\t0\t0\t0\n"), Some(1000));
        assert_eq!(real_uid("Name:\tUid: 0\nUid:\t0\t0\t0\t0\n"), Some(0));
        assert_eq!(real_uid("Name:\tx\n"), None);
    }

    fn row(local: (&str, u16), remote: (&str, u16), state: u8, inode: u64) -> TcpRow {
        TcpRow {
            local: (local.0.parse().unwrap(), local.1),
            remote: (remote.0.parse().unwrap(), remote.1),
            state,
            inode,
        }
    }

    #[test]
    fn the_client_is_the_other_end_of_what_sshd_accepted() {
        let listener = || row(("0.0.0.0", 22), ("0.0.0.0", 0), 0x0A, 10);
        let client = |ip| row(("192.0.2.10", 22), (ip, 50022), 1, 20);
        let peer = |rows: &[TcpRow], mine: &[u64]| {
            accepted_peer(rows, &mine.iter().copied().collect()).map(|i| i.to_string())
        };
        let a = Some("203.0.113.66".to_string());
        assert_eq!(peer(&[listener(), client("203.0.113.66")], &[20]), a);
        // As a socket for both kinds has it.
        let mapped = row(
            ("::ffff:192.0.2.10", 22),
            ("::ffff:203.0.113.66", 50022),
            1,
            20,
        );
        assert_eq!(peer(&[listener(), mapped], &[20]), a);
        let v6 = row(("2001:db8::1", 22), ("2001:db8::66", 50022), 8, 20);
        assert_eq!(peer(&[listener(), v6], &[20]), Some("2001:db8::66".into()));
        // Someone else's connection; the listening sshd itself.
        assert_eq!(peer(&[listener(), client("203.0.113.66")], &[21]), None);
        assert_eq!(peer(&[listener(), client("203.0.113.66")], &[10]), None);
        // `ssh localhost`, and to an address of this host's own: from itself,
        // or from another one it has.
        assert_eq!(peer(&[listener(), client("127.0.0.1")], &[20]), None);
        assert_eq!(peer(&[listener(), client("192.0.2.10")], &[20]), None);
        let ssh = row(("198.51.100.7", 50022), ("192.0.2.10", 22), 1, 30);
        let mapped = row(
            ("::ffff:192.0.2.10", 22),
            ("::ffff:198.51.100.7", 50022),
            1,
            20,
        );
        assert_eq!(peer(&[listener(), mapped, ssh], &[20]), None);
        // A session of root's also holds the connections it forwards: those
        // it makes, and those it accepts on a port of its own.
        let out = row(("192.0.2.10", 40000), ("198.51.100.1", 5432), 1, 21);
        let forwarded = row(("192.0.2.10", 8080), ("198.51.100.2", 40001), 1, 22);
        let own = row(("0.0.0.0", 8080), ("0.0.0.0", 0), 0x0A, 23);
        let rows = [listener(), client("203.0.113.66"), out, forwarded, own];
        assert_eq!(peer(&rows, &[20, 21, 22, 23]), a);
        // Two clients: which one is not certain.
        let other = row(("192.0.2.10", 22), ("198.51.100.3", 50023), 1, 24);
        assert_eq!(
            peer(&[listener(), client("203.0.113.66"), other], &[20, 24]),
            None
        );
        // sshd's listener is gone: cannot be told from one it made.
        assert_eq!(peer(&[client("203.0.113.66")], &[20]), None);
    }

    /// The whole way, on this machine: a stand-in for sshd (a copy of the
    /// shell under that name) that holds an accepted connection and runs a
    /// program. Only as root: nobody else's sshd counts.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_session_on_this_machine() {
        use std::io::BufRead;
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        use tripvex_common::{Finding, Severity};
        // SAFETY: reads this process's own effective uid.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        // An address of this machine that is not loopback, if it has one.
        // Connecting a UDP socket sends nothing.
        let Some(me) = std::net::UdpSocket::bind("0.0.0.0:0")
            .and_then(|s| s.connect("192.0.2.1:9").and_then(|_| s.local_addr()))
            .ok()
            .map(|a| a.ip())
            .filter(|ip| !ip.is_loopback())
        else {
            return;
        };
        let d = std::env::temp_dir().join(format!("tripvex-origin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let sshd = d.join("sshd");
        // By cp: a file this process had open for writing may not run yet.
        let copied = Command::new("cp").arg("/bin/sh").arg(&sshd).status();
        assert!(copied.unwrap().success());
        Command::new("chmod")
            .arg("755")
            .args([&d, &sshd])
            .status()
            .unwrap();
        let listener = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let session = |uid: u32, run: &str| {
            let client = std::net::TcpStream::connect((me, port)).unwrap();
            let (conn, _) = listener.accept().unwrap();
            let mut child = Command::new(&sshd)
                .args(["-c", run])
                .stdin(Stdio::from(std::os::fd::OwnedFd::from(conn)))
                .stdout(Stdio::piped())
                .uid(uid)
                .spawn()
                .unwrap();
            let mut line = String::new();
            std::io::BufReader::new(child.stdout.take().unwrap())
                .read_line(&mut line)
                .unwrap();
            (client, child, line.trim().parse::<u32>().unwrap())
        };
        let source = |pid: u32, sev: Severity, links: &Links| {
            let mut f = [Finding::new("proc.x", sev, "x").ev("pid", pid)];
            attach(&mut f, links);
            f[0].evidence.get("session_source").cloned()
        };
        let stop = |pid: u32| Command::new("kill").arg(pid.to_string()).status().unwrap();
        let none = Links::new();
        let plain = "sleep 60 & echo $!; wait";

        // `ssh` to this host's own address, from a session on it.
        let (_c, mut hop, pid) = session(0, plain);
        assert_eq!(source(pid, Severity::High, &none), None);
        stop(pid);
        hop.wait().unwrap();
        HERE_IS_ELSEWHERE.set(true);

        // A user's own program of that name.
        let (_c, mut theirs, pid) = session(12345, plain);
        assert_eq!(source(pid, Severity::High, &none), None);
        stop(pid);
        theirs.wait().unwrap();

        let (_c, mut root, pid) = session(0, plain);
        assert_eq!(source(pid, Severity::High, &none), Some(me.to_string()));
        assert_eq!(source(pid, Severity::Medium, &none), None);
        // Of a service started by hand in that session.
        let mut f = [Finding::new("proc.service_shell", Severity::Critical, "x")
            .ev("pid", pid)
            .ev("service_pid", 7)];
        attach(&mut f, &none);
        assert!(!f[0].evidence.contains_key("session_source"));
        let seen = crate::detect::procs::read_proc(pid, &HashMap::new()).unwrap();
        // Another program of that session, gone already, with its parent known.
        let mut links = Links::new();
        remember(&mut links, &proc(4_194_305, seen.ppid, seen.start + 1));
        assert_eq!(
            source(4_194_305, Severity::High, &links),
            Some(me.to_string())
        );
        // `ssh root@host 'echo ... >> file'`: only the sshd is still there
        // when the kernel's report of the write is read.
        let sshd_of = |pid: u32| crate::detect::procs::read_proc(pid, &HashMap::new()).unwrap();
        let above = [sshd_of(seen.ppid)];
        assert_eq!(client(&seen, &above), Some(me));
        assert_eq!(client(&proc(4_194_305, seen.ppid, 0), &above), Some(me));
        // Behind an sshd or a network service that was started by hand in
        // that session: whoever uses those is not who started them.
        for name in ["sshd", "nginx"] {
            let inner = d.join("inner").join(name);
            std::fs::create_dir_all(d.join("inner")).unwrap();
            let copied = Command::new("cp").arg("/bin/sh").arg(&inner).status();
            assert!(copied.unwrap().success());
            let run = format!(
                "{} -c 'sleep 60 & echo $!; wait' </dev/null; true",
                inner.display()
            );
            let (_c, mut outer, pid) = session(0, &run);
            assert_eq!(source(pid, Severity::High, &none), None, "{}", name);
            stop(pid);
            outer.wait().unwrap();
        }
        // The service itself: it read a decoy for a visitor.
        let run = format!(
            "{} -c 'echo $$; sleep 60; true' </dev/null; true",
            d.join("inner/nginx").display()
        );
        let (_c, mut outer, pid) = session(0, &run);
        let nginx = crate::detect::procs::read_proc(pid, &HashMap::new()).unwrap();
        assert_eq!(source(pid, Severity::Critical, &none), None);
        // Gone by the time of the pass, but its parents are known. Then what
        // it had started.
        note(&nginx, &[]);
        let mut links = Links::new();
        remember(&mut links, &nginx);
        remember(&mut links, &proc(4_194_306, pid, nginx.start + 1));
        Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status()
            .unwrap();
        outer.wait().unwrap();
        remember(
            &mut links,
            &proc(nginx.ppid, seen.ppid, nginx.start.max(seen.start)),
        );
        assert_eq!(source(pid, Severity::Critical, &links), None);
        assert_eq!(source(pid, Severity::Critical, &none), None);
        assert_eq!(source(4_194_306, Severity::Critical, &links), None);
        note(&seen, &[]);
        // Over, with its session, before the pass that reports it.
        stop(seen.pid);
        root.wait().unwrap();
        let gone = source(seen.pid, Severity::Critical, &none);
        assert_eq!(gone, Some(me.to_string()));
        let _ = std::fs::remove_dir_all(&d);
    }
}
