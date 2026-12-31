//! Is this the machine that runs the Tripvex server?
//!
//! Isolating or shutting down that machine takes the server away from every
//! other host, so the agent there only alerts, unless
//! `response.contain_server_host` is set. Being taken for the server switches
//! containment off, so every sign counted here is one that only root, or
//! whoever holds the server's certificate, can give: a host name alone, or a
//! process that merely has the right name, is not enough.
//!
//! Names and addresses can be moved by whoever runs DNS or DHCP on the
//! network, and this machine can pass calls on to the real server. So a
//! server that has answered from another machine lately is not taken to be
//! here, whatever its name or address leads to now.

use crate::config::Config;
use crate::state::State;
use std::collections::BTreeSet;
use std::net::IpAddr;

/// A sign seen this recently still counts: the server may be restarting.
const REMEMBER_SECS: u64 = 3600;

/// The same while no server has answered from another machine:
/// after a longer time switched off, the agent can be up before the server.
const REMEMBER_UNHEARD_SECS: u64 = 7 * 86_400;

/// How long a server that answered from another machine is taken to be there.
const ELSEWHERE_SECS: u64 = 7 * 86_400;

/// Where the servers have answered from, by the host in their URL.
#[derive(Clone, Debug, Default)]
pub struct Heard {
    /// Last from this machine, with the server's certificate.
    pub here: BTreeSet<String>,
    /// From another machine since this was last asked.
    pub elsewhere: BTreeSet<String>,
}

/// What gave the server away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sign {
    /// `server.urls` names an address of this machine.
    Url,
    /// A server process installed by root runs here.
    Process,
    /// The server's own certificate was presented from this machine.
    Answered,
    /// One of the above, a while ago.
    Recent,
}

impl Sign {
    fn why(self) -> &'static str {
        match self {
            Sign::Url => "server.urls points at this machine itself",
            Sign::Process => "a tripvex-server process runs here",
            Sign::Answered => "the server answered from an address of this machine",
            Sign::Recent => "the server ran here when it was last heard of",
        }
    }

    /// The reason given with an alert that is not acted on.
    pub fn reason(self) -> String {
        format!(
            "this machine runs the Tripvex server ({}), and containing it would cut off every other host: alerting only. \
             Look at it now, by hand. To let the agent contain it anyway, set response.contain_server_host = true",
            self.why()
        )
    }
}

/// The sign that this is the server's machine, if there is one. `heard`: see
/// `alert::Dispatcher::heard`.
pub fn sign(cfg: &Config, heard: &Heard, state: &mut State, now: u64) -> Option<Sign> {
    sign_with(cfg, heard, state, now, is_own_address, server_process_runs)
}

fn sign_with(
    cfg: &Config,
    heard: &Heard,
    state: &mut State,
    now: u64,
    own: impl Fn(IpAddr) -> bool,
    process: impl Fn() -> bool,
) -> Option<Sign> {
    note_elsewhere(heard, state, now);
    let away = |host: &str| state.server_elsewhere.contains_key(host);
    let live = if names_this_machine(&cfg.server.urls, own, away) {
        Some(Sign::Url)
    } else if process() {
        Some(Sign::Process)
    } else if heard.here.iter().any(|h| !away(h)) {
        Some(Sign::Answered)
    } else {
        None
    };
    // (From a plain http server with a name, nothing would be known.)
    let unheard = cfg.server.urls.iter().all(|u| {
        tripvex_common::http::parse_url(u).is_ok_and(|u| {
            (u.https || u.host.parse::<IpAddr>().is_ok())
                && !state.server_elsewhere.contains_key(&u.host)
        })
    });
    let long = if unheard {
        REMEMBER_UNHEARD_SECS
    } else {
        REMEMBER_SECS
    };
    remembered(live, state, now, long)
}

/// Keep, also for the next start, which servers are on other machines.
fn note_elsewhere(heard: &Heard, state: &mut State, now: u64) {
    let known = state.server_elsewhere.len();
    state
        .server_elsewhere
        .retain(|_, t| now.abs_diff(*t) < ELSEWHERE_SECS);
    let mut changed = state.server_elsewhere.len() != known;
    for h in &heard.elsewhere {
        let t = state.server_elsewhere.entry(h.clone()).or_insert(0);
        if now.abs_diff(*t) >= 3600 {
            *t = now;
            changed = true;
        }
    }
    if changed {
        state.touch();
    }
}

/// `live`, or what was seen a short while ago. (`abs_diff`: a clock that was
/// set back must not make it last.)
fn remembered(live: Option<Sign>, state: &mut State, now: u64, long: u64) -> Option<Sign> {
    let age = now.abs_diff(state.server_seen_ts);
    if live.is_some() {
        if age >= REMEMBER_SECS / 6 {
            state.server_seen_ts = now;
            state.touch();
        }
        return live;
    }
    if state.server_seen_ts != 0 && now >= state.server_seen_ts + REMEMBER_UNHEARD_SECS {
        // (For what runs before the agent, see `respond::isolate_at_boot`.)
        state.server_seen_ts = 0;
        state.touch();
    }
    (state.server_seen_ts != 0 && age < long).then_some(Sign::Recent)
}

/// "localhost", or a loopback address.
pub fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| is_loopback(ip.to_canonical()))
}

/// Connecting to the unspecified address reaches this machine as well.
fn is_loopback(ip: IpAddr) -> bool {
    ip.is_loopback() || ip.is_unspecified()
}

/// Does a URL give, as a number, an address of this machine? Names are not
/// looked up: whoever answers for DNS must not decide this. `away`: a server
/// known to be on another machine (this one was given its address).
fn names_this_machine(
    urls: &[String],
    own: impl Fn(IpAddr) -> bool,
    away: impl Fn(&str) -> bool,
) -> bool {
    urls.iter()
        .filter_map(|u| tripvex_common::http::parse_url(u).ok())
        .any(|u| {
            is_loopback_host(&u.host)
                || u.host
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| own(ip.to_canonical()) && !away(&u.host))
        })
}

/// Is this an address of one of this machine's interfaces?
pub fn is_own_address(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if is_loopback(ip) {
        return true;
    }
    #[cfg(unix)]
    {
        interface_addresses().contains(&ip)
    }
    // Windows only lets a socket take an address the machine has. (On Linux
    // that can be switched off, so there the interfaces are listed.)
    #[cfg(not(unix))]
    {
        std::net::UdpSocket::bind((ip, 0)).is_ok()
    }
}

#[cfg(unix)]
fn interface_addresses() -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `list` receives a list that is only read below, and freed once.
    // Each address is read as the type its family says it has.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return out;
        }
        let mut cur = list;
        while !cur.is_null() {
            let addr = (*cur).ifa_addr;
            if !addr.is_null() {
                match i32::from((*addr).sa_family) {
                    libc::AF_INET => {
                        let a = std::ptr::read_unaligned(addr as *const libc::sockaddr_in);
                        out.push(IpAddr::from(a.sin_addr.s_addr.to_ne_bytes()));
                    }
                    libc::AF_INET6 => {
                        let a = std::ptr::read_unaligned(addr as *const libc::sockaddr_in6);
                        out.push(IpAddr::from(a.sin6_addr.s6_addr).to_canonical());
                    }
                    _ => {}
                }
            }
            cur = (*cur).ifa_next;
        }
        libc::freeifaddrs(list);
    }
    out
}

/// Is a server that root installed running on this system? One in a container
/// is not seen here: root in a container is not root on this machine, and
/// could name a file as it likes. (Such a server is recognised by its URL or
/// its answers.) Nor is one that some user started: anybody may run an
/// installed program.
#[cfg(target_os = "linux")]
fn server_process_runs() -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return false;
    };
    let ns = |pid: &str, kind: &str| std::fs::read_link(format!("/proc/{}/ns/{}", pid, kind)).ok();
    let (own_pid, own_user) = (ns("self", "pid"), ns("self", "user"));
    let started_by_root = |pid: &str| {
        let read = |f: &str| crate::util::read_lossy(format!("/proc/{}/{}", pid, f));
        let account = || crate::detect::accounts::current()?.get("tripvex").copied();
        read("status")
            .and_then(|s| crate::detect::accounts::real_uid(&s))
            .is_some_and(|uid| is_service(uid, account(), &read("cgroup").unwrap_or_default()))
    };
    rd.flatten().any(|e| {
        let pid = e.file_name().to_string_lossy().into_owned();
        if !pid.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let exe = format!("/proc/{}/exe", pid);
        let Ok(link) = std::fs::read_link(&exe) else {
            return false;
        };
        let link = link.to_string_lossy();
        // Cheap test first: nearly every process fails it.
        if !is_server_name(&link) {
            return false;
        }
        // The file being executed, not whatever has that path now.
        let Some(file) = crate::detect::extended::places::at_once(exe.as_ref()) else {
            return false;
        };
        ns(&pid, "pid") == own_pid
            && ns(&pid, "user") == own_user
            && started_by_root(&pid)
            && only_root_put_it_there(&link, (file.uid, file.mode), |dir| {
                std::fs::metadata(dir).ok().map(|m| (m.uid(), m.mode()))
            })
    })
}

#[cfg(not(target_os = "linux"))]
fn server_process_runs() -> bool {
    false
}

/// Is a server that runs as `uid` one that root started: as root, as the
/// account the package makes for it (`account`), or as a system service of
/// that name under another account?
#[cfg(any(target_os = "linux", test))]
fn is_service(uid: u32, account: Option<u32>, cgroup: &str) -> bool {
    uid == 0
        || Some(uid) == account
        || cgroup.lines().any(|l| {
            l.splitn(3, ':')
                .nth(2)
                .is_some_and(|p| p.starts_with("/system.slice/tripvex-server"))
        })
}

/// The path of a running program, also after an upgrade replaced its file.
#[cfg(any(target_os = "linux", test))]
fn exe_path(link: &str) -> &str {
    link.strip_suffix(" (deleted)").unwrap_or(link)
}

#[cfg(any(target_os = "linux", test))]
fn is_server_name(link: &str) -> bool {
    crate::util::basename(exe_path(link)) == "tripvex-server"
}

/// The file is root's and nobody else can write it, and the same goes for
/// every directory above it: a user can give another name to a file of
/// root's, but only in a directory of their own. Owners and modes are given
/// as (uid, mode).
#[cfg(any(target_os = "linux", test))]
pub fn only_root_put_it_there(
    link: &str,
    file: (u32, u32),
    dir: impl Fn(&std::path::Path) -> Option<(u32, u32)>,
) -> bool {
    let path = std::path::Path::new(exe_path(link));
    if !path.is_absolute() || file.0 != 0 || file.1 & 0o022 != 0 {
        return false;
    }
    path.ancestors().skip(1).all(|d| {
        // Debian gives /usr/local to the group "staff", its administrators.
        let others = if d.starts_with("/usr/local") {
            0o002
        } else {
            0o022
        };
        dir(d).is_some_and(|(uid, mode)| uid == 0 && mode & others == 0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn urls(u: &[&str]) -> Vec<String> {
        u.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_url_with_an_address_of_this_machine_is_the_server() {
        let own = |ip: IpAddr| ip == "192.0.2.10".parse::<IpAddr>().unwrap();
        let names_this_machine = |u: &[String], own| super::names_this_machine(u, own, |_| false);
        for u in [
            "http://127.0.0.1:8443",
            "https://127.8.9.1",
            "https://localhost:8443",
            "https://LocalHost",
            "https://[::1]:8443",
            "https://[::ffff:127.0.0.1]:8443",
            "http://0.0.0.0:8443",
            "https://192.0.2.10:8443",
            "https://[::ffff:192.0.2.10]:8443",
        ] {
            assert!(names_this_machine(&urls(&[u]), own), "{}", u);
        }
        for u in [
            "https://192.0.2.11:8443",
            "https://tripvex.example.com:8443",
            // Names are never looked up, whatever they look like.
            "https://localhost.example.com",
            "https://127.0.0.1.example.com",
        ] {
            assert!(!names_this_machine(&urls(&[u]), own), "{}", u);
        }
        assert!(
            names_this_machine(
                &urls(&["https://lb.example.com", "https://192.0.2.10:8443"]),
                own
            ),
            "one of several servers"
        );
        assert!(!names_this_machine(&[], own));
    }

    #[test]
    fn own_addresses_come_from_the_interfaces() {
        assert!(is_own_address("127.0.0.1".parse().unwrap()));
        assert!(is_own_address("::ffff:127.0.0.1".parse().unwrap()));
        // Set aside for documentation: no machine has it.
        assert!(!is_own_address("192.0.2.254".parse().unwrap()));
        assert!(!is_own_address("2001:db8::1".parse().unwrap()));
        #[cfg(unix)]
        assert!(interface_addresses().contains(&"127.0.0.1".parse().unwrap()));
    }

    const ROOT_DIR: Option<(u32, u32)> = Some((0, 0o40755));

    #[test]
    fn a_server_installed_by_root_counts() {
        // (Only used on Linux; "/usr" is not an absolute path on Windows.)
        if cfg!(windows) {
            return;
        }
        let file = (0, 0o100755);
        for link in [
            "/usr/bin/tripvex-server",
            "/usr/local/bin/tripvex-server",
            "/usr/bin/tripvex-server (deleted)",
        ] {
            assert!(is_server_name(link), "{}", link);
            assert!(only_root_put_it_there(link, file, |_| ROOT_DIR), "{}", link);
        }
        // Debian's /usr/local/bin.
        let staff = |d: &std::path::Path| {
            Some((
                0,
                if d.starts_with("/usr/local") {
                    0o42775
                } else {
                    0o40755
                },
            ))
        };
        assert!(only_root_put_it_there(
            "/usr/local/bin/tripvex-server",
            file,
            staff
        ));
        assert!(!only_root_put_it_there(
            "/usr/bin/tripvex-server",
            file,
            |_| Some((0, 0o42775))
        ));
    }

    #[test]
    fn a_name_a_user_can_choose_does_not_count() {
        let link = "/usr/bin/tripvex-server";
        // Someone else's file, or one others can write.
        for file in [(1000, 0o100755), (0, 0o100775), (0, 0o100757)] {
            assert!(!only_root_put_it_there(link, file, |_| ROOT_DIR));
        }
        // Root's file under a name given to it in a user's or a shared
        // directory.
        let root_file = (0, 0o100755);
        let tree = |d: &std::path::Path| match d.to_str() {
            Some("/tmp") => Some((0, 0o41777)),
            Some("/home/eve") => Some((1000, 0o40755)),
            _ => ROOT_DIR,
        };
        for link in [
            "/tmp/tripvex-server",
            "/tmp/a/tripvex-server",
            "/home/eve/tripvex-server",
            "/home/eve/bin/tripvex-server",
            "tripvex-server",
            "/memfd:tripvex-server/../x",
        ] {
            assert!(
                !only_root_put_it_there(link, root_file, tree) || !is_server_name(link),
                "{}",
                link
            );
        }
        assert!(!only_root_put_it_there(link, root_file, |_| None));
        for link in [
            "/usr/bin/tripvex-server-helper",
            "/usr/bin/sleep",
            "/usr/bin/tripvex-agent",
        ] {
            assert!(!is_server_name(link), "{}", link);
        }
    }

    /// Whoever hands out names or addresses on the network must not be able to
    /// switch containment off by moving the server's here.
    #[test]
    fn a_server_known_to_be_elsewhere_does_not_move_here() {
        let now = 1_800_000_000;
        let host = "192.0.2.10";
        let mut cfg = Config::default();
        cfg.server.urls = urls(&["https://192.0.2.10:8443", "https://tripvex.example.com"]);
        let set = |h: &[&str]| h.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        let name = "tripvex.example.com";
        let look = |heard: &Heard, own: bool, st: &mut State, now| {
            sign_with(&cfg, heard, st, now, |_| own, || false)
        };
        // The server's machine: its address, or its answers under a name.
        let quiet = Heard::default();
        assert_eq!(
            look(&quiet, true, &mut State::default(), now),
            Some(Sign::Url)
        );
        let here = Heard {
            here: set(&[name]),
            ..Heard::default()
        };
        assert_eq!(
            look(&here, false, &mut State::default(), now),
            Some(Sign::Answered)
        );
        // Another host: both servers have answered from their own machines...
        let mut st = State::default();
        let away = Heard {
            elsewhere: set(&[name, host]),
            ..Heard::default()
        };
        assert_eq!(look(&away, false, &mut st, now), None);
        // ...so neither an address given to this one, nor a name led here,
        // makes it the server's, also after the agent was restarted.
        assert_eq!(look(&quiet, true, &mut st, now + 60), None);
        assert_eq!(look(&here, true, &mut st, now + 120), None);
        // A server that was really moved here is recognised in the end.
        let later = now + ELSEWHERE_SECS + 3600;
        assert_eq!(look(&here, false, &mut st, later), Some(Sign::Answered));
        assert!(st.server_elsewhere.is_empty());
    }

    /// Switched off over the weekend, and the agent is up before the server.
    #[test]
    fn it_is_still_known_after_a_long_time_switched_off() {
        let mut cfg = Config::default();
        cfg.server.urls = vec!["https://tripvex.example.com:8443".into()];
        let look = |heard: &Heard, st: &mut State, now| {
            sign_with(&cfg, heard, st, now, |_| false, || false)
        };
        let name = |n: &str| BTreeSet::from([n.to_string()]);
        let here = Heard {
            here: name("tripvex.example.com"),
            ..Heard::default()
        };
        let (mut st, now) = (State::default(), 1_800_000_000);
        assert_eq!(look(&here, &mut st, now), Some(Sign::Answered));
        let monday = now + 3 * 86_400;
        let quiet = Heard::default();
        assert_eq!(look(&quiet, &mut st, monday), Some(Sign::Recent));
        // Until it is heard from another machine, or for a week.
        assert_eq!(look(&quiet, &mut st, now + 8 * 86_400), None);
        let moved = Heard {
            elsewhere: name("tripvex.example.com"),
            ..Heard::default()
        };
        assert_eq!(look(&moved, &mut st, monday), None);
        // One of several that answers from elsewhere is enough: the others
        // are not asked then.
        let mut cfg = cfg.clone();
        cfg.server.urls.push("https://b.example.com:8443".into());
        let look = |heard: &Heard, st: &mut State, now| {
            sign_with(&cfg, heard, st, now, |_| false, || false)
        };
        let mut st = State::default();
        assert_eq!(look(&here, &mut st, now), Some(Sign::Answered));
        assert_eq!(look(&moved, &mut st, now + 7200), None);
        // Nor is anything known of a plain http server.
        cfg.server.urls = vec!["http://tripvex.example.com:8080".into()];
        let mut st = State::default();
        st.server_seen_ts = now;
        let http = |st: &mut State, now| sign_with(&cfg, &quiet, st, now, |_| false, || false);
        assert_eq!(http(&mut st, now + 60), Some(Sign::Recent));
        assert_eq!(http(&mut st, now + 7200), None);
    }

    #[test]
    fn the_servers_own_address_is_remembered_too() {
        let mut cfg = Config::default();
        cfg.server.urls = urls(&["http://192.0.2.10:8443"]);
        let mut st = State::default();
        let quiet = Heard::default();
        let now = 1_800_000_000;
        let s = sign_with(&cfg, &quiet, &mut st, now, |_| true, || false);
        assert_eq!(s, Some(Sign::Url));
        // Its interface is down for a moment.
        let s = sign_with(&cfg, &quiet, &mut st, now + 60, |_| false, || false);
        assert_eq!(s, Some(Sign::Recent));
    }

    /// Anybody may run a program that root installed.
    #[test]
    fn a_server_that_a_user_started_does_not_count() {
        let status = "Name:\ttripvex-server\nUid:\t1000\t0\t0\t0\nGid:\t0\t0\t0\t0\n";
        assert_eq!(crate::detect::accounts::real_uid(status), Some(1000));
        assert_eq!(crate::detect::accounts::real_uid("Name:\tx\n"), None);
        let unit = |p: &str| format!("1:name=systemd:{}\n0::{}\n", p, p);
        let own = unit("/system.slice/tripvex-server.service");
        assert!(is_service(0, None, ""));
        assert!(is_service(990, Some(990), ""));
        assert!(is_service(991, Some(990), &own), "User= changed");
        for p in [
            "/user.slice/user-1000.slice/session-1.scope",
            // Services of one's own can have any name.
            "/user.slice/user-1000.slice/user@1000.service/app.slice/tripvex-server.service",
            "/system.slice/apache2.service",
            "/x:/system.slice/tripvex-server.service",
        ] {
            assert!(!is_service(1000, Some(990), &unit(p)), "{}", p);
        }
        assert!(!is_service(1000, None, ""));
    }

    #[test]
    fn a_server_that_restarts_is_remembered_for_an_hour() {
        let mut st = State::default();
        let now = 1_800_000_000;
        assert_eq!(remembered(None, &mut st, now, REMEMBER_SECS), None);
        assert_eq!(
            remembered(Some(Sign::Process), &mut st, now, REMEMBER_SECS),
            Some(Sign::Process)
        );
        assert_eq!(
            remembered(None, &mut st, now + 60, REMEMBER_SECS),
            Some(Sign::Recent)
        );
        assert_eq!(
            remembered(None, &mut st, now + REMEMBER_SECS, REMEMBER_SECS),
            None
        );
        // A clock set back by a year does not keep it for a year.
        assert_eq!(
            remembered(None, &mut st, now - 365 * 86_400, REMEMBER_SECS),
            None
        );
        // (Nor does it end it: many machines start with a wrong clock.)
        assert_eq!(st.server_seen_ts, now);
        // One that has moved away for good is forgotten.
        remembered(None, &mut st, now + REMEMBER_UNHEARD_SECS, REMEMBER_SECS);
        assert_eq!(st.server_seen_ts, 0);
    }

    #[test]
    fn the_reason_says_what_to_do() {
        for s in [Sign::Url, Sign::Process, Sign::Answered, Sign::Recent] {
            let r = s.reason();
            assert!(r.contains("contain_server_host") && r.contains("by hand"));
        }
    }
}
