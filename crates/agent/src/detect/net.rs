//! Listening-socket monitoring: a new listener is how bind shells and
//! unauthorised services show up.

use crate::config::Config;
use crate::state::State;
use tripvex_common::{Finding, Listener, ProcInfo, Severity};

/// Ports popular with bind shells, implants and IRC bots.
const BACKDOOR_PORTS: &[u16] = &[
    1337, 4444, 4445, 5555, 6666, 6667, 6697, 9001, 12345, 31337, 54321,
];

fn is_loopback(addr: &str) -> bool {
    addr.starts_with("127.") || addr == "::1" || addr == "localhost"
}

pub fn scan(cfg: &Config, state: &mut State, listeners: &[Listener]) -> Vec<Finding> {
    let mut out = Vec::new();
    let learning = !state.listeners_learned;
    for l in listeners {
        if is_loopback(&l.addr) && !cfg.detect.include_loopback {
            continue;
        }
        let key = format!("{}:{}", l.proto, l.port);
        if state.listeners.contains(&key) {
            continue;
        }
        state.listeners.insert(key.clone());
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
        state.touch();
    }
    out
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

#[cfg(target_os = "linux")]
pub fn list(procs: &[ProcInfo]) -> Vec<Listener> {
    let mut out = Vec::new();
    for (file, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        for line in text.lines().skip(1) {
            if let Some((addr, port, inode)) = parse_proc_net_line(line, v6) {
                out.push((addr, port, inode));
            }
        }
    }
    out.sort();
    out.dedup();
    // One pass over /proc for all of them: a user with thousands of
    // listeners must not be able to slow every detection pass down.
    let owners = socket_owners();
    let names: std::collections::HashMap<u32, &str> =
        procs.iter().map(|p| (p.pid, p.name.as_str())).collect();
    out.into_iter()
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
        .collect()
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
            let inode = std::fs::read_link(fd.path()).ok().and_then(|l| {
                l.to_string_lossy()
                    .strip_prefix("socket:[")?
                    .strip_suffix(']')?
                    .parse::<u64>()
                    .ok()
            });
            if let Some(i) = inode {
                m.entry(i).or_insert(pid);
            }
        }
    }
    m
}

#[cfg(target_os = "macos")]
pub fn list(_procs: &[ProcInfo]) -> Vec<Listener> {
    let Some(text) = crate::util::cmd_stdout(
        "/usr/sbin/lsof",
        &["-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"],
    ) else {
        return Vec::new();
    };
    parse_lsof(&text)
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
pub fn list(procs: &[ProcInfo]) -> Vec<Listener> {
    let Some(text) = crate::util::cmd_stdout("netstat", &["-ano", "-p", "TCP"]) else {
        return Vec::new();
    };
    let mut out = parse_netstat(&text);
    if let Some(t6) = crate::util::cmd_stdout("netstat", &["-ano", "-p", "TCPv6"]) {
        out.extend(parse_netstat(&t6));
    }
    for l in &mut out {
        if let Some(p) = procs.iter().find(|p| p.pid == l.pid) {
            l.process = p.name.clone();
        }
    }
    out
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
pub fn list(_procs: &[ProcInfo]) -> Vec<Listener> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
