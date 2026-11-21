//! Listening-socket monitoring: a new listener is how bind shells and
//! unauthorised services show up.

use crate::config::Config;
use crate::state::State;
use excubitor_common::{Finding, Listener, ProcInfo, Severity};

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
    out.into_iter()
        .map(|(addr, port, inode)| {
            let pid = if inode != 0 {
                pid_for_socket(inode).unwrap_or(0)
            } else {
                0
            };
            let process = procs
                .iter()
                .find(|p| p.pid == pid && pid != 0)
                .map(|p| p.name.clone())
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
fn pid_for_socket(inode: u64) -> Option<u32> {
    let want = format!("socket:[{}]", inode);
    for e in std::fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(e.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if std::fs::read_link(fd.path())
                .map(|l| l.to_string_lossy() == want)
                .unwrap_or(false)
            {
                return Some(pid);
            }
        }
    }
    None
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
}
