//! Login monitoring: who is on the box, where they came from, and whether a
//! successful login followed a burst of failures.

use crate::config::Config;
use excubitor_common::{Finding, ProcInfo, Session, Severity};
use std::collections::{HashMap, HashSet, VecDeque};

const FAIL_WINDOW_SECS: u64 = 600;

/// True when `source` matches an allow-list entry (IP, IPv4 CIDR or prefix).
pub fn source_allowed(source: &str, allow: &[String]) -> bool {
    fn v4(s: &str) -> Option<u32> {
        let p: Vec<&str> = s.split('.').collect();
        if p.len() != 4 {
            return None;
        }
        let mut n = 0u32;
        for part in p {
            n = (n << 8) | part.parse::<u8>().ok()? as u32;
        }
        Some(n)
    }
    allow.iter().any(|a| {
        if a == source {
            return true;
        }
        if let Some((net, bits)) = a.split_once('/') {
            if let (Some(net), Some(ip), Ok(bits)) = (v4(net), v4(source), bits.parse::<u32>()) {
                if bits == 0 {
                    return true;
                }
                if bits <= 32 {
                    let mask = u32::MAX << (32 - bits);
                    return net & mask == ip & mask;
                }
            }
            return false;
        }
        (a.ends_with('.') || a.ends_with(':')) && source.starts_with(a.as_str())
    })
}

fn is_local(host: &str) -> bool {
    host.is_empty()
        || host == "-"
        || host == "localhost"
        || host.starts_with("127.")
        || host == "::1"
        || host.starts_with(':')
}

#[derive(Default)]
pub struct LoginMon {
    known: HashSet<String>,
    primed: bool,
    fails: HashMap<String, VecDeque<u64>>,
    brute_reported: HashMap<String, u64>,
    #[cfg(target_os = "linux")]
    tails: Vec<Tail>,
    #[cfg(windows)]
    bookmarks: HashMap<&'static str, u64>,
}

impl LoginMon {
    pub fn new() -> LoginMon {
        #[allow(unused_mut)]
        let mut m = LoginMon::default();
        #[cfg(target_os = "linux")]
        {
            for p in ["/var/log/auth.log", "/var/log/secure"] {
                m.tails.push(Tail::new(p));
            }
        }
        m
    }

    pub fn scan(&mut self, cfg: &Config, sessions: &[Session]) -> Vec<Finding> {
        let mut out = Vec::new();
        let mut now_keys = HashSet::new();
        for s in sessions {
            let key = format!("{}|{}|{}", s.user, s.line, s.host);
            now_keys.insert(key.clone());
            if self.primed && !self.known.contains(&key) {
                out.extend(self.login(
                    cfg,
                    &s.user,
                    &s.host,
                    &format!("session on {}", s.line),
                    false,
                ));
            }
        }
        self.known = now_keys;
        self.primed = true;
        self.scan_logs(cfg, &mut out);
        out
    }

    /// Rules for one successful login.
    fn login(
        &mut self,
        cfg: &Config,
        user: &str,
        host: &str,
        how: &str,
        check_brute: bool,
    ) -> Vec<Finding> {
        let mut out = Vec::new();
        let remote = !is_local(host);
        let ev = |f: Finding| {
            f.key(format!("{}|{}", user, host))
                .ev("user", user)
                .ev("source", host)
                .ev("via", how)
        };
        if check_brute && remote {
            let n = self.recent_failures(host);
            if n >= cfg.detect.bruteforce_threshold {
                out.push(ev(Finding::new(
                    "auth.bruteforce_success",
                    Severity::Critical,
                    format!("Login as '{}' from {} after {} failed attempts", user, host, n),
                )
                .detail("A source that had been failing logins repeatedly just logged in successfully. A password was most likely guessed.")
                .ev("failed_attempts", n)));
            }
        }
        if !cfg.allow.users.is_empty() && !cfg.allow.users.iter().any(|u| u == user) {
            out.push(ev(Finding::new("auth.unknown_user", Severity::High, format!("Login by non-allow-listed user '{}'", user))
                .detail("This user is not in allow.users, the list of accounts expected to log in to this host.")));
        }
        if remote
            && !cfg.allow.login_sources.is_empty()
            && !source_allowed(host, &cfg.allow.login_sources)
        {
            out.push(ev(Finding::new(
                "auth.unknown_source",
                Severity::High,
                format!("Login as '{}' from non-allow-listed source {}", user, host),
            )
            .detail(
                "The login came from an address outside allow.login_sources.",
            )));
        }
        if remote && (user == "root" || user.eq_ignore_ascii_case("administrator")) {
            out.push(ev(Finding::new(
                "auth.root_remote_login",
                Severity::Medium,
                format!("Remote login as {} from {}", user, host),
            )
            .detail("A remote interactive login directly as the superuser.")));
        }
        if out.is_empty() {
            out.push(ev(Finding::new(
                "auth.login",
                Severity::Info,
                format!(
                    "Login: {} from {}",
                    user,
                    if host.is_empty() { "local" } else { host }
                ),
            )));
        }
        out
    }

    fn recent_failures(&mut self, source: &str) -> usize {
        let now = excubitor_common::now();
        match self.fails.get_mut(source) {
            Some(q) => {
                while q
                    .front()
                    .is_some_and(|t| now.saturating_sub(*t) > FAIL_WINDOW_SECS)
                {
                    q.pop_front();
                }
                q.len()
            }
            None => 0,
        }
    }

    fn failure(&mut self, cfg: &Config, source: &str, user: &str, out: &mut Vec<Finding>) {
        if is_local(source) {
            return;
        }
        let now = excubitor_common::now();
        if self.fails.len() > 20_000 {
            self.fails.clear();
        }
        let q = self.fails.entry(source.to_string()).or_default();
        q.push_back(now);
        if q.len() > 1000 {
            q.pop_front();
        }
        let n = self.recent_failures(source);
        let last = self.brute_reported.get(source).copied().unwrap_or(0);
        if n >= cfg.detect.bruteforce_threshold * 2 && now.saturating_sub(last) > FAIL_WINDOW_SECS {
            self.brute_reported.insert(source.to_string(), now);
            out.push(
                Finding::new(
                    "auth.bruteforce",
                    Severity::Low,
                    format!("{} failed logins from {} in 10 minutes", n, source),
                )
                .key(source)
                .detail("Repeated failed logins from one source: password guessing in progress.")
                .ev("source", source)
                .ev("last_user", user)
                .ev("failed_attempts", n),
            );
        }
    }

    /// Apply one sshd / sudo syslog line.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn auth_line(&mut self, cfg: &Config, line: &str, out: &mut Vec<Finding>) {
        if line.contains("sshd") {
            if let Some(rest) = after(line, "Failed password for ") {
                let rest = rest.strip_prefix("invalid user ").unwrap_or(rest);
                if let Some((user, src)) = user_from(rest) {
                    self.failure(cfg, &src, &user, out);
                }
            } else if let Some(rest) = after(line, "Accepted ") {
                // "publickey for alice from 1.2.3.4 port 22 ssh2"
                let method = rest.split_whitespace().next().unwrap_or("");
                if let Some((user, src)) = after(rest, " for ").and_then(user_from) {
                    let f = self.login(cfg, &user, &src, &format!("ssh ({})", method), true);
                    out.extend(f);
                }
            }
        } else if line.contains("sudo")
            && (line.contains("NOT in sudoers") || line.contains("incorrect password attempt"))
        {
            out.push(
                Finding::new("auth.sudo_denied", Severity::Medium, "Denied sudo attempt")
                    .key(line.rsplit("sudo").next().unwrap_or(line))
                    .detail("Someone tried to use sudo and was refused: possible privilege-escalation attempt.")
                    .ev("log", crate::util::clip(line, 400)),
            );
        }
    }

    #[cfg(target_os = "linux")]
    fn scan_logs(&mut self, cfg: &Config, out: &mut Vec<Finding>) {
        let mut tails = std::mem::take(&mut self.tails);
        for t in &mut tails {
            let (lines, truncated) = t.read_new();
            if truncated {
                out.push(
                    Finding::new("log.truncated", Severity::High, format!("Authentication log {} was truncated", t.path))
                        .key(&t.path)
                        .detail("The log shrank without being rotated. Intruders truncate logs to erase their tracks.")
                        .ev("path", &t.path),
                );
            }
            for l in lines {
                self.auth_line(cfg, &l, out);
            }
        }
        self.tails = tails;
    }

    #[cfg(windows)]
    fn scan_logs(&mut self, cfg: &Config, out: &mut Vec<Finding>) {
        for (log, ids) in [
            (
                "Security",
                "EventID=4624 or EventID=4625 or EventID=4720 or EventID=4732 or EventID=1102",
            ),
            ("System", "EventID=7045 or EventID=104"),
        ] {
            let Some(last) = self.bookmarks.get(log).copied() else {
                // First pass: start from the newest record, do not replay history.
                if let Some(o) =
                    crate::util::cmd_stdout("wevtutil", &["qe", log, "/c:1", "/rd:true", "/f:xml"])
                {
                    let id = xml_tag(&o, "EventRecordID")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    self.bookmarks.insert(log, id);
                }
                continue;
            };
            let q = format!("/q:*[System[({}) and EventRecordID>{}]]", ids, last);
            let Some(o) = crate::util::cmd_stdout("wevtutil", &["qe", log, &q, "/f:xml", "/c:500"])
            else {
                continue;
            };
            let mut max = last;
            for ev in o.split("<Event ").skip(1) {
                if let Some(id) = xml_tag(ev, "EventRecordID").and_then(|v| v.parse::<u64>().ok()) {
                    max = max.max(id);
                }
                self.windows_event(cfg, ev, out);
            }
            self.bookmarks.insert(log, max);
        }
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    fn scan_logs(&mut self, _cfg: &Config, _out: &mut Vec<Finding>) {}

    /// Apply one Windows event (XML as printed by `wevtutil /f:xml`).
    #[cfg_attr(not(windows), allow(dead_code))]
    fn windows_event(&mut self, cfg: &Config, ev: &str, out: &mut Vec<Finding>) {
        let id = xml_tag(ev, "EventID").unwrap_or_default();
        let data = |n: &str| xml_data(ev, n).unwrap_or_default();
        match id.as_str() {
            "4625" => {
                let (src, user) = (data("IpAddress"), data("TargetUserName"));
                self.failure(cfg, &src, &user, out);
            }
            "4624" => {
                let ty = data("LogonType");
                let (src, user) = (data("IpAddress"), data("TargetUserName"));
                if ty == "10" {
                    let f = self.login(cfg, &user, &src, "remote desktop", true);
                    out.extend(f);
                } else if ty == "3"
                    && !is_local(&src)
                    && self.recent_failures(&src) >= cfg.detect.bruteforce_threshold
                {
                    let f = self.login(cfg, &user, &src, "network logon", true);
                    out.extend(
                        f.into_iter()
                            .filter(|f| f.rule == "auth.bruteforce_success"),
                    );
                }
            }
            "4720" => out.push(
                Finding::new(
                    "account.created",
                    Severity::High,
                    format!("New local account '{}'", data("TargetUserName")),
                )
                .key(data("TargetUserName"))
                .detail("A local account was created. Attackers add accounts to keep access.")
                .ev("user", data("TargetUserName"))
                .ev("created_by", data("SubjectUserName")),
            ),
            "4732" if data("TargetSid") == "S-1-5-32-544" => out.push(
                Finding::new(
                    "account.admin_added",
                    Severity::Critical,
                    "An account was added to the Administrators group",
                )
                .key(data("MemberSid"))
                .detail("Membership of the local Administrators group changed.")
                .ev("member_sid", data("MemberSid"))
                .ev("added_by", data("SubjectUserName")),
            ),
            "1102" | "104" => out.push(
                Finding::new(
                    "log.cleared",
                    Severity::Critical,
                    "A Windows event log was cleared",
                )
                .key(xml_tag(ev, "EventRecordID").unwrap_or_default())
                .detail("An event log was cleared, which destroys the evidence trail.")
                .ev("event_id", &id),
            ),
            "7045" => {
                let (name, path) = (data("ServiceName"), data("ImagePath"));
                let p = path.to_ascii_lowercase();
                let shady = [
                    "\\temp\\",
                    "\\users\\public\\",
                    "powershell",
                    "cmd /c",
                    "cmd.exe /c",
                    "%comspec%",
                    "\\\\",
                ]
                .iter()
                .any(|s| p.contains(s));
                out.push(
                    Finding::new(
                        "persist.service_installed",
                        if shady { Severity::High } else { Severity::Medium },
                        format!("New Windows service installed: {}", name),
                    )
                    .key(&name)
                    .detail("A service was installed. Services run with SYSTEM rights at boot and are a common persistence and lateral-movement mechanism.")
                    .ev("service", &name)
                    .ev("image_path", &path),
                );
            }
            _ => {}
        }
    }
}

fn after<'a>(s: &'a str, pat: &str) -> Option<&'a str> {
    s.find(pat).map(|i| &s[i + pat.len()..])
}

/// "alice from 1.2.3.4 port 22 ssh2" -> ("alice", "1.2.3.4")
fn user_from(rest: &str) -> Option<(String, String)> {
    let (user, tail) = rest.split_once(" from ")?;
    let src = tail.split_whitespace().next()?;
    Some((user.trim().to_string(), src.to_string()))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn xml_tag(xml: &str, tag: &str) -> Option<String> {
    let start = xml.find(&format!("<{}", tag))?;
    let rest = &xml[start..];
    let open_end = rest.find('>')?;
    let close = rest.find(&format!("</{}>", tag))?;
    rest.get(open_end + 1..close).map(|s| s.trim().to_string())
}

#[cfg_attr(not(windows), allow(dead_code))]
fn xml_data(xml: &str, name: &str) -> Option<String> {
    for q in ['\'', '"'] {
        let pat = format!("Name={q}{name}{q}>");
        if let Some(i) = xml.find(&pat) {
            let rest = &xml[i + pat.len()..];
            return rest.find("</Data>").map(|e| rest[..e].trim().to_string());
        }
    }
    None
}

// ------------------------------------------------------------- log tailing

#[cfg(target_os = "linux")]
pub struct Tail {
    pub path: String,
    offset: u64,
    inode: u64,
    primed: bool,
}

#[cfg(target_os = "linux")]
impl Tail {
    fn new(path: &str) -> Tail {
        Tail {
            path: path.to_string(),
            offset: 0,
            inode: 0,
            primed: false,
        }
    }

    /// New complete lines since the last call, and whether the file was
    /// truncated in place.
    fn read_new(&mut self) -> (Vec<String>, bool) {
        use std::io::{Read, Seek, SeekFrom};
        use std::os::unix::fs::MetadataExt;
        let Ok(meta) = std::fs::metadata(&self.path) else {
            return (Vec::new(), false);
        };
        if !self.primed {
            self.primed = true;
            self.offset = meta.len();
            self.inode = meta.ino();
            return (Vec::new(), false);
        }
        let mut truncated = false;
        if meta.ino() != self.inode {
            self.inode = meta.ino();
            self.offset = 0;
        } else if meta.len() < self.offset {
            truncated = true;
            self.offset = 0;
        }
        if meta.len() == self.offset {
            return (Vec::new(), truncated);
        }
        let mut buf = Vec::new();
        if let Ok(mut f) = std::fs::File::open(&self.path) {
            if f.seek(SeekFrom::Start(self.offset)).is_ok() {
                let _ = f.take(1 << 20).read_to_end(&mut buf);
            }
        }
        // Only consume whole lines; a partial last line is re-read next time.
        let end = buf
            .iter()
            .rposition(|&b| b == b'\n')
            .map(|i| i + 1)
            .unwrap_or(0);
        self.offset += end as u64;
        let lines = String::from_utf8_lossy(&buf[..end])
            .lines()
            .map(|l| l.to_string())
            .collect();
        (lines, truncated)
    }
}

// ------------------------------------------------------------- sessions

/// Interactive sessions currently open on the host.
pub fn sessions(procs: &[ProcInfo]) -> Vec<Session> {
    #[allow(unused_mut)]
    let mut out: Vec<Session> = Vec::new();
    #[cfg(target_os = "linux")]
    {
        for path in ["/var/run/utmp", "/run/utmp"] {
            if let Ok(bytes) = std::fs::read(path) {
                out = parse_utmp(&bytes);
                break;
            }
        }
        // Modern distributions are dropping utmp; sshd process titles
        // ("sshd: alice@pts/0", "sshd-session: alice@pts/0") still tell us.
        for p in procs {
            if !p.name.starts_with("sshd") {
                continue;
            }
            let Some(rest) = p.cmdline.split(": ").nth(1) else {
                continue;
            };
            let Some((user, line)) = rest.split_once('@') else {
                continue;
            };
            let line = line.split_whitespace().next().unwrap_or("");
            if !user.is_empty()
                && !user.contains(' ')
                && !out.iter().any(|s| s.user == user && s.line == line)
            {
                out.push(Session {
                    user: user.to_string(),
                    line: line.to_string(),
                    host: String::new(),
                });
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = procs;
        if let Some(t) = crate::util::cmd_stdout("/usr/bin/who", &[]) {
            out = parse_who(&t);
        }
    }
    #[cfg(windows)]
    {
        let _ = procs;
        if let Some(o) = crate::util::run_cmd("quser", &[], std::time::Duration::from_secs(8)) {
            out = parse_quser(&o.stdout);
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = procs;
    }
    out
}

/// Parse a glibc utmp file. Record layout is identical on every Linux
/// architecture for the fields used here; only the record size differs.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn parse_utmp(bytes: &[u8]) -> Vec<Session> {
    let rec = if cfg!(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )) {
        400
    } else {
        384
    };
    fn cstr(b: &[u8]) -> String {
        let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        String::from_utf8_lossy(&b[..end]).to_string()
    }
    let mut out = Vec::new();
    for r in bytes.chunks_exact(rec) {
        let ty = i16::from_ne_bytes([r[0], r[1]]);
        if ty != 7 {
            continue; // USER_PROCESS
        }
        let s = Session {
            line: cstr(&r[8..40]),
            user: cstr(&r[44..76]),
            host: cstr(&r[76..332]),
        };
        if !s.user.is_empty() {
            out.push(s);
        }
    }
    out
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn parse_who(text: &str) -> Vec<Session> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 2 {
                return None;
            }
            let host = f
                .last()
                .filter(|h| h.starts_with('(') && h.ends_with(')'))
                .map(|h| h.trim_matches(['(', ')']).to_string())
                .unwrap_or_default();
            Some(Session {
                user: f[0].to_string(),
                line: f[1].to_string(),
                host,
            })
        })
        .collect()
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_quser(text: &str) -> Vec<Session> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let user = f.first()?.trim_start_matches('>').to_string();
            let line = f
                .get(1)
                .filter(|s| s.parse::<u32>().is_err())
                .map(|s| s.to_string())
                .unwrap_or_default();
            if user.is_empty() {
                None
            } else {
                Some(Session {
                    user,
                    line,
                    host: String::new(),
                })
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.rule.as_str()).collect()
    }

    #[test]
    fn allow_sources() {
        let allow = vec![
            "10.0.0.0/8".to_string(),
            "192.168.1.".to_string(),
            "203.0.113.7".to_string(),
        ];
        assert!(source_allowed("10.200.3.4", &allow));
        assert!(source_allowed("192.168.1.99", &allow));
        assert!(source_allowed("203.0.113.7", &allow));
        assert!(!source_allowed("203.0.113.8", &allow));
        assert!(!source_allowed("11.0.0.1", &allow));
        assert!(!source_allowed("192.168.10.1", &allow));
    }

    #[test]
    fn ssh_bruteforce_then_success() {
        let cfg = Config::default();
        let mut m = LoginMon::default();
        let mut out = Vec::new();
        for _ in 0..6 {
            m.auth_line(&cfg, "Nov 21 10:00:00 h sshd[1]: Failed password for invalid user admin from 198.51.100.9 port 4000 ssh2", &mut out);
        }
        assert!(out.is_empty(), "below the reporting threshold");
        m.auth_line(&cfg, "Nov 21 10:00:09 h sshd[1]: Accepted password for root from 198.51.100.9 port 4001 ssh2", &mut out);
        let r = rules(&out);
        assert!(r.contains(&"auth.bruteforce_success"), "{:?}", r);
        assert!(r.contains(&"auth.root_remote_login"));
        assert_eq!(out[0].evidence["source"], "198.51.100.9");
        assert_eq!(out[0].evidence["user"], "root");

        let mut out = Vec::new();
        m.auth_line(
            &cfg,
            "Nov 21 10:01:00 h sshd[2]: Accepted publickey for alice from 10.0.0.5 port 5000 ssh2",
            &mut out,
        );
        assert_eq!(rules(&out), vec!["auth.login"]);
    }

    #[test]
    fn allowlists_and_sudo() {
        let mut cfg = Config::default();
        cfg.allow.users = vec!["alice".into()];
        cfg.allow.login_sources = vec!["10.0.0.0/8".into()];
        let mut m = LoginMon::default();
        let mut out = Vec::new();
        m.auth_line(
            &cfg,
            "sshd[2]: Accepted publickey for mallory from 203.0.113.50 port 5000 ssh2",
            &mut out,
        );
        let r = rules(&out);
        assert!(r.contains(&"auth.unknown_user") && r.contains(&"auth.unknown_source"));
        let mut out = Vec::new();
        m.auth_line(
            &cfg,
            "sudo:  bob : user NOT in sudoers ; TTY=pts/0 ; COMMAND=/bin/bash",
            &mut out,
        );
        assert_eq!(rules(&out), vec!["auth.sudo_denied"]);
    }

    #[test]
    fn sessions_are_edge_triggered() {
        let cfg = Config::default();
        let mut m = LoginMon::default();
        let a = Session {
            user: "alice".into(),
            line: "pts/0".into(),
            host: "10.0.0.5".into(),
        };
        let r = Session {
            user: "root".into(),
            line: "pts/1".into(),
            host: "203.0.113.9".into(),
        };
        assert!(
            m.scan(&cfg, std::slice::from_ref(&a)).is_empty(),
            "existing sessions are learned at start"
        );
        let f = m.scan(&cfg, &[a.clone(), r.clone()]);
        assert_eq!(rules(&f), vec!["auth.root_remote_login"]);
        assert!(m.scan(&cfg, &[a, r]).is_empty());
    }

    #[test]
    fn parsers() {
        let mut rec = vec![
            0u8;
            if cfg!(any(
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "loongarch64"
            )) {
                400
            } else {
                384
            }
        ];
        rec[0] = 7;
        rec[8..13].copy_from_slice(b"pts/3");
        rec[44..49].copy_from_slice(b"alice");
        rec[76..84].copy_from_slice(b"10.1.2.3");
        let mut file = rec.clone();
        let mut dead = rec.clone();
        dead[0] = 8;
        file.extend(dead);
        let s = parse_utmp(&file);
        assert_eq!(s.len(), 1);
        assert_eq!(
            (s[0].user.as_str(), s[0].line.as_str(), s[0].host.as_str()),
            ("alice", "pts/3", "10.1.2.3")
        );

        let s = parse_who(
            "mike     console  Nov 21 09:00 \nmike     ttys001  Nov 21 09:05 (192.168.1.20)\n",
        );
        assert_eq!(s.len(), 2);
        assert_eq!(s[1].host, "192.168.1.20");
        assert_eq!(s[0].host, "");

        let s = parse_quser(" USERNAME  SESSIONNAME  ID  STATE  IDLE TIME  LOGON TIME\n>admin  rdp-tcp#0  2  Active  .  11/21/2026 9:00 AM\n bob  3  Disc  5  11/21/2026 8:00 AM\n");
        assert_eq!(s.len(), 2);
        assert_eq!(
            (s[0].user.as_str(), s[0].line.as_str()),
            ("admin", "rdp-tcp#0")
        );
        assert_eq!(s[1].line, "");
    }

    #[test]
    fn windows_events() {
        let cfg = Config::default();
        let mut m = LoginMon::default();
        let mut out = Vec::new();
        let fail = "<Event xmlns='x'><System><EventID>4625</EventID><EventRecordID>10</EventRecordID></System><EventData><Data Name='TargetUserName'>admin</Data><Data Name='IpAddress'>198.51.100.4</Data></EventData></Event>";
        for _ in 0..5 {
            m.windows_event(&cfg, fail, &mut out);
        }
        let ok = "<Event xmlns='x'><System><EventID>4624</EventID><EventRecordID>11</EventRecordID></System><EventData><Data Name='TargetUserName'>admin</Data><Data Name='LogonType'>10</Data><Data Name='IpAddress'>198.51.100.4</Data></EventData></Event>";
        m.windows_event(&cfg, ok, &mut out);
        assert!(rules(&out).contains(&"auth.bruteforce_success"));
        let mut out = Vec::new();
        m.windows_event(&cfg, "<Event><System><EventID Qualifiers='16384'>7045</EventID></System><EventData><Data Name=\"ServiceName\">upd</Data><Data Name=\"ImagePath\">C:\\Windows\\Temp\\a.exe</Data></EventData></Event>", &mut out);
        assert_eq!(out[0].severity, Severity::High);
        m.windows_event(&cfg, "<Event><System><EventID>1102</EventID><EventRecordID>12</EventRecordID></System></Event>", &mut out);
        assert_eq!(out[1].rule, "log.cleared");
    }
}
