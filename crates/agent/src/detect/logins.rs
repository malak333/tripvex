//! Login monitoring: who is on the box, where they came from, and whether a
//! successful login followed a burst of failures.

use crate::config::Config;
use std::collections::{HashMap, HashSet, VecDeque};
use tripvex_common::{Finding, ProcInfo, Session, Severity};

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
    // An X display (":0", ":1.0") is local; an IPv4-mapped IPv6 address
    // ("::ffff:198.51.100.9", as Windows logs IPv4 peers) is not.
    let x_display = host
        .strip_prefix(':')
        .is_some_and(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit() || c == '.'));
    host.is_empty()
        || host == "-"
        || host == "localhost"
        || host.starts_with("127.")
        || host == "::1"
        || host.starts_with("::ffff:127.")
        || x_display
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
                    // Local users can write lines into the auth log, so it
                    // is worth a page but never, alone, cutting a host off.
                    Severity::High,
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
        let now = tripvex_common::now();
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
        let now = tripvex_common::now();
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
        if let Some(msg) = sshd_message(line) {
            // rsyslog folds identical lines; one SSH connection often tries
            // several passwords from the same port.
            let (times, msg) = match msg
                .strip_prefix("message repeated ")
                .and_then(|r| r.split_once(" times: [ "))
            {
                Some((n, inner)) => (n.parse::<usize>().unwrap_or(1).clamp(1, 100), inner),
                None => (1, msg),
            };
            if let Some(rest) = msg.strip_prefix("Failed password for ") {
                let rest = rest.strip_prefix("invalid user ").unwrap_or(rest);
                if let Some((user, src)) = user_from(rest) {
                    for _ in 0..times {
                        self.failure(cfg, &src, &user, out);
                    }
                }
            } else if let Some(rest) = msg.strip_prefix("Accepted ") {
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

/// The message of an sshd syslog or journal line: the text after the
/// program tag ("sshd[12]: Accepted ..." -> "Accepted ...").
/// Matching only at the start of the message matters: sshd logs attempted
/// user names verbatim ("Invalid user <name> from ..."), and a name such as
/// "Accepted password for root from 10.0.0.1" must not count as a login.
fn sshd_message(line: &str) -> Option<&str> {
    for (i, _) in line.match_indices("sshd") {
        // The program tag: "sshd[", "sshd:", "sshd-session[" (OpenSSH 9.8+).
        let tag = &line[i + 4..];
        let tag = match tag.strip_prefix('-') {
            Some(t) => t.trim_start_matches(|c: char| c.is_ascii_alphanumeric()),
            None => tag,
        };
        if tag.starts_with('[') || tag.starts_with(':') {
            let j = tag.find(": ")?;
            return Some(&tag[j + 2..]);
        }
    }
    None
}

/// "alice from 1.2.3.4 port 22 ssh2" -> ("alice", "1.2.3.4")
///
/// The source is taken from the last " from ": sshd logs the attempted user
/// name verbatim, so "invalid user x from 10.0.0.1 from 198.51.100.9 ..."
/// must not attribute the failure to 10.0.0.1.
fn user_from(rest: &str) -> Option<(String, String)> {
    let (user, tail) = rest.rsplit_once(" from ")?;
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

    fn feed(m: &mut LoginMon, cfg: &Config, lines: &[&str]) -> Vec<Finding> {
        let mut out = Vec::new();
        for l in lines {
            m.auth_line(cfg, l, &mut out);
        }
        out
    }
    fn fail_line(src: &str) -> String {
        format!(
            "Nov 21 10:00:00 web1 sshd[811]: Failed password for root from {} port 50022 ssh2",
            src
        )
    }

    #[test]
    fn source_allowed_ips_cidrs_and_prefixes() {
        let allow: Vec<String> = [
            "192.0.2.0/24",
            "198.51.100.7/32",
            "172.16.0.0/12",
            "10.1.",
            "2001:db8:",
            "fd00::5",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        for ok in [
            "192.0.2.0",
            "192.0.2.255",
            "198.51.100.7",
            "172.16.0.1",
            "172.31.255.255",
            "10.1.2.3",
            "2001:db8::1",
            "fd00::5",
        ] {
            assert!(source_allowed(ok, &allow), "{}", ok);
        }
        for no in [
            "192.0.3.1",
            "198.51.100.8",
            "172.32.0.1",
            "10.10.2.3",
            "2001:db9::1",
            "fd00::50",
            "",
            "192.0.2",
            "192.0.2.256",
        ] {
            assert!(!source_allowed(no, &allow), "{}", no);
        }
    }

    #[test]
    fn source_allowed_rejects_malformed_entries() {
        let a = |e: &str| vec![e.to_string()];
        // A prefix without a trailing separator is an exact match only, so
        // "10.1" cannot accidentally allow 10.100.0.0/16.
        assert!(!source_allowed("10.100.0.1", &a("10.1")));
        assert!(source_allowed("10.1", &a("10.1")));
        assert!(!source_allowed("10.0.0.1", &a("10.0.0.0/33")));
        assert!(!source_allowed("10.0.0.1", &a("10.0.0.0/x")));
        assert!(!source_allowed("10.0.0.1", &a("ten/8")));
        assert!(!source_allowed("10.0.0.1", &a("")));
        assert!(!source_allowed("10.0.0.1", &[]));
        // IPv6 CIDRs are not supported (documented: IPv4 CIDRs); they must
        // fail closed rather than match everything.
        assert!(!source_allowed("2001:db8::1", &a("2001:db8::/32")));
        // /0 means any IPv4 address, but not an IPv6 one.
        assert!(source_allowed("203.0.113.9", &a("0.0.0.0/0")));
        assert!(!source_allowed("2001:db8::1", &a("0.0.0.0/0")));
    }

    #[test]
    fn local_hosts() {
        for h in [
            "",
            "-",
            "localhost",
            "127.0.0.1",
            "127.8.9.10",
            "::1",
            ":0",
            ":1.0",
            "::ffff:127.0.0.1",
        ] {
            assert!(is_local(h), "{:?}", h);
        }
        for h in [
            "10.0.0.5",
            "2001:db8::1",
            "::ffff:198.51.100.9",
            ":",
            "::",
            "host.example.com",
        ] {
            assert!(!is_local(h), "{:?}", h);
        }
    }

    #[test]
    fn accepted_lines_ipv4_ipv6_and_journal() {
        let cfg = Config::default();
        let mut m = LoginMon::default();
        for (line, user, src, via) in [
            ("Nov 21 10:00:00 web1 sshd[811]: Accepted password for alice from 192.0.2.10 port 50022 ssh2", "alice", "192.0.2.10", "ssh (password)"),
            ("Nov 21 10:00:00 web1 sshd[811]: Accepted publickey for bob from 2001:db8::42 port 50022 ssh2: ED25519 SHA256:abcdef", "bob", "2001:db8::42", "ssh (publickey)"),
            ("2026-11-21T10:00:00.123456+00:00 web1 sshd-session[9001]: Accepted keyboard-interactive/pam for carol from 198.51.100.3 port 2222 ssh2", "carol", "198.51.100.3", "ssh (keyboard-interactive/pam)"),
            ("sshd[1]: Accepted publickey for deploy from ::1 port 40000 ssh2", "deploy", "::1", "ssh (publickey)"),
        ] {
            let out = feed(&mut m, &cfg, &[line]);
            assert_eq!(rules(&out), vec!["auth.login"], "{}", line);
            assert_eq!(out[0].severity, Severity::Info);
            assert_eq!(out[0].evidence["user"], user);
            assert_eq!(out[0].evidence["source"], src);
            assert_eq!(out[0].evidence["via"], via);
        }
    }

    #[test]
    fn unrelated_sshd_lines_are_ignored() {
        let cfg = Config::default();
        let mut m = LoginMon::default();
        let out = feed(
            &mut m,
            &cfg,
            &[
                "sshd[1]: Server listening on 0.0.0.0 port 22.",
                "sshd[1]: Connection closed by 192.0.2.1 port 4000 [preauth]",
                "sshd[1]: pam_unix(sshd:session): session opened for user alice(uid=1000) by (uid=0)",
                "sshd[1]: Disconnected from user alice 192.0.2.1 port 4000",
                "sshd[1]: Received disconnect from 192.0.2.1 port 4000:11: disconnected by user",
                "kernel: [ 1.0] random line without the daemon",
            ],
        );
        assert!(out.is_empty(), "{:?}", rules(&out));
    }

    #[test]
    fn user_names_cannot_forge_logins_or_sources() {
        let cfg = Config::default();
        let mut m = LoginMon::default();
        // Prime real failures from the attacker so a forged success would
        // become a critical brute-force success (and trigger containment).
        let atk = "198.51.100.66";
        let lines: Vec<String> = (0..6).map(|_| fail_line(atk)).collect();
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        feed(&mut m, &cfg, &refs);
        // sshd logs attempted user names verbatim in several messages.
        let out = feed(
            &mut m,
            &cfg,
            &[
                &format!("sshd[2]: Invalid user Accepted password for root from 10.9.9.9 port 1 ssh2 from {} port 4100", atk),
                &format!("sshd[2]: Connection closed by invalid user Accepted publickey for x from {} port 1 ssh2 {} port 4100 [preauth]", atk, atk),
                &format!("sshd[2]: pam_unix(sshd:auth): check pass; user unknown Accepted password for a from {} port 1", atk),
            ],
        );
        assert!(out.is_empty(), "forged login: {:?}", rules(&out));
        // A name containing " from <ip>" does not move the failure to that ip.
        let mut m = LoginMon::default();
        let spoofed = "10.0.0.1";
        let line = format!(
            "sshd[3]: Failed password for invalid user x from {} port 1 ssh2 from {} port 4100 ssh2",
            spoofed, atk
        );
        feed(&mut m, &cfg, &[&line]);
        assert!(m.fails.contains_key(atk));
        assert!(!m.fails.contains_key(spoofed));
    }

    #[test]
    fn hostnames_and_sudo_commands_mentioning_sshd() {
        let cfg = Config::default();
        let mut m = LoginMon::default();
        // A host called "sshd-gw" logging a sudo denial is still a sudo denial.
        let out = feed(
            &mut m,
            &cfg,
            &[
                "Nov 21 10:00:00 sshd-gw sudo[77]:      bob : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/systemctl restart sshd",
            ],
        );
        assert_eq!(rules(&out), vec!["auth.sudo_denied"]);
        let out = feed(
            &mut m,
            &cfg,
            &["Nov 21 10:00:00 sshd-gw sshd[5]: Accepted publickey for alice from 192.0.2.10 port 1 ssh2"],
        );
        assert_eq!(rules(&out), vec!["auth.login"]);
        let out = feed(
            &mut m,
            &cfg,
            &["sudo[9]: pam_unix(sudo:auth): authentication failure; 3 incorrect password attempts ; COMMAND=/usr/bin/vi /etc/ssh/sshd_config"],
        );
        assert_eq!(rules(&out), vec!["auth.sudo_denied"]);
    }

    #[test]
    fn bruteforce_success_needs_threshold_failures_from_the_same_source() {
        let mut cfg = Config::default();
        cfg.detect.bruteforce_threshold = 3;
        let ok = |src: &str| {
            format!(
                "sshd[9]: Accepted password for alice from {} port 1 ssh2",
                src
            )
        };
        // One short of the threshold.
        let mut m = LoginMon::default();
        feed(
            &mut m,
            &cfg,
            &[&fail_line("192.0.2.50"), &fail_line("192.0.2.50")],
        );
        assert_eq!(
            rules(&feed(&mut m, &cfg, &[&ok("192.0.2.50")])),
            vec!["auth.login"]
        );
        // At the threshold.
        let mut m = LoginMon::default();
        for _ in 0..3 {
            feed(&mut m, &cfg, &[&fail_line("192.0.2.50")]);
        }
        let out = feed(&mut m, &cfg, &[&ok("192.0.2.50")]);
        assert_eq!(rules(&out), vec!["auth.bruteforce_success"]);
        assert_eq!(out[0].severity, Severity::High);
        assert_eq!(out[0].evidence["failed_attempts"], "3");
        // Failures from elsewhere do not count against this source.
        assert_eq!(
            rules(&feed(&mut m, &cfg, &[&ok("192.0.2.51")])),
            vec!["auth.login"]
        );
        // IPv6 sources work the same way.
        let mut m = LoginMon::default();
        for _ in 0..3 {
            feed(&mut m, &cfg, &[&fail_line("2001:db8::bad")]);
        }
        assert!(rules(&feed(&mut m, &cfg, &[&ok("2001:db8::bad")]))
            .contains(&"auth.bruteforce_success"));
    }

    #[test]
    fn failures_outside_the_window_are_forgotten() {
        let cfg = Config::default();
        let mut m = LoginMon::default();
        let src = "192.0.2.77";
        let old = tripvex_common::now() - FAIL_WINDOW_SECS - 1;
        m.fails
            .insert(src.to_string(), std::iter::repeat_n(old, 50).collect());
        let out = feed(
            &mut m,
            &cfg,
            &[&format!(
                "sshd[1]: Accepted password for alice from {} port 1 ssh2",
                src
            )],
        );
        assert_eq!(rules(&out), vec!["auth.login"]);
        assert!(m.fails[src].is_empty(), "stale entries are pruned");
        // Just inside the window still counts.
        let recent = tripvex_common::now() - FAIL_WINDOW_SECS + 30;
        m.fails
            .insert(src.to_string(), std::iter::repeat_n(recent, 5).collect());
        let out = feed(
            &mut m,
            &cfg,
            &[&format!(
                "sshd[1]: Accepted password for alice from {} port 1 ssh2",
                src
            )],
        );
        assert!(rules(&out).contains(&"auth.bruteforce_success"));
    }

    #[test]
    fn local_failures_never_count() {
        let cfg = Config::default();
        let mut m = LoginMon::default();
        for _ in 0..20 {
            feed(&mut m, &cfg, &[&fail_line("127.0.0.1"), &fail_line("::1")]);
        }
        assert!(m.fails.is_empty());
    }

    #[test]
    fn bruteforce_in_progress_reported_once_per_window() {
        let cfg = Config::default(); // threshold 5: report at 10
        let mut m = LoginMon::default();
        let mut out = Vec::new();
        for i in 0..30 {
            m.auth_line(
                &cfg,
                &format!(
                    "sshd[1]: Failed password for invalid user u{} from 203.0.113.9 port {} ssh2",
                    i,
                    1000 + i
                ),
                &mut out,
            );
        }
        assert_eq!(rules(&out), vec!["auth.bruteforce"]);
        assert_eq!(out[0].severity, Severity::Low);
        assert_eq!(out[0].evidence["failed_attempts"], "10");
        assert_eq!(out[0].evidence["last_user"], "u9");
        assert_eq!(out[0].evidence["source"], "203.0.113.9");
    }

    #[test]
    fn rsyslog_repeated_failures_are_counted() {
        let cfg = Config::default();
        let mut m = LoginMon::default();
        let out = feed(
            &mut m,
            &cfg,
            &[
                "Nov 21 10:00:00 web1 sshd[811]: Failed password for root from 203.0.113.9 port 50022 ssh2",
                "Nov 21 10:00:05 web1 sshd[811]: message repeated 4 times: [ Failed password for root from 203.0.113.9 port 50022 ssh2]",
                "Nov 21 10:00:09 web1 sshd[812]: Accepted password for root from 203.0.113.9 port 50023 ssh2",
            ],
        );
        let r = rules(&out);
        assert!(r.contains(&"auth.bruteforce_success"), "{:?}", r);
        assert_eq!(out[0].evidence["failed_attempts"], "5");
        // Absurd counts are capped.
        let mut m = LoginMon::default();
        feed(
            &mut m,
            &cfg,
            &["sshd[1]: message repeated 99999999 times: [ Failed password for root from 203.0.113.10 port 1 ssh2]"],
        );
        assert_eq!(m.fails["203.0.113.10"].len(), 100);
    }

    #[test]
    fn user_from_parsing() {
        assert_eq!(
            user_from("alice from 192.0.2.1 port 22 ssh2"),
            Some(("alice".into(), "192.0.2.1".into()))
        );
        assert_eq!(
            user_from("alice from 2001:db8::1 port 22 ssh2"),
            Some(("alice".into(), "2001:db8::1".into()))
        );
        assert_eq!(user_from("alice"), None);
        assert_eq!(user_from("alice from "), None);
        assert_eq!(sshd_message("sshd[1]: hello"), Some("hello"));
        assert_eq!(sshd_message("sshd-session[1]: hello"), Some("hello"));
        assert_eq!(sshd_message("sshd: hello"), Some("hello"));
        assert_eq!(sshd_message("myhost sshd-gw cron[1]: hello"), None);
        assert_eq!(sshd_message("sshd[1] no colon"), None);
    }

    #[test]
    fn session_rules_unknown_user_and_source() {
        let mut cfg = Config::default();
        cfg.allow.users = vec!["alice".into()];
        cfg.allow.login_sources = vec!["10.0.0.0/8".into()];
        let mut m = LoginMon::default();
        assert!(m.scan(&cfg, &[]).is_empty());
        let s = |user: &str, line: &str, host: &str| Session {
            user: user.into(),
            line: line.into(),
            host: host.into(),
        };
        // Allowed user from an allowed source: informational only.
        let f = m.scan(&cfg, &[s("alice", "pts/0", "10.2.3.4")]);
        assert_eq!(rules(&f), vec!["auth.login"]);
        // Local console logins are never "unknown source".
        let f = m.scan(
            &cfg,
            &[s("alice", "pts/0", "10.2.3.4"), s("alice", "tty1", "")],
        );
        assert_eq!(rules(&f), vec!["auth.login"]);
        assert!(f[0].title.contains("local"));
        // Not allow-listed user, from outside.
        let f = m.scan(&cfg, &[s("mallory", "pts/2", "203.0.113.4")]);
        assert_eq!(rules(&f), vec!["auth.unknown_user", "auth.unknown_source"]);
        assert!(f.iter().all(|f| f.severity == Severity::High));
        // Sessions never feed the brute-force rule (no log line to tie them
        // to), even with failures recorded for the source.
        m.fails.insert(
            "203.0.113.5".into(),
            std::iter::repeat_n(tripvex_common::now(), 50).collect(),
        );
        let f = m.scan(&cfg, &[s("alice", "pts/3", "203.0.113.5")]);
        assert_eq!(rules(&f), vec!["auth.unknown_source"]);
    }

    #[test]
    fn utmp_edge_cases() {
        let size = if cfg!(any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )) {
            400
        } else {
            384
        };
        let rec = |ty: u8, line: &[u8], user: &[u8], host: &[u8]| {
            let mut r = vec![0u8; size];
            r[0] = ty;
            r[8..8 + line.len()].copy_from_slice(line);
            r[44..44 + user.len()].copy_from_slice(user);
            r[76..76 + host.len()].copy_from_slice(host);
            r
        };
        let mut file = Vec::new();
        file.extend(rec(7, b"pts/0", b"", b"192.0.2.1")); // no user: skipped
        file.extend(rec(2, b"~", b"reboot", b"6.1.0")); // BOOT_TIME
        file.extend(rec(6, b"tty1", b"LOGIN", b"")); // LOGIN_PROCESS
        file.extend(rec(7, b"pts/1", &[b'u'; 32], &[b'h'; 256])); // full width, no NUL
        file.extend(rec(7, b"pts/2", b"bob", b"2001:db8::9"));
        file.extend(vec![7u8; size / 2]); // torn trailing record
        let s = parse_utmp(&file);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].user, "u".repeat(32));
        assert_eq!(s[0].host.len(), 256);
        assert_eq!(
            (s[1].user.as_str(), s[1].host.as_str()),
            ("bob", "2001:db8::9")
        );
        assert!(parse_utmp(&[]).is_empty());
        assert!(parse_utmp(&[0u8; 10]).is_empty());
    }

    #[test]
    fn who_and_quser_malformed_input() {
        assert!(parse_who("").is_empty());
        assert!(parse_who("lonely\n\n   \n").is_empty());
        let s = parse_who("mike  ttys002  Nov 21 09:05 (:0)\nroot pts/1 2026-11-21 10:00 (2001:db8::7)\nann pts/3 Nov 21 09:00 (unterminated\n");
        assert_eq!(s.len(), 3);
        assert_eq!(s[0].host, ":0");
        assert_eq!(s[1].host, "2001:db8::7");
        assert_eq!(s[2].host, "", "unbalanced parenthesis is not a host");
        assert!(parse_quser("").is_empty());
        assert!(parse_quser(" USERNAME  SESSIONNAME  ID  STATE\n").is_empty());
        let s = parse_quser(" USERNAME  SESSIONNAME  ID  STATE\n\n>\n svc  console  1  Active  none  11/21/2026 9:00 AM\n");
        assert_eq!(s.len(), 1);
        assert_eq!((s[0].user.as_str(), s[0].line.as_str()), ("svc", "console"));
    }

    #[test]
    fn xml_helpers() {
        let ev = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID Qualifiers=''>4624</EventID><EventRecordID>  991 </EventRecordID></System><EventData><Data Name='LogonType'>10</Data><Data Name=\"IpAddress\"> 192.0.2.5 </Data><Data Name='Empty'></Data></EventData></Event>";
        assert_eq!(xml_tag(ev, "EventID").as_deref(), Some("4624"));
        assert_eq!(xml_tag(ev, "EventRecordID").as_deref(), Some("991"));
        assert_eq!(xml_tag(ev, "Missing"), None);
        assert_eq!(xml_tag("<EventID>4624", "EventID"), None, "unterminated");
        assert_eq!(xml_data(ev, "LogonType").as_deref(), Some("10"));
        assert_eq!(xml_data(ev, "IpAddress").as_deref(), Some("192.0.2.5"));
        assert_eq!(xml_data(ev, "Empty").as_deref(), Some(""));
        assert_eq!(xml_data(ev, "TargetUserName"), None);
        assert_eq!(xml_data("<Data Name='X'>open", "X"), None);
    }

    fn win_event(id: &str, data: &[(&str, &str)]) -> String {
        let d: String = data
            .iter()
            .map(|(k, v)| format!("<Data Name='{}'>{}</Data>", k, v))
            .collect();
        format!(
            "<Event xmlns='x'><System><EventID>{}</EventID><EventRecordID>77</EventRecordID></System><EventData>{}</EventData></Event>",
            id, d
        )
    }

    #[test]
    fn windows_logon_events() {
        let cfg = Config::default();
        let mut m = LoginMon::default();
        let mut out = Vec::new();
        let fail = win_event(
            "4625",
            &[
                ("TargetUserName", "admin"),
                ("IpAddress", "::ffff:198.51.100.4"),
            ],
        );
        for _ in 0..5 {
            m.windows_event(&cfg, &fail, &mut out);
        }
        assert!(out.is_empty());
        assert_eq!(
            m.fails["::ffff:198.51.100.4"].len(),
            5,
            "IPv4-mapped peers are remote"
        );
        // Local failures ("-" means no network source) are ignored.
        m.windows_event(
            &cfg,
            &win_event("4625", &[("TargetUserName", "a"), ("IpAddress", "-")]),
            &mut out,
        );
        assert!(!m.fails.contains_key("-"));
        // Network logon (type 3) only matters after a burst of failures.
        let net = |src: &str| {
            win_event(
                "4624",
                &[
                    ("TargetUserName", "admin"),
                    ("LogonType", "3"),
                    ("IpAddress", src),
                ],
            )
        };
        m.windows_event(&cfg, &net("192.0.2.200"), &mut out);
        assert!(
            out.is_empty(),
            "routine SMB/network logons are not reported"
        );
        m.windows_event(&cfg, &net("::ffff:198.51.100.4"), &mut out);
        assert_eq!(rules(&out), vec!["auth.bruteforce_success"]);
        // Interactive console logon (type 2) is not reported.
        let mut out = Vec::new();
        m.windows_event(
            &cfg,
            &win_event(
                "4624",
                &[
                    ("TargetUserName", "bob"),
                    ("LogonType", "2"),
                    ("IpAddress", "127.0.0.1"),
                ],
            ),
            &mut out,
        );
        assert!(out.is_empty());
        // Remote desktop as Administrator from outside.
        m.windows_event(
            &cfg,
            &win_event(
                "4624",
                &[
                    ("TargetUserName", "Administrator"),
                    ("LogonType", "10"),
                    ("IpAddress", "203.0.113.8"),
                ],
            ),
            &mut out,
        );
        assert_eq!(rules(&out), vec!["auth.root_remote_login"]);
        assert_eq!(out[0].evidence["via"], "remote desktop");
    }

    #[test]
    fn windows_account_and_service_events() {
        let cfg = Config::default();
        let mut m = LoginMon::default();
        let mut out = Vec::new();
        m.windows_event(
            &cfg,
            &win_event(
                "4720",
                &[("TargetUserName", "support$"), ("SubjectUserName", "eve")],
            ),
            &mut out,
        );
        assert_eq!(rules(&out), vec!["account.created"]);
        assert_eq!(out[0].evidence["user"], "support$");
        assert_eq!(out[0].evidence["created_by"], "eve");
        // Only the local Administrators group is critical.
        let mut out = Vec::new();
        m.windows_event(
            &cfg,
            &win_event(
                "4732",
                &[("TargetSid", "S-1-5-32-555"), ("MemberSid", "S-1-5-21-1")],
            ),
            &mut out,
        );
        assert!(out.is_empty(), "Remote Desktop Users is not Administrators");
        m.windows_event(
            &cfg,
            &win_event(
                "4732",
                &[
                    ("TargetSid", "S-1-5-32-544"),
                    ("MemberSid", "S-1-5-21-1"),
                    ("SubjectUserName", "eve"),
                ],
            ),
            &mut out,
        );
        assert_eq!(rules(&out), vec!["account.admin_added"]);
        assert_eq!(out[0].severity, Severity::Critical);
        // System log cleared (104) as well as Security (1102).
        let mut out = Vec::new();
        m.windows_event(&cfg, &win_event("104", &[]), &mut out);
        assert_eq!(rules(&out), vec!["log.cleared"]);
        assert_eq!(out[0].evidence["event_id"], "104");
        // Service installs: shady image paths are high, others medium.
        for (path, sev) in [
            (r#""C:\Program Files\Vendor\svc.exe""#, Severity::Medium),
            (
                r"%COMSPEC% /b /c start /b /min powershell -nop -w hidden -enc AAAA",
                Severity::High,
            ),
            (r"\\203.0.113.5\share\psexesvc.exe", Severity::High),
            (r"C:\Users\Public\svc.exe", Severity::High),
        ] {
            let mut out = Vec::new();
            m.windows_event(
                &cfg,
                &win_event("7045", &[("ServiceName", "x"), ("ImagePath", path)]),
                &mut out,
            );
            assert_eq!(out[0].rule, "persist.service_installed");
            assert_eq!(out[0].severity, sev, "{}", path);
        }
        let mut out = Vec::new();
        m.windows_event(&cfg, &win_event("4688", &[]), &mut out);
        m.windows_event(&cfg, "garbage", &mut out);
        assert!(out.is_empty());
    }
}
