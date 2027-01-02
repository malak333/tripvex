//! Who is banned on this host for guessing SSH passwords, as fail2ban and
//! CrowdSec see it.
//!
//! A ban is a hint, not proof: a person who mistypes is banned too, and
//! where the ban comes from a syslog file, any local user can have caused it.
//! Whatever cannot be read means "unknown", never a finding.

use std::collections::HashMap;
use std::net::IpAddr;
use tripvex_common::ProcInfo;

/// A ban is remembered this long after it was last heard of.
pub const KEEP_SECS: u64 = 86_400;
const MAX_ADDRESSES: usize = 10_000;
const MAX_NETS: usize = 256;

#[derive(Clone, Debug, PartialEq)]
pub struct Ban {
    /// "fail2ban" or "crowdsec".
    pub by: &'static str,
    /// The jail, or CrowdSec's scenario.
    pub why: String,
    pub at: u64,
    /// `at` is only when it was first heard of: the ban is older.
    pub earlier: bool,
    /// When it was last known to be in force.
    pub last: u64,
    pub in_force: bool,
    /// Only Tripvex asked for it, after an incident on some host: that says
    /// nothing about logins here.
    pub weak: bool,
}

impl Ban {
    fn fresh(&self, now: u64) -> bool {
        // Either way: the clock may have been set back since.
        now.abs_diff(self.last) <= KEEP_SECS
    }

    /// Which of two bans says more.
    fn rank(&self) -> (bool, bool, u64) {
        (!self.weak, self.in_force, self.last)
    }
}

/// An address, or a network and its prefix length.
type Target = (IpAddr, Option<u8>);

/// The banned addresses, in a bounded amount of memory.
#[derive(Default)]
pub struct Bans {
    addresses: HashMap<IpAddr, Ban>,
    nets: Vec<(IpAddr, u8, Ban)>,
}

impl Bans {
    pub fn get(&self, ip: IpAddr, now: u64) -> Option<&Ban> {
        let nets = self
            .nets
            .iter()
            .filter(|(n, bits, _)| within(ip, *n, *bits));
        self.addresses
            .get(&ip)
            .into_iter()
            .chain(nets.map(|(_, _, b)| b))
            .filter(|b| b.fresh(now))
            .max_by_key(|b| b.rank())
    }

    fn get_mut(&mut self, target: Target) -> Option<&mut Ban> {
        match target {
            (ip, None) => self.addresses.get_mut(&ip),
            (ip, Some(bits)) => self
                .nets
                .iter_mut()
                .find(|(n, b, _)| (*n, *b) == (ip, bits))
                .map(|(_, _, ban)| ban),
        }
    }

    fn put(&mut self, target: Target, ban: Ban, now: u64) {
        if let Some(b) = self.get_mut(target) {
            *b = ban;
            return;
        }
        match target {
            (ip, None) => {
                if self.addresses.len() >= MAX_ADDRESSES {
                    self.make_room(now);
                }
                self.addresses.insert(ip, ban);
            }
            (ip, Some(bits)) => {
                if self.nets.len() >= MAX_NETS {
                    self.nets.remove(0);
                }
                self.nets.push((ip, bits, ban));
            }
        }
    }

    /// Forget what is too old, and if that is not enough the tenth not heard
    /// of for longest.
    fn make_room(&mut self, now: u64) {
        self.addresses.retain(|_, b| b.fresh(now));
        if self.addresses.len() < MAX_ADDRESSES {
            return;
        }
        let mut last: Vec<u64> = self.addresses.values().map(|b| b.last).collect();
        let (_, cut, _) = last.select_nth_unstable(MAX_ADDRESSES / 10);
        let cut = *cut;
        // Many can have the same time: count them.
        let mut left = MAX_ADDRESSES / 10;
        self.addresses.retain(|_, b| {
            let go = b.last <= cut && left > 0;
            left -= usize::from(go);
            !go
        });
    }

    /// One line of fail2ban's.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn apply(&mut self, e: &Event, at: u64, now: u64) {
        let ban = Ban {
            by: "fail2ban",
            why: crate::util::clip(e.jail, 100),
            at,
            earlier: e.verb == Verb::Standing,
            last: at,
            in_force: true,
            weak: false,
        };
        let old = self.get_mut(e.target).filter(|b| b.by == ban.by);
        match (e.verb, old) {
            // Also written for every ban when fail2ban stops, so it does
            // not mean that the address is forgiven.
            (Verb::Lifted, Some(b)) if b.why == ban.why => b.in_force = false,
            (Verb::Lifted, _) => {}
            // Known since when: the time of this line is not that.
            (Verb::Standing, Some(b)) => {
                b.last = b.last.max(at);
                b.in_force = true;
            }
            _ => self.put(e.target, ban, now),
        }
    }

    /// CrowdSec's answer for one address.
    pub fn answer(&mut self, ip: IpAddr, ban: Ban, now: u64) {
        if self.get(ip, now).is_none_or(|b| b.rank() <= ban.rank()) {
            self.put((ip, None), ban, now);
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.addresses.len() + self.nets.len()
    }
}

fn within(ip: IpAddr, net: IpAddr, bits: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
            (u32::from(a) ^ u32::from(b)) & mask == 0
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
            (u128::from(a) ^ u128::from(b)) & mask == 0
        }
        _ => false,
    }
}

/// "192.0.2.1", "192.0.2.0/24". What a jail bans can also be something else
/// ("192.0.2.1:50"): that is no address.
fn target(s: &str) -> Option<Target> {
    let (addr, bits) = match s.split_once('/') {
        Some((a, b)) => (a, Some(b.parse::<u8>().ok()?)),
        None => (s, None),
    };
    let ip = addr.parse::<IpAddr>().ok()?;
    let folded = ip.to_canonical();
    let mapped = if folded.is_ipv4() != ip.is_ipv4() {
        96
    } else {
        0
    };
    let full = if folded.is_ipv4() { 32 } else { 128 };
    match bits {
        None => Some((folded, None)),
        Some(b) => match b.checked_sub(mapped)? {
            0 => None,
            b if b == full => Some((folded, None)),
            b => (b < full).then_some((folded, Some(b))),
        },
    }
}

// ---------------------------------------------------------------- fail2ban

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Verb {
    Ban,
    /// Banned already: put back after a restart, made longer, seen again.
    Standing,
    Lifted,
}

/// One line about a ban by an ssh jail.
#[derive(Debug, PartialEq)]
pub struct Event<'a> {
    pub jail: &'a str,
    pub verb: Verb,
    pub target: Target,
    /// The time at the start of the line: local time, no zone.
    pub time: Option<Civil>,
}

/// A date and time as written: year, month, day, hour, minute, second.
pub type Civil = [u32; 6];

/// Jails that ban for failed SSH logins, by the names fail2ban and the
/// distributions give them. "ddos" and "selinux" jails ban for other things.
fn ssh_jail(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("ssh") && !n.contains("ddos") && !n.contains("selinux")
}

/// A line of fail2ban's own log about a ban, in any of the layouts since
/// 0.8.4:
///
/// ```text
/// 2026-12-27 04:40:05,123 fail2ban.actions        [1234]: NOTICE  [sshd] Ban 192.0.2.1
/// fail2ban.actions[1234]: NOTICE [sshd] Ban 192.0.2.1
/// NOTICE [sshd] Ban 192.0.2.1
/// [sshd] Ban 192.0.2.1
/// ```
///
/// The last two only in the journal (`logger`: the first two are required).
/// The whole line has to match from its start: fail2ban also quotes log
/// lines, with text an attacker chose in them.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn parse_fail2ban(line: &str, logger: bool) -> Option<Event<'_>> {
    let (time, rest) = match dated(line) {
        Some((t, r)) => (Some(t), r),
        None => (None, line),
    };
    let rest = match after_logger(rest) {
        Some(r) => r,
        None if logger || time.is_some() => return None,
        None => rest,
    };
    let rest = ["DEBUG", "INFO", "NOTICE", "WARNING", "ERROR", "CRITICAL"]
        .iter()
        .find_map(|l| rest.strip_prefix(l)?.strip_prefix(' '))
        .map_or(rest, |r| r.trim_start_matches(' '));
    let (jail, msg) = rest.strip_prefix('[')?.split_once("] ")?;
    if !ssh_jail(jail) {
        return None;
    }
    let msg = msg.trim_end();
    let (verb, target) = if let Some(a) = msg.strip_suffix(" already banned") {
        (Verb::Standing, target(a)?)
    } else if let Some(a) = msg.strip_prefix("Ban ") {
        (Verb::Ban, target(a)?)
    } else if let Some(a) = msg.strip_prefix("Restore Ban ") {
        (Verb::Standing, target(a)?)
    } else if let Some(a) = msg.strip_prefix("Reban ") {
        // "Reban 192.0.2.1, action 'nftables'"
        let a = match a.split_once(", action '") {
            Some((a, action)) if action.ends_with('\'') => a,
            _ => a,
        };
        (Verb::Standing, target(a)?)
    } else if let Some(a) = msg.strip_prefix("Increase Ban ") {
        // "Increase Ban 192.0.2.1 (2 # 20m -> 2026-12-28 10:00:00)"
        let a = match a.split_once(" (") {
            Some((a, more)) if more.ends_with(')') => a,
            _ => a,
        };
        (Verb::Standing, target(a)?)
    } else {
        let a = msg
            .strip_prefix("Unban ")
            .or_else(|| msg.strip_prefix("Repeal Ban "))?;
        (Verb::Lifted, target(a)?)
    };
    Some(Event {
        jail,
        verb,
        target,
        time,
    })
}

/// "fail2ban.actions        [1234]: " and what follows. The process id is
/// missing before 0.8.12.
fn after_logger(s: &str) -> Option<&str> {
    let r = s
        .strip_prefix("fail2ban.actions")
        .or_else(|| s.strip_prefix("fail2ban.observer"))?
        .trim_start_matches(' ');
    let r = match r.strip_prefix('[') {
        Some(p) => {
            let (pid, r) = p.split_once(']')?;
            (!pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit())).then_some(r)?
        }
        None => r,
    };
    Some(r.strip_prefix(':')?.trim_start_matches(' '))
}

/// "2026-12-27 04:40:05,123 " and what follows.
fn dated(s: &str) -> Option<(Civil, &str)> {
    let time = civil(s, b' ')?;
    let rest = &s[19..];
    let rest = match rest.strip_prefix(',') {
        Some(r) => r.trim_start_matches(|c: char| c.is_ascii_digit()),
        None => rest,
    };
    Some((time, rest.strip_prefix(' ')?.trim_start_matches(' ')))
}

/// The date and time in the first 19 characters ("2026-12-27 04:40:05").
pub(super) fn civil(s: &str, between: u8) -> Option<Civil> {
    let b = s.as_bytes().get(..19)?;
    let marks = [(4, b'-'), (7, b'-'), (10, between), (13, b':'), (16, b':')];
    if marks.iter().any(|(i, c)| b[*i] != *c) {
        return None;
    }
    let mut out = [0; 6];
    for (n, at) in [
        (0, 0..4),
        (1, 5..7),
        (2, 8..10),
        (3, 11..13),
        (4, 14..16),
        (5, 17..19),
    ] {
        for d in &b[at] {
            out[n] = out[n] * 10 + u32::from(d.is_ascii_digit().then(|| d - b'0')?);
        }
    }
    let [y, mo, d, h, mi, s] = out;
    let ok = (1970..=9999).contains(&y)
        && (1..=12).contains(&mo)
        && (1..=31).contains(&d)
        && h < 24
        && mi < 60
        && s <= 60;
    ok.then_some(out)
}

/// Unix time of a UTC date and time (days-from-civil, Howard Hinnant).
pub(super) fn utc(t: Civil) -> u64 {
    let [y, m, d, h, mi, s] = t.map(u64::from);
    let y = if m <= 2 { y - 1 } else { y };
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let days = y * 365 + y / 4 - y / 100 + y / 400 + doy - 719_468;
    days * 86_400 + h * 3600 + mi * 60 + s
}

/// Unix time of a local date and time.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn local(t: Civil) -> Option<u64> {
    #[cfg(unix)]
    {
        // SAFETY: an all-zero tm is valid, and mktime reads and writes only it.
        let secs = unsafe {
            let mut tm: libc::tm = std::mem::zeroed();
            tm.tm_year = t[0] as libc::c_int - 1900;
            tm.tm_mon = t[1] as libc::c_int - 1;
            tm.tm_mday = t[2] as libc::c_int;
            tm.tm_hour = t[3] as libc::c_int;
            tm.tm_min = t[4] as libc::c_int;
            tm.tm_sec = t[5] as libc::c_int;
            tm.tm_isdst = -1;
            libc::mktime(&mut tm)
        };
        u64::try_from(secs).ok()
    }
    #[cfg(not(unix))]
    {
        let _ = t;
        None
    }
}

/// A fail2ban server is running, as far as the process list tells. A user
/// can make it look so: the journal is then read for nothing.
pub fn fail2ban_running(procs: &[ProcInfo]) -> bool {
    // "/usr/bin/python3 /usr/bin/fail2ban-server -xf start"
    // The name it gives itself, from 0.10.5 on. On NixOS the script is
    // ".fail2ban-server-wrapped".
    procs.iter().any(|p| {
        p.name == "fail2ban-server"
            || p.cmdline.split_whitespace().take(4).any(|a| {
                matches!(
                    crate::util::basename(a),
                    "fail2ban-server" | ".fail2ban-server-wrapped"
                )
            })
    })
}

#[cfg(target_os = "linux")]
pub const LOG: &str = "/var/log/fail2ban.log";

/// fail2ban's own log, or its journal where it has no log file (NixOS).
/// Never /var/log/messages, where any local user can write such lines.
#[cfg(target_os = "linux")]
pub struct Fail2ban {
    log: super::logins::Tail,
    journal: Option<super::logins::Journal>,
}

#[cfg(target_os = "linux")]
impl Fail2ban {
    /// Read of an earlier run's history: enough for a day, but bounded.
    const HISTORY: u64 = 1 << 20;

    pub fn new(log: &str, journal: bool) -> Fail2ban {
        Fail2ban {
            log: super::logins::Tail::new(log),
            journal: journal.then(|| {
                // Set by journald from the service the sender runs in. The
                // name a message gives itself is anyone's to choose.
                super::logins::Journal::new(&["_SYSTEMD_UNIT=fail2ban.service"])
            }),
        }
    }

    /// Take up what is new. The first time, that is what earlier bans there
    /// were, by the times in the log. So it is when the file is another one:
    /// after a rotation the end of the old one is still to be read, and one
    /// that was edited or put back is full of old bans.
    pub fn read(&mut self, bans: &mut Bans, running: bool, now: u64) {
        if std::path::Path::new(&self.log.path).exists() {
            if self.log.started() && !self.log.replaced() {
                // A shrinking log is not reported: it is not the auth log.
                let (lines, _) = self.log.read_new();
                for e in lines.iter().filter_map(|l| parse_fail2ban(l, true)) {
                    // As written, unless that is in another time zone.
                    let at = e.time.and_then(local);
                    let at = at.filter(|t| now.abs_diff(*t) <= 600).unwrap_or(now);
                    bans.apply(&e, at.min(now), now);
                }
                return;
            }
            let mut lines = super::logins::Tail::new(&format!("{}.1", self.log.path))
                .start_with_last(Self::HISTORY);
            lines.extend(self.log.start_with_last(Self::HISTORY));
            for e in lines.iter().filter_map(|l| parse_fail2ban(l, true)) {
                if let Some(at) = e.time.and_then(local) {
                    let at = at.min(now);
                    if now - at <= KEEP_SECS {
                        bans.apply(&e, at, now);
                    }
                }
            }
        } else if let Some(j) = self.journal.as_mut().filter(|_| running) {
            for (at, line) in j.read_from_last(2000, journal_entry) {
                let at = at.min(now);
                if now - at <= KEEP_SECS {
                    if let Some(e) = parse_fail2ban(&line, false) {
                        bans.apply(&e, at, now);
                    }
                }
            }
        }
    }
}

/// (cursor, (time, message)) of an entry of fail2ban's service.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn journal_entry(json: &str) -> Option<(String, Option<(u64, String)>)> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let text = |k: &str| v.get(k).and_then(|t| t.as_str());
    let entry = || {
        let us: u64 = text("__REALTIME_TIMESTAMP")?.parse().ok()?;
        (text("_SYSTEMD_UNIT")? == "fail2ban.service").then_some(())?;
        Some((us / 1_000_000, text("MESSAGE")?.to_string()))
    };
    Some((text("__CURSOR")?.to_string(), entry()))
}

// ---------------------------------------------------------------- CrowdSec

/// The bans in what `cscli decisions list` or `cscli alerts list` prints for
/// one address: a list of alerts, each with its decisions. None if it is not
/// that.
fn parse_cscli(json: &str, ip: IpAddr, now: u64) -> Option<Vec<Ban>> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let alerts = match &v {
        // Up to v1.5.2, for an empty list.
        serde_json::Value::Null => return Some(Vec::new()),
        serde_json::Value::Array(a) => a,
        _ => return None,
    };
    let yes = |v: &serde_json::Value, k: &str| v.get(k).and_then(|b| b.as_bool()) == Some(true);
    let mut out = Vec::new();
    for a in alerts.iter().filter(|a| !yes(a, "simulated")) {
        let Some(decisions) = a.get("decisions").and_then(|d| d.as_array()) else {
            continue;
        };
        for d in decisions.iter().filter(|d| !yes(d, "simulated")) {
            let text = |k: &str| d.get(k).and_then(|t| t.as_str()).unwrap_or_default();
            let covers = match target(text("value")) {
                Some((net, Some(bits))) => within(ip, net, bits),
                Some((one, None)) => one == ip,
                None => false,
            };
            if !text("type").eq_ignore_ascii_case("ban") || !covers {
                continue;
            }
            let (origin, scenario) = (text("origin"), text("scenario"));
            let weak = origin == "tripvex";
            // Seen by an engine of this CrowdSec, or banned by hand. Not
            // the community's and other lists: those hit shared addresses.
            let counts = weak
                || origin == "cscli"
                || (origin.starts_with("crowdsec")
                    && scenario.to_ascii_lowercase().contains("ssh"));
            if !counts {
                continue;
            }
            // What is left of it: "3h59m50s", or "-5m3s" once it is over.
            let in_force = !text("duration").starts_with('-');
            let made = a.get("created_at").and_then(|t| t.as_str());
            let made = made.and_then(rfc3339).map(|t| t.min(now));
            let at = made.unwrap_or(now);
            let ban = Ban {
                by: "crowdsec",
                why: crate::util::clip(scenario, 100),
                at,
                earlier: made.is_none(),
                last: if in_force { now } else { at },
                in_force,
                weak,
            };
            if ban.fresh(now) {
                out.push(ban);
            }
        }
    }
    Some(out)
}

/// "2026-12-28T09:58:00Z", "2026-12-28T10:58:00.123+01:00".
fn rfc3339(s: &str) -> Option<u64> {
    let t = utc(civil(s, b'T')?);
    let rest = s.get(19..)?;
    let rest = match rest.strip_prefix('.') {
        Some(r) => r.trim_start_matches(|c: char| c.is_ascii_digit()),
        None => rest,
    };
    if rest == "Z" {
        return Some(t);
    }
    let (h, m) = rest.get(1..)?.split_once(':')?;
    let off = h.parse::<u64>().ok()? * 3600 + m.parse::<u64>().ok()? * 60;
    match rest.as_bytes()[0] {
        b'+' => t.checked_sub(off),
        b'-' => Some(t + off),
        _ => None,
    }
}

/// Ask cscli about one address. It may take a while: never from the pass.
fn ask_cscli(cscli: &std::path::Path, ip: IpAddr, wait: std::time::Duration) -> Option<Ban> {
    const MAX_ANSWER: u64 = 4 << 20;
    let addr = ip.to_string();
    let ask = |args: &[&str]| {
        crate::util::run_cmd_capped(&cscli.to_string_lossy(), args, wait, MAX_ANSWER)
            .filter(|o| o.ok)
            .and_then(|o| parse_cscli(&o.stdout, ip, tripvex_common::now()))
            .unwrap_or_default()
    };
    // Those in force. Then also those that ended: an address in both lists
    // can be in the first with someone else's ban only.
    let mut bans = ask(&["decisions", "list", "-o", "json", "--ip", &addr]);
    if !bans.iter().any(|b| !b.weak) {
        bans.extend(ask(&[
            "alerts", "list", "-o", "json", "--ip", &addr, "--since", "24h",
        ]));
    }
    if bans.is_empty() {
        // Old versions (Debian and Ubuntu have 1.4.6) list Tripvex's own bans
        // only when asked for them. Not with `-a`: that brings in all the
        // community's, and of two bans of one address shows only the newer.
        let own = ["--origin", "tripvex", "-o", "json", "--ip", &addr];
        bans = ask(&[&["decisions", "list"], &own[..]].concat());
    }
    bans.into_iter().max_by_key(|b| b.rank())
}

/// CrowdSec's command line tool, if it is installed and root's.
#[cfg(target_os = "linux")]
fn cscli() -> Option<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt;
    ["/usr/bin", "/usr/local/bin", "/run/current-system/sw/bin"]
        .iter()
        .map(|d| std::path::Path::new(d).join("cscli"))
        .find(|p| {
            std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0)
        })
}

#[cfg(not(target_os = "linux"))]
fn cscli() -> Option<std::path::PathBuf> {
    None
}

/// Questions to CrowdSec, answered in the background: one at a time, a few
/// waiting. More logins than that in a moment are not asked about.
pub struct CrowdSec {
    find: fn() -> Option<std::path::PathBuf>,
    wait: std::time::Duration,
    worker: Option<Worker>,
    /// Asked about lately.
    asked: std::collections::VecDeque<(IpAddr, u64)>,
}

struct Worker {
    ask: std::sync::mpsc::SyncSender<IpAddr>,
    answers: std::sync::mpsc::Receiver<(IpAddr, Ban)>,
}

impl Default for CrowdSec {
    fn default() -> Self {
        CrowdSec {
            find: cscli,
            wait: std::time::Duration::from_secs(10),
            worker: None,
            asked: Default::default(),
        }
    }
}

impl CrowdSec {
    const WAITING: usize = 16;
    const PAUSE: std::time::Duration = std::time::Duration::from_secs(1);

    /// Returns at once.
    pub fn ask(&mut self, ip: IpAddr, now: u64) {
        self.asked.retain(|(_, at)| now.abs_diff(*at) < 30);
        if self.asked.len() >= 2 * Self::WAITING
            || self.asked.iter().any(|(a, _)| *a == ip)
            || (self.find)().is_none()
        {
            return;
        }
        if self.worker.is_none() {
            self.worker = Worker::start(self.find, self.wait, Self::PAUSE);
        }
        if let Some(w) = &self.worker {
            match w.ask.try_send(ip) {
                Ok(()) => self.asked.push_back((ip, now)),
                Err(std::sync::mpsc::TrySendError::Full(_)) => {}
                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => self.worker = None,
            }
        }
    }

    /// What was answered since the last call.
    pub fn answers(&mut self) -> Vec<(IpAddr, Ban)> {
        self.worker
            .as_ref()
            .map(|w| w.answers.try_iter().collect())
            .unwrap_or_default()
    }
}

impl Worker {
    fn start(
        find: fn() -> Option<std::path::PathBuf>,
        wait: std::time::Duration,
        pause: std::time::Duration,
    ) -> Option<Worker> {
        let (ask, asked) = std::sync::mpsc::sync_channel::<IpAddr>(CrowdSec::WAITING);
        let (tell, answers) = std::sync::mpsc::sync_channel(CrowdSec::WAITING);
        std::thread::Builder::new()
            .name("cscli".into())
            .spawn(move || {
                for ip in asked {
                    if let Some(ban) = find().and_then(|c| ask_cscli(&c, ip, wait)) {
                        if tell.send((ip, ban)).is_err() {
                            return;
                        }
                    }
                    std::thread::sleep(pause);
                }
            })
            .ok()?;
        Some(Worker { ask, answers })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_800_000_000;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn event(line: &str) -> Option<(String, Verb, String)> {
        let e = parse_fail2ban(line, false)?;
        let bits = e.target.1.map(|b| format!("/{}", b)).unwrap_or_default();
        Some((e.jail.into(), e.verb, format!("{}{}", e.target.0, bits)))
    }

    #[test]
    fn every_layout_of_fail2ban_is_read() {
        for line in [
            // 0.8.4, 0.8.12, 0.9.1 and later, in the log file.
            "2026-12-27 04:40:05,123 fail2ban.actions: WARNING [sshd] Ban 192.0.2.1",
            "2026-12-27 04:40:05,123 fail2ban.actions[1234]: WARNING [sshd] Ban 192.0.2.1",
            "2026-12-27 04:40:05,123 fail2ban.actions        [1234]: NOTICE  [sshd] Ban 192.0.2.1",
            // Without the time (datetime=off).
            "fail2ban.actions        [1234]: NOTICE  [sshd] Ban 192.0.2.1",
        ] {
            let e = parse_fail2ban(line, true).expect(line);
            assert_eq!((e.jail, e.verb), ("sshd", Verb::Ban), "{}", line);
            assert_eq!(e.target, (ip("192.0.2.1"), None));
        }
        // Only the journal strips the logger; in a file it has to be there.
        for line in ["NOTICE [sshd] Ban 192.0.2.1", "[sshd] Ban 192.0.2.1"] {
            assert!(event(line).is_some(), "{}", line);
            assert!(parse_fail2ban(line, true).is_none(), "{}", line);
        }
        let e = |msg: &str| event(&format!("fail2ban.actions[1]: NOTICE [ssh] {}", msg));
        let is = |v: Verb, a: &str| Some(("ssh".to_string(), v, a.to_string()));
        use Verb::*;
        assert_eq!(e("Restore Ban 192.0.2.7"), is(Standing, "192.0.2.7"));
        assert_eq!(e("Reban 192.0.2.7"), is(Standing, "192.0.2.7"));
        assert_eq!(
            e("Reban 192.0.2.7, action 'nft'"),
            is(Standing, "192.0.2.7")
        );
        assert_eq!(e("192.0.2.7 already banned"), is(Standing, "192.0.2.7"));
        assert_eq!(e("Unban 192.0.2.7"), is(Lifted, "192.0.2.7"));
        assert_eq!(e("Repeal Ban 192.0.2.7"), is(Lifted, "192.0.2.7"));
        assert_eq!(e("Ban 2001:db8::7"), is(Ban, "2001:db8::7"));
        assert_eq!(e("Ban 192.0.2.0/24"), is(Ban, "192.0.2.0/24"));
        assert_eq!(e("Ban ::ffff:192.0.2.7"), is(Ban, "192.0.2.7"));
        assert_eq!(e("Ban 192.0.2.7/32"), is(Ban, "192.0.2.7"));
        assert_eq!(
            event("2026-12-28 09:00:00,001 fail2ban.observer        [9]: NOTICE  [sshd] Increase Ban 192.0.2.7 (2 # 20m -> 2026-12-28 09:20:00)"),
            Some(("sshd".into(), Standing, "192.0.2.7".into()))
        );
    }

    #[test]
    fn other_lines_are_not_bans() {
        for line in [
            // Other jails.
            "fail2ban.actions[1]: NOTICE [proxmox] Ban 192.0.2.1",
            "fail2ban.actions[1]: NOTICE [recidive] Ban 192.0.2.1",
            "fail2ban.actions[1]: NOTICE [sshd-ddos] Ban 192.0.2.1",
            "fail2ban.actions[1]: NOTICE [selinux-ssh] Ban 192.0.2.1",
            // No address, or more than one.
            "fail2ban.actions[1]: NOTICE [sshd] Ban 192.0.2.1:50",
            "fail2ban.actions[1]: NOTICE [sshd] Ban 192.0.2.1 198.51.100.1",
            "fail2ban.actions[1]: NOTICE [sshd] Ban 0.0.0.0/0",
            "fail2ban.actions[1]: NOTICE [sshd] Ban 192.0.2.1/33",
            "fail2ban.actions[1]: NOTICE [sshd] Ban ",
            "fail2ban.actions[1]: NOTICE [sshd] Increase Ban 192.0.2.1 (2 # 20m",
            // Other messages.
            "fail2ban.filter[1]: INFO [sshd] Found 192.0.2.1 - 2026-12-28 09:00:00",
            "fail2ban.actions[1]: INFO [sshd] Ignore 192.0.2.1, expired bantime",
            // Text an attacker chose, quoted by fail2ban or by sshd.
            "2026-12-28 09:00:00,001 fail2ban.filter [1]: WARNING [sshd] Line with odd timestamp: x fail2ban.actions[1]: NOTICE [sshd] Ban 192.0.2.1",
            "Dec 28 09:00:00 web1 sshd[2]: Invalid user fail2ban.actions[1]: NOTICE [sshd] Ban 192.0.2.1 from 198.51.100.9 port 4100",
            " fail2ban.actions[1]: NOTICE [sshd] Ban 192.0.2.1",
            "2026-12-28 09:00:00,001 [sshd] Ban 192.0.2.1",
            "2026-13-28 09:00:00,001 fail2ban.actions[1]: NOTICE [sshd] Ban 192.0.2.1",
            "2026-12-2\u{e9} 09:00:00 fail2ban.actions[1]: NOTICE [sshd] Ban 192.0.2.1",
            "",
        ] {
            assert_eq!(event(line), None, "{}", line);
        }
    }

    fn say(b: &mut Bans, msg: &str, at: u64) {
        let line = format!("[sshd] {}", msg);
        b.apply(&parse_fail2ban(&line, false).unwrap(), at, at);
    }

    #[test]
    fn a_ban_is_remembered_for_a_day_after_it_ends() {
        let mut b = Bans::default();
        let a = ip("192.0.2.1");
        say(&mut b, "Ban 192.0.2.1", T);
        assert!(b.get(a, T).unwrap().in_force);
        // Unban, also logged for all when fail2ban stops, forgives nothing.
        say(&mut b, "Unban 192.0.2.1", T + 600);
        let ban = b.get(a, T + 700).unwrap();
        assert_eq!((ban.in_force, ban.at, ban.earlier), (false, T, false));
        // Back after the restart: in force, and no newer than it was.
        say(&mut b, "Restore Ban 192.0.2.1", T + 800);
        let ban = b.get(a, T + 900).unwrap();
        assert_eq!((ban.in_force, ban.at, ban.earlier), (true, T, false));
        assert!(b.get(a, T + 800 + KEEP_SECS + 1).is_none());
        assert!(b.get(ip("192.0.2.2"), T).is_none());
        // One we only see restored is older than that.
        say(&mut b, "Restore Ban 192.0.2.3", T);
        assert!(b.get(ip("192.0.2.3"), T).unwrap().earlier);
        // Made while the clock was a year ahead: not for a year.
        say(&mut b, "Ban 192.0.2.5", T + 365 * KEEP_SECS);
        assert!(b.get(ip("192.0.2.5"), T).is_none());
        // Nothing to lift.
        say(&mut b, "Unban 192.0.2.4", T);
        assert!(b.get(ip("192.0.2.4"), T).is_none());
    }

    #[test]
    fn networks_cover_their_addresses() {
        let mut b = Bans::default();
        say(&mut b, "Ban 192.0.2.0/25", T);
        say(&mut b, "Ban 2001:db8:1::/48", T);
        assert!(b.get(ip("192.0.2.127"), T).is_some());
        assert!(b.get(ip("192.0.2.128"), T).is_none());
        assert!(b.get(ip("2001:db8:1:2::3"), T).is_some());
        assert!(b.get(ip("2001:db8:2::3"), T).is_none());
        say(&mut b, "Unban 192.0.2.0/25", T);
        assert!(!b.get(ip("192.0.2.1"), T).unwrap().in_force);
    }

    #[test]
    fn the_memory_for_bans_is_bounded() {
        let mut b = Bans::default();
        for i in 0..30_000u32 {
            let a = std::net::Ipv4Addr::from(0x0a00_0000 + i);
            say(&mut b, &format!("Ban {}", a), T + u64::from(i) / 100);
            say(&mut b, &format!("Ban 2001:db8:{:x}::/48", i % 5000), T);
        }
        assert!(b.len() <= MAX_ADDRESSES + MAX_NETS);
        let last = IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + 29_999));
        assert!(b.get(last, T + 300).is_some(), "the newest are kept");
    }

    #[test]
    fn times() {
        assert_eq!(utc([1970, 1, 1, 0, 0, 0]), 0);
        assert_eq!(utc([2000, 2, 29, 0, 0, 0]), 951_782_400);
        assert_eq!(rfc3339("2023-11-14T22:13:20Z"), Some(1_700_000_000));
        assert_eq!(rfc3339("2023-11-14T23:13:20.5+01:00"), Some(1_700_000_000));
        assert_eq!(rfc3339("2023-11-14T17:13:20-05:00"), Some(1_700_000_000));
        for bad in [
            "",
            "2023-11-14",
            "2023-11-14T22:13:20",
            "2023-11-14T22:13:20\u{e9}1:00",
        ] {
            assert_eq!(rfc3339(bad), None, "{}", bad);
        }
        #[cfg(unix)]
        {
            // Whatever the zone: at most 14 hours from UTC.
            let t = local([2026, 12, 27, 4, 40, 5]).unwrap();
            assert!(t.abs_diff(utc([2026, 12, 27, 4, 40, 5])) <= 14 * 3600);
        }
    }

    /// One alert as cscli prints it.
    fn alert(origin: &str, scenario: &str, duration: &str, more: &str) -> String {
        format!(
            r#"{{"id":12,"created_at":"2027-01-15T07:00:00Z","scenario":"{scenario}","decisions":[{{"id":34,"origin":"{origin}","type":"ban","scope":"Ip","value":"203.0.113.7","scenario":"{scenario}","duration":"{duration}"{more}}}],"events":[]}}"#
        )
    }

    #[test]
    fn crowdsec_answers() {
        let a = ip("203.0.113.7");
        let ask = |alerts: &[String]| {
            parse_cscli(&format!("[{}]", alerts.join(",")), a, T).expect("readable")
        };
        const BF: &str = "crowdsecurity/ssh-bf";
        let b = ask(&[alert("crowdsec", BF, "3h59m50s", r#","simulated":false"#)]);
        assert_eq!(b.len(), 1);
        assert_eq!((b[0].by, b[0].why.as_str()), ("crowdsec", BF));
        assert_eq!((b[0].at, b[0].in_force, b[0].weak), (T - 3600, true, false));
        let b = ask(&[alert("crowdsec", BF, "-5m3s", "")]);
        assert_eq!((b[0].in_force, b[0].last), (false, T - 3600));
        // By hand, whatever for; and at Tripvex's own request.
        assert!(!ask(&[alert("cscli", "manual ban", "4h", "")])[0].weak);
        assert!(ask(&[alert("tripvex", "tripvex/proc.socket_shell", "4h", "")])[0].weak);
        for no in [
            // Lists of addresses that did something somewhere.
            alert("CAPI", BF, "4h", ""),
            alert("lists", BF, "4h", ""),
            alert("console", BF, "4h", ""),
            alert("remediation_sync", BF, "4h", ""),
            alert("cscli-import", BF, "4h", ""),
            // Not about logins, not real, not this address, not a ban.
            alert("crowdsec", "crowdsecurity/http-probing", "4h", ""),
            alert("crowdsec", BF, "4h", r#","simulated":true"#),
            alert("crowdsec", BF, "4h", "").replace("203.0.113.7", "203.0.113.8"),
            alert("crowdsec", BF, "4h", "").replace(r#""ban""#, r#""captcha""#),
            // Over for more than a day.
            alert("crowdsec", BF, "-26h", "").replace("2027-01-15", "2027-01-13"),
            r#"{"decisions":null}"#.into(),
            r#"{"decisions":[]}"#.into(),
            "7".into(),
        ] {
            assert_eq!(ask(std::slice::from_ref(&no)), [], "{}", no);
        }
        // A range the address is in.
        let range = alert("crowdsec", BF, "4h", "").replace("203.0.113.7", "203.0.113.0/24");
        assert_eq!(ask(&[range]).len(), 1);
        assert_eq!(parse_cscli("null", a, T), Some(vec![]));
        assert_eq!(parse_cscli("[]", a, T), Some(vec![]));
        for garbage in ["", "{}", "Error: no LAPI", "[{", "\"x\""] {
            assert_eq!(parse_cscli(garbage, a, T), None, "{}", garbage);
        }
    }

    /// A stand-in for cscli. Written by a shell, not by this process: a file
    /// another thread still has open for writing cannot be run.
    #[cfg(unix)]
    fn stand_in(name: &str, body: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("tripvex-cscli-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("cscli");
        let ok = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                r#"printf '#!/bin/sh\n%s\n' "$2" > "$1" && chmod 755 "$1""#,
                "sh",
            ])
            .arg(&f)
            .arg(body)
            .status()
            .unwrap();
        assert!(ok.success());
        f
    }

    #[cfg(unix)]
    #[test]
    fn a_cscli_that_is_missing_slow_or_talks_nonsense_means_unknown() {
        let wait = std::time::Duration::from_secs(10);
        let a = ip("203.0.113.7");
        let gone = std::path::Path::new("/nonexistent/cscli");
        assert_eq!(ask_cscli(gone, a, wait), None);
        for (name, body) in [
            ("null", "echo null"),
            ("empty", "echo '[]'"),
            ("silent", "true"),
            ("garbage", "echo 'level=fatal msg=\"unable to reach LAPI\"'"),
            ("fails", "echo '[]'; exit 1"),
            ("endless", "exec yes '['"),
        ] {
            assert_eq!(ask_cscli(&stand_in(name, body), a, wait), None, "{}", name);
        }
        let t = std::time::Instant::now();
        let slow = stand_in("slow", "exec sleep 30");
        assert_eq!(
            ask_cscli(&slow, a, std::time::Duration::from_millis(200)),
            None
        );
        assert!(t.elapsed() < std::time::Duration::from_secs(10));
        // One that works: a ban that has ended is only among the alerts.
        let old = alert("crowdsec", "crowdsecurity/ssh-bf", "-1m", "").replace(
            "2027-01-15T07:00:00Z",
            &crate::util::timestamp(tripvex_common::now() - 60),
        );
        let body = format!(
            r#"case "$*" in
"decisions list -o json --ip 203.0.113.7") echo null ;;
"alerts list -o json --ip 203.0.113.7 --since 24h") echo '[{}]' ;;
*) exit 1 ;;
esac"#,
            old
        );
        let ban = ask_cscli(&stand_in("works", &body), a, wait).unwrap();
        assert!(!ban.in_force && !ban.weak);
        // CrowdSec 1.4.6 hides Tripvex's own unless asked for them.
        let own = alert("tripvex", "tripvex/proc.socket_shell", "3h", "").replace(
            "2027-01-15T07:00:00Z",
            &crate::util::timestamp(tripvex_common::now() - 60),
        );
        let body = format!(
            r#"case "$*" in
"decisions list --origin tripvex -o json --ip 203.0.113.7") echo '[{}]' ;;
*) echo null ;;
esac"#,
            own
        );
        let ban = ask_cscli(&stand_in("own", &body), a, wait).unwrap();
        assert!(ban.in_force && ban.weak);
    }

    #[cfg(unix)]
    #[test]
    fn asking_never_waits_and_is_bounded() {
        static SLOW: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
        SLOW.get_or_init(|| stand_in("queue", "exec sleep 30"));
        let mut c = CrowdSec {
            find: || SLOW.get().cloned(),
            wait: std::time::Duration::from_secs(3),
            ..Default::default()
        };
        let t = std::time::Instant::now();
        for i in 0..1000u32 {
            c.ask(IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i)), T);
        }
        assert!(c.asked.len() <= CrowdSec::WAITING + 1);
        assert_eq!(c.answers(), []);
        assert!(t.elapsed() < std::time::Duration::from_secs(2));
        // Not installed: no thread, no memory.
        let mut c = CrowdSec {
            find: || None,
            ..Default::default()
        };
        c.ask(ip("203.0.113.7"), T);
        assert!(c.worker.is_none() && c.asked.is_empty());
    }

    #[test]
    fn journal_entries_count_only_from_the_service() {
        let j = |unit: &str| {
            format!(
                r#"{{"__CURSOR":"c","__REALTIME_TIMESTAMP":"1800000000123456","_SYSTEMD_UNIT":"{}","SYSLOG_IDENTIFIER":"fail2ban.actions","MESSAGE":"NOTICE [sshd] Ban 192.0.2.1"}}"#,
                unit
            )
        };
        let (c, e) = journal_entry(&j("fail2ban.service")).unwrap();
        assert_eq!(
            (c.as_str(), e),
            ("c", Some((T, "NOTICE [sshd] Ban 192.0.2.1".into())))
        );
        assert_eq!(journal_entry(&j("user@1000.service")).unwrap().1, None);
        assert!(journal_entry("garbage").is_none());
    }

    #[test]
    fn a_running_fail2ban_is_recognised() {
        let p = |c: &str| ProcInfo {
            cmdline: c.into(),
            ..Default::default()
        };
        assert!(fail2ban_running(&[p(
            "/usr/bin/python3 /usr/bin/fail2ban-server -xf start"
        )]));
        assert!(!fail2ban_running(&[p("vi /etc/fail2ban/jail.local")]));
        // NixOS: the script is run by a wrapper of its name.
        assert!(fail2ban_running(&[p(
            "/nix/store/a-python3-3.13/bin/python3.13 /nix/store/b-fail2ban-1.1.1/bin/.fail2ban-server-wrapped -xf start"
        )]));
        // The name it gives itself.
        assert!(fail2ban_running(&[ProcInfo {
            name: "fail2ban-server".into(),
            ..Default::default()
        }]));
    }

    #[cfg(target_os = "linux")]
    fn stamp(t: u64) -> String {
        // SAFETY: localtime_r writes only the zeroed tm it is given.
        let tm = unsafe {
            let mut tm: libc::tm = std::mem::zeroed();
            libc::localtime_r(&(t as _), &mut tm);
            tm
        };
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02},000",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        )
    }

    /// The history at start, new lines, a rotation and a truncation.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_log_is_read_from_a_day_back_and_followed() {
        use std::io::Write;
        let d = std::env::temp_dir().join(format!("tripvex-f2b-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let log = d.join("fail2ban.log");
        let path = log.to_str().unwrap().to_string();
        let now = tripvex_common::now();
        let ban = |t: u64, a: &str| {
            format!(
                "{} fail2ban.actions        [1]: NOTICE  [sshd] Ban {}\n",
                stamp(t),
                a
            )
        };
        std::fs::write(d.join("fail2ban.log.1"), ban(now - 7200, "192.0.2.1")).unwrap();
        let old = ban(now - 2 * KEEP_SECS, "192.0.2.9") + &ban(now - 3600, "192.0.2.2");
        std::fs::write(&log, old).unwrap();
        let (mut f, mut b) = (Fail2ban::new(&path, false), Bans::default());
        f.read(&mut b, false, now);
        let at = |b: &Bans, a: &str| b.get(ip(a), now).map(|b| b.at);
        assert_eq!(at(&b, "192.0.2.1"), Some(now - 7200));
        assert_eq!(at(&b, "192.0.2.2"), Some(now - 3600));
        assert_eq!(at(&b, "192.0.2.9"), None, "too long ago");
        // A clock in another zone: the time of reading counts.
        let mut file = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        file.write_all(ban(now - 5 * 3600, "192.0.2.3").as_bytes())
            .unwrap();
        f.read(&mut b, false, now);
        assert_eq!(at(&b, "192.0.2.3"), Some(now));
        std::fs::rename(&log, d.join("fail2ban.log.1")).unwrap();
        f.read(&mut b, false, now);
        std::fs::write(&log, ban(now, "192.0.2.4")).unwrap();
        f.read(&mut b, false, now);
        assert_eq!(at(&b, "192.0.2.4"), Some(now));
        // Edited or put back: a new file full of old bans, which are no
        // newer for that.
        let old = ban(now - 3 * KEEP_SECS, "192.0.2.5") + &ban(now - 7200, "192.0.2.6");
        std::fs::write(d.join("edited"), &old).unwrap();
        std::fs::rename(d.join("edited"), &log).unwrap();
        f.read(&mut b, false, now);
        assert_eq!(at(&b, "192.0.2.5"), None, "days ago");
        assert_eq!(at(&b, "192.0.2.6"), Some(now - 7200));
        // The same in place.
        std::fs::write(&log, ban(now - 3 * KEEP_SECS, "192.0.2.7")).unwrap();
        f.read(&mut b, false, now);
        assert_eq!(at(&b, "192.0.2.7"), None);
        // Written after the last look, and rotated away before this one.
        let mut file = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        file.write_all(ban(now - 1, "192.0.2.8").as_bytes())
            .unwrap();
        std::fs::rename(&log, d.join("fail2ban.log.1")).unwrap();
        std::fs::write(&log, "").unwrap();
        f.read(&mut b, false, now);
        assert_eq!(at(&b, "192.0.2.8"), Some(now - 1));
        let _ = std::fs::remove_dir_all(&d);
    }
}
