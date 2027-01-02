//! Login monitoring: who is on the box, where they came from, and whether a
//! successful login followed a burst of failures.

use super::bans::{Ban, Bans, CrowdSec};
use super::failures::{self, Accounts, Failures, Record};
use super::pve;
use super::usual::Usual;
use crate::config::Config;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use tripvex_common::{Finding, ProcInfo, Session, Severity};

/// True when `source` matches an allow-list entry (IP, IPv4 CIDR or prefix).
pub fn source_allowed(source: &str, allow: &[String]) -> bool {
    // "::ffff:192.0.2.1" is 192.0.2.1.
    let folded = source.parse::<IpAddr>().map(|ip| ip.to_canonical());
    entry_matches(source, allow)
        || folded.is_ok_and(|ip| ip.is_ipv4() && entry_matches(&ip.to_string(), allow))
}

fn entry_matches(source: &str, allow: &[String]) -> bool {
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

/// A login with a password, kept for a minute: the ban its address got for
/// the failures before it may be read only after it.
struct PasswordLogin {
    at: u64,
    user: String,
    ip: IpAddr,
    how: String,
    /// The address's failures as they were then. What others behind the same
    /// address do later says nothing about this login.
    record: Record,
    /// Failures in the 10 minutes before it.
    burst: usize,
    told: Option<Verdict>,
}

/// What a password login from an address with a history amounts to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Verdict {
    FromBanned,
    Guessed,
}

const RECENT_SECS: u64 = 60;
const MAX_RECENT: usize = 64;
/// Accounts one address has to fail with to look like guessing.
const GUESSED_ACCOUNTS: usize = 3;
/// Failures of a banned address that no one mistypes.
const GUESSED_ATTEMPTS: usize = 20;

/// The ban, unless it came so long after the login that it was for something
/// else.
fn in_time<'a>(l: &PasswordLogin, ban: Option<&'a Ban>) -> Option<&'a Ban> {
    ban.filter(|b| {
        let soon = l.record.attempts > 0 && b.at <= l.at.saturating_add(RECENT_SECS);
        b.at <= l.at || b.earlier || soon
    })
}

/// Pure, so it is testable.
fn verdict(l: &PasswordLogin, ban: Option<&Ban>, threshold: usize) -> Option<Verdict> {
    let ban = in_time(l, ban);
    let banned = ban.is_some_and(|b| !b.weak);
    let r = &l.record;
    if (r.accounts >= GUESSED_ACCOUNTS && r.this_one && (banned || l.burst >= threshold))
        // A script that keeps failing as someone else, behind the same address,
        // says nothing about this login.
        || (banned
            && (r.own >= GUESSED_ATTEMPTS
                || (r.attempts >= GUESSED_ATTEMPTS && r.accounts >= GUESSED_ACCOUNTS)))
    {
        return Some(Verdict::Guessed);
    }
    ban.map(|_| Verdict::FromBanned)
}

/// The same, as far as anybody gets to see it: with `auth.guessed_login`
/// switched off, a ban is still worth its own finding.
fn reported(cfg: &Config, l: &PasswordLogin, ban: Option<&Ban>) -> Option<Verdict> {
    let v = verdict(l, ban, cfg.detect.bruteforce_threshold)?;
    if v == Verdict::Guessed && !super::rule_active(cfg, "auth.guessed_login") {
        return in_time(l, ban).map(|_| Verdict::FromBanned);
    }
    Some(v)
}

fn verdict_finding(l: &PasswordLogin, v: Verdict, ban: Option<&Ban>) -> Finding {
    let (n, accounts) = (l.record.attempts, l.record.accounts);
    let mut f = match v {
        Verdict::Guessed => Finding::new(
            "auth.guessed_login",
            // The auth log, and so a ban, can be the work of a local user:
            // worth a page, but not critical, which is what cuts a host off
            // unless response.min_severity was lowered.
            Severity::High,
            format!("Password for '{}' guessed from {}: login after {} failures", l.user, l.ip, n),
        )
        .detail(format!(
            "{} failed to log in {} times over the last day, as {}, and then got in as '{}' with a password. That is how guessing a password looks when it works.",
            l.ip,
            n,
            match accounts {
                1 => "one account".to_string(),
                n => format!("{} different accounts", n),
            },
            l.user
        )),
        Verdict::FromBanned => Finding::new(
            "auth.login_from_banned",
            Severity::Medium,
            format!("Login as '{}' from {}, an address that was banned", l.user, l.ip),
        )
        .detail("This address was banned within the last day, and now someone logged in from it with a password. Often that is the same person who mistyped a password, was locked out and tried again, or someone who shares the address (an office, a VPN). It can also be a password that was guessed."),
    }
    .key(format!("{}|{}", l.user, l.ip))
    .ev("user", &l.user)
    .ev("source", l.ip)
    .ev("via", &l.how)
    .ev("failed_accounts", accounts)
    .ev("failed_attempts", n);
    if let Some(b) = ban {
        let at = crate::util::timestamp(b.at);
        f = f
            .ev("ban_by", b.by)
            .ev(
                if b.by == "crowdsec" {
                    "ban_scenario"
                } else {
                    "ban_jail"
                },
                &b.why,
            )
            .ev(
                "banned_at",
                if b.earlier {
                    format!("before {}", at)
                } else {
                    at
                },
            )
            .ev("ban_in_force", b.in_force);
        if b.weak {
            f = f.ev("ban_origin", "tripvex");
        }
    }
    f
}

#[derive(Default)]
pub struct LoginMon {
    known: HashSet<String>,
    primed: bool,
    fails: Failures,
    accounts: Accounts,
    bans: Bans,
    crowdsec: CrowdSec,
    recent: VecDeque<PasswordLogin>,
    pam_failures: PamFailures,
    #[cfg(target_os = "linux")]
    fail2ban: Option<super::bans::Fail2ban>,
    /// fail2ban has been running since the agent started.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fail2ban_seen: bool,
    /// When a crowd of failing sources was last reported.
    crowd_reported: u64,
    #[cfg(target_os = "linux")]
    tails: Vec<Tail>,
    /// Read the systemd journal instead of the syslog files.
    #[cfg(target_os = "linux")]
    journal: Option<Journal>,
    #[cfg(target_os = "linux")]
    journal_files: JournalFiles,
    #[cfg(target_os = "linux")]
    using_journal: bool,
    /// A syslog daemon is running, so the auth log files are current.
    pub syslog_running: bool,
    #[cfg(windows)]
    bookmarks: HashMap<&'static str, u64>,
    /// When it was last said that a log takes too long.
    #[cfg(windows)]
    slow_told: Option<std::time::Instant>,
    /// Proxmox VE's access.log, on a node of it.
    #[cfg(target_os = "linux")]
    pve_log: Option<Tail>,
    pve: PveUsers,
    /// Where each account usually signs in from, during a pass.
    usual: Usual,
    /// None: the rules about it are off, or the clock is not set.
    today: Option<u32>,
}

/// The rules about sign-ins that are unusual for the account.
pub const UNUSUAL: [&str; 2] = ["auth.new_network", "auth.unused_account"];

/// One successful sign-in.
#[derive(Default)]
struct SignIn<'a> {
    /// What it is remembered under.
    account: &'a str,
    user: &'a str,
    source: &'a str,
    via: &'a str,
    evidence: Vec<(&'static str, String)>,
    /// The source is from a log that is not root's. How far it is confirmed.
    heard: Option<&'static str>,
}

/// Those who use Proxmox VE's web interface or API from a network that is new
/// for them. Until it is known whether they really signed in, they wait.
#[derive(Default)]
struct PveUsers {
    /// With the address, and whether it would be reported.
    waiting: BTreeMap<PveUser, (IpAddr, bool)>,
    /// Those that the journal did not confirm when it was last asked.
    doubted: HashSet<PveUser>,
    /// Those that were judged but could not be remembered, until when.
    judged: HashMap<PveUser, u64>,
    /// When the journal was last asked.
    asked: u64,
}

/// A user, and their network.
type PveUser = (String, String);

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl PveUsers {
    const MAX_WAITING: usize = 64;
    /// Of which one user has these at most.
    const SHARE: usize = 4;
    const MAX_JUDGED: usize = 256;
    const ASK_SECS: u64 = 60;
    /// If all who wait were doubted before: a page that stays open asks every
    /// few seconds.
    const ASK_AGAIN_SECS: u64 = 600;
    const JUDGED_SECS: u64 = 86_400;
    /// Whoever is signed in has a ticket for two hours, and the page gets a
    /// new one every quarter of an hour: each is logged as a sign-in.
    const TICKET_SECS: u64 = 7_500;

    /// Users and networks can be made up in any number. They take no place
    /// from somebody who would be reported.
    fn wait(&mut self, user: PveUser, ip: IpAddr, odd: bool) {
        let own = self.waiting.keys().filter(|w| w.0 == user.0).count();
        if own >= Self::SHARE || self.waiting.contains_key(&user) {
            return;
        }
        if self.waiting.len() >= Self::MAX_WAITING {
            let spare = self.waiting.iter().find(|(_, (_, odd))| !odd);
            let Some(spare) = spare.filter(|_| odd).map(|(w, _)| w.clone()) else {
                return;
            };
            self.waiting.remove(&spare);
        }
        self.waiting.insert(user, (ip, odd));
    }
}

/// Programs that write `/var/log/auth.log` or `/var/log/secure`.
pub fn syslog_daemon(procs: &[ProcInfo]) -> bool {
    procs.iter().any(|p| {
        matches!(
            p.name.as_str(),
            "rsyslogd" | "syslog-ng" | "syslogd" | "sysklogd" | "metalog" | "socklog"
        ) || (p.name.starts_with("rs:") && p.cmdline.contains("rsyslogd"))
    })
}

impl LoginMon {
    pub fn new() -> LoginMon {
        #[allow(unused_mut)]
        let mut m = LoginMon {
            syslog_running: true,
            ..Default::default()
        };
        #[cfg(target_os = "linux")]
        {
            for p in ["/var/log/auth.log", "/var/log/secure"] {
                m.tails.push(Tail::new(p));
            }
            m.journal = Journal::available().then(Journal::auth);
            m.fail2ban = Some(super::bans::Fail2ban::new(
                super::bans::LOG,
                m.journal.is_some(),
            ));
            m.pve_log = crate::hypervisor::is_node().then(|| Tail::careful(pve::ACCESS_LOG));
        }
        m
    }

    /// `scan`, with what is known of the accounts.
    pub fn scan_with(
        &mut self,
        cfg: &Config,
        sessions: &[Session],
        usual: &mut Usual,
        today: Option<u32>,
    ) -> Vec<Finding> {
        self.today = today;
        std::mem::swap(&mut self.usual, usual);
        let out = self.scan(cfg, sessions);
        std::mem::swap(&mut self.usual, usual);
        out
    }

    /// What is unusual about a sign-in, next to the other findings about it
    /// (`out`). It is remembered as well.
    fn unusual(&mut self, cfg: &Config, s: SignIn, out: &mut Vec<Finding>) {
        let Some(today) = self.today else {
            return;
        };
        let remote = !is_local(s.source);
        let ip = failures::source_id(s.source).parse::<IpAddr>().ok();
        let net = ip.filter(|_| remote).map(super::usual::network);
        let account = crate::util::clip(s.account, 128);
        let heard = s.heard.is_some();
        let odd = self.usual.odd(&account, net.as_deref(), today);
        self.usual.note(&account, net.as_deref(), today, heard);
        let Some(mut odd) = odd else {
            return;
        };
        let listed = source_allowed(s.source, &cfg.allow.login_sources);
        let on = |rule: &str| super::rule_active(cfg, rule);
        odd.network = odd.network.filter(|_| !listed && on(UNUSUAL[0]));
        odd.unused = odd.unused.filter(|_| on(UNUSUAL[1]));
        let ev = odd.evidence();
        if ev.is_empty() {
            return;
        }
        // One login, one alert.
        if let Some(f) = out.iter_mut().find(|f| super::will_alert(cfg, f)) {
            f.evidence
                .extend(ev.into_iter().map(|(k, v)| (k.into(), v)));
            return;
        }
        let Some(last) = self.usual.tell(&account, today) else {
            crate::info!(
                "unusual login not reported, there were several this week: {} from {}",
                account,
                crate::util::clip(s.source, 100)
            );
            return;
        };
        out.retain(|f| f.rule != "auth.login");
        let (rule, title) = match odd.unused {
            Some(d) => (
                UNUSUAL[1],
                format!("Login as '{}', an account not used for {} days", s.user, d),
            ),
            None => (
                UNUSUAL[0],
                format!(
                    "Login as '{}' from a network it never used: {}",
                    s.user, s.source
                ),
            ),
        };
        let mut detail = odd.detail();
        if let Some(how) = s.heard {
            detail.push_str(&format!(
                " The address is what Proxmox's web server logged; {}.",
                how
            ));
        }
        if last {
            detail.push_str(" There were several such logins within seven days: further ones are only written to the agent's log until it is quieter.");
        }
        let mut f = Finding::new(rule, Severity::Medium, title)
            .key(format!(
                "{}|{}",
                account,
                net.as_deref().unwrap_or(s.source)
            ))
            .detail(detail)
            .ev("user", s.user)
            .ev("source", s.source)
            .ev("via", s.via)
            .ev("confirmed", s.heard.unwrap_or(""));
        for (k, v) in ev.into_iter().chain(s.evidence) {
            f = f.ev(k, v);
        }
        out.push(f);
    }

    /// Proxmox VE's own users. (`used`: only one address for each network.)
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn pve_users(
        &mut self,
        cfg: &Config,
        used: BTreeMap<PveUser, IpAddr>,
        now: u64,
        signed_in: impl FnOnce(&BTreeSet<&str>) -> Option<HashSet<String>>,
        out: &mut Vec<Finding>,
    ) {
        let Some(today) = self.today else {
            return;
        };
        // (No account of the system has a colon in its name.)
        let account = |user: &str| format!("pve:{}", user);
        let day = now + 1..=now + PveUsers::JUDGED_SECS;
        self.pve.judged.retain(|_, until| day.contains(until));
        for (user, ip) in used {
            let (a, net) = (account(&user.0), Some(user.1.as_str()));
            let odd = self.usual.odd(&a, net, today).is_some();
            if !odd && self.usual.knows(&a, &user.1, today) {
                self.usual.note(&a, net, today, true);
            } else if !self.pve.judged.contains_key(&user) {
                self.pve.wait(user, ip, odd);
            }
        }
        let waiting = &self.pve.waiting;
        let new = waiting.keys().any(|w| !self.pve.doubted.contains(w));
        let pause = [PveUsers::ASK_AGAIN_SECS, PveUsers::ASK_SECS][usize::from(new)];
        if waiting.is_empty() || now.abs_diff(self.pve.asked) < pause {
            return;
        }
        self.pve.asked = now;
        let waiting = std::mem::take(&mut self.pve.waiting);
        self.pve.doubted.clear();
        let users = waiting.keys().map(|(u, _)| u.as_str());
        let users: BTreeSet<&str> = users.filter(|u| pve::unnamed(u).is_none()).collect();
        let signed_in = if users.is_empty() {
            Some(HashSet::new())
        } else {
            signed_in(&users)
        };
        for (user, (ip, _)) in waiting {
            let how = match &signed_in {
                _ if pve::unnamed(&user.0).is_some() => pve::unnamed(&user.0),
                None => Some("not confirmed, because the system's journal did not answer"),
                Some(s) => s
                    .contains(&user.0)
                    .then_some("a sign-in of this user within the two hours before is on record"),
            };
            if how.is_none() {
                self.pve.doubted.insert(user);
                continue;
            }
            let a = account(&user.0);
            let sign_in = SignIn {
                account: &a,
                user: &user.0,
                source: &ip.to_string(),
                via: "Proxmox VE web interface or API",
                heard: how,
                ..Default::default()
            };
            let mut f = Vec::new();
            self.unusual(cfg, sign_in, &mut f);
            out.extend(f);
            let known = self.usual.knows(&a, &user.1, today);
            if !known && self.pve.judged.len() < PveUsers::MAX_JUDGED {
                self.pve.judged.insert(user, now + PveUsers::JUDGED_SECS);
            }
        }
    }

    pub fn scan(&mut self, cfg: &Config, sessions: &[Session]) -> Vec<Finding> {
        let mut out = Vec::new();
        // Before the sessions: the log knows more about the same login.
        self.scan_logs(cfg, &mut out);
        let mut now_keys = HashSet::new();
        for s in sessions {
            let key = format!("{}|{}|{}", s.user, s.line, s.host);
            now_keys.insert(key.clone());
            if self.primed && !self.known.contains(&key) {
                let how = format!("session on {}", s.line);
                let mut f = self.login(cfg, &s.user, &s.host, &how, false);
                // (Windows: from the event log, which says whose account it is.)
                if !cfg!(windows) {
                    let sign_in = SignIn {
                        account: &s.user,
                        user: &s.user,
                        source: &s.host,
                        via: &how,
                        ..Default::default()
                    };
                    self.unusual(cfg, sign_in, &mut f);
                }
                out.extend(f);
            }
        }
        // Somebody who stays logged in uses the account.
        if let Some(today) = self.today.filter(|_| !cfg!(windows)) {
            for s in sessions {
                self.usual.note(&s.user, None, today, false);
            }
        }
        self.known = now_keys;
        self.primed = true;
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

    fn recent_failures(&self, source: &str) -> usize {
        self.fails.count(source, tripvex_common::now())
    }

    fn failure(&mut self, cfg: &Config, source: &str, user: &str, out: &mut Vec<Finding>) {
        if is_local(source) {
            return;
        }
        let now = tripvex_common::now();
        let n = self.fails.add(source, now);
        let source = failures::source_id(source);
        if let Ok(ip) = source.parse() {
            self.accounts.add(ip, user, now);
        }
        if n >= cfg.detect.bruteforce_threshold.saturating_mul(2) && self.fails.report(&source, now)
        {
            out.push(
                Finding::new(
                    "auth.bruteforce",
                    Severity::Low,
                    format!("{} failed logins from {} in 10 minutes", n, source),
                )
                .key(&source)
                .detail("Repeated failed logins from one source: password guessing in progress.")
                .ev("source", &source)
                .ev("last_user", user)
                .ev("failed_attempts", n),
            );
        }
        if self.fails.crowded(now)
            && now.saturating_sub(self.crowd_reported) > failures::WINDOW_SECS
        {
            self.crowd_reported = now;
            out.push(
                Finding::new(
                    "auth.bruteforce",
                    Severity::Low,
                    format!(
                        "Failed logins from more than {} sources in 10 minutes",
                        failures::MAX_SOURCES
                    ),
                )
                .key("many-sources")
                .detail("Either very many machines are guessing passwords, or a local user is writing made-up failures into the authentication log. Those with the fewest failures are no longer counted, so a slow attack among them can be missed.")
                .ev("sources_counted", failures::MAX_SOURCES)
                .ev("last_source", &source)
                .ev("last_user", user),
            );
        }
    }

    /// A login with a password: was it guessed? `source` as logged.
    fn password_login(
        &mut self,
        cfg: &Config,
        user: &str,
        source: &str,
        how: &str,
        now: u64,
    ) -> Option<(Verdict, Finding)> {
        if is_local(source) || source_allowed(source, &cfg.allow.login_sources) {
            return None;
        }
        let ip: IpAddr = failures::source_id(source).parse().ok()?;
        let mut l = PasswordLogin {
            at: now,
            user: user.to_string(),
            ip,
            how: how.to_string(),
            record: self.accounts.record(ip, user, now),
            burst: self.fails.count(source, now),
            told: None,
        };
        self.accounts.forgive(ip, user);
        let ban = self.bans.get(ip, now);
        l.told = reported(cfg, &l, ban);
        let found = l.told.map(|v| (v, verdict_finding(&l, v, ban)));
        // A ban by this host's own fail2ban says all CrowdSec could.
        if l.told != Some(Verdict::Guessed) && ban.is_none_or(|b| b.weak) {
            self.crowdsec.ask(ip, now);
        }
        if self.recent.len() >= MAX_RECENT {
            // Made-up logins must not push out the one that counts.
            let least = |(_, l): &(usize, &PasswordLogin)| l.record.attempts;
            let i = self.recent.iter().enumerate().min_by_key(least);
            if let Some((i, _)) = i {
                self.recent.remove(i);
            }
        }
        self.recent.push_back(l);
        found
    }

    /// Bans that became known only now, held against the logins of the last
    /// minute, and those of the last pass if that was longer ago.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn judge_again(&mut self, cfg: &Config, now: u64, out: &mut Vec<Finding>) {
        for (ip, ban) in self.crowdsec.answers() {
            self.bans.answer(ip, ban, now);
        }
        for l in &mut self.recent {
            let ban = self.bans.get(l.ip, now);
            let v = reported(cfg, l, ban);
            if v > l.told {
                l.told = v;
                out.extend(v.map(|v| verdict_finding(l, v, ban)));
            }
        }
        self.recent.retain(|l| now.abs_diff(l.at) <= RECENT_SECS);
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
                Some((n, inner)) => (
                    n.parse::<usize>().unwrap_or(1).clamp(1, 100),
                    inner.strip_suffix(']').unwrap_or(inner),
                ),
                None => (1, msg),
            };
            // "Failed password for", and "Failed keyboard-interactive/pam
            // for" where passwords go through PAM's conversation.
            let failed = msg.strip_prefix("Failed ").and_then(|r| {
                let (method, rest) = r.split_once(" for ")?;
                by_password(method).then_some(rest)
            });
            if let Some((user, src)) = pam_failure(msg) {
                for _ in 0..times {
                    self.failure(cfg, &src, &user, out);
                }
                self.pam_failures.note(sshd_pid(line, msg), &user, &src);
            } else if let Some(rest) = failed {
                let rest = rest.strip_prefix("invalid user ").unwrap_or(rest);
                if let Some((user, src)) = user_from(rest) {
                    let known = msg.starts_with("Failed keyboard-interactive")
                        && self.pam_failures.take(sshd_pid(line, msg), &user, &src);
                    for _ in usize::from(known)..times {
                        self.failure(cfg, &src, &user, out);
                    }
                }
            } else if let Some(rest) = msg.strip_prefix("Accepted ") {
                // "publickey for alice from 1.2.3.4 port 22 ssh2"
                let method = rest.split_whitespace().next().unwrap_or("");
                if let Some((user, src)) = after(rest, " for ").and_then(user_from) {
                    let how = format!("ssh ({})", method);
                    // A key is not guessed, whatever failed before.
                    let password = by_password(method);
                    let now = tripvex_common::now();
                    let told = password
                        .then(|| self.password_login(cfg, &user, &src, &how, now))
                        .flatten()
                        // It stands for the other findings about this login:
                        // not if nobody gets to see it.
                        .filter(|(_, f)| super::rule_active(cfg, &f.rule));
                    if !password {
                        if let Ok(ip) = failures::source_id(&src).parse() {
                            self.accounts.forgive(ip, &user);
                        }
                    }
                    let guessed = matches!(told, Some((Verdict::Guessed, _)));
                    let mut f = self.login(cfg, &user, &src, &how, password && !guessed);
                    if let Some((_, told)) = told {
                        f.retain(|f| f.rule != "auth.login");
                        f.insert(0, told);
                    }
                    // "... ssh2: ED25519 SHA256:abc". (After it, for a
                    // certificate, comes the key of who issued it.)
                    let mut key = after(rest, " ssh2: ").unwrap_or("").split(' ');
                    let key = key.find(|w| w.starts_with("SHA256:")).unwrap_or("");
                    let sign_in = SignIn {
                        account: &user,
                        user: &user,
                        source: &src,
                        via: &how,
                        evidence: vec![("key", crate::util::clip(key, 80))],
                        ..Default::default()
                    };
                    self.unusual(cfg, sign_in, &mut f);
                    out.extend(f);
                }
            }
        } else if line.contains("sudo")
            && (line.contains("NOT in sudoers") || line.contains("incorrect password attempt"))
        {
            out.push(
                Finding::new("auth.sudo_denied", Severity::Medium, "Denied sudo attempt")
                    // Kept to tell repeats apart: not at any length.
                    .key(crate::util::clip(
                        line.rsplit("sudo").next().unwrap_or(line),
                        400,
                    ))
                    .detail("Someone tried to use sudo and was refused: possible privilege-escalation attempt.")
                    .ev("log", crate::util::clip(line, 400)),
            );
        }
    }

    #[cfg(target_os = "linux")]
    fn scan_logs(&mut self, cfg: &Config, out: &mut Vec<Finding>) {
        // Before the logins, which are judged by them.
        let now = tripvex_common::now();
        if let Some(f) = &mut self.fail2ban {
            f.read(&mut self.bans, self.fail2ban_seen, now);
        }
        self.judge_again(cfg, now, out);
        // Without a syslog daemon (Debian 12 and later, Fedora, Arch by
        // default) logins are only in the journal.
        let files = self
            .tails
            .iter()
            .any(|t| std::path::Path::new(&t.path).exists());
        let journal = self.journal.is_some() && (!files || !self.syslog_running);
        if journal != self.using_journal {
            // Each source starts at its present end: what was read from the
            // other must not be counted twice.
            self.using_journal = journal;
            if let Some(j) = &mut self.journal {
                *j = Journal::auth();
            }
            for t in &mut self.tails {
                t.primed = false;
            }
            crate::info!(
                "reading logins from {}",
                if journal {
                    "the systemd journal"
                } else {
                    "the syslog auth log"
                }
            );
        }
        if journal {
            let lines = self
                .journal
                .as_mut()
                .map(|j| j.read_new(journal_entry))
                .unwrap_or_default();
            for l in lines {
                self.auth_line(cfg, &l, out);
            }
        } else {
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
                    // sysklogd and older rsyslog: "last message repeated 4
                    // times" stands for the line before it.
                    match last_repeated(&l) {
                        Some(n) => {
                            if let Some(prev) = t.last.clone() {
                                for _ in 0..n {
                                    self.auth_line(cfg, &prev, out);
                                }
                            }
                        }
                        None => {
                            self.auth_line(cfg, &l, out);
                            t.last = Some(l);
                        }
                    }
                }
            }
            self.tails = tails;
        }
        out.extend(self.journal_files.scan());
        self.scan_pve(cfg, now, out);
    }

    #[cfg(target_os = "linux")]
    fn scan_pve(&mut self, cfg: &Config, now: u64, out: &mut Vec<Finding>) {
        let Some(mut log) = self.pve_log.take_if(|_| self.today.is_some()) else {
            return;
        };
        let since = now.saturating_sub(PveUsers::TICKET_SECS);
        // (It is read a megabyte at a time.)
        for _ in 0..4 {
            let (lines, _) = log.read_new();
            let used = lines.iter().filter_map(|l| pve::request(l));
            let used = used.map(|r| ((r.user.to_string(), super::usual::network(r.ip)), r.ip));
            self.pve_users(cfg, used.collect(), now, |u| pve_signed_in(u, since), out);
            if lines.iter().map(|l| l.len() + 1).sum::<usize>() < 1 << 19 {
                break;
            }
        }
        self.pve_log = Some(log);
    }

    /// What it prints. Windows searches the log from its beginning, so one that
    /// was given a lot of room can take longer than this agent waits.
    #[cfg(windows)]
    fn wevtutil(&mut self, args: &[&str]) -> Option<String> {
        use std::time::Duration;
        let o = crate::util::run_cmd("wevtutil", args, Duration::from_secs(10))?;
        let told = self.slow_told;
        if !o.ended && told.is_none_or(|t| t.elapsed() > Duration::from_secs(3600)) {
            self.slow_told = Some(std::time::Instant::now());
            crate::warn!("Windows' log {} takes longer than 10 seconds to search: logins and new accounts are not seen. Give it less room, for example 128 MB for the Security log: wevtutil sl Security /ms:134217728", args[1]);
        }
        o.ok.then_some(o.stdout)
    }

    #[cfg(windows)]
    fn scan_logs(&mut self, cfg: &Config, out: &mut Vec<Finding>) {
        for (log, from, ids) in WINDOWS_EVENTS {
            let Some(last) = self.bookmarks.get(log).copied() else {
                // First pass: start from the newest record, do not replay history.
                if let Some(o) = self.wevtutil(&["qe", log, "/c:1", "/rd:true", "/f:xml"]) {
                    let id = xml_tag(&o, "EventRecordID")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    self.bookmarks.insert(log, id);
                }
                continue;
            };
            let q = windows_query(from, ids, last);
            let Some(o) = self.wevtutil(&["qe", log, &q, "/f:xml", "/c:500"]) else {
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
                let (src, user) = (data("IpAddress"), data("TargetUserName"));
                let account = windows_account(ev);
                let mut f = Vec::new();
                let via = match data("LogonType").as_str() {
                    "10" => {
                        f = self.login(cfg, &user, &src, "remote desktop", true);
                        "remote desktop"
                    }
                    "3" => {
                        if !is_local(&src)
                            && self.recent_failures(&src) >= cfg.detect.bruteforce_threshold
                        {
                            f = self.login(cfg, &user, &src, "network logon", true);
                            f.retain(|f| f.rule == "auth.bruteforce_success");
                        }
                        // (Remote desktop logs one of these first.)
                        "network logon (file sharing, WMI or remote desktop)"
                    }
                    // At the machine, a task, a service: nothing to report, but
                    // the account is in use.
                    "2" | "4" | "5" | "7" | "11" => {
                        if let (Some(a), Some(today)) = (account, self.today) {
                            self.usual.note(&a, None, today, false);
                        }
                        return;
                    }
                    _ => return,
                };
                if let Some(account) = account {
                    let sign_in = SignIn {
                        account: &account,
                        user: &user,
                        source: &src,
                        via,
                        evidence: vec![
                            ("domain", data("TargetDomainName")),
                            ("logon_process", data("LogonProcessName")),
                            ("auth_package", data("AuthenticationPackageName")),
                        ],
                        ..Default::default()
                    };
                    self.unusual(cfg, sign_in, &mut f);
                }
                out.extend(f);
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

/// What is read of the Windows event logs: the log, who writes it, the events.
/// Others that may write to a log can use the same numbers.
#[cfg(any(windows, test))]
const WINDOWS_EVENTS: [(&str, [&str; 2], &[u32]); 2] = [
    (
        "Security",
        [
            "Microsoft-Windows-Security-Auditing",
            "Microsoft-Windows-Eventlog",
        ],
        &[4624, 4625, 4720, 4732, 1102],
    ),
    (
        "System",
        ["Service Control Manager", "Microsoft-Windows-Eventlog"],
        &[7045, 104],
    ),
];

/// These events after number `last`, as wevtutil is asked for them.
#[cfg(any(windows, test))]
fn windows_query(from: [&str; 2], ids: &[u32], last: u64) -> String {
    let ids: Vec<String> = ids.iter().map(|i| format!("EventID={}", i)).collect();
    format!(
        "/q:*[System[Provider[@Name='{}' or @Name='{}'] and ({}) and EventRecordID>{}]]",
        from[0],
        from[1],
        ids.join(" or "),
        last
    )
}

/// Whose account a Windows logon is about, by its number: the name of the
/// domain is not always written the same way. None: not a person's or a
/// program's, but the system's own, or that of a computer of the domain. A
/// local account that is named like one is no such thing: it is named so to
/// be overlooked.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_account(ev: &str) -> Option<String> {
    let data = |n: &str| xml_data(ev, n).unwrap_or_default();
    let sid = data("TargetUserSid");
    let of_a_domain = sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-");
    if !of_a_domain {
        return None;
    }
    let here = xml_tag(ev, "Computer").unwrap_or_default();
    let here = here.split('.').next().unwrap_or("");
    let here: String = here.chars().take(15).collect();
    let local = data("TargetDomainName").eq_ignore_ascii_case(&here);
    (local || !data("TargetUserName").ends_with('$')).then_some(sid)
}

/// "password", or "keyboard-interactive/pam" where passwords go through
/// PAM's conversation.
fn by_password(method: &str) -> bool {
    method == "password" || method.starts_with("keyboard-interactive")
}

/// A wrong password given to PAM's conversation: "error: PAM: Authentication
/// failure for alice from 192.0.2.1". For an account that exists, sshd logs
/// "Failed keyboard-interactive/pam" only once half of MaxAuthTries is used up
/// on one connection. For one that does not ("for illegal user"), it always
/// does, and that line counts. With `UseDNS yes` there can be a host name here,
/// which no login could be held against: then only the other line counts.
fn pam_failure(msg: &str) -> Option<(String, String)> {
    let rest = msg.strip_prefix("error: PAM: Authentication failure for ")?;
    if rest.starts_with("illegal user ") {
        return None;
    }
    user_from(rest).filter(|(_, src)| failures::source_id(src).parse::<IpAddr>().is_ok())
}

/// The process id in the tag before the message ("sshd[12]: "), or nothing.
fn sshd_pid<'a>(line: &'a str, msg: &str) -> &'a str {
    // `msg` can be the inner part of "message repeated 2 times: [ ... ]".
    let tag = line.split(msg).next().unwrap_or("");
    let pid = after(tag, "sshd").and_then(|t| t.split_once('['));
    let pid = pid.map_or("", |(_, p)| p);
    &pid[..pid.bytes().take_while(u8::is_ascii_digit).count()]
}

/// Failures counted by PAM's line whose "Failed keyboard-interactive/pam"
/// may still come: the same sshd process logs it next.
#[derive(Default)]
struct PamFailures(VecDeque<(String, String, String)>);

impl PamFailures {
    /// sshd lets in 100 connections at once that have not logged in yet.
    const MAX: usize = 256;

    fn note(&mut self, pid: &str, user: &str, src: &str) {
        self.0.retain(|(p, _, _)| p != pid);
        if self.0.len() >= Self::MAX {
            self.0.pop_front();
        }
        let src = failures::source_id(src);
        self.0.push_back((pid.into(), user.into(), src));
    }

    /// Was this failure counted already?
    fn take(&mut self, pid: &str, user: &str, src: &str) -> bool {
        let src = failures::source_id(src);
        let same = |(p, u, s): &(String, String, String)| p == pid && u == user && *s == src;
        let at = self.0.iter().position(same);
        at.and_then(|i| self.0.remove(i)).is_some()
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
/// Nor must what another program quotes: sudo logs the commands people run,
/// others the names strangers try. After a ": " comes a program's message.
fn sshd_message(line: &str) -> Option<&str> {
    let message = line.find(": ").unwrap_or(line.len());
    for (i, _) in line.match_indices("sshd").take_while(|(i, _)| *i < message) {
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
/// must not attribute the failure to 10.0.0.1. Cut to what a real name and
/// host can have: a forged line can be a megabyte long, and these are kept.
fn user_from(rest: &str) -> Option<(String, String)> {
    let (user, tail) = rest.rsplit_once(" from ")?;
    let src = tail.split_whitespace().next()?;
    let clip = crate::util::clip;
    Some((clip(user.trim(), 256), clip(src, 256)))
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn xml_tag(xml: &str, tag: &str) -> Option<String> {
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
    /// Not only root decides what lies at this path.
    careful: bool,
    offset: u64,
    inode: u64,
    primed: bool,
    /// The last line read, for "last message repeated N times".
    last: Option<String>,
}

#[cfg(target_os = "linux")]
impl Tail {
    pub(super) fn new(path: &str) -> Tail {
        Tail {
            path: path.to_string(),
            careful: false,
            offset: 0,
            inode: 0,
            primed: false,
            last: None,
        }
    }

    /// For a log in a directory that belongs to somebody else than root. They
    /// can put a link there, a FIFO, or a file system that never answers. None
    /// of these is followed or waited for: it is as if there was no log.
    pub(super) fn careful(path: &str) -> Tail {
        Tail {
            careful: true,
            ..Tail::new(path)
        }
    }

    /// Which file is there now, and how long it is. Where care is needed, what
    /// is opened and read afterwards is this very one, whatever becomes of its
    /// name.
    fn look(&self) -> Option<Log> {
        use std::os::unix::fs::MetadataExt;
        if self.careful {
            let held = super::extended::places::held_now(self.path.as_ref())?;
            let file = held.quick().filter(|q| q.is_file())?;
            return Some(Log {
                inode: file.id.1,
                len: file.size,
                held: Some(held),
            });
        }
        let m = std::fs::metadata(&self.path).ok()?;
        Some(Log {
            inode: m.ino(),
            len: m.len(),
            held: None,
        })
    }

    fn open(&self, log: &Log) -> Option<std::fs::File> {
        match &log.held {
            Some(held) => held.open(),
            None => std::fs::File::open(&self.path).ok(),
        }
    }

    /// Has it been read from before?
    pub(super) fn started(&self) -> bool {
        self.primed
    }

    /// Is this another file than the one read so far, or the same one
    /// emptied? The next `read_new` would start at its beginning.
    pub(super) fn replaced(&self) -> bool {
        self.look()
            .is_some_and(|l| l.inode != self.inode || l.len < self.offset)
    }

    /// Start with what is there already: the whole lines among the last
    /// `max` bytes. `read_new` goes on from there.
    pub(super) fn start_with_last(&mut self, max: u64) -> Vec<String> {
        use std::io::{Read, Seek, SeekFrom};
        use std::os::unix::fs::MetadataExt;
        let mut buf = Vec::new();
        let Some(mut f) = self.look().and_then(|l| self.open(&l)) else {
            return Vec::new();
        };
        let Ok(meta) = f.metadata() else {
            return Vec::new();
        };
        let from = meta.len().saturating_sub(max);
        if f.seek(SeekFrom::Start(from)).is_err()
            || f.take(meta.len() - from).read_to_end(&mut buf).is_err()
        {
            return Vec::new();
        }
        let end = buf.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        self.primed = true;
        self.inode = meta.ino();
        self.offset = from + end as u64;
        // The first is most likely half a line.
        let skip = usize::from(from > 0);
        let text = String::from_utf8_lossy(&buf[..end]);
        text.lines().skip(skip).map(str::to_string).collect()
    }

    /// New complete lines since the last call, and whether the file was
    /// truncated in place.
    pub(super) fn read_new(&mut self) -> (Vec<String>, bool) {
        use std::io::{Read, Seek, SeekFrom};
        let Some(log) = self.look() else {
            return (Vec::new(), false);
        };
        if !self.primed {
            self.primed = true;
            self.offset = log.len;
            self.inode = log.inode;
            return (Vec::new(), false);
        }
        let mut truncated = false;
        if log.inode != self.inode {
            self.inode = log.inode;
            self.offset = 0;
        } else if log.len < self.offset {
            truncated = true;
            self.offset = 0;
        }
        if log.len == self.offset {
            return (Vec::new(), truncated);
        }
        let mut buf = Vec::new();
        if let Some(mut f) = self.open(&log) {
            if f.seek(SeekFrom::Start(self.offset)).is_ok() {
                let _ = f.take(1 << 20).read_to_end(&mut buf);
            }
        }
        // Only consume whole lines; a partial last line is re-read next time.
        let end = buf
            .iter()
            .rposition(|&b| b == b'\n')
            .map(|i| i + 1)
            // A line longer than all that is read at once would be waited
            // for forever, and nothing after it be seen. Go past it.
            .unwrap_or(if buf.len() >= 1 << 20 { buf.len() } else { 0 });
        self.offset += end as u64;
        let lines = String::from_utf8_lossy(&buf[..end])
            .lines()
            .map(|l| l.to_string())
            .collect();
        (lines, truncated)
    }
}

/// A log as `Tail` finds it at one moment.
#[cfg(target_os = "linux")]
struct Log {
    inode: u64,
    len: u64,
    held: Option<super::extended::places::Held>,
}

/// "last message repeated 4 times" (sysklogd, older rsyslog): how many
/// more times the previous line of that file was logged.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn last_repeated(line: &str) -> Option<usize> {
    let rest = after(line, "last message repeated ")?;
    let n = rest.split_whitespace().next()?.parse::<usize>().ok()?;
    rest.contains(" time").then_some(n.clamp(1, 100))
}

// ------------------------------------------------------------- the journal

/// Entries from the systemd journal, read after a cursor.
#[cfg(target_os = "linux")]
pub struct Journal {
    /// What journalctl is asked for.
    matches: &'static [&'static str],
    cursor: Option<String>,
    since: u64,
    primed: bool,
}

/// What sshd and sudo log. _COMM is set by journald from the sending process,
/// so another program cannot log lines that pass for sshd's ("logger -t sshd"
/// can in a syslog file). A user can name a program "sshd", so for sshd it has
/// to be root's too: its privileged process logs every login and failure.
/// Not for sudo, whose entries carry the uid of whoever ran it.
#[cfg(target_os = "linux")]
const AUTH_ENTRIES: &[&str] = &[
    "_UID=0",
    "_COMM=sshd",
    "_COMM=sshd-session",
    "_COMM=sshd-auth",
    "+",
    "_COMM=sudo",
];

#[cfg(target_os = "linux")]
impl Journal {
    pub(super) fn new(matches: &'static [&'static str]) -> Journal {
        Journal {
            matches,
            cursor: None,
            since: 0,
            primed: false,
        }
    }

    fn auth() -> Journal {
        Journal::new(AUTH_ENTRIES)
    }

    fn available() -> bool {
        JOURNAL_DIRS
            .iter()
            .any(|d| std::path::Path::new(d).is_dir())
            && crate::util::cmd_ok("journalctl", &["--version"])
    }

    /// At most this much is read at once. A local user can fill the journal
    /// with large entries; what does not fit is read by the next pass.
    const MAX_READ: u64 = 16 << 20;

    fn query(args: &[&str]) -> Option<String> {
        let mut a = vec!["-q", "--no-pager", "-o", "json"];
        a.extend_from_slice(args);
        let wait = std::time::Duration::from_secs(15);
        crate::util::run_cmd_capped("journalctl", &a, wait, Self::MAX_READ)
            // Cut short, journalctl fails, but what it wrote is good: the
            // oldest entries first, and a last line that does not parse.
            .filter(|o| o.ok || o.stdout.len() as u64 >= Self::MAX_READ)
            .map(|o| o.stdout)
    }

    /// `read_new`, but the first call returns the last `n` entries there are.
    pub(super) fn read_from_last<T>(&mut self, n: usize, parse: Parse<T>) -> Vec<T> {
        let first = !self.primed;
        let new = self.read_new(parse);
        if !first {
            return new;
        }
        let n = n.to_string();
        let mut args = vec!["-n", &n];
        args.extend(self.matches);
        Self::query(&args)
            .map(|o| journal_entries_in(&o, parse).1)
            .unwrap_or_default()
    }

    fn read_new<T>(&mut self, parse: Parse<T>) -> Vec<T> {
        if !self.primed {
            // Start at the present end; history is not replayed.
            self.primed = true;
            self.since = tripvex_common::now();
            self.cursor = Self::query(&["-n", "1"])
                .and_then(|o| o.lines().last().and_then(journal_entry))
                .map(|(c, _)| c);
            return Vec::new();
        }
        let started = tripvex_common::now();
        let from = match &self.cursor {
            Some(c) => format!("--after-cursor={}", c),
            None => format!("--since=@{}", self.since),
        };
        let mut args = vec![from.as_str()];
        args.extend(self.matches);
        let Some(o) = Self::query(&args) else {
            // A cursor journalctl no longer accepts: go on from the time of
            // the last good read instead.
            self.cursor = None;
            return Vec::new();
        };
        self.since = started.saturating_sub(1);
        let (cursor, lines) = journal_entries_in(&o, parse);
        // Nothing in all of it could be read: one entry is larger than what
        // is read at once, and any program can write one. After the same
        // cursor it would come again, forever. Go on from now instead.
        if cursor.is_some() || !o.trim().is_empty() {
            self.cursor = cursor;
        }
        lines
    }
}

/// Which of these signed in to Proxmox VE since then. Its daemon runs as root
/// and says so: no other program can log under its unit. None: no answer.
#[cfg(target_os = "linux")]
fn pve_signed_in(users: &BTreeSet<&str>, since: u64) -> Option<HashSet<String>> {
    let since = format!("--since=@{}", since);
    let mut args = vec![since.as_str(), "-r", "-n", "2000"];
    args.extend(["_UID=0", "_SYSTEMD_UNIT=pvedaemon.service"]);
    // These messages and no others, or failures could push them out.
    let messages = users.iter().flat_map(|u| pve::says_signed_in(u));
    let messages: Vec<String> = messages.map(|m| format!("MESSAGE={}", m)).collect();
    args.extend(messages.iter().map(String::as_str));
    let entries = journal_entries_in(&Journal::query(&args)?, journal_entry).1;
    let text = entries.iter().filter_map(|l| l.split_once("]: "));
    let users = text.filter_map(|(_, m)| pve::signed_in(m));
    Some(users.map(str::to_string).collect())
}

/// (cursor, what of interest is in it) from one entry.
type Parse<T> = fn(&str) -> Option<(String, Option<T>)>;

/// The last cursor and the messages in the output of `journalctl -o json`.
/// An entry of more than a megabyte is no login, and takes many times that
/// to parse.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn journal_entries_in<T>(output: &str, parse: Parse<T>) -> (Option<String>, Vec<T>) {
    let mut cursor = None;
    let mut lines = Vec::new();
    for l in output.lines().filter(|l| l.len() <= 1 << 20) {
        if let Some((c, line)) = parse(l) {
            cursor = Some(c);
            lines.extend(line);
        }
    }
    (cursor, lines)
}

/// (cursor, "sshd[12]: message") from one line of `journalctl -o json`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn journal_entry(json: &str) -> Option<(String, Option<String>)> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let cursor = v.get("__CURSOR")?.as_str()?.to_string();
    // Fields that are not valid UTF-8 come as arrays of bytes.
    let text = |k: &str| -> Option<String> {
        match v.get(k)? {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Array(a) => Some(
                String::from_utf8_lossy(
                    &a.iter()
                        .filter_map(|b| b.as_u64().map(|b| b as u8))
                        .collect::<Vec<u8>>(),
                )
                .into_owned(),
            ),
            _ => None,
        }
    };
    let ident = text("_COMM")
        .or_else(|| text("SYSLOG_IDENTIFIER"))
        .unwrap_or_default();
    let pid = text("_PID").unwrap_or_default();
    let line = text("MESSAGE").map(|m| format!("{}[{}]: {}", ident, pid, m.replace('\n', " ")));
    Some((cursor, line))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const JOURNAL_DIRS: [&str; 2] = ["/var/log/journal", "/run/log/journal"];

/// One journal file as last seen.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct JFile {
    path: String,
    size: u64,
    mtime: u64,
    /// Entries in the file, from its header; u64::MAX when unreadable.
    entries: u64,
    /// The random id journald gives each file it creates, from its header.
    /// A copy of the file keeps it.
    id: Option<[u8; 16]>,
    // Times in microseconds, 0 when unknown.
    /// Of the first entry, from its header.
    first: u64,
    /// When the file was created.
    born: u64,
    /// When it was last changed, renamed included (ctime).
    changed: u64,
}

/// The file id in a journal file header (file_id at 24).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn journal_id(header: &[u8]) -> Option<[u8; 16]> {
    if header.len() < 160 || &header[..8] != b"LPKSHHRH" {
        return None;
    }
    let id: [u8; 16] = header[24..40].try_into().ok()?;
    (id != [0; 16]).then_some(id)
}

/// journald allocates its files in steps of 8 MiB, and gives back what is
/// unused when it archives one.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const JOURNAL_STEP: u64 = 8 << 20;

/// Is `new` the archived copy of `old`, with everything still in it? On btrfs
/// journald replaces a file it archives with a copy (to turn copy-on-write
/// back on), so the file it wrote is deleted.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn journal_copy_of(old: &JFile, new: &JFile) -> bool {
    let dir = |f: &JFile| f.path.rsplit_once('/').map(|(d, _)| d.to_string());
    !journal_active(&new.path)
        && dir(old) == dir(new)
        && old.id.is_some()
        && old.id == new.id
        && old.entries != u64::MAX
        && new.entries != u64::MAX
        && new.entries >= old.entries
        && new.size.saturating_add(JOURNAL_STEP) >= old.size
}

/// The entry count in a journal file header ("LPKSHHRH", n_entries at 152).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn journal_entries(header: &[u8]) -> u64 {
    if header.len() < 160 || &header[..8] != b"LPKSHHRH" {
        return u64::MAX;
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&header[152..160]);
    u64::from_le_bytes(b)
}

/// When the first entry was written, in microseconds, from a journal file
/// header (head_entry_realtime at 184).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn journal_first(header: &[u8]) -> u64 {
    match header.get(184..192) {
        Some(b) if &header[..8] == b"LPKSHHRH" => {
            u64::from_le_bytes(b.try_into().unwrap_or_default())
        }
        _ => 0,
    }
}

/// The file journald is writing now ("system.journal", "user-1000.journal"),
/// as opposed to an archived one ("system@...journal").
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn journal_active(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.ends_with(".journal") && !name.contains('@')
}

/// When an archived journal file begins, in microseconds, by its name: that ends
/// in the realtime of its first entry
/// ("system@<id>-<seqnum>-<realtime>.journal"). The name of one that was not
/// closed properly, after a crash, has the time it was found
/// ("system@<realtime>-<random>.journal~").
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn journal_named(f: &JFile) -> u64 {
    let name = f.path.rsplit('/').next().unwrap_or(&f.path);
    let stem = name.trim_end_matches('~').trim_end_matches(".journal");
    stem.split_once('@')
        .and_then(|(_, rest)| {
            let parts: Vec<&str> = rest.split('-').collect();
            let hex = if parts.len() >= 3 { parts[2] } else { parts[0] };
            u64::from_str_radix(hex, 16).ok()
        })
        .unwrap_or(f.mtime.saturating_mul(1_000_000))
}

/// The same as journald sees it: the earliest of the time in the name and the
/// times in the file system. The name is too late if the clock was ahead then,
/// or if the file was set aside after a crash.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn journal_head(f: &JFile) -> u64 {
    let named = journal_named(f);
    // The first entry is close to the creation, where that is not known: the
    // file system does not tell, or the file was restored from a backup.
    let born = match f.born {
        t if t != 0 && t <= named => t,
        _ if f.path.ends_with('~') => f.first,
        _ => 0,
    };
    [born, f.changed]
        .into_iter()
        .filter(|t| *t != 0)
        .fold(named, u64::min)
}

/// Is this still the same file? A new file can get the inode of one that was
/// deleted, but not its id.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn journal_same(old: &JFile, new: &JFile) -> bool {
    old.id.is_none() || new.id.is_none() || old.id == new.id
}

/// Is it the system's own journal, not that of a user ("user-1000@...")?
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn journal_system(f: &JFile) -> bool {
    !f.path
        .rsplit('/')
        .next()
        .is_some_and(|n| n.starts_with("user-"))
}

/// Does journald delete archive `a` before `b`? Within one series it goes by
/// the sequence number in the name ("system@<series>-<seqnum>-<realtime>"), not
/// by the time: when the clock is set back, as it often is at boot, it starts a
/// new file at once, and that one's name has the earlier time. Between two
/// series it goes by time, and that can be wrong in the name or in the file
/// system: only if both agree, and by more than a second (files of one
/// rotation), is one before the other.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn journal_before(a: &JFile, b: &JFile) -> bool {
    let seq = |f: &JFile| {
        let name = f.path.rsplit('/').next()?;
        let mut parts = name.strip_suffix(".journal")?.split_once('@')?.1.split('-');
        let (series, n) = (parts.next()?.to_string(), parts.next()?);
        parts.next()?;
        Some((series, u64::from_str_radix(n, 16).ok()?))
    };
    let (ha, hb) = (journal_named(a), journal_named(b));
    let earlier = |x: u64, y: u64| x.saturating_add(1_000_000) < y;
    // A file set aside after a crash ended, not began, at the time in its name.
    let aside = |f: &JFile| f.path.ends_with('~');
    let named = earlier(ha, hb) || aside(a) && !aside(b) && !earlier(hb, ha);
    match (seq(a), seq(b)) {
        // (The time decides if two files claim the same number.)
        (Some((s, x)), Some((t, y))) if s == t => (x, ha) < (y, hb),
        _ => named && earlier(journal_head(a), journal_head(b)),
    }
}

/// Journal files deleted or emptied in a way journald itself never does.
/// journald rotates (renames) the file it writes and, when space runs out,
/// deletes its oldest archives. An intruder wiping tracks deletes the file
/// being written, or recent archives, or empties them.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn journal_wipes<K: Eq + std::hash::Hash>(
    prev: &HashMap<K, JFile>,
    now: &HashMap<K, JFile>,
    ts: u64,
) -> Vec<(String, &'static str)> {
    // The file with this inode, if it is the same one in both.
    let was = |i: &K, f: &JFile| prev.get(i).filter(|p| journal_same(p, f));
    let is = |i: &K, f: &JFile| now.get(i).filter(|n| journal_same(f, n));
    let dir = |p: &str| {
        p.rsplit_once('/')
            .map(|(d, _)| d.to_string())
            .unwrap_or_default()
    };
    // At boot, journald moves the runtime journal into /var/log/journal and
    // deletes it (also `journalctl --flush`).
    let persistent = now
        .values()
        .any(|f| f.path.starts_with("/var/log/journal/") && journal_active(&f.path));
    let copied = |old: &JFile| {
        now.iter()
            .any(|(i, f)| was(i, f).is_none() && journal_copy_of(old, f))
    };
    let mut out = Vec::new();
    for (ino, old) in prev {
        match is(ino, old) {
            Some(new) => {
                let both_active = journal_active(&old.path) && journal_active(&new.path);
                if new.size < old.size && (both_active || new.size < 4096) {
                    out.push((new.path.clone(), "truncated"));
                }
            }
            None => {
                // journald deletes, rather than archives, a file it rotates
                // with nothing in it (a user's journal, typically).
                if old.entries == 0 {
                    continue;
                }
                // Unless the other archives went too: asked to go on after its
                // files were deleted, journald writes the one it still has
                // open back as an archive.
                let d = dir(&old.path);
                let mut others = prev
                    .iter()
                    .filter(|(i, f)| {
                        *i != ino && !journal_active(&f.path) && f.entries != 0 && dir(&f.path) == d
                    })
                    .peekable();
                if copied(old)
                    && (others.peek().is_none()
                        || others.any(|(i, f)| is(i, f).is_some() || copied(f)))
                {
                    continue;
                }
                if old.path.starts_with("/run/log/journal/") && persistent {
                    continue;
                }
                let suspicious = journal_active(&old.path) || {
                    let archive = |f: &JFile| !journal_active(&f.path) && dir(&f.path) == d;
                    let still = |i: &K, f: &JFile| is(i, f).is_some_and(archive);
                    let older_kept = prev
                        .iter()
                        .any(|(i, f)| archive(f) && still(i, f) && journal_before(f, old));
                    // On a busy host the oldest archive can be minutes old
                    // when journald makes room. It then keeps more than it
                    // deletes; whoever wipes the journal does not. Files
                    // take 8 MiB however little is in them, so what counts is
                    // the entries, too: roughly, as their size varies. For
                    // a file of the system's own journal, one of a user from
                    // the same time makes up for nothing: only one that began
                    // later shows that journald has gone on since.
                    let counts = |f: &JFile| {
                        archive(f)
                            && (journal_system(f)
                                || !journal_system(old)
                                || journal_head(f) / 1_000_000 >= old.mtime)
                    };
                    let made_room = || {
                        let (mut kept, mut kept_entries) = (0u64, 0u64);
                        for (i, f) in now {
                            if was(i, f).is_some() && counts(f) && journal_before(old, f) {
                                kept = kept.saturating_add(f.size);
                                if f.entries != u64::MAX {
                                    kept_entries = kept_entries.saturating_add(f.entries);
                                }
                            }
                        }
                        let (mut gone, mut gone_entries) = (0u64, 0u64);
                        for (i, f) in prev {
                            if counts(f) && !still(i, f) {
                                gone = gone.saturating_add(f.size);
                                gone_entries = gone_entries.saturating_add(f.entries);
                            }
                        }
                        kept >= gone && kept_entries >= gone_entries / 2
                    };
                    older_kept || (ts.saturating_sub(old.mtime) < 3600 && !made_room())
                };
                if suspicious {
                    out.push((old.path.clone(), "deleted"));
                }
            }
        }
    }
    out.sort();
    out
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct JournalFiles {
    /// By device and inode.
    known: Option<HashMap<(u64, u64), JFile>>,
}

/// When a file was created, in microseconds: 0 if the kernel (before 4.11) or
/// the file system does not tell. (The standard library leaves this out for musl.)
#[cfg(target_os = "linux")]
pub(super) fn created_us(f: &std::fs::File) -> u64 {
    use std::os::fd::AsRawFd;
    const STATX_BTIME: u32 = 0x800;
    // struct statx: 256 bytes, stx_mask at 0, stx_btime at 80 (i64 seconds,
    // u32 nanoseconds).
    let mut b = [0u64; 32];
    // SAFETY: the path ends in a NUL byte and `b` has the size the kernel fills.
    let r = unsafe {
        libc::syscall(
            libc::SYS_statx,
            f.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            STATX_BTIME,
            b.as_mut_ptr(),
        )
    };
    let b: Vec<u8> = b.iter().flat_map(|w| w.to_ne_bytes()).collect();
    let u32_at = |i: usize| u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    if r != 0 || u32_at(0) & STATX_BTIME == 0 {
        return 0;
    }
    let secs = i64::from_ne_bytes(b[80..88].try_into().unwrap_or_default());
    micros(secs, u32_at(88).into())
}

#[cfg(target_os = "linux")]
fn micros(secs: i64, nanos: i64) -> u64 {
    (secs.max(0) as u64)
        .saturating_mul(1_000_000)
        .saturating_add(nanos.max(0) as u64 / 1000)
}

#[cfg(target_os = "linux")]
impl JournalFiles {
    fn list() -> HashMap<(u64, u64), JFile> {
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;
        let mut out = HashMap::new();
        for d in JOURNAL_DIRS {
            let Ok(subs) = std::fs::read_dir(d) else {
                continue;
            };
            for sub in subs.flatten().take(64) {
                let Ok(files) = std::fs::read_dir(sub.path()) else {
                    continue;
                };
                for f in files.flatten().take(4096) {
                    let path = f.path().to_string_lossy().into_owned();
                    if !(path.ends_with(".journal") || path.ends_with(".journal~")) {
                        continue;
                    }
                    let Ok(mut m) = std::fs::symlink_metadata(f.path()) else {
                        continue;
                    };
                    if !m.is_file() {
                        continue;
                    }
                    // Everything from one open file: journald may put a new
                    // one in its place at any moment.
                    let (mut header, mut born) = (Vec::new(), 0);
                    match super::fim::open_regular(&f.path()) {
                        Ok(Some(mut j)) => {
                            let Ok(opened) = j.metadata() else { continue };
                            m = opened;
                            born = created_us(&j);
                            let _ = j.by_ref().take(192).read_to_end(&mut header);
                        }
                        Err(e) if !super::fim::gone(&e) => {}
                        _ => continue,
                    }
                    out.insert(
                        (m.dev(), m.ino()),
                        JFile {
                            path,
                            size: m.len(),
                            mtime: m.mtime().max(0) as u64,
                            entries: journal_entries(&header),
                            id: journal_id(&header),
                            first: journal_first(&header),
                            born,
                            changed: micros(m.ctime(), m.ctime_nsec()),
                        },
                    );
                }
            }
        }
        out
    }

    fn scan(&mut self) -> Vec<Finding> {
        let mut now = Self::list();
        let Some(prev) = self.known.take() else {
            self.known = Some(now);
            return Vec::new();
        };
        let mut wipes = journal_wipes(&prev, &now, tripvex_common::now());
        if !wipes.is_empty() {
            // A file that journald renames while they are listed can be missed.
            now = Self::list();
            wipes = journal_wipes(&prev, &now, tripvex_common::now());
        }
        self.known = Some(now);
        if wipes.is_empty() {
            return Vec::new();
        }
        let files: Vec<String> = wipes
            .iter()
            .map(|(p, w)| format!("{} ({})", p, w))
            .collect();
        let (path, what) = &wipes[0];
        vec![Finding::new(
            "log.truncated",
            Severity::High,
            format!("System journal {} was {}", path, what),
        )
        .key(format!("journal|{}|{}", path, what))
        .detail("Journal files were deleted or emptied in a way journald itself never does (it renames the file it writes and removes only its oldest archives, to make room). Intruders do this to erase their tracks.")
        .ev("path", path)
        .ev("files", crate::util::clip(&files.join(", "), 1500))]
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

    #[cfg(target_os = "linux")]
    #[test]
    fn a_log_that_somebody_else_can_replace() {
        use std::io::Write;
        use std::os::unix::fs::{symlink, MetadataExt};
        let d = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let d = d.join(format!("tripvex-careful-{}", std::process::id()));
        std::fs::create_dir_all(d.join("proxy")).unwrap();
        let (log, other) = (d.join("proxy/access.log"), d.join("other"));
        std::fs::write(&other, "secret\n").unwrap();
        std::fs::write(&log, "before\n").unwrap();
        let add = |text: &str| {
            let mut f = std::fs::OpenOptions::new();
            let mut f = f.append(true).create(true).open(&log).unwrap();
            f.write_all(text.as_bytes()).unwrap();
        };
        let lines = |l: &[&str]| l.iter().map(|l| l.to_string()).collect::<Vec<_>>();
        for careful in [true, false] {
            std::fs::write(&log, "before\n").unwrap();
            let mut t = Tail::new(log.to_str().unwrap());
            t.careful = careful;
            assert_eq!(t.read_new(), (vec![], false));
            add("one\ntwo\nhal");
            assert_eq!(t.read_new(), (lines(&["one", "two"]), false));
            add("f\n");
            assert_eq!(t.read_new(), (lines(&["half"]), false));
            // Rotated.
            assert!(!t.replaced());
            std::fs::rename(&log, d.join("proxy/access.log.1")).unwrap();
            assert_eq!(t.read_new(), (vec![], false));
            add("new\n");
            assert!(t.replaced());
            assert_eq!(t.read_new(), (lines(&["new"]), false));
            // Emptied.
            std::fs::write(&log, "x\n").unwrap();
            assert_eq!(t.read_new(), (lines(&["x"]), true));
            assert_eq!(t.start_with_last(100), lines(&["x"]));
        }

        add("a longer line\n");
        let mut t = Tail::careful(log.to_str().unwrap());
        assert_eq!(t.read_new(), (vec![], false));
        let mut nothing = |what: &str| {
            assert_eq!(t.read_new(), (vec![], false), "{}", what);
            assert!(!t.replaced(), "{}", what);
            assert!(t.start_with_last(100).is_empty(), "{}", what);
            let read = super::super::extended::places::read_now(&log, 100);
            assert!(read.is_none(), "{}", what);
        };
        std::fs::remove_file(&log).unwrap();
        nothing("gone");
        symlink(&other, &log).unwrap();
        nothing("a link");
        std::fs::remove_file(&log).unwrap();
        let c = std::ffi::CString::new(log.to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        nothing("a FIFO");
        std::fs::remove_file(&log).unwrap();
        std::fs::create_dir(&log).unwrap();
        nothing("a directory");
        std::fs::remove_dir_all(d.join("proxy")).unwrap();
        std::fs::create_dir(d.join("real")).unwrap();
        std::fs::write(d.join("real/access.log"), "secret\n").unwrap();
        symlink("real", d.join("proxy")).unwrap();
        nothing("a link on the way");
        // The log is back.
        std::fs::remove_file(d.join("proxy")).unwrap();
        std::fs::create_dir(d.join("proxy")).unwrap();
        add("back\n");
        // (A file system can give it the same number again.)
        t.inode = std::fs::metadata(&log).unwrap().ino();
        assert_eq!(t.read_new().0, lines(&["back"]));
        let read = super::super::extended::places::read_now(&log, 3);
        assert_eq!(read.unwrap(), b"bac");
        std::fs::remove_dir_all(&d).unwrap();
    }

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
        assert!(m.recent_failures(atk) > 0);
        assert_eq!(m.recent_failures(spoofed), 0);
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
        let old = tripvex_common::now() - failures::WINDOW_SECS - 1;
        for _ in 0..50 {
            m.fails.add(src, old);
        }
        let out = feed(
            &mut m,
            &cfg,
            &[&format!(
                "sshd[1]: Accepted password for alice from {} port 1 ssh2",
                src
            )],
        );
        assert_eq!(rules(&out), vec!["auth.login"]);
        // Just inside the window still counts.
        let mut m = LoginMon::default();
        let recent = tripvex_common::now() - failures::WINDOW_SECS + 30;
        for _ in 0..5 {
            m.fails.add(src, recent);
        }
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

    /// A local user writes 100,000 made-up sources into the log while someone
    /// really is guessing passwords: bounded, told, and the guess that works
    /// is still caught.
    #[test]
    fn a_flood_of_forged_sources_hides_no_brute_force() {
        let cfg = Config::default();
        let mut m = LoginMon::default();
        let mut out = Vec::new();
        for i in 0..100_000u32 {
            let src = match i % 3 {
                0 => format!("10.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255),
                1 => format!("h{}.example.com", i),
                _ => format!("{}{}", "x".repeat(300), i),
            };
            m.auth_line(&cfg, &fail_line(&src), &mut out);
            if i % 9_000 == 0 {
                m.auth_line(&cfg, &fail_line("203.0.113.66"), &mut out);
            }
        }
        assert!(m.fails.len() <= failures::MAX_SOURCES);
        let told = |k: &str| out.iter().filter(|f| f.key.ends_with(k)).count();
        assert_eq!(told("|203.0.113.66"), 1);
        assert_eq!(told("|many-sources"), 1);
        assert_eq!(told("|(unreadable source)"), 1, "counted all the same");
        assert_eq!(out.len(), 3, "one report each, not one per line");
        let ok = "sshd[1]: Accepted password for alice from 203.0.113.66 port 1 ssh2";
        let r = feed(&mut m, &cfg, &[ok]);
        assert!(rules(&r).contains(&"auth.bruteforce_success"));
    }

    #[test]
    fn what_a_log_line_leaves_behind_is_short() {
        let long = "u".repeat(1 << 20);
        let (user, src) = user_from(&format!("{} from {} port 1 ssh2", long, long)).unwrap();
        assert!(user.len() < 300 && src.len() < 300);
        let mut cfg = Config::default();
        cfg.detect.profile = crate::config::Profile::Extended;
        let mut out = Vec::new();
        LoginMon::default().auth_line(
            &cfg,
            &format!("h sudo: {} : user NOT in sudoers", long),
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert!(out[0].key.len() < 500);
    }

    #[test]
    fn a_huge_journal_entry_is_passed_over() {
        let e = |c: &str, m: &str| {
            format!(
                r#"{{"__CURSOR":"{}","_COMM":"sshd","_PID":"1","MESSAGE":"{}"}}"#,
                c, m
            )
        };
        let (big, cut) = (e("b", &"x".repeat(2 << 20)), &e("c", "x")[..20]);
        let all = [e("a", "one"), big.clone(), e("d", "two"), cut.to_string()].join("\n");
        let (cursor, lines) = journal_entries_in(&all, journal_entry);
        assert_eq!(cursor.as_deref(), Some("d"));
        assert_eq!(lines, ["sshd[1]: one", "sshd[1]: two"]);
        // No cursor to go on from: the caller must not keep the old one.
        assert_eq!(journal_entries_in(&big, journal_entry), (None, vec![]));
    }

    #[test]
    fn local_failures_never_count() {
        let cfg = Config::default();
        let mut m = LoginMon::default();
        for _ in 0..20 {
            feed(&mut m, &cfg, &[&fail_line("127.0.0.1"), &fail_line("::1")]);
        }
        assert_eq!(m.fails.len(), 0);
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
        assert_eq!(m.recent_failures("203.0.113.10"), 100);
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
        let now = tripvex_common::now();
        for _ in 0..50 {
            m.fails.add("203.0.113.5", now);
        }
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
            m.recent_failures("::ffff:198.51.100.4"),
            5,
            "IPv4-mapped peers are remote"
        );
        // Local failures ("-" means no network source) are ignored.
        m.windows_event(
            &cfg,
            &win_event("4625", &[("TargetUserName", "a"), ("IpAddress", "-")]),
            &mut out,
        );
        assert_eq!(m.recent_failures("-"), 0);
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

#[cfg(test)]
mod journal_tests {
    use super::*;

    fn feed(m: &mut LoginMon, cfg: &Config, lines: &[&str]) -> Vec<Finding> {
        let mut out = Vec::new();
        for l in lines {
            m.auth_line(cfg, l, &mut out);
        }
        out
    }

    #[test]
    fn journal_lines_become_auth_lines() {
        let j = r#"{"__CURSOR":"s=ab;i=1f","_COMM":"sshd","SYSLOG_IDENTIFIER":"sshd","_PID":"812","MESSAGE":"Failed password for root from 203.0.113.9 port 50022 ssh2"}"#;
        let (c, l) = journal_entry(j).unwrap();
        assert_eq!(c, "s=ab;i=1f");
        assert_eq!(
            l.as_deref(),
            Some("sshd[812]: Failed password for root from 203.0.113.9 port 50022 ssh2")
        );
        // Not valid UTF-8: journald writes the bytes as an array.
        let b = r#"{"__CURSOR":"x","_COMM":"sshd","_PID":"1","MESSAGE":[65,99,99,101,112,116,101,100,255]}"#;
        assert!(journal_entry(b)
            .unwrap()
            .1
            .unwrap()
            .starts_with("sshd[1]: Accepted"));
        assert_eq!(journal_entry(r#"{"__CURSOR":"y"}"#).unwrap().1, None);
        assert!(journal_entry("not json").is_none());
    }

    /// Brute force seen through the journal, as on Debian 12.
    #[test]
    fn brute_force_through_the_journal() {
        let cfg = Config::default();
        let mut m = LoginMon::new();
        let mut lines: Vec<String> = (0..cfg.detect.bruteforce_threshold)
            .map(|i| {
                let j = format!(
                    r#"{{"__CURSOR":"c{i}","_COMM":"sshd","_PID":"9","MESSAGE":"Failed password for root from 203.0.113.9 port {} ssh2"}}"#,
                    40000 + i
                );
                journal_entry(&j).unwrap().1.unwrap()
            })
            .collect();
        lines.push(
            journal_entry(r#"{"__CURSOR":"z","_COMM":"sshd","_PID":"9","MESSAGE":"Accepted password for root from 203.0.113.9 port 41000 ssh2"}"#)
                .unwrap()
                .1
                .unwrap(),
        );
        let refs: Vec<&str> = lines.iter().map(|s| s.as_str()).collect();
        let f = feed(&mut m, &cfg, &refs);
        assert!(
            f.iter().any(|f| f.rule == "auth.bruteforce_success"),
            "{:?}",
            f
        );
        assert!(f.iter().any(|f| f.rule == "auth.root_remote_login"));
    }

    #[test]
    fn keyboard_interactive_failures_count() {
        let cfg = Config::default();
        let mut m = LoginMon::new();
        let mut lines: Vec<String> = (0..cfg.detect.bruteforce_threshold)
            .map(|i| format!("sshd[1]: Failed keyboard-interactive/pam for invalid user u{} from 198.51.100.4 port {} ssh2", i, 1000 + i))
            .collect();
        lines.push(
            "sshd[1]: Accepted keyboard-interactive/pam for bob from 198.51.100.4 port 2000 ssh2"
                .into(),
        );
        let refs: Vec<&str> = lines.iter().map(|s| s.as_str()).collect();
        assert!(feed(&mut m, &cfg, &refs)
            .iter()
            .any(|f| f.rule == "auth.bruteforce_success"));
        // Nor does a key that works mean that one was guessed.
        let key = "sshd[1]: Accepted publickey for bob from 198.51.100.4 port 2001 ssh2";
        assert_eq!(feed(&mut m, &cfg, &[key])[0].rule, "auth.login");
        // A failed public key is not a guessed password.
        let mut m = LoginMon::new();
        let mut lines: Vec<String> = (0..10)
            .map(|i| {
                format!(
                    "sshd[1]: Failed publickey for bob from 198.51.100.5 port {} ssh2",
                    i
                )
            })
            .collect();
        lines.push("sshd[1]: Accepted password for bob from 198.51.100.5 port 9 ssh2".into());
        let refs: Vec<&str> = lines.iter().map(|s| s.as_str()).collect();
        assert!(!feed(&mut m, &cfg, &refs)
            .iter()
            .any(|f| f.rule == "auth.bruteforce_success"));
    }

    #[test]
    fn sysklogd_repeat_lines() {
        assert_eq!(
            last_repeated("Nov 27 10:00:05 c5 last message repeated 4 times"),
            Some(4)
        );
        assert_eq!(
            last_repeated("Nov 27 10:00:05 c5 last message repeated 1 time"),
            Some(1)
        );
        assert_eq!(
            last_repeated("Nov 27 10:00:05 c5 last message repeated 999999 times"),
            Some(100)
        );
        assert_eq!(
            last_repeated("sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2"),
            None
        );
    }

    fn jf(path: &str, size: u64, mtime: u64) -> JFile {
        JFile {
            path: path.into(),
            size,
            mtime,
            entries: 10,
            id: None,
            first: 0,
            born: 0,
            changed: 0,
        }
    }

    const D: &str = "/var/log/journal/0123abcd";
    const NOW: u64 = 1_800_000_000;

    fn arch(head: u64) -> String {
        format!(
            "{}/system@0f0e0d0c0b0a09080706050403020100-0000000000000001-{:016x}.journal",
            D,
            head * 1_000_000
        )
    }

    #[test]
    fn journald_housekeeping_is_quiet() {
        let prev = HashMap::from([
            (1, jf(&format!("{}/system.journal", D), 8 << 20, NOW - 5)),
            (2, jf(&arch(NOW - 90 * 86_400), 64 << 20, NOW - 60 * 86_400)),
            (3, jf(&arch(NOW - 60 * 86_400), 64 << 20, NOW - 30 * 86_400)),
        ]);
        // Rotation: the file being written is renamed, a new one started.
        let mut now = prev.clone();
        now.insert(1, jf(&arch(NOW - 30 * 86_400), 8 << 20, NOW - 1));
        now.insert(4, jf(&format!("{}/system.journal", D), 1 << 20, NOW));
        assert!(journal_wipes(&prev, &now, NOW).is_empty());
        // Vacuum: the oldest archive goes.
        let mut later = now.clone();
        later.remove(&2);
        assert!(journal_wipes(&now, &later, NOW).is_empty());
        // Rotation of a user journal with nothing in it deletes it.
        let empty = HashMap::from([(
            7,
            JFile {
                entries: 0,
                ..jf(&format!("{}/user-1001.journal", D), 8 << 20, NOW)
            },
        )]);
        assert!(journal_wipes(&empty, &HashMap::new(), NOW).is_empty());
        let mut h = b"LPKSHHRH".to_vec();
        h.resize(160, 0);
        h[152] = 3;
        assert_eq!(journal_entries(&h), 3);
        assert_eq!(journal_entries(b"short"), u64::MAX);
        assert_eq!(journal_first(&h), 0, "a short header");
        h.resize(192, 0);
        h[184..192].copy_from_slice(&(NOW * 1_000_000 + 7).to_le_bytes());
        assert_eq!(journal_first(&h), NOW * 1_000_000 + 7);
        h[0] = b'X';
        assert_eq!(journal_first(&h), 0, "no journal file");
        h[0] = b'L';
        // Boot: the runtime journal is flushed to /var/log/journal.
        let run = HashMap::from([(
            9,
            jf("/run/log/journal/0123abcd/system.journal", 1 << 20, NOW),
        )]);
        let after = HashMap::from([(10, jf(&format!("{}/system.journal", D), 2 << 20, NOW))]);
        assert!(journal_wipes(&run, &after, NOW).is_empty());
    }

    /// Arch and Fedora on btrfs: the archived file is a copy, so the inode
    /// journald wrote to disappears.
    #[test]
    fn an_archive_copied_by_journald_is_not_a_deletion() {
        let active = format!("{}/system.journal", D);
        let archive = arch(NOW - 3 * 86_400);
        let id = Some([7u8; 16]);
        let f = |path: &str, size: u64, entries: u64, id| JFile {
            entries,
            id,
            ..jf(path, size, NOW - 1)
        };
        let old_archive = jf(&arch(NOW - 90 * 86_400), 64 << 20, NOW - 60 * 86_400);
        let fresh = f(&active, 8 << 20, 1, Some([9; 16]));
        // Seen between the renaming and the copying, or only before both.
        for before in [&archive, &active] {
            let prev =
                HashMap::from([(1, f(before, 58 << 20, 1000, id)), (2, old_archive.clone())]);
            let with = |copy: JFile| {
                let now = HashMap::from([(2, old_archive.clone()), (3, copy), (4, fresh.clone())]);
                journal_wipes(&prev, &now, NOW)
            };
            assert!(with(f(&archive, 58 << 20, 1000, id)).is_empty(), "{before}");
            assert!(with(f(&archive, 51 << 20, 1003, id)).is_empty(), "{before}");
            // Not a copy: another file, entries or contents missing, no
            // header, still being written, or put somewhere else.
            for (why, no) in [
                ("another file", f(&archive, 58 << 20, 1000, Some([8; 16]))),
                ("entries missing", f(&archive, 58 << 20, 999, id)),
                ("contents missing", f(&archive, 4096, 1000, id)),
                ("no header", f(&archive, 58 << 20, u64::MAX, None)),
                (
                    "active",
                    f(&format!("{D}/user-1.journal"), 58 << 20, 1000, id),
                ),
                (
                    "elsewhere",
                    f("/run/log/journal/x/system@1.journal", 58 << 20, 1000, id),
                ),
            ] {
                let w = with(no);
                assert_eq!(w, vec![(before.clone(), "deleted")], "{before}: {why}");
            }
        }
        // rm /var/log/journal/*/*.journal, then --rotate: journald writes the
        // file it still has open back as an archive; the others are gone.
        let copy = f(&archive, 58 << 20, 1001, id);
        let prev = HashMap::from([
            (1, f(&active, 58 << 20, 1000, id)),
            (2, old_archive.clone()),
            (5, jf(&arch(NOW - 60 * 86_400), 64 << 20, NOW - 30 * 86_400)),
        ]);
        let wiped = HashMap::from([(3, copy.clone()), (4, fresh.clone())]);
        assert_eq!(
            journal_wipes(&prev, &wiped, NOW),
            vec![(active.clone(), "deleted")]
        );
        // The oldest archive making room during the rotation is housekeeping,
        // and so is a first rotation, with no other archive yet.
        let mut vacuumed = prev.clone();
        vacuumed.remove(&1);
        vacuumed.remove(&2);
        vacuumed.extend(wiped.clone());
        assert!(journal_wipes(&prev, &vacuumed, NOW).is_empty());
        let first = HashMap::from([(1, f(&active, 58 << 20, 1000, id))]);
        assert!(journal_wipes(&first, &wiped, NOW).is_empty());
        // The system's and a user's journal rotated and copied together.
        let user = f(&format!("{D}/user-1000.journal"), 8 << 20, 5, Some([5; 16]));
        let user_copy = f(
            &format!("{D}/user-1000@a-1-1.journal"),
            1 << 20,
            5,
            Some([5; 16]),
        );
        let both = HashMap::from([(1, f(&archive, 58 << 20, 1000, id)), (6, user)]);
        let mut after = wiped.clone();
        after.insert(7, user_copy);
        assert!(journal_wipes(&both, &after, NOW).is_empty());
        // A copy that was there all along does not cover for the original.
        let prev = HashMap::from([
            (1, f(&active, 58 << 20, 1000, id)),
            (3, f(&archive, 58 << 20, 1000, id)),
        ]);
        let mut now = prev.clone();
        now.remove(&1);
        assert_eq!(journal_wipes(&prev, &now, NOW), vec![(active, "deleted")]);
        // The header fields.
        let mut h = b"LPKSHHRH".to_vec();
        h.resize(160, 0);
        assert_eq!(journal_id(&h), None);
        h[24..40].copy_from_slice(&[7; 16]);
        assert_eq!(journal_id(&h), id);
        assert_eq!(journal_id(&h[..100]), None);
    }

    #[test]
    fn wiping_the_journal_is_seen() {
        let active = format!("{}/system.journal", D);
        let prev = HashMap::from([
            (1, jf(&active, 8 << 20, NOW - 5)),
            (2, jf(&arch(NOW - 90 * 86_400), 64 << 20, NOW - 60 * 86_400)),
            (3, jf(&arch(NOW - 60 * 86_400), 64 << 20, NOW - 30 * 86_400)),
        ]);
        // rm -rf /var/log/journal/*, or --rotate --vacuum-time=1s.
        let w = journal_wipes(&prev, &HashMap::new(), NOW);
        assert!(w.contains(&(active.clone(), "deleted")), "{:?}", w);
        // truncate -s0 system.journal
        let mut now = prev.clone();
        now.insert(1, jf(&active, 0, NOW));
        assert_eq!(
            journal_wipes(&prev, &now, NOW),
            vec![(active.clone(), "truncated")]
        );
        // The newest archive deleted while an older one is kept.
        let mut now = prev.clone();
        now.remove(&3);
        assert_eq!(
            journal_wipes(&prev, &now, NOW),
            vec![(arch(NOW - 60 * 86_400), "deleted")]
        );
        // A volatile-only host has no persistent journal to flush to.
        let run = "/run/log/journal/0123abcd/system.journal";
        let p = HashMap::from([(9, jf(run, 1 << 20, NOW))]);
        assert_eq!(
            journal_wipes(&p, &HashMap::new(), NOW),
            vec![(run.to_string(), "deleted")]
        );
    }

    /// A volatile journal as journald names its files: (inode, sequence
    /// number, time of the first entry, last written).
    fn volatile(archives: &[(u64, u64, u64, u64)]) -> HashMap<u64, JFile> {
        let dir = "/run/log/journal/0123abcd";
        let mut m: HashMap<u64, JFile> = archives
            .iter()
            .map(|&(ino, seq, head, mtime)| {
                let name = format!(
                    "{dir}/system@4a98447dbec249a9948b7b3659205f2d-{seq:016x}-{:016x}.journal",
                    head * 1_000_000
                );
                (ino, jf(&name, 8 << 20, mtime))
            })
            .collect();
        m.insert(99, jf(&format!("{dir}/system.journal"), 8 << 20, NOW));
        m
    }

    /// What is reported when these files go between two looks.
    fn reported(prev: &HashMap<u64, JFile>, gone: &[u64]) -> usize {
        let mut now = prev.clone();
        now.retain(|i, _| !gone.contains(i));
        journal_wipes(prev, &now, NOW).len()
    }

    /// The clock was 15 s fast at boot and then set back: journald starts a
    /// new file, whose name has an earlier time than the first one's.
    #[test]
    fn a_clock_set_back_at_boot_does_not_make_the_oldest_archive_look_newer() {
        let boot = NOW - 90_000;
        let p = volatile(&[
            (1, 1, boot + 15, boot + 16),
            (2, 0x26d, boot, NOW - 60_000),
            (3, 0x1200, NOW - 60_000, NOW - 30_000),
            (4, 0x2200, NOW - 30_000, NOW - 5),
        ]);
        assert_eq!(reported(&p, &[1]), 0, "journald made room");
        assert_eq!(reported(&p, &[1, 2]), 0);
        // Not the oldest by its number, whatever the names' times say.
        assert_eq!(reported(&p, &[2]), 1);
        assert_eq!(reported(&p, &[3]), 1);
    }

    #[test]
    fn a_busy_host_making_room_is_quiet_and_a_recent_wipe_is_not() {
        // Seven archives, all written within the last hour.
        let files: Vec<_> = (0..7)
            .map(|k| {
                (
                    k + 1,
                    1 + k * 1000,
                    NOW - 3000 + k * 400,
                    NOW - 2600 + k * 400,
                )
            })
            .collect();
        let p = volatile(&files);
        assert_eq!(reported(&p, &[1]), 0);
        assert_eq!(reported(&p, &[1, 2]), 0);
        // One that is not the oldest, most of them, or all of them.
        assert_eq!(reported(&p, &[4]), 1);
        assert_eq!(reported(&p, &[1, 2, 3, 4]), 4);
        assert_eq!(reported(&p, &[1, 2, 3, 4, 5, 6, 7]), 7);
        // All but a small one made by `journalctl --rotate` just before.
        let mut small = p.clone();
        small.get_mut(&7).unwrap().size = 1 << 20;
        assert_eq!(reported(&small, &[1, 2, 3, 4, 5, 6]), 6);
        // The only archive.
        let one = volatile(&[(1, 1, NOW - 4000, NOW - 1800)]);
        assert_eq!(reported(&one, &[1]), 1);
        // Room for one archive only: the file being written took its place.
        let mut now = volatile(&[(2, 900, NOW - 1800, NOW - 1)]);
        let (archived, new) = (now.remove(&2).unwrap(), now.remove(&99).unwrap());
        now.extend([(99, archived), (100, new)]);
        assert!(journal_wipes(&one, &now, NOW).is_empty());
        // Files take 8 MiB however little is in them: `journalctl --rotate`,
        // then rm of all but an archive with next to nothing in it. How many
        // entries a full one has varies.
        for (had, has, want) in [(9000, 12, 1), (9000, 3, 1), (9400, 9000, 0)] {
            let mut p = volatile(&[
                (1, 1, NOW - 80_000, NOW - 60),
                (2, 9001, NOW - 70_000, NOW - 60),
            ]);
            p.get_mut(&1).unwrap().entries = had;
            p.get_mut(&2).unwrap().entries = has;
            assert_eq!(reported(&p, &[1]), want, "{had} entries, {has} kept");
            p.get_mut(&2).unwrap().entries = u64::MAX;
            assert_eq!(reported(&p, &[1]), 1, "what is kept cannot be read");
        }
    }

    /// Two archives go between two looks, and a new file gets the inode of one.
    #[test]
    fn a_reused_inode_is_not_an_older_archive_that_was_kept() {
        let p = volatile(&[
            (1, 1, NOW - 90_000, NOW - 80_000),
            (2, 1000, NOW - 80_000, NOW - 70_000),
            (3, 2000, NOW - 70_000, NOW - 60_000),
        ]);
        let mut now = volatile(&[
            (99, 3000, NOW - 60_000, NOW - 1),
            (3, 2000, NOW - 70_000, NOW - 60_000),
        ]);
        // (`volatile` puts the active file at 99.)
        let active = now.insert(
            99,
            volatile(&[(5, 3000, NOW - 60_000, NOW - 1)])[&5].clone(),
        );
        now.insert(1, active.unwrap());
        assert!(journal_wipes(&p, &now, NOW).is_empty());
        // The same with the older archive really kept.
        now.insert(1, p[&1].clone());
        assert_eq!(journal_wipes(&p, &now, NOW).len(), 1);
    }

    /// After a crash journald sets the files aside that were open, with the
    /// time of that in their names, and starts a new series. It still deletes
    /// them first: they began first.
    #[test]
    fn files_set_aside_after_a_crash_go_first() {
        let boot = NOW - 500_000;
        let aside = |name: &str, found: u64, first: u64| JFile {
            first: first * 1_000_000,
            ..jf(
                &format!(
                    "/run/log/journal/0123abcd/{name}@{:016x}-0123456789abcdef.journal~",
                    found * 1_000_000
                ),
                8 << 20,
                boot - 100,
            )
        };
        let mut p = volatile(&[
            (3, 1, boot, NOW - 300_000),
            (4, 1000, NOW - 300_000, NOW - 100_000),
        ]);
        p.insert(1, aside("system", boot, boot - 900_000));
        // This user logged in an hour after the restart.
        p.insert(2, aside("user-1000", boot + 3600, boot - 899_000));
        assert_eq!(reported(&p, &[1]), 0);
        assert_eq!(reported(&p, &[1, 2]), 0);
        // Out of order, also across series.
        assert_eq!(reported(&p, &[2]), 1);
        assert_eq!(reported(&p, &[3]), 1);
        assert_eq!(reported(&p, &[4]), 1);
    }

    /// What users' programs log makes up for nothing that is gone from the
    /// system's own journal, however much it is.
    #[test]
    fn user_journals_do_not_hide_a_wiped_system_journal() {
        let mut p = volatile(&[(1, 1, NOW - 90_000, NOW - 20)]);
        let big = |name: &str, entries| JFile {
            entries,
            ..jf(
                &format!("/run/log/journal/0123abcd/{name}.journal"),
                64 << 20,
                NOW - 20,
            )
        };
        let series = "4a98447dbec249a9948b7b3659205f2d";
        let at = |s: u64| format!("{:016x}", s * 1_000_000);
        let user = format!("user-1001@{series}-0000000000000009-{}", at(NOW - 80_000));
        p.insert(2, big(&user, 20_000));
        p.insert(3, big("user-1001", 5));
        assert_eq!(reported(&p, &[1]), 1);
        // The other way round, the user's goes to make room.
        let next = format!("system@{series}-0000000000000900-{}", at(NOW - 5000));
        let mut next = big(&next, 20_000);
        next.size *= 2;
        p.insert(4, next);
        p.get_mut(&1).unwrap().mtime = NOW - 5000;
        assert_eq!(reported(&p, &[1, 2]), 0);
        // And enough of the system's own journal does make up for it.
        p.get_mut(&1).unwrap().mtime = NOW - 20;
        assert_eq!(reported(&p, &[1]), 0);
    }

    /// A program run as a user fills the journal within the hour. The system's
    /// own part has one busy file, from the boot, and little after it.
    #[test]
    fn a_program_that_fills_the_journal_makes_room_quietly() {
        let start = NOW - 3000;
        let mut p = volatile(&[
            (1, 1, start, start + 300),
            (2, 5000, start + 310, start + 600),
            (3, 9000, start + 610, start + 900),
        ]);
        p.get_mut(&1).unwrap().entries = 3000;
        for k in 0..6u64 {
            let (seq, head) = (2000 + k * 4000, start + 2 + k * 300);
            let name = format!(
                "/run/log/journal/0123abcd/user-1001@4a98447dbec249a9948b7b3659205f2d-{seq:016x}-{:016x}.journal",
                head * 1_000_000
            );
            let f = jf(&name, 8 << 20, head + 299);
            p.insert(10 + k, JFile { entries: 4000, ..f });
        }
        assert_eq!(reported(&p, &[1]), 0);
        assert_eq!(reported(&p, &[1, 10]), 0);
        // But not the later ones, nor all of the system's.
        assert_eq!(reported(&p, &[2]), 1);
        assert_eq!(reported(&p, &[1, 2, 3]), 2);
    }

    /// `rm -rf /var/log/journal/*` and a restart of journald: ext4 gives the new
    /// file the inode that has just become free.
    #[test]
    fn a_new_file_with_the_inode_of_a_deleted_one_does_not_hide_it() {
        let of = |f: &JFile, id: u8| JFile {
            id: Some([id; 16]),
            ..f.clone()
        };
        let active = jf("/var/log/journal/0123abcd/system.journal", 8 << 20, NOW);
        let one = |f: JFile| HashMap::from([(1u64, f)]);
        let was = one(of(&active, 1));
        assert_eq!(journal_wipes(&was, &one(of(&active, 1)), NOW), vec![]);
        assert_eq!(
            journal_wipes(&was, &one(of(&active, 2)), NOW),
            vec![(active.path.clone(), "deleted")]
        );
        // Not known: taken for the same.
        assert_eq!(journal_wipes(&was, &one(active.clone()), NOW), vec![]);
        // Rotated: another name, the same file.
        let mut p = volatile(&[
            (1, 1, NOW - 9000, NOW - 8000),
            (2, 9, NOW - 8000, NOW - 7000),
            (3, 20, NOW - 7000, NOW - 6000),
        ]);
        for (i, f) in p.iter_mut() {
            f.id = Some([*i as u8; 16]);
        }
        // An archive from the middle goes, and its inode to the next file.
        let mut now = p.clone();
        let next = of(&now[&99], 7);
        now.insert(2, next);
        assert_eq!(journal_wipes(&p, &now, NOW).len(), 1);
        // The oldest one, to make room: nothing to report.
        let mut now = p.clone();
        let next = of(&now[&99], 7);
        now.insert(1, next);
        assert_eq!(journal_wipes(&p, &now, NOW), vec![]);
    }

    /// Between two series journald goes by the earliest of the time in the
    /// name, of creation and of the last change.
    #[test]
    fn series_are_in_the_order_journald_sees() {
        let boot = NOW - 900_000;
        let us = |s: u64| s * 1_000_000;
        // The clock was 3 hours ahead for the first 15 seconds.
        let mut p = volatile(&[
            (1, 1, boot + 10_800, boot + 15),
            (2, 900, boot + 15, boot + 90_000),
        ]);
        let user = |uid: u32, series: char, head: u64, born: u64| JFile {
            born,
            ..jf(
                &format!(
                    "/run/log/journal/0123abcd/user-{uid}@{}-0000000000000001-{:016x}.journal",
                    String::from(series).repeat(32),
                    us(head)
                ),
                8 << 20,
                boot + 95_000,
            )
        };
        p.insert(3, user(1000, 'a', boot + 1200, 0));
        assert_eq!(reported(&p, &[1]), 1, "nothing but the name to go by");
        p.get_mut(&1).unwrap().changed = us(boot + 15);
        assert_eq!(reported(&p, &[1]), 0);
        // Files of two users, created right after each other at a rotation:
        // the one that logged first is not the one that goes first.
        let ann = user(1001, 'b', boot + 9000, us(boot) + 1000);
        let bob = user(1002, 'c', boot + 600, us(boot) + 5000);
        let p = HashMap::from([(1u64, ann), (2, bob.clone())]);
        assert_eq!(reported(&p, &[1]), 0);
        // (Bob's went first: too close to tell.)
        assert_eq!(reported(&p, &[2]), 0);
        let later = user(1001, 'b', boot + 9000, us(boot + 3000));
        let p = HashMap::from([(1u64, later), (2, bob)]);
        assert_eq!(reported(&p, &[1]), 1);
        assert_eq!(reported(&p, &[2]), 0);
        // Restored from a backup after a crash: created just now, but the
        // first entry tells.
        let mut p = volatile(&[
            (1, 1, boot, boot + 5000),
            (2, 900, boot + 5000, boot + 9000),
        ]);
        let mut aside = jf(
            &format!(
                "/run/log/journal/0123abcd/user-1000@{:016x}-0123456789abcdee.journal~",
                us(boot + 3600)
            ),
            8 << 20,
            boot - 10,
        );
        aside.first = us(boot - 90_000);
        p.insert(3, aside);
        for f in p.values_mut() {
            (f.born, f.changed) = (us(NOW - 60), us(NOW - 60));
        }
        assert_eq!(reported(&p, &[3]), 0);
    }

    #[test]
    fn a_wrong_clock_at_boot_does_not_change_the_order() {
        let boot = NOW - 500_000;
        let us = |s: u64| s * 1_000_000;
        let name = |rest: String| format!("/run/log/journal/0123abcd/system@{rest}");
        // The clock was 6 hours behind until just before the flush, so the
        // file has older entries than itself. Then the power failed.
        let mut p = volatile(&[
            (1, 1, boot - 90_000, boot - 9000),
            (2, 900, boot - 9000, boot - 100),
            (4, 2000, boot + 40_000, NOW - 100),
        ]);
        let crashed = JFile {
            first: us(boot - 21_600),
            born: us(boot),
            ..jf(
                &name(format!(
                    "{:016x}-0123456789abcdef.journal~",
                    us(boot + 40_000)
                )),
                8 << 20,
                boot + 39_990,
            )
        };
        p.insert(3, crashed);
        assert_eq!(reported(&p, &[3]), 1, "the log of the crashed boot");
        assert_eq!(reported(&p, &[1]), 0);
        assert_eq!(reported(&p, &[1, 2]), 0);
        // No clock at boot: the flush archives the last boot's file 200 days
        // in the past. Each boot has a series of its own.
        let of = |series: char, n: u64, head: u64| {
            jf(
                &name(format!(
                    "{}-{n:016x}-{:016x}.journal",
                    String::from(series).repeat(32),
                    us(head)
                )),
                8 << 20,
                head + 8000,
            )
        };
        let mut late = of('b', 900, boot + 9000);
        late.changed = us(boot - 200 * 86_400);
        let p = HashMap::from([
            (1u64, of('a', 1, boot - 90_000)),
            (2, of('b', 1, boot)),
            (3, late),
            (4, of('c', 1, boot + 30_000)),
        ]);
        assert_eq!(reported(&p, &[1]), 0, "the oldest, whatever the times say");
        assert_eq!(reported(&p, &[2]), 1);
        assert_eq!(reported(&p, &[4]), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn creation_times_are_read() {
        let p = std::env::temp_dir().join(format!("tvx-born-{}", std::process::id()));
        std::fs::write(&p, "x").unwrap();
        let f = std::fs::File::open(&p).unwrap();
        let (born, now) = (created_us(&f), tripvex_common::now() * 1_000_000);
        let _ = std::fs::remove_file(&p);
        // (0: not every file system has it.)
        assert!(born == 0 || born.abs_diff(now) < 60_000_000, "{born}");
    }

    #[test]
    fn syslog_daemons_are_recognised() {
        let p = |name: &str, cmd: &str| ProcInfo {
            name: name.into(),
            cmdline: cmd.into(),
            ..Default::default()
        };
        assert!(syslog_daemon(&[p("rsyslogd", "/usr/sbin/rsyslogd -n")]));
        assert!(syslog_daemon(&[p("syslogd", "syslogd -m 0")]));
        assert!(!syslog_daemon(&[p(
            "systemd-journal",
            "/lib/systemd/systemd-journald"
        )]));
        assert!(!syslog_daemon(&[]));
    }
}

#[cfg(test)]
mod guessing_tests {
    use super::super::bans::parse_fail2ban;
    use super::*;

    const SRC: &str = "203.0.113.66";

    fn extended() -> Config {
        let mut cfg = Config::default();
        cfg.detect.profile = crate::config::Profile::Extended;
        cfg
    }

    fn feed(m: &mut LoginMon, lines: &[String]) -> Vec<Finding> {
        feed_with(m, &extended(), lines)
    }

    fn feed_with(m: &mut LoginMon, cfg: &Config, lines: &[String]) -> Vec<Finding> {
        let mut out = Vec::new();
        for l in lines {
            m.auth_line(cfg, l, &mut out);
        }
        out
    }

    fn rules(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.rule.as_str()).collect()
    }

    fn fail(user: &str, src: &str) -> String {
        format!(
            "sshd[1]: Failed password for {} from {} port 1 ssh2",
            user, src
        )
    }

    fn ok(how: &str, user: &str, src: &str) -> String {
        format!(
            "sshd[2]: Accepted {} for {} from {} port 2 ssh2",
            how, user, src
        )
    }

    fn f2b(m: &mut LoginMon, msg: &str) {
        let now = tripvex_common::now();
        let line = format!("[sshd] {}", msg);
        m.bans
            .apply(&parse_fail2ban(&line, false).unwrap(), now, now);
    }

    fn again(m: &mut LoginMon) -> Vec<Finding> {
        let mut out = Vec::new();
        m.judge_again(&Config::default(), tripvex_common::now(), &mut out);
        out
    }

    /// Three accounts tried, the address banned, and the third gets in.
    #[test]
    fn guessing_across_accounts_that_works() {
        let mut m = LoginMon::default();
        let tried: Vec<String> = ["alice", "invalid user admin", "bob"]
            .iter()
            .map(|u| fail(u, SRC))
            .collect();
        assert!(feed(&mut m, &tried).is_empty());
        f2b(&mut m, "Ban 203.0.113.66");
        f2b(&mut m, "Unban 203.0.113.66");
        let f = feed(&mut m, &[ok("password", "bob", SRC)]);
        assert_eq!(rules(&f), ["auth.guessed_login"]);
        assert_eq!(f[0].severity, Severity::High);
        let e = |k: &str| f[0].evidence.get(k).map(String::as_str);
        assert_eq!(e("source"), Some(SRC));
        assert_eq!(e("user"), Some("bob"));
        assert_eq!(e("via"), Some("ssh (password)"));
        assert_eq!(
            (e("ban_by"), e("ban_jail")),
            (Some("fail2ban"), Some("sshd"))
        );
        assert_eq!(e("ban_in_force"), Some("false"));
        assert!(e("banned_at").is_some());
        assert_eq!(
            (e("failed_accounts"), e("failed_attempts")),
            (Some("3"), Some("3"))
        );
        assert!(again(&mut m).is_empty(), "told once");
        // It is in the default rule set.
        assert_eq!(
            crate::detect::apply_rule_overrides(&Config::default(), f).len(),
            1
        );
    }

    /// No fail2ban here: enough failures in a short time do as well, and it
    /// is not told twice.
    #[test]
    fn guessing_across_accounts_without_any_ban() {
        let mut m = LoginMon::default();
        for u in ["alice", "bob", "carol", "dave", "erin"] {
            feed(&mut m, &[fail(u, SRC)]);
        }
        let f = feed(&mut m, &[ok("keyboard-interactive/pam", "bob", SRC)]);
        assert_eq!(rules(&f), ["auth.guessed_login"]);
        assert!(!f[0].evidence.contains_key("ban_by"));
        // An account it never tried: a lucky first guess, or a colleague.
        let mut m = LoginMon::default();
        for u in ["alice", "bob", "carol", "dave", "erin"] {
            feed(&mut m, &[fail(u, SRC)]);
        }
        let f = feed(&mut m, &[ok("password", "frank", SRC)]);
        assert_eq!(rules(&f), ["auth.bruteforce_success"]);
    }

    /// The accounts exist, so sshd logs only PAM's line for each wrong
    /// password, and its own as well once half of MaxAuthTries is used up.
    #[test]
    fn guessing_through_pams_conversation() {
        let pam = |pid: u32, user: &str| {
            format!(
                "2026-12-28T17:07:00.1+00:00 h sshd-session[{}]: error: PAM: Authentication failure for {} from {}",
                pid, user, SRC
            )
        };
        let failed = |pid: u32, user: &str| {
            format!(
                "2026-12-28T17:07:00.2+00:00 h sshd-session[{}]: Failed keyboard-interactive/pam for {} from {} port 5 ssh2",
                pid, user, SRC
            )
        };
        let mut m = LoginMon::default();
        for (pid, u) in [(1, "alice"), (2, "bob"), (3, "dave")] {
            feed(&mut m, &[pam(pid, u), pam(pid, u)]);
        }
        let f = feed(&mut m, &[ok("keyboard-interactive/pam", "dave", SRC)]);
        assert_eq!(rules(&f), ["auth.guessed_login"]);
        assert_eq!(f[0].evidence["failed_attempts"], "6");
        // Both lines of one attempt, and those of another connection between.
        let mut m = LoginMon::default();
        let lines = [
            pam(7, "bob"),
            pam(7, "bob"),
            pam(8, "bob"),
            failed(7, "bob"),
            pam(7, "bob"),
            failed(8, "bob"),
            failed(7, "bob"),
        ];
        feed(&mut m, &lines);
        assert_eq!(m.recent_failures(SRC), 4);
        // Without PAM's line, sshd's counts, and so does one it repeats.
        feed(&mut m, &[failed(7, "bob"), failed(9, "bob")]);
        assert_eq!(m.recent_failures(SRC), 6);
        // No such account: always both.
        let mut m = LoginMon::default();
        for i in 0..3 {
            feed(
                &mut m,
                &[
                    pam(9, &format!("illegal user u{}", i)),
                    failed(9, &format!("invalid user u{}", i)),
                ],
            );
        }
        assert_eq!(m.recent_failures(SRC), 3);
        // Folded by rsyslog.
        let folded = pam(5, "bob").replace("error: PAM", "message repeated 2 times: [ error: PAM");
        feed(&mut m, &[pam(5, "bob"), folded + "]", failed(5, "bob")]);
        assert_eq!(m.recent_failures(SRC), 6);
        // One mistake is one, and not guessing.
        let mut m = LoginMon::default();
        feed(&mut m, &[pam(4, "alice")]);
        let f = feed(&mut m, &[ok("keyboard-interactive/pam", "alice", SRC)]);
        assert_eq!(rules(&f), ["auth.login"]);
    }

    #[test]
    fn what_pam_says_that_is_no_failure_of_an_address() {
        let mut m = LoginMon::default();
        let lines = [
            // Not the password's fault.
            "error: PAM: Permission denied for bob from 203.0.113.66",
            "error: PAM: Authentication service cannot retrieve authentication info for bob from 203.0.113.66",
            // UseDNS: which address it was is not known.
            "error: PAM: Authentication failure for bob from host.example.com",
            // Of a name someone tries.
            "Invalid user error: PAM: Authentication failure for bob from 203.0.113.66 port 1",
        ];
        feed(&mut m, &lines.map(|l| format!("sshd[1]: {}", l)));
        assert_eq!(m.fails.len(), 0);
        // Then sshd's own line is all there is.
        let own = "sshd[1]: Failed keyboard-interactive/pam for bob from 203.0.113.66 port 1 ssh2";
        feed(&mut m, &[own.into()]);
        assert_eq!(m.recent_failures(SRC), 1);
        for i in 0..10_000u32 {
            m.pam_failures.note(&i.to_string(), "bob", SRC);
        }
        assert_eq!(m.pam_failures.0.len(), PamFailures::MAX);
    }

    /// A finding that is switched off, or not in the profile, must not take
    /// the place of the others about that login.
    #[test]
    fn every_login_is_still_reported() {
        let on = |rules: &[(&str, bool)]| {
            let mut cfg = Config::default();
            for (r, on) in rules {
                let set = crate::config::RuleCfg {
                    enabled: Some(*on),
                    severity: None,
                };
                cfg.rules.insert(r.to_string(), set);
            }
            cfg
        };
        let told = |cfg: &Config, tried: &[&str]| {
            let mut m = LoginMon::default();
            for u in tried {
                feed_with(&mut m, cfg, &[fail(u, SRC)]);
            }
            f2b(&mut m, "Ban 203.0.113.66");
            let f = feed_with(&mut m, cfg, &[ok("password", "bob", SRC)]);
            let f = crate::detect::apply_rule_overrides(cfg, f);
            rules(&f).join(" ")
        };
        // `auth.login_from_banned` is not in the default profile.
        let cfg = on(&[("auth.login", true)]);
        assert_eq!(told(&cfg, &["bob"]), "auth.login");
        let all = ["alice", "bob", "carol", "dave", "erin"];
        assert_eq!(told(&cfg, &all), "auth.guessed_login");
        let mut cfg = on(&[("auth.guessed_login", false)]);
        cfg.detect.profile = crate::config::Profile::Extended;
        assert_eq!(
            told(&cfg, &all),
            "auth.login_from_banned auth.bruteforce_success"
        );
        assert_eq!(told(&cfg, &["bob"]), "auth.login_from_banned");
        assert_eq!(told(&cfg, &all[..3]), "auth.login_from_banned");
    }

    /// One account, tried more often than anyone mistypes.
    #[test]
    fn many_failures_for_one_account_and_a_ban() {
        let mut m = LoginMon::default();
        feed(&mut m, &vec![fail("root", SRC); 19]);
        f2b(&mut m, "Ban 203.0.113.66");
        let mut n = LoginMon::default();
        feed(&mut n, &vec![fail("root", SRC); 20]);
        assert!(
            !rules(&feed(&mut n, &[ok("password", "root", SRC)])).contains(&"auth.guessed_login"),
            "not banned"
        );
        feed(&mut m, &[fail("root", SRC)]);
        let f = feed(&mut m, &[ok("password", "root", SRC)]);
        assert_eq!(rules(&f), ["auth.guessed_login", "auth.root_remote_login"]);
    }

    /// A script with an old password gets the office's address banned.
    #[test]
    fn a_colleague_of_a_script_that_fails() {
        let mut m = LoginMon::default();
        feed(&mut m, &vec![fail("backup", SRC); 40]);
        f2b(&mut m, "Ban 203.0.113.66");
        let f = feed(&mut m, &[ok("password", "alice", SRC)]);
        assert!(!rules(&f).contains(&"auth.guessed_login"));
        assert!(rules(&f).contains(&"auth.login_from_banned"));
        // Nor if the colleague mistypes once.
        let f = feed(&mut m, &[fail("alice", SRC), ok("password", "alice", SRC)]);
        assert!(!rules(&f).contains(&"auth.guessed_login"));
        assert!(rules(&f).contains(&"auth.login_from_banned"));
        // Many accounts, and one that works at the first try.
        for u in ["root", "admin"] {
            feed(&mut m, &[fail(u, SRC)]);
        }
        let f = feed(&mut m, &[ok("password", "oracle", SRC)]);
        assert!(rules(&f).contains(&"auth.guessed_login"));
    }

    /// The person who mistypes, waits for the ban to end and gets in.
    #[test]
    fn locking_oneself_out_is_not_guessing() {
        let mut m = LoginMon::default();
        feed(&mut m, &vec![fail("alice", SRC); 4]);
        f2b(&mut m, "Ban 203.0.113.66");
        f2b(&mut m, "Unban 203.0.113.66");
        let f = feed(&mut m, &[ok("password", "alice", SRC)]);
        assert_eq!(rules(&f), ["auth.login_from_banned"]);
        assert_eq!(f[0].severity, Severity::Medium);
        assert!(f[0].detail.contains("same person"));
        // Not in the default rule set.
        assert!(crate::detect::apply_rule_overrides(&Config::default(), f).is_empty());
    }

    /// Everyone in an office mistypes now and then, and gets in.
    #[test]
    fn colleagues_behind_one_address_do_not_add_up() {
        let mut m = LoginMon::default();
        for u in ["alice", "bob", "carol", "dave", "erin", "frank"] {
            let f = feed(&mut m, &[fail(u, SRC), ok("password", u, SRC)]);
            assert!(!rules(&f).contains(&"auth.guessed_login"), "{}", u);
        }
        // Two at the same time, with the address banned over it.
        let mut m = LoginMon::default();
        feed(
            &mut m,
            &[fail("alice", SRC), fail("bob", SRC), fail("alice", SRC)],
        );
        f2b(&mut m, "Ban 203.0.113.66");
        for u in ["alice", "bob"] {
            let f = feed(&mut m, &[ok("password", u, SRC)]);
            assert_eq!(rules(&f), ["auth.login_from_banned"], "{}", u);
        }
    }

    #[test]
    fn keys_and_allowed_sources_are_not_suspected() {
        let mut m = LoginMon::default();
        for u in ["alice", "bob", "carol", "dave", "erin"] {
            feed(&mut m, &[fail(u, SRC)]);
        }
        f2b(&mut m, "Ban 203.0.113.66");
        for how in ["publickey", "hostbased", "gssapi-with-mic"] {
            let f = feed(&mut m, &[ok(how, "bob", SRC)]);
            assert_eq!(rules(&f), ["auth.login"], "{}", how);
        }
        let mut cfg = Config::default();
        cfg.allow.login_sources = vec!["203.0.113.0/24".into()];
        for src in [SRC, "::ffff:203.0.113.66"] {
            let f = feed_with(&mut m, &cfg, &[ok("password", "bob", src)]);
            assert_eq!(rules(&f), ["auth.bruteforce_success"], "as before");
        }
        assert!(m.recent.is_empty());
    }

    /// Whoever gets in had only mistyped, with whatever they got in.
    #[test]
    fn colleagues_who_then_use_their_key_do_not_add_up() {
        let mut m = LoginMon::default();
        for u in ["alice", "bob"] {
            feed(
                &mut m,
                &[fail(u, SRC), fail(u, SRC), ok("publickey", u, SRC)],
            );
        }
        let f = feed(&mut m, &[fail("carol", SRC), ok("password", "carol", SRC)]);
        assert!(
            !rules(&f).contains(&"auth.guessed_login"),
            "{:?}",
            rules(&f)
        );
    }

    /// Any user can have sudo log a command line, or name a program "sudo",
    /// and a mail or FTP server logs the names strangers try. What they quote
    /// is not sshd's.
    #[test]
    fn what_other_programs_quote_is_not_from_sshd() {
        let entry = |message: &str| {
            let json = serde_json::json!({
                "__CURSOR": "c", "_COMM": "sudo", "_PID": "77", "_UID": "1000",
                "MESSAGE": message,
            });
            journal_entry(&json.to_string()).unwrap().1.unwrap()
        };
        let mut lines = Vec::new();
        for u in ["alice", "bob", "carol", "dave", "erin"] {
            lines.push(entry(&fail(u, SRC)));
        }
        lines.push(entry(&format!(
            "mallory : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/echo {}",
            ok("password", "bob", SRC)
        )));
        lines.push(format!(
            "Nov 21 10:00:00 h vsftpd: pam_unix(vsftpd:auth): authentication failure; tty=ftp ruser={}",
            ok("password", "bob", SRC)
        ));
        let mut m = LoginMon::default();
        assert_eq!(rules(&feed(&mut m, &lines)), Vec::<&str>::new());
        assert_eq!(m.recent_failures(SRC), 0);
    }

    /// The ban for the failures before a login can be read after it.
    #[test]
    fn a_ban_read_after_the_login() {
        let mut m = LoginMon::default();
        let tried: Vec<String> = ["alice", "bob", "carol"]
            .iter()
            .map(|u| fail(u, SRC))
            .collect();
        feed(&mut m, &tried);
        assert_eq!(
            rules(&feed(&mut m, &[ok("password", "carol", SRC)])),
            ["auth.login"]
        );
        assert!(again(&mut m).is_empty());
        f2b(&mut m, "Ban 203.0.113.66");
        assert_eq!(rules(&again(&mut m)), ["auth.guessed_login"]);
        assert!(again(&mut m).is_empty());
        // More than a minute later it has nothing to do with it.
        let mut m = LoginMon::default();
        feed(&mut m, &tried);
        feed(&mut m, &[ok("password", "carol", SRC)]);
        m.recent[0].at -= RECENT_SECS + 1;
        f2b(&mut m, "Ban 203.0.113.66");
        assert!(again(&mut m).is_empty());
        // Nor where a login that looks guessed is not reported as such.
        let mut cfg = Config::default();
        cfg.detect.profile = crate::config::Profile::Extended;
        let off = crate::config::RuleCfg {
            enabled: Some(false),
            severity: None,
        };
        cfg.rules.insert("auth.guessed_login".into(), off);
        let mut m = LoginMon::default();
        feed(&mut m, &tried);
        feed(&mut m, &[ok("password", "carol", SRC)]);
        let l = &mut m.recent[0];
        l.burst = 5;
        let mut ban = Ban {
            by: "fail2ban",
            why: "sshd".into(),
            at: l.at + RECENT_SECS + 1,
            earlier: false,
            last: l.at + RECENT_SECS + 1,
            in_force: true,
            weak: false,
        };
        assert_eq!(verdict(l, Some(&ban), 5), Some(Verdict::Guessed));
        assert_eq!(reported(&cfg, l, Some(&ban)), None);
        ban.at = l.at;
        assert_eq!(reported(&cfg, l, Some(&ban)), Some(Verdict::FromBanned));
    }

    /// With minutes between passes, what CrowdSec answered is taken up only by
    /// the next one.
    #[test]
    fn a_ban_read_at_the_next_pass_however_late_that_is() {
        let mut m = LoginMon::default();
        for u in ["alice", "bob", "carol"] {
            feed(&mut m, &[fail(u, SRC)]);
        }
        feed(&mut m, &[ok("password", "carol", SRC)]);
        m.recent[0].at -= 300;
        let now = tripvex_common::now();
        let line = "[sshd] Ban 203.0.113.66";
        m.bans
            .apply(&parse_fail2ban(line, false).unwrap(), now - 298, now);
        assert_eq!(rules(&again(&mut m)), ["auth.guessed_login"]);
        assert!(m.recent.is_empty());
    }

    /// Someone logs in; then others behind the same address fail until it is
    /// banned. That says nothing about the first.
    #[test]
    fn failures_after_a_login_do_not_count_against_it() {
        let mut m = LoginMon::default();
        feed(&mut m, &[ok("password", "alice", SRC)]);
        for u in ["alice", "bob", "carol", "dave"] {
            feed(&mut m, &[fail(u, SRC)]);
        }
        m.recent[0].at -= 10;
        f2b(&mut m, "Ban 203.0.113.66");
        assert!(again(&mut m).is_empty());
    }

    /// CrowdSec answers after the login was judged.
    #[test]
    fn crowdsec_answers_make_a_weak_finding_or_a_strong_one() {
        let now = tripvex_common::now();
        let ban = |weak: bool| Ban {
            by: "crowdsec",
            why: "crowdsecurity/ssh-bf".into(),
            at: now - 60,
            earlier: false,
            last: now,
            in_force: true,
            weak,
        };
        let tried: Vec<String> = ["alice", "bob", "carol"]
            .iter()
            .map(|u| fail(u, SRC))
            .collect();
        let mut m = LoginMon::default();
        feed(&mut m, &tried);
        feed(&mut m, &[ok("password", "carol", SRC)]);
        // Only that Tripvex had it banned: no proof of guessing here.
        m.bans.answer(SRC.parse().unwrap(), ban(true), now);
        let f = again(&mut m);
        assert_eq!(rules(&f), ["auth.login_from_banned"]);
        assert_eq!(f[0].evidence["ban_origin"], "tripvex");
        m.bans.answer(SRC.parse().unwrap(), ban(false), now);
        let f = again(&mut m);
        assert_eq!(
            rules(&f),
            ["auth.guessed_login"],
            "the strong one may follow"
        );
        assert_eq!(f[0].evidence["ban_scenario"], "crowdsecurity/ssh-bf");
    }

    /// sshd logs the names people try. None of them is a ban.
    #[test]
    fn a_user_name_that_looks_like_fail2ban() {
        let mut m = LoginMon::default();
        let name = "x fail2ban.actions[1]: NOTICE [sshd] Ban 192.0.2.1";
        feed(&mut m, &[fail(&format!("invalid user {}", name), SRC)]);
        let line = fail(name, SRC);
        assert!(parse_fail2ban(&line, false).is_none());
        let f = feed(&mut m, &[ok("password", "alice", "192.0.2.1")]);
        assert_eq!(rules(&f), ["auth.login"]);
    }

    #[test]
    fn a_flood_of_logins_is_bounded_and_keeps_the_one_that_counts() {
        let mut m = LoginMon::default();
        for u in ["alice", "bob", "carol"] {
            feed(&mut m, &[fail(u, SRC)]);
        }
        feed(&mut m, &[ok("password", "bob", SRC)]);
        for i in 0..500 {
            feed(
                &mut m,
                &[ok(
                    "password",
                    "x",
                    &format!("10.0.{}.{}", i / 250, i % 250 + 1),
                )],
            );
        }
        assert_eq!(m.recent.len(), MAX_RECENT);
        f2b(&mut m, "Ban 203.0.113.66");
        assert_eq!(rules(&again(&mut m)), ["auth.guessed_login"]);
    }

    /// An agent that starts learns the bans there were and reports none, and
    /// a login after that is still judged by them.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_restart_learns_the_bans_and_reports_nothing() {
        let d = std::env::temp_dir().join(format!("tripvex-f2b-start-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let (auth, log) = (d.join("auth.log"), d.join("fail2ban.log"));
        // SAFETY: localtime_r writes only the zeroed tm it is given.
        let tm = unsafe {
            let mut tm: libc::tm = std::mem::zeroed();
            libc::localtime_r(&(tripvex_common::now() as _), &mut tm);
            tm
        };
        let day = format!(
            "{:04}-{:02}-{:02}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday
        );
        let line = format!(
            "{} {:02}:{:02}:{:02},000 fail2ban.actions        [1]: NOTICE  [sshd] Ban {}\n",
            day, tm.tm_hour, tm.tm_min, tm.tm_sec, SRC
        );
        std::fs::write(&log, &line).unwrap();
        std::fs::write(
            &auth,
            fail("alice", SRC) + "\n" + &ok("password", "alice", SRC) + "\n",
        )
        .unwrap();
        let mut m = LoginMon {
            syslog_running: true,
            tails: vec![Tail::new(auth.to_str().unwrap())],
            fail2ban: Some(super::super::bans::Fail2ban::new(
                log.to_str().unwrap(),
                false,
            )),
            ..Default::default()
        };
        let cfg = extended();
        assert_eq!(rules(&m.scan(&cfg, &[])), Vec::<&str>::new());
        let more = |p: &std::path::Path, l: &str| {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(p).unwrap();
            writeln!(f, "{}", l).unwrap();
        };
        more(&auth, &ok("password", "alice", SRC));
        assert_eq!(rules(&m.scan(&cfg, &[])), ["auth.login_from_banned"]);
        // Emptied: that is worth a finding for the auth log only.
        std::fs::write(&log, "").unwrap();
        assert!(m.scan(&cfg, &[]).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod unusual_tests {
    use super::*;

    const D: u32 = 20_800;
    const HOME: &str = "192.0.2.10";
    const AWAY: &str = "203.0.113.9";

    fn extended() -> Config {
        let mut c = Config::default();
        c.detect.profile = crate::config::Profile::Extended;
        c
    }

    fn accepted(user: &str, src: &str) -> String {
        format!("Dec 31 10:00:00 h sshd[9]: Accepted publickey for {} from {} port 22 ssh2: ED25519 SHA256:abc", user, src)
    }

    fn login(m: &mut LoginMon, cfg: &Config, user: &str, src: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        m.auth_line(cfg, &accepted(user, src), &mut out);
        out
    }

    fn rules(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.rule.as_str()).collect()
    }

    /// `each` on every one of `days` days.
    fn after_days(days: u32, mut each: impl FnMut(&mut LoginMon)) -> LoginMon {
        let mut m = LoginMon::default();
        for d in D..D + days {
            m.usual.wake(d);
            m.today = Some(d);
            each(&mut m);
        }
        m
    }

    /// alice and root came from the office on each of twenty days.
    fn settled() -> LoginMon {
        after_days(20, |m| {
            for (user, rule) in [("alice", "auth.login"), ("root", "auth.root_remote_login")] {
                let f = login(m, &extended(), user, HOME);
                assert_eq!(rules(&f), [rule]);
                assert!(!f[0].evidence.contains_key("new_network"));
            }
        })
    }

    #[test]
    fn one_finding_for_one_login() {
        let mut m = settled();
        let f = login(&mut m, &extended(), "alice", AWAY);
        assert_eq!(rules(&f), ["auth.new_network"]);
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(f[0].evidence["usual_networks"], "192.0.2.0/24");
        assert_eq!(f[0].evidence["key"], "SHA256:abc");
        let again = login(&mut m, &extended(), "alice", "203.0.113.200");
        assert_eq!(rules(&again), ["auth.login"]);
        // Its session, in the same pass or a later one, is the same login.
        m.primed = true;
        let s = Session {
            user: "alice".into(),
            line: "pts/3".into(),
            host: AWAY.into(),
        };
        assert_eq!(rules(&m.scan(&extended(), &[s])), ["auth.login"]);
    }

    #[test]
    fn root_is_alerted_on_once() {
        let f = login(&mut settled(), &extended(), "root", AWAY);
        assert_eq!(rules(&f), ["auth.root_remote_login"]);
        assert_eq!(f[0].evidence["new_network"], "203.0.113.0/24");
        // Unless nobody gets to see that.
        let mut c = extended();
        let off = c.rules.entry("auth.root_remote_login".into()).or_default();
        off.enabled = Some(false);
        let f = login(&mut settled(), &c, "root", AWAY);
        assert!(rules(&f).contains(&"auth.new_network"), "{:?}", f);
        // An ordinary login that somebody wants to hear of is enough, too.
        let mut c = extended();
        let more = c.rules.entry("auth.login".into()).or_default();
        more.severity = Some(Severity::Medium);
        let f = login(&mut settled(), &c, "alice", AWAY);
        assert_eq!(rules(&f), ["auth.login"]);
        assert!(f[0].evidence.contains_key("new_network"));
    }

    #[test]
    fn listed_sources_and_the_default_profile() {
        let mut c = extended();
        c.allow.login_sources = vec!["203.0.113.0/24".into()];
        let f = login(&mut settled(), &c, "alice", AWAY);
        assert_eq!(rules(&f), ["auth.login"]);
        c.allow.login_sources = vec!["192.0.2.0/24".into()];
        let f = login(&mut settled(), &c, "alice", AWAY);
        assert_eq!(rules(&f), ["auth.unknown_source"]);
        assert!(f[0].evidence.contains_key("new_network"));
        let f = login(&mut settled(), &Config::default(), "alice", AWAY);
        assert_eq!(rules(&f), ["auth.login"]);
    }

    /// Also in the default profile the log is read before the sessions. Both
    /// findings have one key, so there is one alert, and it names the method.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_log_speaks_before_the_session() {
        let d = std::env::temp_dir().join(format!("tripvex-order-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let log = d.join("auth.log");
        std::fs::write(&log, "").unwrap();
        let mut m = LoginMon {
            tails: vec![Tail::new(log.to_str().unwrap())],
            syslog_running: true,
            ..Default::default()
        };
        let cfg = Config::default();
        assert!(m.scan(&cfg, &[]).is_empty());
        std::fs::write(&log, accepted("root", AWAY) + "\n").unwrap();
        let session = Session {
            user: "root".into(),
            line: "pts/0".into(),
            host: AWAY.into(),
        };
        let f = m.scan(&cfg, &[session]);
        assert_eq!(rules(&f), ["auth.root_remote_login"; 2]);
        assert_eq!(f[0].key, f[1].key);
        assert_eq!(f[0].evidence["via"], "ssh (publickey)");
        std::fs::remove_dir_all(&d).unwrap();
    }

    // (On Windows the event log tells of logins, not the sessions.)
    #[cfg(not(windows))]
    #[test]
    fn local_logins_and_long_sessions_use_the_account() {
        let mut m = settled();
        let at_console = Session {
            user: "bob".into(),
            line: "tty1".into(),
            host: String::new(),
        };
        for d in D + 20..D + 120 {
            m.usual.wake(d);
            m.today = Some(d);
            m.scan(&extended(), std::slice::from_ref(&at_console));
        }
        let f = login(&mut m, &extended(), "bob", HOME);
        assert_eq!(
            rules(&f),
            ["auth.new_network"],
            "only at the machine so far"
        );
        let f = login(&mut m, &extended(), "alice", HOME);
        assert_eq!(rules(&f), ["auth.unused_account"]);
        assert_eq!(f[0].evidence["unused_days"], "100");
        // Each of the two can be switched off alone.
        let mut c = extended();
        let off = c.rules.entry("auth.unused_account".into()).or_default();
        off.enabled = Some(false);
        m.today = Some(D + 180);
        assert_eq!(rules(&login(&mut m, &c, "alice", HOME)), ["auth.login"]);
    }

    // ------------------------------------------------------- Proxmox VE

    /// These use the web interface. `signed_in`: what the journal says.
    fn pve(
        m: &mut LoginMon,
        now: u64,
        used: &[(&str, &str)],
        signed_in: Option<&[&str]>,
    ) -> Vec<Finding> {
        let used = used.iter().map(|(user, ip)| {
            let ip: IpAddr = ip.parse().unwrap();
            ((user.to_string(), super::super::usual::network(ip)), ip)
        });
        let mut out = Vec::new();
        let said = |_: &BTreeSet<&str>| Some(signed_in?.iter().map(|s| s.to_string()).collect());
        m.pve_users(&extended(), used.collect(), now, said, &mut out);
        out
    }

    const ROOT: &[&str] = &["root@pam"];

    /// root uses it from the office for twenty days.
    fn pve_settled() -> (LoginMon, u64) {
        let mut now = 1_800_000_000;
        let m = after_days(20, |m| {
            now += 86_400;
            let used = [("root@pam", HOME), ("mon@pve!graph", HOME)];
            assert!(pve(m, now, &used, Some(ROOT)).is_empty());
        });
        (m, now + 1000)
    }

    #[test]
    fn a_proxmox_user_from_a_new_network() {
        let (mut m, now) = pve_settled();
        let f = pve(&mut m, now, &[("root@pam", AWAY)], Some(ROOT));
        assert_eq!(rules(&f), ["auth.new_network"]);
        assert_eq!(f[0].evidence["user"], "root@pam");
        assert_eq!(f[0].evidence["source"], AWAY);
        assert!(f[0].evidence["confirmed"].contains("on record"));
        let f = pve(&mut m, now + 100, &[("root@pam", AWAY)], Some(ROOT));
        assert!(f.is_empty(), "known now");
        // The account of the system with that name is another one.
        assert_eq!(m.usual.odd("root", Some("198.51.100.0/24"), D + 19), None);
    }

    #[test]
    fn what_nobody_confirms() {
        // www-data can write that, and once a visitor could: it is nothing,
        // and it is not remembered either.
        let (mut m, now) = pve_settled();
        let away = [("root@pam", AWAY)];
        assert!(pve(&mut m, now, &away, Some(&[])).is_empty());
        assert!(!m.usual.knows("pve:root@pam", "203.0.113.0/24", D + 19));
        // Whoever had it made up first does not hide the real sign-in by it:
        // while it goes on, or once it is over, the journal is asked again.
        assert!(pve(&mut m, now + 100, &away, Some(ROOT)).is_empty());
        let f = pve(&mut m, now + 600, &[], Some(ROOT));
        assert_eq!(rules(&f), ["auth.new_network"]);
        // Whoever stops journald must not gain by it. Nor by using a token.
        let (mut m, now) = pve_settled();
        let f = pve(&mut m, now, &away, None);
        assert!(f[0].detail.contains("not confirmed"), "{}", f[0].detail);
        let f = pve(&mut m, now + 100, &[("mon@pve!graph", AWAY)], Some(&[]));
        assert!(f[0].evidence["confirmed"].contains("API tokens"));
        assert_eq!(f[0].severity, Severity::Medium);
        // The journal does not write such a name as it is.
        let name = "j\u{fffd}rg@pam";
        let mut now = 1_800_000_000;
        let mut m = after_days(20, |m| {
            now += 86_400;
            pve(m, now, &[(name, HOME)], Some(&[]));
        });
        let f = pve(&mut m, now + 100, &[(name, AWAY)], Some(&[]));
        assert!(f[0].evidence["confirmed"].contains("another way"));
    }

    /// Names and networks can be made up in any number while somebody waits
    /// for the journal.
    #[test]
    fn a_crowd_does_not_push_out_who_signs_in() {
        let names: Vec<String> = (0..500).map(|i| format!("a{}@pve", i)).collect();
        let crowd: Vec<_> = names.iter().map(|n| (n.as_str(), AWAY)).collect();
        let nets: Vec<String> = (0..99).map(|i| format!("10.7.{}.1", i)).collect();
        // (Of one who could be reported, but never signs in.)
        let another: Vec<_> = nets.iter().map(|n| ("backup@pve", n.as_str())).collect();
        for crowd in [crowd, another] {
            let mut now = 1_800_000_000;
            let mut m = after_days(20, |m| {
                now += 86_400;
                let used = [("root@pam", HOME), ("backup@pve", HOME)];
                pve(m, now, &used, Some(&["root@pam", "backup@pve"]));
            });
            // (The journal has just been asked.)
            m.pve.asked = now;
            assert!(pve(&mut m, now + 5, &crowd, Some(ROOT)).is_empty());
            assert!(pve(&mut m, now + 10, &[("root@pam", AWAY)], Some(ROOT)).is_empty());
            assert!((2..=PveUsers::MAX_WAITING).contains(&m.pve.waiting.len()));
            let f = pve(&mut m, now + 60, &[], Some(ROOT));
            assert_eq!(rules(&f), ["auth.new_network"]);
            assert_eq!(f[0].evidence["user"], "root@pam");
        }
    }

    /// Made-up lines about somebody who is signed in: they are told of, and
    /// neither make the account one that changes all the time nor use up what
    /// can be reported in a week.
    #[test]
    fn made_up_requests_silence_nothing() {
        let (mut m, mut now) = pve_settled();
        let ips: Vec<String> = (11..40).map(|i| format!("10.1.{}.1", i)).collect();
        let made_up: Vec<(&str, &str)> = ips.iter().map(|i| ("root@pam", i.as_str())).collect();
        let mut f = Vec::new();
        for _ in 0..5 {
            f.extend(pve(&mut m, now, &made_up, Some(ROOT)));
            now += 60;
        }
        assert_eq!(f.len(), 3);
        assert!(f[2].detail.contains("several such logins"));
        let again = m.usual.odd("pve:root@pam", Some("203.0.113.0/24"), D + 19);
        assert!(again.is_some());
        m.usual.note("alice", None, D + 19, false);
        assert_eq!(m.usual.tell("alice", D + 19), Some(false));
    }

    /// The journal is asked once a minute, and rarely about those it did not
    /// confirm. Who comes from the host itself is no news.
    #[test]
    fn the_journal_is_asked_now_and_then() {
        let (mut m, now) = pve_settled();
        let mut asked = Vec::new();
        for t in (0..3600).step_by(5) {
            let mut used = BTreeMap::new();
            for (user, ip) in [("root@pam", AWAY), ("backup@pve", "127.0.0.1")] {
                let ip: IpAddr = ip.parse().unwrap();
                used.insert((user.into(), super::super::usual::network(ip)), ip);
            }
            let said = |users: &BTreeSet<&str>| {
                asked.push((t, users.len()));
                Some(HashSet::from(["backup@pve".to_string()]))
            };
            m.pve_users(&extended(), used, now + t, said, &mut Vec::new());
        }
        assert_eq!(asked[0], (0, 2));
        assert_eq!(asked[1..], [600, 1200, 1800, 2400, 3000].map(|t| (t, 1)));
    }

    /// The whole way from the file, which can be anything.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_log_of_the_web_server() {
        let d = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let d = d.join(format!("tripvex-pve-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let log = d.join("access.log");
        std::fs::write(&log, "").unwrap();
        let (mut m, now) = pve_settled();
        m.pve_log = Some(Tail::careful(log.to_str().unwrap()));
        let mut out = Vec::new();
        m.scan_pve(&extended(), now, &mut out);
        let line = |u: &str| {
            format!("::ffff:{} - {} [31/12/2026:10:00:00 +0100] \"GET /api2/json/version HTTP/1.1\" 200 9\n", AWAY, u)
        };
        // (Tokens: the journal is not asked.) However many are made up before
        // the one that counts.
        let mut lines: String = (0..9000).map(|i| line(&format!("a@pve!t{}", i))).collect();
        lines += &(line("-") + &line("mon@pve!graph") + &line("mon@pve!graph"));
        assert!(lines.len() > 1 << 19 && lines.len() < 1 << 20);
        std::fs::write(&log, lines).unwrap();
        m.scan_pve(&extended(), now, &mut out);
        assert_eq!(rules(&out), ["auth.new_network"]);
        assert_eq!(out[0].evidence["user"], "mon@pve!graph");
        std::fs::remove_file(&log).unwrap();
        let path = std::ffi::CString::new(log.to_str().unwrap()).unwrap();
        // SAFETY: a path that ends in a NUL byte.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        m.scan_pve(&extended(), now + 100, &mut out);
        assert_eq!(out.len(), 1);
        std::fs::remove_dir_all(&d).unwrap();
    }

    // ---------------------------------------------------------- Windows

    const SID: &str = "S-1-5-21-1-2-3-1001";

    fn logon(kind: &str, sid: &str, user: &str, domain: &str, ip: &str) -> String {
        format!("<Event><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4624</EventID><Computer>FILES.example.com</Computer></System><EventData><Data Name='TargetUserSid'>{}</Data><Data Name='TargetUserName'>{}</Data><Data Name='TargetDomainName'>{}</Data><Data Name='LogonType'>{}</Data><Data Name='LogonProcessName'>NtLmSsp </Data><Data Name='AuthenticationPackageName'>NTLM</Data><Data Name='IpAddress'>{}</Data></EventData></Event>", sid, user, domain, kind, ip)
    }

    fn windows(m: &mut LoginMon, ev: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        m.windows_event(&extended(), ev, &mut out);
        out
    }

    #[test]
    fn a_network_logon_from_a_new_network() {
        let mut m = after_days(20, |m| {
            let ev = logon("3", SID, "alice", "EXAMPLE", HOME);
            assert!(windows(m, &ev).is_empty());
        });
        // (With Kerberos the domain is often written like this.)
        let away = |kind| logon(kind, SID, "Alice", "EXAMPLE.COM", AWAY);
        let f = windows(&mut m, &away("3"));
        assert_eq!(rules(&f), ["auth.new_network"]);
        assert_eq!(f[0].evidence["user"], "Alice");
        assert_eq!(f[0].evidence["domain"], "EXAMPLE.COM");
        assert_eq!(f[0].evidence["auth_package"], "NTLM");
        // Remote desktop logs both kinds for one login.
        assert_eq!(rules(&windows(&mut m, &away("10"))), ["auth.login"]);
    }

    #[test]
    fn a_guessed_windows_password_is_one_finding() {
        let from = |ip: &str| logon("3", SID, "alice", "EXAMPLE", ip);
        let mut m = after_days(20, |m| {
            windows(m, &from(HOME));
        });
        for _ in 0..5 {
            m.failure(&extended(), AWAY, "alice", &mut Vec::new());
        }
        let f = windows(&mut m, &from(AWAY));
        assert_eq!(rules(&f), ["auth.bruteforce_success"]);
        assert_eq!(f[0].evidence["new_network"], "203.0.113.0/24");
    }

    #[test]
    fn windows_accounts_that_are_nobodys() {
        for (sid, user, domain, who) in [
            (SID, "alice", "EXAMPLE", true),
            ("S-1-12-1-1-2-3-4", "alice", "AzureAD", true),
            ("S-1-5-18", "SYSTEM", "NT AUTHORITY", false),
            ("S-1-5-7", "ANONYMOUS LOGON", "NT AUTHORITY", false),
            ("S-1-5-90-0-1", "DWM-1", "Window Manager", false),
            (SID, "PC7$", "EXAMPLE", false),
            // A local account that wants to look like a computer's.
            (SID, "help$", "files", true),
            ("", "alice", "EXAMPLE", false),
        ] {
            let ev = logon("3", sid, user, domain, HOME);
            assert_eq!(windows_account(&ev).is_some(), who, "{} {}", sid, user);
        }
        let long = logon("3", SID, "help$", "A-NAME-OF-MORE-", HOME);
        let long = long.replace("FILES.", "a-name-of-more-than-fifteen.");
        assert!(windows_account(&long).is_some());
    }

    /// Whoever works at the machine, and what runs there as a task or a
    /// service, uses the account.
    #[test]
    fn a_windows_account_in_use() {
        for (kind, ip, used) in [
            ("2", "127.0.0.1", true),
            ("4", "-", true),
            ("5", "-", true),
            ("7", "-", true),
            ("3", "-", true),
            ("3", "::1", true),
            ("8", HOME, false),
        ] {
            let mut m = after_days(100, |m| {
                if m.today == Some(D) {
                    windows(m, &logon("3", SID, "alice", "EXAMPLE", HOME));
                } else {
                    let f = windows(m, &logon(kind, SID, "alice", "EXAMPLE", ip));
                    assert!(f.is_empty(), "{} {:?}", kind, f);
                }
            });
            let f = windows(&mut m, &logon("3", SID, "alice", "EXAMPLE", HOME));
            assert_eq!(rules(&f).is_empty(), used, "{}", kind);
        }
    }

    /// Without the name of who writes the log, an account that may write to it
    /// could have it "cleared".
    #[test]
    fn windows_events_are_asked_for_by_who_writes_them() {
        let [security, system] = WINDOWS_EVENTS.map(|(_, from, ids)| windows_query(from, ids, 7));
        assert_eq!(security, "/q:*[System[Provider[@Name='Microsoft-Windows-Security-Auditing' or @Name='Microsoft-Windows-Eventlog'] and (EventID=4624 or EventID=4625 or EventID=4720 or EventID=4732 or EventID=1102) and EventRecordID>7]]");
        assert_eq!(system, "/q:*[System[Provider[@Name='Service Control Manager' or @Name='Microsoft-Windows-Eventlog'] and (EventID=7045 or EventID=104) and EventRecordID>7]]");
    }
}
