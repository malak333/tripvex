//! Breach response: alert only, network isolation, or shutdown.
//!
//! Safety rails that apply to every response other than `alert`:
//! * findings from the start-up scan never trigger it,
//! * after it fires it will not fire again for `cooldown_secs`,
//! * a host acts only once it is armed (`tripvex-agent arm`),
//! * the machine that runs the Tripvex server is never contained,
//! * nor is a Proxmox VE node with `contain_hypervisor = false`,
//! * `dry_run` logs the decision instead of acting.
//!
//! Together these stop a persistent finding from boot-looping a host, and one
//! false alarm that every host raises from cutting off every host.

use crate::config::{ArmingMode, Config};
use crate::hypervisor;
use crate::release::{self, Cause};
use crate::serverhost::{self, Sign};
use crate::state::{Arming, ArmingReport, State};
use crate::util::cmd_ok;
use std::net::IpAddr;
use tripvex_common::{Action, ResponseKind, Severity};

/// Facts `decide` needs besides the configuration.
#[derive(Clone, Copy, Debug, Default)]
pub struct Situation {
    pub now: u64,
    /// When a containment response last fired (0 = never).
    pub last_response_ts: u64,
    /// What keeps this host from acting, if anything.
    pub hold: Hold,
    /// The findings came from the scan run at agent start-up.
    pub startup: bool,
    /// `tripvex-agent test-alert`.
    pub test: bool,
}

/// What keeps a host that is set to isolate or shut down from doing it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Hold {
    /// Nothing: it is armed.
    #[default]
    None,
    /// Not armed; it arms by itself then.
    Until(u64),
    /// Not armed: waits for `tripvex-agent arm`.
    NotArmed,
    /// `tripvex-agent disarm`.
    Disarmed,
    /// It runs the Tripvex server.
    ServerHost(Sign),
    /// It is a Proxmox VE node, and `contain_hypervisor` is false.
    Hypervisor,
    /// Disarmed for planned work until then (see `work.rs`).
    Work(u64),
}

impl Hold {
    /// The reason given for not acting. Empty when nothing is held.
    pub fn reason(self) -> String {
        match self {
            Hold::None => String::new(),
            Hold::Until(t) => format!(
                "alert-only period: this host arms on {} (or now, with `tripvex-agent arm`)",
                crate::util::timestamp(t)
            ),
            Hold::NotArmed => {
                "not armed: review the alerts, then run `tripvex-agent arm` on this host".into()
            }
            Hold::Disarmed => {
                "disarmed by an administrator: it only alerts until someone runs `tripvex-agent arm` on this host"
                    .into()
            }
            Hold::ServerHost(sign) => sign.reason(),
            Hold::Hypervisor => hypervisor::reason(),
            Hold::Work(t) => format!(
                "planned work: this host only alerts until {}, and then arms itself again (or now, with `tripvex-agent arm`)",
                crate::util::timestamp(t)
            ),
        }
    }

    /// Held for what the machine is, armed or not. Isolation that an earlier
    /// version left there is not applied again either.
    pub fn is_about_this_machine(self) -> bool {
        matches!(self, Hold::ServerHost(_) | Hold::Hypervisor)
    }
}

/// Is this a machine that is not contained, whether it is armed or not?
/// `heard`: see `serverhost::sign`.
pub fn machine_hold(cfg: &Config, heard: &serverhost::Heard, state: &mut State, now: u64) -> Hold {
    if !cfg.response.contain_server_host {
        if let Some(sign) = serverhost::sign(cfg, heard, state, now) {
            return Hold::ServerHost(sign);
        }
    }
    hypervisor_hold(cfg, hypervisor::is_node)
}

fn hypervisor_hold(cfg: &Config, is_node: impl Fn() -> bool) -> Hold {
    if !cfg.response.contain_hypervisor && is_node() {
        Hold::Hypervisor
    } else {
        Hold::None
    }
}

/// When the time to review the alerts is over.
pub fn review_ends(cfg: &Config, first_seen_ts: u64) -> u64 {
    first_seen_ts.saturating_add(cfg.response.alert_only_days.saturating_mul(86_400))
}

/// Is this host armed? In order: what an administrator said last, then
/// `alert_only_days = 0` (armed from the start), then `arming = "auto"`.
pub fn arming_hold(cfg: &Config, state: &State, now: u64) -> Hold {
    let until = review_ends(cfg, state.first_seen_ts);
    match state.arming {
        Some(Arming::Disarmed) => match &state.work {
            Some(w) => Hold::Work(w.until),
            None => Hold::Disarmed,
        },
        Some(Arming::Armed) => Hold::None,
        _ if cfg.response.alert_only_days == 0 => Hold::None,
        Some(Arming::Waiting) if cfg.response.arming == ArmingMode::Manual => Hold::NotArmed,
        // "auto"; or a state from an earlier version that is not judged yet,
        // for which that version's rule still holds.
        _ if now < until => Hold::Until(until),
        _ => Hold::None,
    }
}

/// Before this the clock has not been set (no battery, no NTP yet).
const CLOCK_SANE: u64 = 1_700_000_000;

/// Judge a state written before arming was recorded: a host that was armed
/// under the rule of that time stays armed, any other waits to be armed.
/// With an unset clock, or one that is behind (a machine without a battery
/// starts at some earlier date until NTP answers), the judgement is put off.
/// True when it was made.
pub fn settle_arming(cfg: &Config, state: &mut State, now: u64) -> bool {
    if state.arming.is_some() || now < CLOCK_SANE || now < state.first_seen_ts {
        return false;
    }
    let was_armed = state.first_seen_ts != 0
        && cfg.response.action != ResponseKind::Alert
        && now >= review_ends(cfg, state.first_seen_ts);
    state.arming = Some(if was_armed {
        Arming::Armed
    } else {
        Arming::Waiting
    });
    state.touch();
    state.save();
    true
}

/// Would a critical finding really isolate or shut down this host now?
pub fn would_act(cfg: &Config, hold: Hold) -> bool {
    cfg.response.action != ResponseKind::Alert && !cfg.response.dry_run && hold == Hold::None
}

/// `alert_only_until` for the heartbeat, as servers before 0.5 read it: 0
/// for a host that is armed or never acts, else a time still to come.
pub fn alert_only_until(cfg: &Config, state: &State, hold: Hold, now: u64) -> u64 {
    match hold {
        _ if cfg.response.action == ResponseKind::Alert => 0,
        Hold::None => 0,
        Hold::Until(t) => t,
        // (It ends once everything has been looked at.)
        Hold::Work(t) => t.max(now.saturating_add(60)),
        // No end in sight: at least another day, said again every minute.
        _ => review_ends(cfg, state.first_seen_ts).max(now.saturating_add(86_400)),
    }
}

/// Why arming this host would mean nothing.
pub fn nothing_to_arm(cfg: &Config) -> Option<String> {
    (cfg.response.action == ResponseKind::Alert).then(|| {
        "not armed: response.action is \"alert\", so there is nothing to arm. \
         Set action = \"isolate\" in the agent's config (agent.toml), restart the agent, then run this again"
            .to_string()
    })
}

/// Have this change of arming reported, and save it.
pub fn note_arming(state: &mut State, report: ArmingReport) {
    state.arming_reports.push(report);
    // Reported within seconds; only a stopped agent collects them.
    while state.arming_reports.len() > 20 {
        state.arming_reports.remove(0);
    }
    state.touch();
    state.save();
}

/// What to add when the state could not be saved.
pub fn unsaved(state: &State) -> &'static str {
    if state.unsaved() {
        "\nBut this could NOT be saved (is the disk full or read-only?): it is forgotten when the agent stops. Make room, then run this again."
    } else {
        ""
    }
}

/// Carry out `tripvex-agent arm` or `disarm`. Ok: what it means for this
/// host. Err: why nothing changed.
pub fn set_arming(
    cfg: &Config,
    state: &mut State,
    arm: bool,
    by: &str,
    now: u64,
) -> Result<String, String> {
    if let Some(why) = nothing_to_arm(cfg).filter(|_| arm) {
        return Err(why);
    }
    let want = if arm { Arming::Armed } else { Arming::Disarmed };
    let changed = state.arming != Some(want) || state.work.is_some();
    state.work = None;
    state.work_run = Default::default();
    // Whatever a damaged state file said, this is the answer now.
    state.lost = false;
    if changed {
        state.arming = Some(want);
    }
    if arm {
        // Reviewed. The next list starts from here.
        state.would_have.clear();
        state.would_have_more = 0;
        state.would_have_since = now;
    }
    if changed {
        note_arming(
            state,
            ArmingReport {
                armed: arm,
                by: crate::state::plain(by, 64),
                ts: now,
                ..Default::default()
            },
        );
    }
    state.touch();
    state.save();
    let already = if changed { "" } else { "already " };
    let unsaved = unsaved(state);
    if !arm {
        let mut s = format!(
            "{}disarmed: this host only alerts until someone runs `tripvex-agent arm`.",
            already
        );
        if !state.isolation.is_empty() {
            s.push_str("\nIt is still isolated: `tripvex-agent release` reconnects it.");
        }
        s.push_str(unsaved);
        return Ok(s);
    }
    let mut s = format!(
        "{}armed: a {} finding now {} this host.",
        already,
        cfg.response.min_severity,
        if cfg.response.action == ResponseKind::Shutdown {
            "shuts down"
        } else {
            "isolates"
        }
    );
    if cfg.response.dry_run {
        s.push_str("\nBut dry_run is on: it only logs what it would do.");
    }
    s.push_str(unsaved);
    Ok(s)
}

/// The findings that would have contained this host, had it been armed and
/// set to: what `tripvex-agent arm` lists for review.
pub fn unheeded<'a>(
    cfg: &Config,
    s: Situation,
    findings: &'a [tripvex_common::Finding],
) -> Vec<&'a tripvex_common::Finding> {
    if would_act(cfg, s.hold) {
        return Vec::new();
    }
    let mut armed = cfg.clone();
    if armed.response.action == ResponseKind::Alert {
        armed.response.action = ResponseKind::Isolate;
    }
    let s = Situation {
        hold: Hold::None,
        ..s
    };
    if decide(&armed, s, containing_severity(findings)).response == ResponseKind::Alert {
        return Vec::new();
    }
    findings
        .iter()
        .filter(|f| !f.expected && f.severity >= cfg.response.min_severity)
        .collect()
}

/// How `isolate` would cut this host off, found without changing anything.
pub fn isolation_method() -> String {
    #[cfg(target_os = "linux")]
    {
        let tables = fw_stdout("iptables", &strings(&["-S"]))
            .or_else(|| fw_stdout("iptables", &iptables_list_args("INPUT")))
            .is_some();
        linux_method(tables, || cmd_ok("nft", &["list", "tables"]))
    }
    #[cfg(target_os = "macos")]
    {
        if cmd_ok("/sbin/pfctl", &["-s", "info"]) {
            "pf".into()
        } else {
            INTERFACES_DOWN.into()
        }
    }
    #[cfg(windows)]
    {
        if cmd_ok("netsh", &["advfirewall", "show", "currentprofile"]) {
            "netsh (Windows Firewall)".into()
        } else {
            "none: the Windows Firewall does not answer, so isolation will fail".into()
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        "none: isolation is not supported on this system".into()
    }
}

#[cfg_attr(windows, allow(dead_code))]
const INTERFACES_DOWN: &str = "interfaces down: remote release will not work, and the server hears nothing until someone releases this host on its console (install iptables or nftables to avoid that)";

#[cfg(any(target_os = "linux", test))]
fn linux_method(iptables: bool, nft: impl Fn() -> bool) -> String {
    if iptables {
        "iptables".into()
    } else if nft() {
        "nftables".into()
    } else {
        INTERFACES_DOWN.into()
    }
}

/// The severity that decides containment: of the findings not tied to an
/// expected writer (allowed configuration management), which are reported
/// but never contain the host.
pub fn containing_severity(findings: &[tripvex_common::Finding]) -> Severity {
    findings
        .iter()
        .filter(|f| !f.expected)
        .map(|f| f.severity)
        .max()
        .unwrap_or(Severity::Info)
}

/// Decide what to do about an incident. Pure.
pub fn decide(cfg: &Config, s: Situation, max: Severity) -> Action {
    let r = &cfg.response;
    let alert = |reason: String| Action {
        reason,
        ..Action::default()
    };
    if s.test {
        return alert("test alert: no response is taken".into());
    }
    if r.action == ResponseKind::Alert {
        return alert("response.action is 'alert': alerting only".into());
    }
    if max < r.min_severity {
        return alert(format!(
            "severity {} is below response.min_severity {}: alerting only",
            max, r.min_severity
        ));
    }
    if s.hold != Hold::None {
        return alert(s.hold.reason());
    }
    if s.startup {
        return alert(format!(
            "found during the start-up scan: '{}' suppressed so a persistent finding cannot boot-loop the host",
            r.action
        ));
    }
    // Fired "later" than now: the clock was ahead then. That must not hold
    // containment back until it gets there, only while the clock is not set.
    let since = if s.now < CLOCK_SANE {
        s.now.saturating_sub(s.last_response_ts)
    } else {
        s.now.abs_diff(s.last_response_ts)
    };
    if s.last_response_ts != 0 && since < r.cooldown_secs {
        return alert(format!(
            "'{}' already fired {}s ago (cooldown {}s): alerting only",
            r.action, since, r.cooldown_secs
        ));
    }
    Action {
        response: r.action,
        mode: if r.action == ResponseKind::Shutdown {
            r.shutdown_mode.clone()
        } else {
            String::new()
        },
        dry_run: r.dry_run,
        reason: format!(
            "severity {} reached response.min_severity {}",
            max, r.min_severity
        ),
        blocked: Vec::new(),
        accounts: Vec::new(),
    }
}

/// Accounts worth cutting off: named in a triggering finding, not a
/// superuser, and safe to pass to system tools.
pub fn lock_candidates(cfg: &Config, findings: &[tripvex_common::Finding]) -> Vec<String> {
    if !cfg.response.lock_account {
        return Vec::new();
    }
    // Unknown accounts cannot be told from root or a service: lock nothing.
    let accounts = match crate::detect::accounts::current() {
        Some(a) => a,
        // Windows has no list to check against (its event log names people).
        None if cfg!(windows) => Default::default(),
        None => return Vec::new(),
    };
    lock_candidates_among(cfg, findings, &accounts, domain_user_lockable)
}

/// `lock_candidates` with the host's accounts given. Pure.
fn lock_candidates_among(
    cfg: &Config,
    findings: &[tripvex_common::Finding],
    accounts: &std::collections::BTreeMap<String, u32>,
    domain_user: impl Fn(&str) -> bool,
) -> Vec<String> {
    let off_limits: Vec<String> = accounts
        .iter()
        .filter(|(_, uid)| !crate::detect::accounts::lockable_uid(**uid))
        .map(|(n, _)| n.clone())
        .collect();
    select_lock_candidates(cfg, findings, &off_limits)
        .into_iter()
        .filter(|u| accounts.contains_key(u) || domain_user(u))
        .collect()
}

/// A user who is not in /etc/passwd (SSSD, LDAP): the same uid rule applies.
fn domain_user_lockable(user: &str) -> bool {
    if !cfg!(target_os = "linux") {
        return true;
    }
    crate::util::cmd_stdout("id", &["-u", "--", user])
        .and_then(|t| t.trim().parse::<u32>().ok())
        .is_some_and(crate::detect::accounts::lockable_uid)
}

/// `lock_candidates` with the host's root and system accounts given. Pure.
fn select_lock_candidates(
    cfg: &Config,
    findings: &[tripvex_common::Finding],
    uid0: &[String],
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if !cfg.response.lock_account {
        return out;
    }
    for f in findings
        .iter()
        .filter(|f| f.severity >= cfg.response.min_severity)
    {
        let Some(u) = f.evidence.get("user") else {
            continue;
        };
        let safe = !u.is_empty()
            && u.len() <= 64
            && !u.starts_with('-')
            && u.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '$'));
        let superuser = ["root", "administrator", "system"]
            .contains(&u.to_ascii_lowercase().as_str())
            || uid0.contains(u);
        let protected = cfg
            .response
            .never_lock
            .iter()
            .any(|n| n.eq_ignore_ascii_case(u));
        // A bare number is a uid without an account (pkill would take it).
        let numeric = u.chars().all(|c| c.is_ascii_digit());
        if safe && !numeric && !superuser && !protected && !out.contains(u) {
            out.push(u.clone());
        }
    }
    out
}

/// Plain sentences describing what `action` blocks.
pub fn describe_blocked(action: &Action, keep: &[IpAddr], lock: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let pre = if action.dry_run {
        "(dry run, not applied) "
    } else {
        ""
    };
    match action.response {
        ResponseKind::Alert => return out,
        ResponseKind::Isolate => out.push(format!(
            "{}All network traffic to and from this host, in both directions. Only the Tripvex server{} stays reachable, so the host keeps reporting.",
            pre,
            if keep.is_empty() {
                String::new()
            } else {
                format!(" ({})", keep.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", "))
            }
        )),
        ResponseKind::Shutdown => out.push(format!("{}The whole host: it is being powered off.", pre)),
    }
    for u in lock {
        out.push(if is_local_user(u) {
            format!(
                "{}Account '{}': locked on this host and its sessions ended.",
                pre, u
            )
        } else {
            format!(
                "{}Account '{}' is not a local account: its sessions on this host are ended, but the account itself can only be locked in its directory.",
                pre, u
            )
        });
    }
    out
}

/// Is this account in /etc/passwd (rather than in a domain)? Yes if unsure.
fn is_local_user(user: &str) -> bool {
    !cfg!(target_os = "linux")
        || crate::util::read_lossy("/etc/passwd")
            .is_none_or(|t| t.lines().any(|l| l.split(':').next() == Some(user)))
}

/// The (password field, expiry field) of an account in shadow-format text.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn shadow_entry(text: &str, user: &str) -> Option<(String, String)> {
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 8 && f[0] == user).then(|| (f[1].to_string(), f[7].to_string()))
    })
}

/// In `State::locked_at`, while the account is being locked: later than any
/// release. (`release::follow_notes` replaces what a killed agent left.)
pub const LOCKING: u64 = u64::MAX;

/// Lock an account and remember how it was. An account Tripvex already
/// locked keeps its first record.
pub fn lock_account(state: &mut State, user: &str, incident: &str) -> bool {
    if !is_local_user(user) {
        // There is nothing on this host to lock or, later, to unlock.
        let _ = cmd_ok("pkill", &["-KILL", "-u", user]);
        crate::warn!(
            "'{}' is a domain account: only its sessions were ended",
            user
        );
        return true;
    }
    #[cfg(target_os = "linux")]
    let prior = crate::util::read_lossy("/etc/shadow")
        .and_then(|t| shadow_entry(&t, user))
        .map(|(pw, expire)| crate::state::LockPrior {
            password_locked: pw.starts_with('!'),
            expire,
            incident: String::new(),
            ..Default::default()
        })
        .unwrap_or_default();
    #[cfg(not(target_os = "linux"))]
    let prior = crate::state::LockPrior::default();
    lock_on_record(state, user, incident, prior, lock_now)
}

/// Lock an account with `lock`, on record before and after. If this process
/// ends in the middle, the next one knows that the account may be locked.
/// (Unless `tripvex-agent release` took it off the record in between.)
fn lock_on_record(
    state: &mut State,
    user: &str,
    incident: &str,
    prior: crate::state::LockPrior,
    lock: impl FnOnce(&str) -> bool,
) -> bool {
    state.locked_at.insert(user.to_string(), LOCKING);
    state.touch();
    remember_prior(state, user, incident, prior_for(state, user, prior));
    state.save();
    let ok = lock(user);
    state
        .locked_at
        .insert(user.to_string(), tripvex_common::now());
    if ok && !state.locked_accounts.iter().any(|a| a == user) {
        state.locked_accounts.push(user.to_string());
    } else if !ok && !state.locked_accounts.iter().any(|a| a == user) {
        forget_lock(state, user);
    }
    state.touch();
    state.save();
    ok
}

/// An account is not locked by Tripvex any more. (The caller saves that.)
pub fn forget_lock(state: &mut State, user: &str) {
    state.locked_accounts.retain(|a| a != user);
    state.lock_prior.remove(user);
    state.locked_at.remove(user);
    state.touch();
}

/// Is the account expired, as `lock_account` leaves it? (`passwd -u` only
/// gives it its password back.)
pub fn is_expired(user: &str) -> bool {
    cfg!(target_os = "linux")
        && crate::util::read_lossy("/etc/shadow")
            .and_then(|t| shadow_entry(&t, user))
            .is_some_and(|(_, expire)| expire == "1")
}

/// Lock an account that Tripvex has on record already. The record stays.
pub fn lock_again(state: &mut State, user: &str) -> bool {
    let ok = !is_local_user(user) || lock_now(user);
    state
        .locked_at
        .insert(user.to_string(), tripvex_common::now());
    ok
}

/// What to record about an account. One that an older version locked, without
/// a record, looks locked by us now: that is not how it was.
fn prior_for(state: &State, user: &str, seen: crate::state::LockPrior) -> crate::state::LockPrior {
    if state.locked_accounts.iter().any(|a| a == user) {
        crate::state::LockPrior::default()
    } else {
        seen
    }
}

/// Record how an account was, before acting (a crash must not lose it) and
/// only once (a second attempt would see our own lock).
fn remember_prior(state: &mut State, user: &str, incident: &str, prior: crate::state::LockPrior) {
    if let Some(p) = state.lock_prior.get_mut(user) {
        // Locked for another incident already: this one wants it as well.
        if p.incident != incident && p.also.insert(incident.to_string()) {
            state.touch();
            state.save();
        }
        return;
    }
    state.lock_prior.insert(
        user.to_string(),
        crate::state::LockPrior {
            incident: incident.to_string(),
            ..prior
        },
    );
    state.touch();
    state.save();
}

/// Accounts to unlock on release, including one whose lock was interrupted
/// by a crash.
pub fn accounts_to_unlock(state: &State) -> Vec<String> {
    let mut users = state.locked_accounts.clone();
    for u in state.lock_prior.keys() {
        if !users.contains(u) {
            users.push(u.clone());
        }
    }
    users
}

/// Put an account back the way it was before Tripvex locked it.
pub fn unlock_account(state: &mut State, user: &str) -> bool {
    let prior = state.lock_prior.get(user).cloned().unwrap_or_default();
    let ok = unlock_now(user, &prior);
    if ok {
        forget_lock(state, user);
        state.save();
    }
    ok
}

/// `usermod` arguments that restore an account.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn unlock_args(user: &str, prior: &crate::state::LockPrior) -> Vec<String> {
    let mut a = Vec::new();
    if !prior.password_locked {
        a.push("-U".to_string());
    }
    a.extend(["-e".to_string(), prior.expire.clone(), user.to_string()]);
    a
}

fn lock_now(user: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        // Lock the password and expire the account (expiry also stops SSH keys).
        let ok = cmd_ok("usermod", &["-L", "-e", "1", user])
            || cmd_ok("/usr/sbin/usermod", &["-L", "-e", "1", user])
            || cmd_ok("passwd", &["-l", user]);
        let _ = cmd_ok("pkill", &["-KILL", "-u", user]);
        ok
    }
    #[cfg(target_os = "macos")]
    {
        let ok = cmd_ok("/usr/bin/pwpolicy", &["-u", user, "disableuser"]);
        let _ = cmd_ok("/usr/bin/pkill", &["-KILL", "-u", user]);
        ok
    }
    #[cfg(windows)]
    {
        cmd_ok("net", &["user", user, "/active:no"])
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = user;
        false
    }
}

fn unlock_now(user: &str, prior: &crate::state::LockPrior) -> bool {
    let _ = prior;
    #[cfg(target_os = "linux")]
    {
        let args = unlock_args(user, prior);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        cmd_ok("usermod", &args)
            || cmd_ok("/usr/sbin/usermod", &args)
            // Where it was locked with passwd, for want of usermod.
            || (!prior.password_locked && cmd_ok("passwd", &["-u", user]))
    }
    #[cfg(target_os = "macos")]
    {
        cmd_ok("/usr/bin/pwpolicy", &["-u", user, "enableuser"])
    }
    #[cfg(windows)]
    {
        cmd_ok("net", &["user", user, "/active:yes"])
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = user;
        false
    }
}

/// Carry out a decided action. `keep` lists addresses that must stay
/// reachable during isolation (the Tripvex servers).
/// Returns what could not be done, in plain sentences.
pub fn execute(
    cfg: &Config,
    state: &mut State,
    action: &Action,
    keep: &[IpAddr],
    lock: &[String],
    cause: &Cause,
) -> Vec<String> {
    let mut failed = Vec::new();
    if action.response == ResponseKind::Alert {
        return failed;
    }
    if action.dry_run {
        crate::warn!(
            "DRY RUN: would now perform response '{}' {}",
            action.response,
            action.mode
        );
        return failed;
    }
    state.last_response_ts = tripvex_common::now();
    state.touch();
    state.save();
    // Cut the network first: locking accounts takes time (a minute each when
    // someone holds the password file), and an attacker can add accounts.
    if action.response == ResponseKind::Isolate {
        isolate_now(cfg, state, keep, cause, &mut failed);
    }
    release::note_locked(state, cause, lock, tripvex_common::now());
    for user in lock {
        crate::util::alive();
        if lock_account(state, user, "") {
            crate::warn!("account '{}' locked and its sessions ended", user);
        } else {
            crate::error!("could not lock account '{}'", user);
            failed.push(format!(
                "account '{}' could not be locked on the host",
                user
            ));
        }
    }
    state.touch();
    state.save();
    match action.response {
        ResponseKind::Isolate => {}
        ResponseKind::Shutdown => {
            crate::warn!("SHUTTING DOWN HOST ({})", action.mode);
            shutdown(&action.mode);
        }
        ResponseKind::Alert => {}
    }
    failed
}

fn isolate_now(
    cfg: &Config,
    state: &mut State,
    keep: &[IpAddr],
    cause: &Cause,
    failed: &mut Vec<String>,
) {
    let allow = Allow::new(keep.iter().map(|ip| ip.to_string()).collect(), cfg);
    crate::warn!(
        "ISOLATING HOST from the network (still reachable: {:?}; TCP ports {} from {:?})",
        allow.full,
        allow.port_list(),
        allow.limited
    );
    let methods = isolate(&allow, &cfg.agent.state_dir, !state.isolation.is_empty());
    if methods.is_empty() {
        crate::error!(
            "network isolation FAILED: no supported firewall and interfaces could not be disabled"
        );
        failed.push("the host could NOT be isolated from the network".to_string());
        state.last_response_ts = retry_soon(tripvex_common::now(), cfg.response.cooldown_secs);
    } else {
        crate::warn!(
            "host isolated via {}. Undo with `tripvex-agent release`.",
            methods.join(", ")
        );
        if methods.iter().any(|m| m == IPV6_OPEN) {
            failed.push("IPv6 could NOT be cut off (IPv4 is)".to_string());
        }
        release::note_isolated(state, cause, tripvex_common::now());
        state.isolation = carry_over(&state.isolation, methods);
        state.isolation_managed = true;
    }
    state.touch();
    state.save();
}

/// The `last_response_ts` after a response that did not work: try again in a
/// minute, not after the whole cooldown and not on every finding.
fn retry_soon(now: u64, cooldown: u64) -> u64 {
    now.saturating_sub(cooldown.saturating_sub(60))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_v6(a: &str) -> bool {
    a.contains(':')
}

// ---------------------------------------------------------------- shutdown

fn shutdown(mode: &str) {
    let graceful = mode == "graceful";
    #[cfg(target_os = "linux")]
    {
        if graceful
            && (cmd_ok("shutdown", &["-h", "now"])
                || cmd_ok("/sbin/shutdown", &["-h", "now"])
                || cmd_ok("poweroff", &[]))
        {
            return;
        }
        // Immediate: flush disks, then ask the kernel to cut power. No
        // userspace helper is involved, so a compromised PATH cannot stop it.
        // SAFETY: sync and reboot take no pointers; reboot needs CAP_SYS_BOOT
        // and simply fails without it.
        // A hung network mount can block sync forever: not longer than this.
        let _ = crate::util::within(std::time::Duration::from_secs(10), || unsafe {
            libc::sync();
        });
        unsafe {
            libc::reboot(libc::RB_POWER_OFF);
        }
        for (p, a) in [
            ("/sbin/poweroff", vec!["-f"]),
            ("poweroff", vec!["-f"]),
            ("/sbin/shutdown", vec!["-h", "now"]),
            ("/sbin/halt", vec!["-p", "-f"]),
        ] {
            if cmd_ok(p, &a) {
                return;
            }
        }
        let _ = std::fs::write("/proc/sysrq-trigger", "o");
        crate::error!("shutdown FAILED: is the agent running as root?");
    }
    #[cfg(target_os = "macos")]
    {
        let ok = if graceful {
            cmd_ok("/sbin/shutdown", &["-h", "now"])
        } else {
            cmd_ok("/sbin/halt", &["-q"]) || cmd_ok("/sbin/shutdown", &["-h", "now"])
        };
        if !ok {
            crate::error!("shutdown FAILED: is the agent running as root?");
        }
    }
    #[cfg(windows)]
    {
        let ok = if graceful {
            cmd_ok("shutdown", &["/s", "/t", "0"])
        } else {
            cmd_ok("shutdown", &["/p", "/f"]) || cmd_ok("shutdown", &["/s", "/f", "/t", "0"])
        };
        if !ok {
            crate::error!("shutdown FAILED: is the agent running as SYSTEM or an Administrator?");
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = graceful;
        crate::error!("shutdown is not supported on this platform");
    }
}

// --------------------------------------------------------------- isolation

// The firewall rules are built by the pure functions below so they can be
// tested on any platform; the platform `isolate` / `release` functions only
// run them.

/// iptables / ip6tables chain that holds the isolation rules.
const IPT_CHAIN: &str = "TRIPVEX_ISOLATE";
/// Built-in chains that jump to `IPT_CHAIN` while isolated.
const IPT_HOOKS: [&str; 3] = ["INPUT", "OUTPUT", "FORWARD"];
/// nftables table used on hosts without iptables.
const NFT_TABLE: &str = "tripvex_isolate";

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|a| a.to_string()).collect()
}

/// The allow-list entries of one address family (IPv6 when `v6`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn family(allow: &[String], v6: bool) -> Vec<String> {
    allow.iter().filter(|a| is_v6(a) == v6).cloned().collect()
}

/// What stays reachable while isolated.
#[derive(Debug, Clone, Default, PartialEq)]
struct Allow {
    /// Reachable in both directions on every port: the Tripvex server.
    full: Vec<String>,
    /// `response.isolate_allow`: may connect to `ports` on this host, and
    /// nothing else. Unlimited, they let an attacker who holds a jump host
    /// keep using the hole they came in through (a web app on port 80).
    limited: Vec<String>,
    /// Local TCP ports open to `limited` (`response.isolate_allow_ports`).
    ports: Vec<u16>,
}

impl Allow {
    fn new(full: Vec<String>, cfg: &Config) -> Self {
        Allow {
            full,
            limited: cfg.response.isolate_allow.clone(),
            ports: cfg.response.isolate_allow_ports.clone(),
        }
    }

    /// The entries of one address family (IPv6 when `v6`).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn family(&self, v6: bool) -> Self {
        Allow {
            full: family(&self.full, v6),
            limited: family(&self.limited, v6),
            ports: self.ports.clone(),
        }
    }

    /// The port list as firewalls write it: "22,443".
    fn port_list(&self) -> String {
        self.ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Something limited to reach: no ports means nothing to open.
    fn has_limited(&self) -> bool {
        !self.limited.is_empty() && !self.ports.is_empty()
    }
}

/// Rules appended to the isolation chain, in order: loopback in and out,
/// every allowed address in both directions, then drop everything else.
/// There is deliberately no ESTABLISHED/RELATED rule: open sessions to any
/// other host (an attacker's shell included) are cut at once.
///
/// One chain serves INPUT, OUTPUT and FORWARD, so each allow rule names its
/// direction: from an allowed address to this host, from this host to an
/// allowed address. A bare "-s <allowed>" would also match every packet the
/// host sends whenever its own address is inside an allowed network (a
/// management range such as 10.0.0.0/8), and isolation would cut nothing.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_chain_rules(allow: &[String]) -> Vec<Vec<String>> {
    let mut v = vec![
        strings(&["-A", IPT_CHAIN, "-i", "lo", "-j", "ACCEPT"]),
        strings(&["-A", IPT_CHAIN, "-o", "lo", "-j", "ACCEPT"]),
    ];
    for a in allow {
        v.push(strings(&[
            "-A",
            IPT_CHAIN,
            "-s",
            a,
            "-m",
            "addrtype",
            "--dst-type",
            "LOCAL",
            "-j",
            "ACCEPT",
        ]));
        v.push(strings(&[
            "-A",
            IPT_CHAIN,
            "-d",
            a,
            "-m",
            "addrtype",
            "--src-type",
            "LOCAL",
            "-j",
            "ACCEPT",
        ]));
    }
    v.push(strings(&["-A", IPT_CHAIN, "-j", "DROP"]));
    v
}

/// The same rule without its direction check, for an ip6tables whose kernel
/// has no IPv6 `addrtype` (before Linux 2.6.39: CentOS 5 and 6).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn without_addrtype(rule: &[String]) -> Option<Vec<String>> {
    let i = rule.iter().position(|a| a == "addrtype")?;
    let mut r = rule.to_vec();
    // "-m addrtype --src-type LOCAL"
    r.drain(i - 1..i + 3);
    Some(r)
}

/// IPv6 neighbour and router discovery (ICMPv6 133-136). Without it a host
/// isolated from everything but its Tripvex server loses that server too
/// once its neighbour cache expires. These messages never leave the local
/// link, so allowing them opens no path out.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const ND_TYPES: &[&str] = &[
    "router-solicitation",
    "router-advertisement",
    "neighbour-solicitation",
    "neighbour-advertisement",
];

/// Rules that let the `limited` hosts connect to the allowed local TCP ports
/// (and get the replies), one port per rule so no extra match module is
/// needed. The direction check is the one `iptables_chain_rules` explains.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_port_rules(allow: &Allow) -> Vec<Vec<String>> {
    let mut v = Vec::new();
    for a in &allow.limited {
        for p in &allow.ports {
            let p = p.to_string();
            v.push(strings(&[
                "-A",
                IPT_CHAIN,
                "-s",
                a,
                "-p",
                "tcp",
                "--dport",
                &p,
                "-m",
                "addrtype",
                "--dst-type",
                "LOCAL",
                "-j",
                "ACCEPT",
            ]));
            v.push(strings(&[
                "-A",
                IPT_CHAIN,
                "-d",
                a,
                "-p",
                "tcp",
                "--sport",
                &p,
                "-m",
                "addrtype",
                "--src-type",
                "LOCAL",
                "-j",
                "ACCEPT",
            ]));
        }
    }
    v
}

/// The isolation chain for one address family (`allow` holds that family
/// only).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_family_rules(allow: &Allow, v6: bool) -> Vec<Vec<String>> {
    let mut v = iptables_chain_rules(&allow.full);
    let drop = v.pop();
    v.extend(iptables_port_rules(allow));
    v.extend(drop);
    if v6 {
        let drop = v.pop();
        for t in ND_TYPES {
            v.push(strings(&[
                "-A",
                IPT_CHAIN,
                "-p",
                "ipv6-icmp",
                "--icmpv6-type",
                t,
                "-j",
                "ACCEPT",
            ]));
        }
        v.extend(drop);
    }
    v
}

/// Keeping the address: without renewing its DHCP lease an isolated host
/// loses the way to its Tripvex server when the lease ends. Between the fixed
/// ports of the protocol only, and only with the servers that gave the lease
/// or on the local link: not a way out to just any address.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_dhcp_rules(v6: bool, servers: &[String]) -> Vec<Vec<String>> {
    let rule = |text: String| {
        let mut v = strings(&["-A", IPT_CHAIN, "-p", "udp"]);
        v.extend(text.split_whitespace().map(String::from));
        v.extend(strings(&["-j", "ACCEPT"]));
        v
    };
    if v6 {
        return ["ff02::1:2", "fe80::/10"]
            .iter()
            .map(|d| rule(format!("--sport 546 -d {} --dport 547", d)))
            .chain([rule("-s fe80::/10 --sport 547 --dport 546".into())])
            .collect();
    }
    let mut v = vec![
        // Limited broadcast: never leaves the link, and is not forwarded.
        rule("--sport 68 -d 255.255.255.255 --dport 67".into()),
        rule("--sport 67 -d 255.255.255.255 --dport 68".into()),
    ];
    for s in servers {
        // Not what the host forwards for containers.
        v.push(rule(format!(
            "--sport 68 -d {} --dport 67 -m addrtype --src-type LOCAL",
            s
        )));
        v.push(rule(format!(
            "-s {} --sport 67 --dport 68 -m addrtype --dst-type LOCAL",
            s
        )));
    }
    v
}

/// Server addresses in lease files (systemd-networkd, dhclient) and in what
/// NetworkManager says, the latest last.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn dhcp_servers_in(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim().trim_end_matches(';');
            let a = l
                .strip_prefix("SERVER_ADDRESS=")
                .or_else(|| l.strip_prefix("option dhcp-server-identifier "))
                .or_else(|| l.split_once("dhcp_server_identifier = ").map(|(_, a)| a))?;
            a.trim().parse::<std::net::Ipv4Addr>().ok()
        })
        .filter(|a| !a.is_unspecified() && !a.is_broadcast() && !a.is_multicast())
        .map(|a| a.to_string())
        .collect()
}

/// The end of a lease file (the latest lease), and when it was written. Only
/// regular files, opened without waiting: others may write there.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn lease_file(path: &std::path::Path) -> Option<(std::time::SystemTime, String)> {
    use std::io::{Read, Seek, SeekFrom};
    const MAX: u64 = 64 * 1024;
    let mut f = crate::detect::fim::open_regular(path).ok()??;
    let m = f.metadata().ok()?;
    f.seek(SeekFrom::Start(m.len().saturating_sub(MAX))).ok()?;
    let mut b = Vec::new();
    f.take(MAX).read_to_end(&mut b).ok()?;
    Some((m.modified().ok()?, String::from_utf8_lossy(&b).into_owned()))
}

/// The latest four servers named in the files of these directories.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn dhcp_servers_under(dirs: &[&str], more: &str) -> Vec<String> {
    let mut files: Vec<(std::time::SystemTime, String)> = dirs
        .iter()
        .filter_map(|d| std::fs::read_dir(d).ok())
        .flat_map(|rd| rd.flatten().take(200))
        .filter_map(|e| lease_file(&e.path()))
        .collect();
    files.sort_by_key(|(at, _)| *at);
    let mut out: Vec<String> = Vec::new();
    for t in files.iter().map(|(_, t)| t.as_str()).chain([more]) {
        for a in dhcp_servers_in(t) {
            out.retain(|k| *k != a);
            out.push(a);
        }
    }
    out.split_off(out.len().saturating_sub(4))
}

/// The DHCP servers this host has its addresses from. Containment does not
/// wait for this: without it, renewal works on the local link only.
#[cfg(target_os = "linux")]
fn dhcp_servers() -> Vec<String> {
    crate::util::within(std::time::Duration::from_secs(3), || {
        // (NetworkManager's own client does not put it in a file.)
        let nm = crate::util::run_cmd(
            "nmcli",
            &["-t", "-f", "DHCP4", "device", "show"],
            std::time::Duration::from_secs(2),
        )
        .map(|o| o.stdout)
        .unwrap_or_default();
        dhcp_servers_under(
            &[
                "/run/systemd/netif/leases",
                "/var/lib/NetworkManager",
                "/var/lib/dhcp",
                "/var/lib/dhclient",
            ],
            &nm,
        )
    })
    .unwrap_or_default()
}

/// Commands that send all traffic through the isolation chain first.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_hook_cmds() -> Vec<Vec<String>> {
    IPT_HOOKS
        .iter()
        .map(|h| strings(&["-I", h, "1", "-j", IPT_CHAIN]))
        .collect()
}

/// Commands that remove the jumps to `IPT_CHAIN` in `hook` after the first,
/// read from `iptables -S <hook>`. Isolating a host that is already isolated
/// inserts a fresh jump at the top; this drops the older copies below it.
/// Highest rule number first, so each deletion leaves the others in place.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_dup_hook_cmds(hook: &str, listing: &str) -> Vec<Vec<String>> {
    let jump = format!("-A {} -j {}", hook, IPT_CHAIN);
    let nums: Vec<usize> = listing
        .lines()
        .filter(|l| l.starts_with("-A "))
        .enumerate()
        .filter(|(_, l)| l.trim_end() == jump)
        .map(|(i, _)| i + 1)
        .collect();
    dup_jump_deletes(hook, nums)
}

/// `-D` commands for every jump in `nums` (rule numbers, ascending) but
/// the first, highest number first.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn dup_jump_deletes(hook: &str, nums: Vec<usize>) -> Vec<Vec<String>> {
    nums.into_iter()
        .skip(1)
        .rev()
        .map(|n| strings(&["-D", hook, &n.to_string()]))
        .collect()
}

/// `iptables -L` arguments whose output `iptables_listed_rules` reads.
/// Every iptables has them, unlike `-S` (1.4.1) and `-C` (1.4.11).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_list_args(chain: &str) -> Vec<String> {
    strings(&["-L", chain, "-n", "-v", "--line-numbers"])
}

/// Rule numbers of the rules in an `iptables_list_args` listing that send
/// every packet to `target`: no protocol, interface, address or match.
/// Old ip6tables leaves the `opt` column blank, so `--` is not counted on.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_listed_rules(listing: &str, target: &str) -> Vec<usize> {
    let any = |a: &str| a == "0.0.0.0/0" || a == "::/0";
    listing
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let num: usize = f.first()?.parse().ok()?;
            // num pkts bytes target, then the rest of the rule.
            if f.get(3) != Some(&target) {
                return None;
            }
            let rest: Vec<&str> = f[4..].iter().copied().filter(|t| *t != "--").collect();
            let plain = rest.len() == 5
                && (rest[0] == "all" || rest[0] == "0")
                && rest[1] == "*"
                && rest[2] == "*"
                && any(rest[3])
                && any(rest[4]);
            plain.then_some(num)
        })
        .collect()
}

/// Inverse of `iptables_hook_cmds`: each removes one jump, so `release`
/// repeats it until it fails.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_unhook_cmds() -> Vec<Vec<String>> {
    IPT_HOOKS
        .iter()
        .map(|h| strings(&["-D", h, "-j", IPT_CHAIN]))
        .collect()
}

/// Empty and delete the isolation chain.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_teardown_cmds() -> Vec<Vec<String>> {
    vec![strings(&["-F", IPT_CHAIN]), strings(&["-X", IPT_CHAIN])]
}

/// Addresses and networks, without those inside another one.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn without_overlap(allow: &[String]) -> Vec<String> {
    let parse = |a: &str| -> Option<(IpAddr, u32)> {
        let (ip, len) = match a.split_once('/') {
            Some((ip, len)) => (ip.parse().ok()?, len.parse().ok()?),
            None => {
                let ip: IpAddr = a.parse().ok()?;
                (ip, if ip.is_ipv4() { 32 } else { 128 })
            }
        };
        Some((ip, len))
    };
    let bits = |ip: &IpAddr| match ip {
        IpAddr::V4(v) => (u32::from(*v) as u128) << 96,
        IpAddr::V6(v) => u128::from(*v),
    };
    let inside = |a: &str, net: &str| match (parse(a), parse(net)) {
        (Some((ip, l)), Some((nip, nl))) if ip.is_ipv4() == nip.is_ipv4() && nl <= l => {
            let mask = if nl == 0 { 0 } else { u128::MAX << (128 - nl) };
            bits(&ip) & mask == bits(&nip) & mask
        }
        _ => false,
    };
    let mut out: Vec<String> = Vec::new();
    for (i, a) in allow.iter().enumerate() {
        let covered = allow.iter().enumerate().any(|(j, n)| {
            // Equal entries: the first one stays.
            j != i && inside(a, n) && (!inside(n, a) || j < i)
        });
        if !covered {
            out.push(a.clone());
        }
    }
    out
}

/// nftables ruleset for hosts without iptables: same policy as the
/// iptables chain, in a table of its own that `release` deletes. Loaded as one
/// transaction that replaces whatever an earlier isolation left. (`fwd` is a
/// word of the language, so the chains have names of their own.)
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn nft_script(allow: &Allow, dhcp: &[String]) -> String {
    // nft refuses a set with overlapping entries.
    let limited = &without_overlap(&allow.limited);
    let allow_full = &without_overlap(&allow.full);
    let (v4, v6) = (
        family(allow_full, false).join(", "),
        family(allow_full, true).join(", "),
    );
    // IPv6 neighbour/router discovery stays on the local link; see ND_TYPES.
    let nd = "icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept; ";
    // DHCP renewal; see iptables_dhcp_rules (chain tvx_fwd has no such rule).
    let mut dhcp_in = String::from(
        "ip daddr 255.255.255.255 udp sport 67 udp dport 68 accept; ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept; ",
    );
    let mut dhcp_out = String::from(
        "ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept; ip6 daddr { ff02::1:2, fe80::/10 } udp sport 546 udp dport 547 accept; ",
    );
    for s in dhcp {
        dhcp_in.push_str(&format!(
            "ip saddr {} udp sport 67 udp dport 68 accept; ",
            s
        ));
        dhcp_out.push_str(&format!(
            "ip daddr {} udp sport 68 udp dport 67 accept; ",
            s
        ));
    }
    let mut rules_in = format!("iif \"lo\" accept; {}{}", nd, dhcp_in);
    let mut rules_out = format!("oif \"lo\" accept; {}{}", nd, dhcp_out);
    if !v4.is_empty() {
        rules_in.push_str(&format!("ip saddr {{ {} }} accept; ", v4));
        rules_out.push_str(&format!("ip daddr {{ {} }} accept; ", v4));
    }
    if !v6.is_empty() {
        rules_in.push_str(&format!("ip6 saddr {{ {} }} accept; ", v6));
        rules_out.push_str(&format!("ip6 daddr {{ {} }} accept; ", v6));
    }
    if allow.has_limited() {
        let ports = allow.port_list();
        for (fam, ip) in [(false, "ip"), (true, "ip6")] {
            let set = family(limited, fam).join(", ");
            if set.is_empty() {
                continue;
            }
            rules_in.push_str(&format!(
                "{ip} saddr {{ {set} }} tcp dport {{ {ports} }} accept; "
            ));
            rules_out.push_str(&format!(
                "{ip} daddr {{ {set} }} tcp sport {{ {ports} }} accept; "
            ));
        }
    }
    format!(
        "table inet {t}\ndelete table inet {t}\ntable inet {t} {{\n chain tvx_in {{ type filter hook input priority -300; policy drop; {i} }}\n chain tvx_out {{ type filter hook output priority -300; policy drop; {o} }}\n chain tvx_fwd {{ type filter hook forward priority -300; policy drop; }}\n}}\n",
        t = NFT_TABLE,
        i = rules_in,
        o = rules_out
    )
}

/// `nft` arguments that undo `nft_script`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn nft_release_args() -> Vec<String> {
    strings(&["delete", "table", "inet", NFT_TABLE])
}

/// pf ruleset: loopback untouched, the allowed addresses pass (pf is
/// last-match-wins, so they are `quick`), everything else is dropped.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn pf_rules(allow: &Allow) -> String {
    let mut rules = String::from("set skip on lo0\nblock drop all\n");
    if !allow.full.is_empty() {
        let table = allow.full.join(", ");
        rules.push_str(&format!(
            "pass out quick to {{ {t} }} keep state\npass in quick from {{ {t} }} keep state\n",
            t = table
        ));
    }
    if allow.has_limited() {
        // Replies go out through the state the inbound rule keeps.
        rules.push_str(&format!(
            "pass in quick proto tcp from {{ {} }} to any port {{ {} }} keep state\n",
            allow.limited.join(", "),
            allow.port_list()
        ));
    }
    rules
}

/// netsh commands adding the allow rules for isolation (none when nothing
/// is allowed).
#[cfg_attr(not(windows), allow(dead_code))]
fn netsh_allow_cmds(allow: &Allow) -> Vec<Vec<String>> {
    let mut v: Vec<Vec<String>> = Vec::new();
    if !allow.full.is_empty() {
        let ips = format!("remoteip={}", allow.full.join(","));
        v.extend(
            [("TripvexIsolateOut", "out"), ("TripvexIsolateIn", "in")]
                .iter()
                .map(|(name, dir)| {
                    vec![
                        "advfirewall".to_string(),
                        "firewall".to_string(),
                        "add".to_string(),
                        "rule".to_string(),
                        format!("name={}", name),
                        format!("dir={}", dir),
                        "action=allow".to_string(),
                        ips.clone(),
                    ]
                }),
        );
    }
    if allow.has_limited() {
        // The Windows firewall lets the replies of an allowed connection out.
        v.push(vec![
            "advfirewall".to_string(),
            "firewall".to_string(),
            "add".to_string(),
            "rule".to_string(),
            "name=TripvexIsolateJumpHosts".to_string(),
            "dir=in".to_string(),
            "action=allow".to_string(),
            "protocol=tcp".to_string(),
            format!("localport={}", allow.port_list()),
            format!("remoteip={}", allow.limited.join(",")),
        ]);
    }
    v
}

/// netsh commands that switch every profile to block in both directions.
/// All must succeed for isolation to count.
#[cfg_attr(not(windows), allow(dead_code))]
fn netsh_block_cmds() -> Vec<Vec<String>> {
    vec![
        strings(&["advfirewall", "set", "allprofiles", "state", "on"]),
        strings(&[
            "advfirewall",
            "set",
            "allprofiles",
            "firewallpolicy",
            "blockinbound,blockoutbound",
        ]),
    ]
}

/// The firewall policy from before isolation, for `release`.
#[cfg_attr(not(windows), allow(dead_code))]
const WFW_BACKUP: &str = "firewall-backup.wfw";

/// What to do about `WFW_BACKUP` before isolating.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
enum WfwBackup {
    /// Save the policy in force, in place of any older backup.
    Save,
    /// The host is isolated already: the backup has the policy from before.
    Keep,
    /// The host is isolated already and its backup is gone. The policy in
    /// force is the isolated one, so there is nothing worth saving.
    Lost,
}

/// `ours`: the isolation rules are in the firewall. `already`: isolation is
/// recorded in the state. Pure.
#[cfg_attr(not(windows), allow(dead_code))]
fn wfw_backup(ours: bool, already: bool, exists: bool) -> WfwBackup {
    match (ours, already, exists) {
        (true, _, true) | (_, true, true) => WfwBackup::Keep,
        (true, _, false) => WfwBackup::Lost,
        (false, _, _) => WfwBackup::Save,
    }
}

/// Are the isolation rules in the Windows firewall? (`show rule` fails when
/// no rule has the name; it finds disabled rules as well.)
#[cfg_attr(not(windows), allow(dead_code))]
fn netsh_ours(netsh: &mut dyn FnMut(&[String]) -> bool) -> bool {
    ["TripvexIsolateOut", "TripvexIsolateJumpHosts"]
        .iter()
        .any(|n| {
            let mut a = strings(&["advfirewall", "firewall", "show", "rule"]);
            a.push(format!("name={}", n));
            netsh(&a)
        })
}

#[cfg_attr(not(windows), allow(dead_code))]
fn netsh_file(verb: &str, file: &std::path::Path) -> Vec<String> {
    let mut a = strings(&["advfirewall", verb]);
    a.push(file.to_string_lossy().into_owned());
    a
}

/// Isolate with the Windows firewall. `netsh` runs one command.
#[cfg_attr(not(windows), allow(dead_code))]
fn netsh_isolate(
    allow: &Allow,
    state_dir: &std::path::Path,
    already: bool,
    netsh: &mut dyn FnMut(&[String]) -> bool,
) -> Vec<String> {
    let backup = state_dir.join(WFW_BACKUP);
    let plan = wfw_backup(netsh_ours(netsh), already, backup.exists());
    match plan {
        WfwBackup::Save => {
            // Under a temp name: an export that is cut short must not pass
            // for a backup. netsh does not overwrite a file.
            let tmp = state_dir.join("firewall-backup.new.wfw");
            let _ = std::fs::remove_file(&tmp);
            if !netsh(&netsh_file("export", &tmp)) || std::fs::rename(&tmp, &backup).is_err() {
                let _ = std::fs::remove_file(&tmp);
                crate::error!("could not back up the firewall policy; refusing to modify it");
                return Vec::new();
            }
        }
        WfwBackup::Keep => {}
        WfwBackup::Lost => crate::error!(
            "this host is isolated, but the firewall policy from before is gone ({}): `release` will not be able to restore it",
            backup.display()
        ),
    }
    let _ = netsh(&strings(&[
        "advfirewall",
        "firewall",
        "set",
        "rule",
        "name=all",
        "new",
        "enable=no",
    ]));
    for c in netsh_allow_cmds(allow) {
        let _ = netsh(&c);
    }
    if netsh_block_cmds().iter().all(|c| netsh(c)) {
        return vec!["windows-firewall".to_string()];
    }
    // Back to how it was. A host that was isolated before stays so: its
    // backup would reconnect it.
    if plan == WfwBackup::Save {
        if netsh(&netsh_file("import", &backup)) {
            let _ = std::fs::remove_file(&backup);
        } else {
            crate::error!("the firewall policy could not be put back: run `tripvex-agent release`");
        }
    }
    Vec::new()
}

/// Undo `netsh_isolate`. Returns a note, and whether the host is still
/// isolated (so that the release can be tried again).
#[cfg_attr(not(windows), allow(dead_code))]
fn netsh_release(
    state_dir: &std::path::Path,
    netsh: &mut dyn FnMut(&[String]) -> bool,
) -> (String, bool) {
    let backup = state_dir.join(WFW_BACKUP);
    if !backup.exists() {
        return (
            "no saved firewall policy could be restored; review Windows Firewall manually".into(),
            false,
        );
    }
    if !netsh(&netsh_file("import", &backup)) {
        return (
            format!(
                "the saved Windows Firewall policy could not be restored: try the release again, or run `netsh advfirewall import \"{}\"` as Administrator",
                backup.display()
            ),
            true,
        );
    }
    let _ = std::fs::remove_file(&backup);
    if netsh_ours(netsh) {
        // Agents up to 0.4.3 saved the isolated policy over the original
        // when they isolated a host twice.
        return (
            "the network could not be reconnected: the saved Windows Firewall policy was itself the isolated one. Import a backup of your own, or run `netsh advfirewall reset` as Administrator (Windows defaults; your own rules are lost)".into(),
            true,
        );
    }
    ("restored the saved Windows Firewall policy".into(), false)
}

/// Interfaces that isolation took down ("link-down:<dev>" methods).
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
fn downed_interfaces(methods: &[String]) -> Vec<&str> {
    methods
        .iter()
        .filter_map(|m| m.strip_prefix("link-down:"))
        .collect()
}

#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
fn run_args(prog: &str, args: &[String]) -> bool {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    cmd_ok(prog, &a)
}

/// Run a firewall tool, also trying the sbin directories in case PATH lacks
/// them. Isolation and release both use this so release can always undo
/// what isolation did.
#[cfg(target_os = "linux")]
fn fw_run(bin: &str, args: &[String]) -> bool {
    // Wait for the firewall lock where that is supported (not before
    // iptables 1.4.20), so a busy firewall is not taken for a missing one.
    let mut waiting = strings(&["-w", "5"]);
    waiting.extend(args.iter().cloned());
    run_args(bin, &waiting)
        || run_args(bin, args)
        || run_args(&format!("/sbin/{}", bin), args)
        || run_args(&format!("/usr/sbin/{}", bin), args)
}

/// Cut the host off the network. Returns the methods that were applied
/// (empty = nothing worked).
#[cfg(target_os = "linux")]
fn isolate(allow: &Allow, state_dir: &std::path::Path, _already: bool) -> Vec<String> {
    let mut methods = Vec::new();
    let dhcp = dhcp_servers();
    if iptables_isolate("iptables", &allow.family(false), &dhcp) {
        methods.push("iptables".to_string());
        if std::path::Path::new("/proc/net/if_inet6").exists() {
            const OFF: &str = "/proc/sys/net/ipv6/conf/all/disable_ipv6";
            let already = crate::util::read_lossy(OFF).is_some_and(|v| v.trim() == "1");
            if iptables_isolate("ip6tables", &allow.family(true), &dhcp) {
                methods.push("ip6tables".to_string());
            } else if already {
                // Off before us: nothing to cut, and nothing to turn on later.
            } else if std::fs::write(OFF, "1").is_ok() {
                methods.push("ipv6-disabled".to_string());
            } else {
                methods.push(IPV6_OPEN.to_string());
            }
        }
        return methods;
    }
    // nftables-only hosts.
    let script = nft_script(allow, &dhcp);
    let file = state_dir.join("isolate.nft");
    if crate::util::write_private(&file, script.as_bytes()).is_ok()
        && cmd_ok("nft", &["-f", &file.to_string_lossy()])
    {
        methods.push("nftables".to_string());
        return methods;
    }
    // Last resort: take every non-loopback interface down. This also cuts
    // the path to the Tripvex server; spooled alerts go out after release.
    let mut any = false;
    // Taking an interface down also loses the routes through it.
    for fam in ["-4", "-6"] {
        if let Some(t) = crate::util::cmd_stdout("ip", &[fam, "route", "show", "default"]) {
            methods.extend(default_routes(fam, &t));
        }
    }
    // Only what is up: `release` brings up what was taken down.
    for name in up_interfaces() {
        if cmd_ok("ip", &["link", "set", "dev", &name, "down"])
            || cmd_ok("ifconfig", &[&name, "down"])
            || cmd_ok("/sbin/ifconfig", &[&name, "down"])
        {
            any = true;
            methods.push(format!("link-down:{}", name));
        }
    }
    if !any {
        methods.clear();
        if std::path::Path::new("/sys/class/net/lo").exists() && up_interfaces().is_empty() {
            // Nothing left to take down: cut off already.
            methods.push(ALL_DOWN.to_string());
        }
    }
    methods
}

#[cfg(target_os = "linux")]
fn iptables_isolate(bin: &str, allow: &Allow, dhcp: &[String]) -> bool {
    let run = |args: &[String]| fw_run(bin, args);
    let _ = run(&strings(&["-N", IPT_CHAIN]));
    if !run(&strings(&["-F", IPT_CHAIN])) {
        return false;
    }
    let v6 = bin.ends_with("ip6tables");
    let mut rules = iptables_family_rules(allow, v6);
    let drop = rules.pop();
    let mut ok = rules.iter().all(|r| {
        if run(r) {
            return true;
        }
        let Some(plain) = without_addrtype(r) else {
            return false;
        };
        let addr = r.get(3).map(|s| s.as_str()).unwrap_or("?");
        crate::warn!(
            "{} has no address-type match: allowing {} in both directions",
            bin,
            addr
        );
        run(&plain)
    });
    // Not worth failing for: `addrtype` may be missing.
    for r in iptables_dhcp_rules(v6, dhcp) {
        let _ = run(&r);
    }
    ok &= drop.is_some_and(|d| run(&d));
    if !ok {
        for c in iptables_teardown_cmds() {
            let _ = run(&c);
        }
        return false;
    }
    for c in iptables_hook_cmds() {
        ok &= run(&c);
    }
    // A host isolated again keeps one jump per hook, not one per time.
    // Old iptables has no -S: its -L listing gives the rule numbers.
    if ok {
        for h in IPT_HOOKS {
            let dups = match fw_stdout(bin, &strings(&["-S", h])) {
                Some(listing) => iptables_dup_hook_cmds(h, &listing),
                None => fw_stdout(bin, &iptables_list_args(h))
                    .map(|l| dup_jump_deletes(h, iptables_listed_rules(&l, IPT_CHAIN)))
                    .unwrap_or_default(),
            };
            for c in dups {
                let _ = run(&c);
            }
        }
    }
    ok
}

/// Output of a firewall tool, found the way `fw_run` finds it.
#[cfg(target_os = "linux")]
fn fw_stdout(bin: &str, args: &[String]) -> Option<String> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut waiting = vec!["-w", "5"];
    waiting.extend(&a);
    crate::util::cmd_stdout(bin, &waiting)
        .or_else(|| crate::util::cmd_stdout(bin, &a))
        .or_else(|| crate::util::cmd_stdout(&format!("/sbin/{}", bin), &a))
        .or_else(|| crate::util::cmd_stdout(&format!("/usr/sbin/{}", bin), &a))
}

#[cfg(target_os = "macos")]
fn isolate(allow: &Allow, state_dir: &std::path::Path, _already: bool) -> Vec<String> {
    let rules = pf_rules(allow);
    let file = state_dir.join("isolate.pf.conf");
    if crate::util::write_private(&file, rules.as_bytes()).is_ok()
        && cmd_ok("/sbin/pfctl", &["-f", &file.to_string_lossy()])
    {
        // -E enables pf if needed; it reports failure when already enabled.
        let _ = cmd_ok("/sbin/pfctl", &["-E"]);
        // Drop states so established connections die immediately.
        let _ = cmd_ok("/sbin/pfctl", &["-F", "states"]);
        return vec!["pf".to_string()];
    }
    let mut methods = Vec::new();
    if let Some(list) = crate::util::cmd_stdout("/sbin/ifconfig", &["-l"]) {
        for name in list.split_whitespace().filter(|n| !n.starts_with("lo")) {
            if cmd_ok("/sbin/ifconfig", &[name, "down"]) {
                methods.push(format!("link-down:{}", name));
            }
        }
    }
    methods
}

#[cfg(windows)]
fn isolate(allow: &Allow, state_dir: &std::path::Path, already: bool) -> Vec<String> {
    netsh_isolate(allow, state_dir, already, &mut |a| run_args("netsh", a))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn isolate(_allow: &Allow, _state_dir: &std::path::Path, _already: bool) -> Vec<String> {
    Vec::new()
}

/// Is every isolation method that was applied still in force?
#[cfg(target_os = "linux")]
fn isolation_intact(methods: &[String]) -> bool {
    methods.iter().all(|m| match m.as_str() {
        "iptables" | "ip6tables" => {
            IPT_HOOKS.iter().all(|h| iptables_has_rule(m, h, IPT_CHAIN))
                && iptables_has_rule(m, IPT_CHAIN, "DROP")
        }
        "nftables" => run_args("nft", &strings(&["list", "table", "inet", NFT_TABLE])),
        "ipv6-disabled" => crate::util::read_lossy("/proc/sys/net/ipv6/conf/all/disable_ipv6")
            .is_some_and(|v| v.trim() == "1"),
        // Every interface, also one that was not up at the time.
        m if m == ALL_DOWN || m.starts_with("link-down:") => up_interfaces().is_empty(),
        _ => true,
    })
}

/// Does `chain` hold a rule that sends every packet to `target`? Old
/// iptables has no -C (before 1.4.11) and fails it as an unknown option,
/// which must not read as isolation gone: that re-isolated such a host
/// every pass and stacked up jumps. Its listing is read instead.
#[cfg(target_os = "linux")]
fn iptables_has_rule(bin: &str, chain: &str, target: &str) -> bool {
    fw_run(bin, &strings(&["-C", chain, "-j", target]))
        || fw_stdout(bin, &iptables_list_args(chain))
            .is_some_and(|l| !iptables_listed_rules(&l, target).is_empty())
}

/// Interfaces, other than loopback, that are up.
#[cfg(target_os = "linux")]
fn up_interfaces() -> Vec<String> {
    up_interfaces_in(std::path::Path::new("/sys/class/net"))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn up_interfaces_in(dir: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name() != "lo")
        // (No flags: not an interface, such as "bonding_masters".)
        .filter(|e| {
            crate::util::read_lossy(e.path().join("flags")).is_some_and(|f| interface_is_up(&f))
        })
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect()
}

/// `/sys/class/net/<if>/flags`: is the interface up (IFF_UP)?
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn interface_is_up(flags: &str) -> bool {
    let hex = flags.trim().trim_start_matches("0x");
    u32::from_str_radix(hex, 16).map_or(true, |f| f & 1 == 1)
}

/// Default routes as `ip route` shows them, as method entries. Routes learned
/// from router advertisements come back by themselves.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn default_routes(family: &str, shown: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut inside = false;
    for l in shown.lines() {
        let t = l.trim();
        if t.starts_with("nexthop ") {
            // A further line of a route over several ways.
            if let (true, Some(last)) = (inside, out.last_mut()) {
                last.push(' ');
                last.push_str(t);
            }
            continue;
        }
        inside = t.starts_with("default ") && !t.contains(" proto ra");
        if inside {
            out.push(format!("route:{} {}", family, t));
        }
    }
    out
}

/// The `ip` arguments that put a saved route back.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn route_args(method: &str) -> Option<Vec<String>> {
    let mut words = method.strip_prefix("route:")?.split_whitespace();
    let mut v = strings(&[words.next()?, "route", "replace"]);
    // What only describes the route's state is not accepted back.
    while let Some(w) = words.next() {
        match w {
            "linkdown" | "dead" => {}
            "expires" | "error" => {
                let _ = words.next();
            }
            w => v.push(w.to_string()),
        }
    }
    Some(v)
}

/// Every interface is down (taken down by an earlier isolation, say).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const ALL_DOWN: &str = "all-interfaces-down";

/// Interfaces and routes remembered for `release`, at most.
const MAX_UNDO: usize = 256;

/// IPv4 is cut, IPv6 could not be.
const IPV6_OPEN: &str = "ipv6-open";

/// Applying isolation again finds what it changed the first time already
/// changed (IPv6 off, links down): `release` must still undo that.
fn carry_over(before: &[String], now: Vec<String>) -> Vec<String> {
    carry_over_with(before, now, |dev| {
        std::path::Path::new(&format!("/sys/class/net/{}/device", dev)).exists()
    })
}

/// `carry_over`, with how to tell a hardware interface (`physical`).
fn carry_over_with(
    before: &[String],
    mut now: Vec<String>,
    physical: impl Fn(&str) -> bool,
) -> Vec<String> {
    // The routes as they were at first: later ones may be anyone's.
    if before.iter().any(|m| m.starts_with("route:")) {
        now.retain(|m| !m.starts_with("route:"));
    }
    // Containers keep making interfaces; the first ones are the host's own,
    // and so is hardware, whenever it comes up.
    if before.len() >= MAX_UNDO {
        now.retain(|m| match m.strip_prefix("link-down:") {
            Some(dev) => before.contains(m) || physical(dev),
            None => true,
        });
    }
    for m in before {
        let undo = m == "ipv6-disabled" || m.starts_with("link-down:") || m.starts_with("route:");
        if undo && !now.contains(m) {
            now.push(m.clone());
        }
    }
    now
}

/// Should isolation that went missing be put back?
fn should_maintain(cfg: &Config, state: &State) -> bool {
    state.isolation_managed
        && !state.isolation.is_empty()
        && !cfg.response.dry_run
        && cfg.response.action == ResponseKind::Isolate
        // Never cut a host off from the server as well.
        && !state.server_ips.is_empty()
}

/// Keep an isolated host isolated: a reboot, a firewall reload or another
/// tool may have removed the rules. Returns true when they were put back.
pub fn maintain(cfg: &Config, state: &mut State) -> bool {
    #[cfg(target_os = "linux")]
    {
        if !should_maintain(cfg, state) || isolation_intact(&state.isolation) {
            return false;
        }
        let allow = Allow::new(state.server_ips.clone(), cfg);
        crate::warn!("isolation is no longer in force: applying it again");
        let methods = isolate(&allow, &cfg.agent.state_dir, true);
        if methods.is_empty() {
            crate::error!("isolation could NOT be re-applied");
            return false;
        }
        state.isolation = carry_over(&state.isolation, methods);
        state.touch();
        state.save();
        true
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = should_maintain(cfg, state);
        false
    }
}

/// Whether `release` left something undone (from its notes).
pub fn release_incomplete(notes: &[String]) -> bool {
    notes
        .iter()
        .any(|n| n.contains("could not") || n.starts_with("no saved firewall policy"))
}

/// Undo isolation (`tripvex-agent release`). Returns human-readable notes.
/// `keep_accounts`: reconnect the host, but leave locked accounts locked.
pub fn release(state: &mut State, state_dir: &std::path::Path, keep_accounts: bool) -> Vec<String> {
    let mut notes = Vec::new();
    let methods = std::mem::take(&mut state.isolation);
    state.isolation_managed = false;
    if methods.is_empty() {
        notes.push("no isolation recorded in state; attempting cleanup anyway".to_string());
    }
    #[cfg(target_os = "linux")]
    {
        for bin in ["iptables", "ip6tables"] {
            for c in iptables_unhook_cmds() {
                while fw_run(bin, &c) {}
            }
            if iptables_teardown_cmds().iter().all(|c| fw_run(bin, c)) {
                notes.push(format!("removed {} isolation chain", bin));
            }
        }
        if run_args("nft", &nft_release_args()) {
            notes.push("removed nftables isolation table".to_string());
        }
        if methods.iter().any(|m| m == "ipv6-disabled")
            && std::fs::write("/proc/sys/net/ipv6/conf/all/disable_ipv6", "0").is_ok()
        {
            notes.push("re-enabled IPv6".to_string());
        }
        for dev in downed_interfaces(&methods) {
            let up = cmd_ok("ip", &["link", "set", "dev", dev, "up"])
                || cmd_ok("ifconfig", &[dev, "up"]);
            notes.push(format!(
                "interface {} {}",
                dev,
                if up {
                    "brought up"
                } else {
                    "could not be brought up"
                }
            ));
        }
        for args in methods.iter().filter_map(|m| route_args(m)) {
            let ok = run_args("ip", &args);
            notes.push(format!(
                "route '{}' {}",
                args[3..].join(" "),
                if ok {
                    "restored"
                } else {
                    "could not be restored"
                }
            ));
        }
        let _ = state_dir;
    }
    #[cfg(target_os = "macos")]
    {
        if (methods.iter().any(|m| m == "pf") || methods.is_empty())
            && cmd_ok("/sbin/pfctl", &["-f", "/etc/pf.conf"])
        {
            notes.push("restored /etc/pf.conf packet filter rules".to_string());
        }
        for dev in downed_interfaces(&methods) {
            let up = cmd_ok("/sbin/ifconfig", &[dev, "up"]);
            notes.push(format!(
                "interface {} {}",
                dev,
                if up {
                    "brought up"
                } else {
                    "could not be brought up"
                }
            ));
        }
        let _ = state_dir;
    }
    #[cfg(windows)]
    {
        let (note, still) = netsh_release(state_dir, &mut |a| run_args("netsh", a));
        notes.push(note);
        if still && !methods.is_empty() {
            state.isolation = methods;
            state.isolation_managed = true;
        }
    }
    // After the network: this saves the state, which must not say that the host
    // is released before it is. (Somebody may stop this halfway.)
    for user in accounts_to_unlock(state) {
        if keep_accounts {
            notes.push(format!("account '{}' stays locked", user));
            continue;
        }
        if unlock_account(state, &user) {
            notes.push(format!(
                "account '{}' unlocked (set a new password before handing it back)",
                user
            ));
        } else {
            notes.push(format!(
                "account '{}' could not be unlocked automatically",
                user
            ));
        }
    }
    release::forget_released(state, !state.isolation.is_empty());
    state.save();
    notes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(action: ResponseKind) -> Config {
        let mut c = Config::default();
        c.response.action = action;
        c
    }

    /// A host as it is found on disk.
    fn host(arming: Option<Arming>, first_seen_ts: u64) -> State {
        let mut s = State::default();
        s.arming = arming;
        s.first_seen_ts = first_seen_ts;
        s
    }

    const NOW: u64 = 1_800_000_000;
    const DAY: u64 = 86_400;

    fn sit(now: u64) -> Situation {
        Situation {
            now,
            ..Situation::default()
        }
    }

    #[test]
    fn decisions() {
        let now = 1_000_000;
        let c = cfg(ResponseKind::Alert);
        assert_eq!(
            decide(&c, sit(now), Severity::Critical).response,
            ResponseKind::Alert
        );

        let c = cfg(ResponseKind::Shutdown);
        let a = decide(&c, sit(now), Severity::Critical);
        assert_eq!(
            (a.response, a.mode.as_str(), a.dry_run),
            (ResponseKind::Shutdown, "poweroff", false)
        );
        let alert_only = |s: Situation, sev| decide(&c, s, sev).response == ResponseKind::Alert;
        assert!(alert_only(sit(now), Severity::High), "below threshold");
        assert!(
            alert_only(
                Situation {
                    startup: true,
                    ..sit(now)
                },
                Severity::Critical
            ),
            "start-up scan"
        );
        assert!(
            alert_only(
                Situation {
                    last_response_ts: now - 60,
                    ..sit(now)
                },
                Severity::Critical
            ),
            "cooldown"
        );
        assert!(!alert_only(
            Situation {
                last_response_ts: now - 901,
                ..sit(now)
            },
            Severity::Critical
        ));
        assert!(
            alert_only(
                Situation {
                    test: true,
                    ..sit(now)
                },
                Severity::Critical
            ),
            "test alerts never act"
        );
        assert!(
            alert_only(
                Situation {
                    hold: Hold::NotArmed,
                    ..sit(now)
                },
                Severity::Critical
            ),
            "not armed"
        );

        let mut c = cfg(ResponseKind::Isolate);
        c.response.dry_run = true;
        c.response.min_severity = Severity::High;
        let a = decide(&c, sit(now), Severity::High);
        assert_eq!((a.response, a.dry_run), (ResponseKind::Isolate, true));
    }

    #[test]
    fn a_new_host_waits_to_be_armed_however_long_it_takes() {
        let c = cfg(ResponseKind::Isolate);
        for days in [0, 13, 14, 15, 4000] {
            let st = host(Some(Arming::Waiting), NOW - days * DAY);
            assert_eq!(arming_hold(&c, &st, NOW), Hold::NotArmed, "day {}", days);
        }
        let mut st = host(Some(Arming::Waiting), NOW);
        set_arming(&c, &mut st, true, "alice", NOW).unwrap();
        assert_eq!(arming_hold(&c, &st, NOW), Hold::None, "also on day 0");
    }

    #[test]
    fn auto_arms_when_the_days_are_over() {
        let mut c = cfg(ResponseKind::Isolate);
        c.response.arming = ArmingMode::Auto;
        let at = |now| arming_hold(&c, &host(Some(Arming::Waiting), NOW), now);
        let end = NOW + 14 * DAY;
        assert_eq!(at(NOW), Hold::Until(end));
        assert_eq!(at(end - 1), Hold::Until(end));
        assert_eq!(at(end), Hold::None);
        c.response.alert_only_days = u64::MAX;
        assert_eq!(review_ends(&c, 5), u64::MAX, "no overflow");
    }

    #[test]
    fn zero_days_means_armed_from_the_start() {
        for mode in [ArmingMode::Manual, ArmingMode::Auto] {
            let mut c = cfg(ResponseKind::Isolate);
            c.response.arming = mode;
            c.response.alert_only_days = 0;
            // Also when the state was lost, or written by an earlier version.
            for a in [Some(Arming::Waiting), None, Some(Arming::Armed)] {
                assert_eq!(arming_hold(&c, &host(a, 0), NOW), Hold::None);
            }
        }
    }

    #[test]
    fn disarm_wins_over_every_setting_until_arm() {
        for (mode, days) in [
            (ArmingMode::Manual, 14),
            (ArmingMode::Manual, 0),
            (ArmingMode::Auto, 14),
            (ArmingMode::Auto, 0),
        ] {
            let mut c = cfg(ResponseKind::Isolate);
            c.response.arming = mode;
            c.response.alert_only_days = days;
            let mut st = host(Some(Arming::Armed), NOW - 100 * DAY);
            set_arming(&c, &mut st, false, "alice", NOW).unwrap();
            assert_eq!(arming_hold(&c, &st, NOW), Hold::Disarmed);
            assert!(!settle_arming(&c, &mut st, NOW), "already settled");
            assert_eq!(arming_hold(&c, &st, NOW + 1000 * DAY), Hold::Disarmed);
            set_arming(&c, &mut st, true, "alice", NOW).unwrap();
            assert_eq!(arming_hold(&c, &st, NOW), Hold::None);
        }
    }

    #[test]
    fn hosts_armed_before_the_upgrade_stay_armed_and_no_others() {
        let c = cfg(ResponseKind::Isolate);
        let after = |c: &Config, first_seen: u64| {
            let mut st = host(None, first_seen);
            assert!(settle_arming(c, &mut st, NOW));
            st.arming
        };
        assert_eq!(after(&c, NOW - 14 * DAY), Some(Arming::Armed), "just over");
        assert_eq!(after(&c, NOW - 14 * DAY + 1), Some(Arming::Waiting));
        assert_eq!(after(&c, 0), Some(Arming::Waiting), "never ran");
        // Shut down and dry run were armed as well; "alert" never was.
        assert_eq!(
            after(&cfg(ResponseKind::Shutdown), NOW - 20 * DAY),
            Some(Arming::Armed)
        );
        assert_eq!(
            after(&cfg(ResponseKind::Alert), NOW - 20 * DAY),
            Some(Arming::Waiting)
        );
        let mut zero = c.clone();
        zero.response.alert_only_days = 0;
        assert_eq!(after(&zero, NOW), Some(Arming::Armed));
        // It stays: more days in the config do not disarm it.
        let mut st = host(None, NOW - 20 * DAY);
        settle_arming(&c, &mut st, NOW);
        let mut longer = c.clone();
        longer.response.alert_only_days = 90;
        assert_eq!(arming_hold(&longer, &st, NOW), Hold::None);
        // Inside its period: waits even after the period ends.
        let mut st = host(None, NOW - 13 * DAY);
        settle_arming(&c, &mut st, NOW);
        assert_eq!(arming_hold(&c, &st, NOW + 30 * DAY), Hold::NotArmed);
    }

    #[test]
    fn an_unset_clock_does_not_cost_a_host_its_arming() {
        let c = cfg(ResponseKind::Isolate);
        let mut st = host(None, NOW - 100 * DAY);
        assert!(!settle_arming(&c, &mut st, 60), "1970: not judged yet");
        assert_eq!(st.arming, None);
        assert_ne!(arming_hold(&c, &st, 60), Hold::None);
        assert!(settle_arming(&c, &mut st, NOW));
        assert_eq!(arming_hold(&c, &st, NOW), Hold::None);
    }

    /// A dead battery and no NTP yet: systemd starts the clock at its own
    /// build date, which looks sane but is years ago.
    #[test]
    fn a_clock_that_is_behind_does_not_cost_a_host_its_arming() {
        let c = cfg(ResponseKind::Isolate);
        let mut st = host(None, NOW - 100 * DAY);
        assert!(!settle_arming(&c, &mut st, NOW - 700 * DAY), "not judged");
        assert_ne!(arming_hold(&c, &st, NOW - 700 * DAY), Hold::None);
        assert!(settle_arming(&c, &mut st, NOW));
        assert_eq!(arming_hold(&c, &st, NOW), Hold::None);
    }

    /// Contained once while the clock was years ahead: the cooldown must not
    /// last until then.
    #[test]
    fn a_response_from_the_future_does_not_switch_containment_off() {
        let c = cfg(ResponseKind::Isolate);
        let at = |now, last_response_ts| {
            let s = Situation {
                last_response_ts,
                ..sit(now)
            };
            decide(&c, s, Severity::Critical).response
        };
        assert_eq!(at(NOW, NOW + 3000 * DAY), ResponseKind::Isolate);
        assert_eq!(at(NOW, NOW + 60), ResponseKind::Alert, "a small correction");
        assert_eq!(at(60, NOW), ResponseKind::Alert, "the clock is not set yet");
    }

    #[test]
    fn arming_that_cannot_be_saved_is_not_called_done() {
        let c = cfg(ResponseKind::Isolate);
        let d = std::env::temp_dir().join(format!("tripvex-unsaved-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        // Nowhere to write.
        let mut st = State::load(&d.join("gone"));
        for arm in [true, false] {
            let said = set_arming(&c, &mut st, arm, "alice", NOW).unwrap();
            assert!(said.contains("could NOT be saved"), "{}", said);
        }
    }

    #[test]
    fn arm_and_disarm_are_reported_once_each() {
        let c = cfg(ResponseKind::Isolate);
        let mut st = host(Some(Arming::Waiting), NOW);
        let f = finding("a", Severity::Critical);
        st.note_would_have([&f].into_iter(), NOW);
        let said = set_arming(&c, &mut st, true, "al\u{1b}ice", NOW).unwrap();
        assert!(said.starts_with("armed") && said.contains("isolates"));
        assert!(st.would_have.is_empty(), "reviewed");
        let said = set_arming(&c, &mut st, true, "alice", NOW).unwrap();
        assert!(said.starts_with("already armed"), "{}", said);
        assert_eq!(st.arming_reports.len(), 1);
        assert_eq!(st.arming_reports[0].by, "al?ice");
        st.isolation = vec!["iptables".into()];
        let said = set_arming(&c, &mut st, false, "bob", NOW).unwrap();
        assert!(said.contains("still isolated"), "{}", said);
        assert_eq!(st.arming_reports.len(), 2);
        // A host that only alerts has nothing to arm, and says so.
        let mut st = host(Some(Arming::Waiting), NOW);
        let e = set_arming(&cfg(ResponseKind::Alert), &mut st, true, "x", NOW).unwrap_err();
        assert!(e.contains("response.action"), "{}", e);
        assert_eq!(st.arming, Some(Arming::Waiting));
        assert!(st.arming_reports.is_empty());
    }

    fn finding(key: &str, sev: Severity) -> tripvex_common::Finding {
        tripvex_common::Finding::new("fim.sudoers", sev, "sudoers changed").key(key)
    }

    #[test]
    fn the_review_list_holds_what_would_have_contained_the_host() {
        let mut fs = vec![
            finding("a", Severity::Critical),
            finding("b", Severity::High),
            finding("c", Severity::Critical),
        ];
        fs[2].expected = true;
        let held = |hold| Situation { hold, ..sit(NOW) };
        let keys = |c: &Config, s: Situation, fs: &[tripvex_common::Finding]| {
            unheeded(c, s, fs)
                .iter()
                .map(|f| f.key.clone())
                .collect::<Vec<_>>()
        };
        let c = cfg(ResponseKind::Isolate);
        for h in [Hold::NotArmed, Hold::Disarmed, Hold::Until(NOW + 5)] {
            assert_eq!(keys(&c, held(h), &fs), ["fim.sudoers|a"]);
        }
        // Also while the action is only "alert", or a rehearsal.
        let alert = cfg(ResponseKind::Alert);
        assert_eq!(keys(&alert, sit(NOW), &fs), ["fim.sudoers|a"]);
        let mut dry = c.clone();
        dry.response.dry_run = true;
        assert_eq!(keys(&dry, sit(NOW), &fs), ["fim.sudoers|a"]);
        // Not what really acted, nor what never would.
        assert!(keys(&c, sit(NOW), &fs).is_empty());
        assert!(keys(&c, held(Hold::NotArmed), &fs[1..]).is_empty());
        for s in [
            Situation {
                startup: true,
                ..held(Hold::NotArmed)
            },
            Situation {
                test: true,
                ..held(Hold::NotArmed)
            },
        ] {
            assert!(keys(&c, s, &fs).is_empty());
        }
    }

    #[test]
    fn the_servers_machine_only_alerts() {
        for action in [ResponseKind::Isolate, ResponseKind::Shutdown] {
            let s = Situation {
                hold: Hold::ServerHost(Sign::Process),
                ..sit(NOW)
            };
            let a = decide(&cfg(action), s, Severity::Critical);
            assert_eq!(a.response, ResponseKind::Alert);
            assert!(a.reason.contains("contain_server_host"), "{}", a.reason);
        }
    }

    #[test]
    fn a_hypervisor_is_contained_unless_the_config_says_otherwise() {
        let mut c = cfg(ResponseKind::Isolate);
        let hold = hypervisor_hold(&c, || true);
        assert_eq!(hold, Hold::None);
        let a = decide(&c, Situation { hold, ..sit(NOW) }, Severity::Critical);
        assert_eq!(a.response, ResponseKind::Isolate);
        c.response.contain_hypervisor = false;
        assert_eq!(hypervisor_hold(&c, || false), Hold::None);
        let hold = hypervisor_hold(&c, || true);
        assert_eq!(hold, Hold::Hypervisor);
        for action in [ResponseKind::Isolate, ResponseKind::Shutdown] {
            let s = Situation { hold, ..sit(NOW) };
            let a = decide(&cfg(action), s, Severity::Critical);
            assert_eq!(a.response, ResponseKind::Alert);
            assert!(a.reason.contains("contain_hypervisor"), "{}", a.reason);
            // What it would have done is still kept for review.
            let f = [finding("a", Severity::Critical)];
            assert_eq!(unheeded(&cfg(action), s, &f).len(), 1);
        }
    }

    /// Of these, `maintain` must not cut the host off again.
    #[test]
    fn some_holds_are_about_the_machine_itself() {
        assert!(Hold::ServerHost(Sign::Recent).is_about_this_machine());
        assert!(Hold::Hypervisor.is_about_this_machine());
        for h in [Hold::None, Hold::NotArmed, Hold::Disarmed, Hold::Until(NOW)] {
            assert!(!h.is_about_this_machine(), "{:?}", h);
        }
    }

    #[test]
    fn heartbeats_say_whether_the_host_would_act() {
        let c = cfg(ResponseKind::Isolate);
        let st = host(Some(Arming::Waiting), NOW - 100 * DAY);
        assert!(would_act(&c, Hold::None));
        for h in [
            Hold::NotArmed,
            Hold::Disarmed,
            Hold::Until(NOW + 5),
            Hold::ServerHost(Sign::Url),
            Hold::Hypervisor,
        ] {
            assert!(!would_act(&c, h), "{:?}", h);
            // An older server must not read "armed" from it.
            assert!(alert_only_until(&c, &st, h, NOW) > NOW, "{:?}", h);
        }
        assert_eq!(alert_only_until(&c, &st, Hold::None, NOW), 0);
        assert_eq!(
            alert_only_until(&c, &st, Hold::Until(NOW + 5), NOW),
            NOW + 5
        );
        let mut dry = c.clone();
        dry.response.dry_run = true;
        assert!(!would_act(&dry, Hold::None));
        let alert = cfg(ResponseKind::Alert);
        assert!(!would_act(&alert, Hold::None));
        assert_eq!(alert_only_until(&alert, &st, Hold::NotArmed, NOW), 0);
    }

    #[test]
    fn the_isolation_method_is_named_before_it_is_needed() {
        assert_eq!(linux_method(true, || false), "iptables");
        assert_eq!(linux_method(false, || true), "nftables");
        assert!(linux_method(false, || false).contains("remote release will not work"));
    }

    #[test]
    fn account_cut_off_candidates_and_wording() {
        let c = Config::default();
        let f = |user: &str, sev| {
            tripvex_common::Finding::new("account.admin_added", sev, "x").ev("user", user)
        };
        let mut acc = std::collections::BTreeMap::new();
        acc.insert("mallory".to_string(), 1001u32);
        acc.insert("root".to_string(), 0);
        let got = lock_candidates_among(
            &c,
            &[
                f("mallory", Severity::Critical),
                f("root", Severity::Critical),
                f("Administrator", Severity::Critical),
                f("-rf", Severity::Critical),
                f("bad name;", Severity::Critical),
                f("lowsev", Severity::Medium),
                f("mallory", Severity::Critical),
            ],
            &acc,
            |_| false,
        );
        assert_eq!(got, vec!["mallory".to_string()]);
        let a = Action {
            response: ResponseKind::Isolate,
            ..Action::default()
        };
        let b = describe_blocked(&a, &["10.0.0.9".parse().unwrap()], &got);
        assert_eq!(b.len(), 2);
        assert!(b[0].contains("10.0.0.9") && b[1].contains("mallory"));
        assert!(describe_blocked(&Action::default(), &[], &got).is_empty());
    }

    #[test]
    fn dry_run_and_alert_do_nothing() {
        let c = cfg(ResponseKind::Shutdown);
        let mut st = State::default();
        let dry = Action {
            response: ResponseKind::Shutdown,
            mode: "poweroff".into(),
            dry_run: true,
            ..Action::default()
        };
        let cause = Cause {
            incident: "i1",
            title: "t",
        };
        execute(&c, &mut st, &dry, &[], &["someone".to_string()], &cause);
        execute(&c, &mut st, &Action::default(), &[], &[], &cause);
        assert_eq!(st.last_response_ts, 0);
        assert!(st.locked_accounts.is_empty());
    }

    // ------------------------------------------------------------ decide

    #[test]
    fn decide_gates_apply_in_order() {
        // A test alert never acts, even when every other gate is open.
        let c = cfg(ResponseKind::Isolate);
        let a = decide(
            &c,
            Situation {
                test: true,
                ..sit(10_000_000)
            },
            Severity::Critical,
        );
        assert_eq!(a.response, ResponseKind::Alert);
        assert!(a.reason.contains("test alert"), "{}", a.reason);
        // Below the threshold wins over the start-up and cooldown gates.
        let a = decide(
            &c,
            Situation {
                startup: true,
                last_response_ts: 9_999_999,
                ..sit(10_000_000)
            },
            Severity::High,
        );
        assert!(
            a.reason.contains("below response.min_severity"),
            "{}",
            a.reason
        );
        // Not being armed is reported before the start-up gate.
        let a = decide(
            &c,
            Situation {
                startup: true,
                hold: Hold::NotArmed,
                ..sit(10_000_000)
            },
            Severity::Critical,
        );
        assert!(
            a.reason
                .starts_with("not armed: review the alerts, then run `tripvex-agent arm`"),
            "{}",
            a.reason
        );
    }

    #[test]
    fn decide_cooldown_boundary() {
        let c = cfg(ResponseKind::Isolate);
        assert_eq!(c.response.cooldown_secs, 900);
        let at = |since: u64| {
            decide(
                &c,
                Situation {
                    last_response_ts: 1_000_000,
                    ..sit(1_000_000 + since)
                },
                Severity::Critical,
            )
            .response
        };
        assert_eq!(at(0), ResponseKind::Alert);
        assert_eq!(at(899), ResponseKind::Alert);
        assert_eq!(
            at(900),
            ResponseKind::Isolate,
            "cooldown is a half-open window"
        );
        // A response recorded in the future (clock stepped back) still holds
        // the cooldown instead of underflowing into "long ago".
        let a = decide(
            &c,
            Situation {
                last_response_ts: 2_000_000,
                ..sit(1_000_000)
            },
            Severity::Critical,
        );
        assert_eq!(a.response, ResponseKind::Alert);
        // Zero cooldown never holds.
        let mut c0 = c.clone();
        c0.response.cooldown_secs = 0;
        let a = decide(
            &c0,
            Situation {
                last_response_ts: 1_000_000,
                ..sit(1_000_000)
            },
            Severity::Critical,
        );
        assert_eq!(a.response, ResponseKind::Isolate);
    }

    #[test]
    fn decide_mode_only_for_shutdown_and_dry_run_carries_through() {
        let mut c = cfg(ResponseKind::Shutdown);
        c.response.shutdown_mode = "graceful".into();
        c.response.dry_run = true;
        let a = decide(&c, sit(1), Severity::Critical);
        assert_eq!(
            (a.response, a.mode.as_str(), a.dry_run),
            (ResponseKind::Shutdown, "graceful", true)
        );
        let mut c = cfg(ResponseKind::Isolate);
        c.response.shutdown_mode = "graceful".into();
        let a = decide(&c, sit(1), Severity::Critical);
        assert_eq!((a.response, a.mode.as_str()), (ResponseKind::Isolate, ""));
        assert!(a.blocked.is_empty() && a.accounts.is_empty());
        // Severity above the threshold acts as well as equal to it.
        let mut c = cfg(ResponseKind::Isolate);
        c.response.min_severity = Severity::Medium;
        assert_eq!(
            decide(&c, sit(1), Severity::High).response,
            ResponseKind::Isolate
        );
        assert_eq!(
            decide(&c, sit(1), Severity::Low).response,
            ResponseKind::Alert
        );
    }

    // --------------------------------------------------- lock candidates

    fn user_finding(user: &str, sev: Severity) -> tripvex_common::Finding {
        tripvex_common::Finding::new("auth.bruteforce_success", sev, "x").ev("user", user)
    }

    #[test]
    fn lock_candidates_never_include_superusers() {
        let c = Config::default();
        let uid0 = vec!["root".to_string(), "toor".to_string()];
        let got = select_lock_candidates(
            &c,
            &[
                user_finding("root", Severity::Critical),
                user_finding("ROOT", Severity::Critical),
                user_finding("administrator", Severity::Critical),
                user_finding("SYSTEM", Severity::Critical),
                user_finding("toor", Severity::Critical),
                user_finding("alice", Severity::Critical),
            ],
            &uid0,
        );
        assert_eq!(got, vec!["alice".to_string()]);
    }

    #[test]
    fn lock_candidates_reject_unsafe_names() {
        let c = Config::default();
        let long = "a".repeat(65);
        let ok64 = "b".repeat(64);
        let got = select_lock_candidates(
            &c,
            &[
                user_finding("", Severity::Critical),
                user_finding("-L", Severity::Critical),
                user_finding("--help", Severity::Critical),
                user_finding("a b", Severity::Critical),
                user_finding("x;reboot", Severity::Critical),
                user_finding("$(id)", Severity::Critical),
                user_finding("../etc", Severity::Critical),
                user_finding("bob\n", Severity::Critical),
                user_finding("m\u{fc}ller", Severity::Critical),
                user_finding(&long, Severity::Critical),
                user_finding(&ok64, Severity::Critical),
                user_finding("svc_web-1.prod", Severity::Critical),
                user_finding("WS01$", Severity::Critical),
            ],
            &[],
        );
        assert_eq!(got, vec![ok64, "svc_web-1.prod".into(), "WS01$".into()]);
    }

    #[test]
    fn lock_candidates_respect_config() {
        let mut c = Config::default();
        let fs = [
            user_finding("mallory", Severity::Critical),
            user_finding("svc-backup", Severity::Critical),
            tripvex_common::Finding::new("proc.attack_tool", Severity::Critical, "no user"),
        ];
        assert_eq!(
            select_lock_candidates(&c, &fs, &[]),
            vec!["mallory".to_string(), "svc-backup".to_string()]
        );
        // response.never_lock protects an account from the local response too.
        c.response.never_lock = vec!["SVC-Backup".into()];
        assert_eq!(
            select_lock_candidates(&c, &fs, &[]),
            vec!["mallory".to_string()]
        );
        // Only findings at or above response.min_severity name accounts.
        c.response.min_severity = Severity::High;
        let got = select_lock_candidates(
            &c,
            &[
                user_finding("medium", Severity::Medium),
                user_finding("high", Severity::High),
            ],
            &[],
        );
        assert_eq!(got, vec!["high".to_string()]);
        c.response.lock_account = false;
        assert!(select_lock_candidates(&c, &fs, &[]).is_empty());
        assert!(lock_candidates(&c, &fs).is_empty());
    }

    #[test]
    fn lock_candidates_protect_this_hosts_root() {
        // End to end with the real account list of the test machine: root
        // is uid 0 everywhere this runs and must never come back. Nor may
        // someone this host does not know (Linux; elsewhere the OS decides).
        let c = Config::default();
        let got = lock_candidates(
            &c,
            &[
                user_finding("root", Severity::Critical),
                user_finding("no-such-user-here", Severity::Critical),
            ],
        );
        if cfg!(target_os = "linux") {
            assert!(got.is_empty(), "{:?}", got);
        } else {
            assert_eq!(got, ["no-such-user-here"]);
        }
    }

    #[test]
    fn describe_blocked_variants() {
        let lock = vec!["mallory".to_string()];
        let iso = Action {
            response: ResponseKind::Isolate,
            dry_run: true,
            ..Action::default()
        };
        let b = describe_blocked(&iso, &[], &lock);
        assert!(b.iter().all(|l| l.starts_with("(dry run, not applied) ")));
        assert!(b[0].contains("Only the Tripvex server stays reachable"));
        let keep: Vec<IpAddr> = vec!["10.0.0.9".parse().unwrap(), "2001:db8::7".parse().unwrap()];
        let b = describe_blocked(
            &Action {
                dry_run: false,
                ..iso
            },
            &keep,
            &[],
        );
        assert_eq!(b.len(), 1);
        assert!(b[0].contains("(10.0.0.9, 2001:db8::7)"), "{}", b[0]);
        let off = Action {
            response: ResponseKind::Shutdown,
            ..Action::default()
        };
        let b = describe_blocked(&off, &keep, &lock);
        assert!(b[0].contains("powered off") && !b[0].contains("10.0.0.9"));
        assert!(b[1].contains("mallory"));
    }

    // ------------------------------------------------- isolation rules

    fn allow() -> Vec<String> {
        vec![
            "198.51.100.10".to_string(), // Tripvex server
            "2001:db8::10".to_string(),  // Tripvex server over IPv6
            "10.20.0.0/16".to_string(),  // response.isolate_allow jump hosts
            "fd00:1::/64".to_string(),
        ]
    }

    /// Addresses reachable on every port, as the Tripvex server is.
    fn full(v: Vec<String>) -> Allow {
        Allow {
            full: v,
            ..Allow::default()
        }
    }

    fn joined(cmds: &[Vec<String>]) -> Vec<String> {
        cmds.iter().map(|c| c.join(" ")).collect()
    }

    #[test]
    fn address_families_split_by_colon() {
        let a = allow();
        assert_eq!(family(&a, false), vec!["198.51.100.10", "10.20.0.0/16"]);
        assert_eq!(family(&a, true), vec!["2001:db8::10", "fd00:1::/64"]);
        assert!(family(&[], true).is_empty());
    }

    #[test]
    fn iptables_chain_allows_loopback_and_allowed_hosts_then_drops() {
        let v4 = family(&allow(), false);
        let rules = joined(&iptables_chain_rules(&v4));
        assert_eq!(
            rules,
            vec![
                "-A TRIPVEX_ISOLATE -i lo -j ACCEPT",
                "-A TRIPVEX_ISOLATE -o lo -j ACCEPT",
                "-A TRIPVEX_ISOLATE -s 198.51.100.10 -m addrtype --dst-type LOCAL -j ACCEPT",
                "-A TRIPVEX_ISOLATE -d 198.51.100.10 -m addrtype --src-type LOCAL -j ACCEPT",
                "-A TRIPVEX_ISOLATE -s 10.20.0.0/16 -m addrtype --dst-type LOCAL -j ACCEPT",
                "-A TRIPVEX_ISOLATE -d 10.20.0.0/16 -m addrtype --src-type LOCAL -j ACCEPT",
                "-A TRIPVEX_ISOLATE -j DROP",
            ]
        );
        // Without the direction check, a host inside 10.20.0.0/16 would pass
        // everything it sends ("-s 10.20.0.0/16") and everything sent to it.
        for r in &rules {
            if r.contains(" -s ") || r.contains(" -d ") {
                assert!(r.contains(" -m addrtype "), "{}", r);
            }
        }
        // For an ip6tables without addrtype: the plain rule.
        let plain = without_addrtype(&iptables_chain_rules(&v4)[2]).unwrap();
        assert_eq!(
            plain.join(" "),
            "-A TRIPVEX_ISOLATE -s 198.51.100.10 -j ACCEPT"
        );
        assert!(without_addrtype(&iptables_chain_rules(&v4)[0]).is_none());
        // Every address passed in is allowed in both directions, as a single
        // argument (no shell, so no splitting or injection).
        for cmd in iptables_chain_rules(&v4) {
            assert!(cmd.iter().all(|a| !a.contains(' ')));
        }
    }

    #[test]
    fn jump_hosts_reach_only_the_allowed_ports() {
        // The lab case: 10.77.0.1 is a jump host, the attack came through it
        // to a web app on port 80. Isolated, it may reach SSH and nothing else.
        let a = Allow {
            full: vec!["198.51.100.10".to_string(), "2001:db8::10".to_string()],
            limited: vec!["10.77.0.1".to_string(), "fd00:1::/64".to_string()],
            ports: vec![22, 2222],
        };
        let v4 = joined(&iptables_family_rules(&a.family(false), false));
        assert_eq!(
            v4,
            vec![
                "-A TRIPVEX_ISOLATE -i lo -j ACCEPT",
                "-A TRIPVEX_ISOLATE -o lo -j ACCEPT",
                "-A TRIPVEX_ISOLATE -s 198.51.100.10 -m addrtype --dst-type LOCAL -j ACCEPT",
                "-A TRIPVEX_ISOLATE -d 198.51.100.10 -m addrtype --src-type LOCAL -j ACCEPT",
                "-A TRIPVEX_ISOLATE -s 10.77.0.1 -p tcp --dport 22 -m addrtype --dst-type LOCAL -j ACCEPT",
                "-A TRIPVEX_ISOLATE -d 10.77.0.1 -p tcp --sport 22 -m addrtype --src-type LOCAL -j ACCEPT",
                "-A TRIPVEX_ISOLATE -s 10.77.0.1 -p tcp --dport 2222 -m addrtype --dst-type LOCAL -j ACCEPT",
                "-A TRIPVEX_ISOLATE -d 10.77.0.1 -p tcp --sport 2222 -m addrtype --src-type LOCAL -j ACCEPT",
                "-A TRIPVEX_ISOLATE -j DROP",
            ]
        );
        // No rule lets the jump host through without a port.
        for r in &v4 {
            if r.contains("10.77.0.1") {
                assert!(r.contains(" -p tcp --"), "{}", r);
            }
        }
        let v6 = joined(&iptables_family_rules(&a.family(true), true));
        assert!(v6.contains(&"-A TRIPVEX_ISOLATE -s fd00:1::/64 -p tcp --dport 22 -m addrtype --dst-type LOCAL -j ACCEPT".to_string()));
        assert!(v6.iter().all(|r| !r.contains("10.77.0.1")));
        assert_eq!(v6.last().unwrap(), "-A TRIPVEX_ISOLATE -j DROP");
        // Without addrtype (old ip6tables) the port stays.
        let plain = without_addrtype(&iptables_port_rules(&a)[0]).unwrap();
        assert_eq!(
            plain.join(" "),
            "-A TRIPVEX_ISOLATE -s 10.77.0.1 -p tcp --dport 22 -j ACCEPT"
        );

        let n = nft_script(&a, &[]);
        assert!(n.contains("ip saddr { 198.51.100.10 } accept;"), "{}", n);
        assert!(
            n.contains("ip saddr { 10.77.0.1 } tcp dport { 22,2222 } accept;"),
            "{}",
            n
        );
        assert!(
            n.contains("ip daddr { 10.77.0.1 } tcp sport { 22,2222 } accept;"),
            "{}",
            n
        );
        assert!(
            n.contains("ip6 saddr { fd00:1::/64 } tcp dport { 22,2222 } accept;"),
            "{}",
            n
        );
        assert!(!n.contains("{ 10.77.0.1 } accept"), "{}", n);

        let pf = pf_rules(&a);
        assert!(pf.contains("pass in quick proto tcp from { 10.77.0.1, fd00:1::/64 } to any port { 22,2222 } keep state\n"), "{}", pf);
        assert!(!pf.contains("pass out quick to { 10.77.0.1"), "{}", pf);

        let ns = joined(&netsh_allow_cmds(&a));
        assert_eq!(ns.len(), 3);
        assert_eq!(ns[2], "advfirewall firewall add rule name=TripvexIsolateJumpHosts dir=in action=allow protocol=tcp localport=22,2222 remoteip=10.77.0.1,fd00:1::/64");
        assert!(!ns[0].contains("10.77.0.1") && !ns[1].contains("10.77.0.1"));

        // No jump hosts: no port rules anywhere.
        let none = Allow {
            ports: vec![22],
            ..full(vec!["198.51.100.10".to_string()])
        };
        assert!(iptables_port_rules(&none).is_empty());
        assert!(!nft_script(&none, &[]).contains("tcp dport"));
        assert!(!pf_rules(&none).contains("proto tcp"));
        assert_eq!(netsh_allow_cmds(&none).len(), 2);
    }

    #[test]
    fn iptables_chain_with_nothing_allowed_is_loopback_only() {
        let rules = joined(&iptables_chain_rules(&[]));
        assert_eq!(rules.len(), 3);
        assert_eq!(rules.last().unwrap(), "-A TRIPVEX_ISOLATE -j DROP");
    }

    #[test]
    fn iptables_drop_is_last_and_established_is_not_exempt() {
        let rules = iptables_chain_rules(&allow());
        let last = rules.last().unwrap();
        assert_eq!(last, &strings(&["-A", IPT_CHAIN, "-j", "DROP"]));
        // Exactly one terminal DROP and nothing after it.
        assert_eq!(
            rules
                .iter()
                .filter(|r| r.contains(&"DROP".to_string()))
                .count(),
            1
        );
        // Open sessions to other hosts must die: no conntrack exemption.
        for r in &rules {
            let line = r.join(" ").to_ascii_uppercase();
            assert!(
                !line.contains("ESTABLISHED")
                    && !line.contains("CONNTRACK")
                    && !line.contains("STATE"),
                "{}",
                line
            );
        }
    }

    #[test]
    fn iptables_ipv6_addresses_only_reach_ip6tables() {
        // `isolate` feeds each binary its own family; check the split is
        // what each chain receives.
        let v4 = joined(&iptables_chain_rules(&family(&allow(), false)));
        let v6 = joined(&iptables_chain_rules(&family(&allow(), true)));
        assert!(v4.iter().all(|r| !r.contains(':')), "{:?}", v4);
        assert!(v6
            .iter()
            .any(|r| r
                == "-A TRIPVEX_ISOLATE -s 2001:db8::10 -m addrtype --dst-type LOCAL -j ACCEPT"));
        assert!(v6.iter().any(
            |r| r == "-A TRIPVEX_ISOLATE -d fd00:1::/64 -m addrtype --src-type LOCAL -j ACCEPT"
        ));
        assert!(v6.iter().all(|r| !r.contains("198.51.100.10")));
        assert_eq!(v6.last().unwrap(), "-A TRIPVEX_ISOLATE -j DROP");
    }

    #[test]
    fn iptables_hooks_cover_every_direction_first() {
        assert_eq!(
            joined(&iptables_hook_cmds()),
            vec![
                "-I INPUT 1 -j TRIPVEX_ISOLATE",
                "-I OUTPUT 1 -j TRIPVEX_ISOLATE",
                "-I FORWARD 1 -j TRIPVEX_ISOLATE",
            ]
        );
    }

    #[test]
    fn iptables_legacy_listing() {
        // iptables 1.3.5 (CentOS 5), re-isolated: two jumps, one bound to an
        // interface (shown only with -v) and one with a match.
        let v4 = "Chain INPUT (policy ACCEPT 47360 packets, 18M bytes)\n\
            num   pkts bytes target     prot opt in     out     source               destination\n\
            1       20  5517 TRIPVEX_ISOLATE  all  --  *      *       0.0.0.0/0            0.0.0.0/0\n\
            2        0     0 TRIPVEX_ISOLATE  all  --  eth0   *       0.0.0.0/0            0.0.0.0/0\n\
            3        0     0 ACCEPT     all  --  *      *       10.0.0.1             0.0.0.0/0\n\
            4       57 10948 TRIPVEX_ISOLATE  all  --  *      *       0.0.0.0/0            0.0.0.0/0\n\
            5        0     0 TRIPVEX_ISOLATE  tcp  --  *      *       0.0.0.0/0            0.0.0.0/0    tcp dpt:22\n";
        assert_eq!(iptables_listed_rules(v4, IPT_CHAIN), vec![1, 4]);
        assert_eq!(
            joined(&dup_jump_deletes(
                "INPUT",
                iptables_listed_rules(v4, IPT_CHAIN)
            )),
            vec!["-D INPUT 4"]
        );
        // The isolation chain's last rule, and a conditional DROP that is not it.
        let chain = "Chain TRIPVEX_ISOLATE (3 references)\n\
            num   pkts bytes target     prot opt in     out     source               destination\n\
            9        0     0 ACCEPT     udp  --  *      *       0.0.0.0/0            255.255.255.255     udp spt:68 dpt:67\n\
            10       0     0 DROP       all  --  *      *       0.0.0.0/0            10.0.0.0/8\n\
            11       0     0 DROP       all  --  *      *       0.0.0.0/0            0.0.0.0/0\n";
        assert_eq!(iptables_listed_rules(chain, "DROP"), vec![11]);
        assert!(iptables_listed_rules(chain, IPT_CHAIN).is_empty());
        // Old ip6tables: the opt column is blank.
        let v6 = "Chain INPUT (policy ACCEPT 0 packets, 0 bytes)\n\
            num   pkts bytes target     prot opt in     out     source               destination\n\
            1        0     0 TRIPVEX_ISOLATE  all      *      *       ::/0                 ::/0\n\
            2        0     0 DROP       all      *      *       ::/0                 ::/0\n";
        assert_eq!(iptables_listed_rules(v6, IPT_CHAIN), vec![1]);
        assert_eq!(iptables_listed_rules(v6, "DROP"), vec![2]);
        // No jump at all: isolation is gone.
        let empty = "Chain OUTPUT (policy ACCEPT 0 packets, 0 bytes)\n\
            num   pkts bytes target     prot opt in     out     source               destination\n";
        assert!(iptables_listed_rules(empty, IPT_CHAIN).is_empty());
    }

    #[test]
    fn iptables_reisolate_keeps_one_hook() {
        // Re-isolated twice: three jumps, the newest at the top.
        let listing = "-P INPUT ACCEPT\n\
            -A INPUT -j TRIPVEX_ISOLATE\n\
            -A INPUT -i docker0 -j ACCEPT\n\
            -A INPUT -j TRIPVEX_ISOLATE\n\
            -A INPUT -s 10.0.0.0/8 -j TRIPVEX_ISOLATE\n\
            -A INPUT -j TRIPVEX_ISOLATE\n";
        assert_eq!(
            joined(&iptables_dup_hook_cmds("INPUT", listing)),
            vec!["-D INPUT 5", "-D INPUT 3"]
        );
        // One jump (or none): nothing to remove.
        assert!(
            iptables_dup_hook_cmds("INPUT", "-P INPUT ACCEPT\n-A INPUT -j TRIPVEX_ISOLATE\n")
                .is_empty()
        );
        assert!(iptables_dup_hook_cmds("OUTPUT", "-P OUTPUT ACCEPT\n").is_empty());
        // Another hook's jumps are not this hook's.
        assert!(iptables_dup_hook_cmds("OUTPUT", listing).is_empty());
    }

    #[test]
    fn iptables_release_undoes_every_hook_and_the_chain() {
        let hooks = iptables_hook_cmds();
        let unhooks = iptables_unhook_cmds();
        assert_eq!(hooks.len(), unhooks.len());
        for (h, u) in hooks.iter().zip(&unhooks) {
            // "-I <hook> 1 -j CHAIN" is undone by "-D <hook> -j CHAIN".
            assert_eq!(h[0], "-I");
            assert_eq!(u[0], "-D");
            assert_eq!(h[1], u[1], "same built-in chain");
            assert_eq!(&h[3..], &u[2..], "same jump target");
        }
        // The chain itself is emptied before it is deleted (iptables
        // refuses to delete a non-empty chain).
        assert_eq!(
            joined(&iptables_teardown_cmds()),
            vec!["-F TRIPVEX_ISOLATE", "-X TRIPVEX_ISOLATE"]
        );
        // Every rule isolation added lives in that chain, so flushing it
        // removes all of them.
        for r in iptables_chain_rules(&allow()) {
            assert_eq!((r[0].as_str(), r[1].as_str()), ("-A", IPT_CHAIN));
        }
    }

    #[test]
    fn ipv6_isolation_keeps_neighbour_discovery() {
        let v6 = iptables_family_rules(&full(vec!["2001:db8::1".to_string()]), true);
        let text: Vec<String> = v6.iter().map(|r| r.join(" ")).collect();
        assert!(
            text.last().unwrap().ends_with("-j DROP"),
            "drop stays last: {:?}",
            text
        );
        for t in ND_TYPES {
            assert!(text.iter().any(|r| r.contains(t)), "{} allowed", t);
        }
        // Only discovery, never echo or anything that carries data.
        assert!(!text.iter().any(|r| r.contains("echo")));
        let v4 = iptables_family_rules(&full(vec!["192.0.2.1".to_string()]), false);
        assert!(!v4.iter().any(|r| r.join(" ").contains("icmpv6")));
        assert!(nft_script(&Allow::default(), &[]).contains("nd-neighbor-solicit"));
    }

    #[test]
    fn nft_script_mirrors_the_iptables_policy() {
        let s = nft_script(&full(allow()), &[]);
        // Created if need be, emptied and filled in one transaction.
        assert!(s.starts_with(
            "table inet tripvex_isolate\ndelete table inet tripvex_isolate\ntable inet tripvex_isolate {\n"
        ));
        // Words of the language cannot name a chain ("fwd" made every
        // nftables-only host fail to isolate).
        for word in ["in", "out", "fwd", "dup", "drop", "accept"] {
            assert!(!s.contains(&format!("chain {} ", word)), "{}", word);
        }
        let line = |chain: &str| {
            s.lines()
                .find(|l| l.trim_start().starts_with(&format!("chain {} ", chain)))
                .unwrap_or_else(|| panic!("no chain {} in {}", chain, s))
                .to_string()
        };
        let (cin, cout, fwd) = (line("tvx_in"), line("tvx_out"), line("tvx_fwd"));
        for c in [&cin, &cout, &fwd] {
            assert!(c.contains("priority -300; policy drop;"), "{}", c);
        }
        assert!(cin.contains("type filter hook input"));
        assert!(cout.contains("type filter hook output"));
        assert!(fwd.contains("type filter hook forward"));
        assert!(cin.contains("iif \"lo\" accept;"));
        assert!(cout.contains("oif \"lo\" accept;"));
        assert!(
            cin.contains("ip saddr { 198.51.100.10, 10.20.0.0/16 } accept;"),
            "{}",
            cin
        );
        assert!(
            cin.contains("ip6 saddr { 2001:db8::10, fd00:1::/64 } accept;"),
            "{}",
            cin
        );
        assert!(
            cout.contains("ip daddr { 198.51.100.10, 10.20.0.0/16 } accept;"),
            "{}",
            cout
        );
        assert!(
            cout.contains("ip6 daddr { 2001:db8::10, fd00:1::/64 } accept;"),
            "{}",
            cout
        );
        // Forwarding gets no exceptions, and nothing exempts open sessions.
        assert!(!fwd.contains("accept"));
        assert!(!s.contains("ct state"));
        // Braces balance, so nft parses one table.
        assert_eq!(s.matches('{').count(), s.matches('}').count());
    }

    #[test]
    fn nft_script_omits_empty_families() {
        let only_v4 = nft_script(&full(vec!["192.0.2.1".to_string()]), &[]);
        assert!(only_v4.contains("ip saddr { 192.0.2.1 } accept;"));
        assert!(!only_v4.contains("ip6 saddr {"));
        let none = nft_script(&Allow::default(), &[]);
        assert!(!none.contains("ip saddr") && !none.contains("ip daddr {"));
        assert!(none.contains("iif \"lo\" accept;"));
        // An empty set "{ }" would be a syntax error.
        assert!(!none.contains("{  }"));
    }

    #[test]
    fn nft_release_deletes_the_table_isolation_created() {
        let s = nft_script(&full(allow()), &[]);
        let rel = nft_release_args();
        assert_eq!(rel, strings(&["delete", "table", "inet", NFT_TABLE]));
        assert!(s.contains(&format!("\ntable {} {} {{", rel[2], rel[3])));
    }

    #[test]
    fn pf_rules_pass_allowed_hosts_both_ways_and_block_the_rest() {
        let r = pf_rules(&full(allow()));
        let lines: Vec<&str> = r.lines().collect();
        let t = "{ 198.51.100.10, 2001:db8::10, 10.20.0.0/16, fd00:1::/64 }";
        assert_eq!(
            lines,
            vec![
                "set skip on lo0",
                "block drop all",
                &format!("pass out quick to {} keep state", t),
                &format!("pass in quick from {} keep state", t),
            ]
        );
        // pf mixes families in one table, so IPv6 servers stay reachable.
        let none = pf_rules(&Allow::default());
        assert_eq!(none, "set skip on lo0\nblock drop all\n");
    }

    #[test]
    fn netsh_rules_allow_the_servers_in_and_out() {
        let a = vec!["198.51.100.10".to_string(), "2001:db8::10".to_string()];
        let cmds = joined(&netsh_allow_cmds(&full(a)));
        assert_eq!(
            cmds,
            vec![
                "advfirewall firewall add rule name=TripvexIsolateOut dir=out action=allow remoteip=198.51.100.10,2001:db8::10",
                "advfirewall firewall add rule name=TripvexIsolateIn dir=in action=allow remoteip=198.51.100.10,2001:db8::10",
            ]
        );
        assert!(
            netsh_allow_cmds(&Allow::default()).is_empty(),
            "no empty remoteip= rule"
        );
        let block = joined(&netsh_block_cmds());
        assert_eq!(
            block,
            vec![
                "advfirewall set allprofiles state on",
                "advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound",
            ]
        );
    }

    /// A Windows firewall: the policy in force, and commands that fail.
    struct FakeWfw {
        policy: String,
        fail: &'static str,
    }

    impl FakeWfw {
        fn run(&mut self, a: &[String]) -> bool {
            let line = a.join(" ");
            if !self.fail.is_empty() && line.contains(self.fail) {
                return false;
            }
            let file = std::path::Path::new(a.last().unwrap());
            if line.starts_with("advfirewall export") {
                // Like netsh: never over an existing file.
                !file.exists() && std::fs::write(file, &self.policy).is_ok()
            } else if line.starts_with("advfirewall import") {
                self.policy = std::fs::read_to_string(file).unwrap();
                true
            } else if line.contains("show rule") {
                self.policy.contains(a.last().unwrap().as_str())
            } else {
                self.policy.push_str(&format!("\n{}", line));
                true
            }
        }
    }

    fn wfw(name: &str) -> (std::path::PathBuf, Allow, FakeWfw) {
        let d = std::env::temp_dir().join(format!("tripvex-wfw-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let fw = FakeWfw {
            policy: "the user's own rules".into(),
            fail: "",
        };
        (d, full(vec!["198.51.100.10".to_string()]), fw)
    }

    #[test]
    fn windows_backup_is_only_taken_of_a_policy_that_is_not_ours() {
        use WfwBackup::*;
        assert_eq!(wfw_backup(false, false, false), Save, "first isolation");
        assert_eq!(wfw_backup(false, false, true), Save, "stale backup");
        assert_eq!(wfw_backup(true, true, true), Keep, "isolated again");
        assert_eq!(wfw_backup(true, false, true), Keep, "killed before saving");
        assert_eq!(wfw_backup(false, true, true), Keep, "no rules to go by");
        assert_eq!(wfw_backup(true, true, false), Lost);
        assert_eq!(wfw_backup(true, false, false), Lost);
        assert_eq!(wfw_backup(false, true, false), Save, "reset by hand");
    }

    #[test]
    fn windows_isolated_twice_is_still_released() {
        // Also when the agent was killed before it recorded the isolation.
        for already in [true, false] {
            let (d, allow, mut fw) = wfw(&format!("twice-{}", already));
            std::fs::write(d.join(WFW_BACKUP), "a stale policy").unwrap();
            assert!(!netsh_isolate(&allow, &d, false, &mut |a| fw.run(a)).is_empty());
            assert!(fw.policy.contains("blockoutbound"));
            assert!(!netsh_isolate(&allow, &d, already, &mut |a| fw.run(a)).is_empty());
            let (note, still) = netsh_release(&d, &mut |a| fw.run(a));
            assert_eq!(fw.policy, "the user's own rules");
            assert!(!still && !release_incomplete(&[note]));
            assert!(!d.join(WFW_BACKUP).exists());
            std::fs::remove_dir_all(&d).unwrap();
        }
    }

    #[test]
    fn windows_isolation_that_fails_leaves_the_host_as_it_was() {
        let (d, allow, mut fw) = wfw("fails");
        fw.fail = "export";
        assert!(netsh_isolate(&allow, &d, false, &mut |a| fw.run(a)).is_empty());
        assert_eq!(fw.policy, "the user's own rules", "no backup, no change");
        fw.fail = "firewallpolicy";
        assert!(netsh_isolate(&allow, &d, false, &mut |a| fw.run(a)).is_empty());
        assert_eq!(fw.policy, "the user's own rules");
        assert!(!d.join(WFW_BACKUP).exists());
        // Isolated before: it stays isolated, and can still be released.
        fw.fail = "";
        assert!(!netsh_isolate(&allow, &d, false, &mut |a| fw.run(a)).is_empty());
        fw.fail = "firewallpolicy";
        assert!(netsh_isolate(&allow, &d, true, &mut |a| fw.run(a)).is_empty());
        assert!(fw.policy.contains("blockoutbound"));
        fw.fail = "";
        netsh_release(&d, &mut |a| fw.run(a));
        assert_eq!(fw.policy, "the user's own rules");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn windows_release_that_fails_can_be_tried_again() {
        let (d, allow, mut fw) = wfw("retry");
        netsh_isolate(&allow, &d, false, &mut |a| fw.run(a));
        fw.fail = "import";
        let (note, still) = netsh_release(&d, &mut |a| fw.run(a));
        assert!(still && release_incomplete(&[note]));
        fw.fail = "";
        let (_, still) = netsh_release(&d, &mut |a| fw.run(a));
        assert!(!still);
        assert_eq!(fw.policy, "the user's own rules");
        // A backup that an older version overwrote is not called a success.
        netsh_isolate(&allow, &d, false, &mut |a| fw.run(a));
        std::fs::write(d.join(WFW_BACKUP), &fw.policy).unwrap();
        let (note, still) = netsh_release(&d, &mut |a| fw.run(a));
        assert!(still && note.contains("advfirewall reset"));
        assert!(release_incomplete(&[note]));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn release_restores_only_downed_interfaces() {
        let methods = vec![
            "iptables".to_string(),
            "ipv6-disabled".to_string(),
            "link-down:eth0".to_string(),
            "link-down:wlan0".to_string(),
        ];
        assert_eq!(downed_interfaces(&methods), vec!["eth0", "wlan0"]);
        assert!(downed_interfaces(&["pf".to_string()]).is_empty());
    }

    #[test]
    fn unlocking_restores_what_the_admin_had_set() {
        let shadow =
            "root:*:1:0:99999:7:::\nold:!$6$x:1:0:99999:7::19000:\nnew:$6$y:1:0:99999:7:::\n";
        assert_eq!(
            shadow_entry(shadow, "old"),
            Some(("!$6$x".into(), "19000".into()))
        );
        assert_eq!(shadow_entry(shadow, "ghost"), None);
        let p = crate::state::LockPrior {
            password_locked: true,
            expire: "19000".into(),
            incident: String::new(),
            ..Default::default()
        };
        assert_eq!(
            unlock_args("old", &p),
            ["-e", "19000", "old"],
            "a disabled account stays disabled"
        );
        assert_eq!(
            unlock_args("new", &Default::default()),
            ["-U", "-e", "", "new"]
        );
    }

    /// Only DHCP, only between its ports, and only with the servers known or
    /// on the local link: not a way out to just any address.
    #[test]
    fn dhcp_is_the_only_way_out() {
        let servers = vec!["10.0.0.53".to_string()];
        for (v6, servers) in [(false, &servers[..]), (false, &[]), (true, &servers[..])] {
            for r in iptables_dhcp_rules(v6, servers) {
                let r = format!("{} ", r.join(" "));
                assert!(r.contains("-p udp") && r.contains("--sport") && r.contains("--dport"));
                let known = r.contains(" 10.0.0.53 ") && r.contains("-type LOCAL ");
                let link = [
                    "-d 255.255.255.255 ",
                    "-d ff02::1:2 ",
                    "-d fe80::/10 ",
                    "-s fe80::/10 ",
                ];
                assert!(known || link.iter().any(|l| r.contains(l)), "{}", r);
            }
        }
        let n = nft_script(&Allow::default(), &servers);
        let line = |c: &str| n.lines().find(|l| l.contains(c)).unwrap().to_string();
        assert!(!line("chain tvx_fwd").contains("accept"));
        for (chain, word) in [("chain tvx_in", "addr"), ("chain tvx_out", "addr")] {
            for rule in line(chain).split(';').filter(|r| r.contains("udp")) {
                assert!(rule.contains(word), "to or from anyone: {}", rule);
            }
        }
        assert!(
            line("chain tvx_out").contains("ip daddr 10.0.0.53 udp sport 68 udp dport 67 accept")
        );
    }

    #[cfg(unix)]
    #[test]
    fn lease_files_cannot_hold_up_containment() {
        let d = std::env::temp_dir().join(format!("tripvex-lease-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let fifo = std::ffi::CString::new(d.join("fifo").to_string_lossy().as_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path in a directory this test owns.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        // A long file: the latest lease is at its end.
        let mut long = String::from("option dhcp-server-identifier 10.9.9.9;\n");
        long.push_str(&"# filler\n".repeat(40_000));
        long.push_str("option dhcp-server-identifier 10.0.0.1;\n");
        std::fs::write(d.join("long"), long).unwrap();
        // Old leases, listed in whatever order, do not push out the latest.
        let t = std::time::SystemTime::now();
        for i in 0..8u64 {
            let f = d.join(format!("z{}", 9 - i));
            std::fs::write(&f, format!("SERVER_ADDRESS=10.1.1.{}\n", i)).unwrap();
            let at = t - std::time::Duration::from_secs(1000 - i);
            std::fs::File::options()
                .write(true)
                .open(&f)
                .unwrap()
                .set_modified(at)
                .unwrap();
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let dir = d.to_string_lossy().to_string();
        std::thread::spawn(move || {
            tx.send(dhcp_servers_under(
                &[dir.as_str()],
                "x: dhcp_server_identifier = 10.2.2.2",
            ))
        });
        let got = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("hung on a FIFO");
        assert_eq!(got, ["10.1.1.6", "10.1.1.7", "10.0.0.1", "10.2.2.2"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn only_interfaces_count_as_interfaces() {
        let d = std::env::temp_dir().join(format!("tripvex-net-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for (name, flags) in [("eth0", "0x1003"), ("eth1", "0x1002"), ("lo", "0x9")] {
            std::fs::create_dir_all(d.join(name)).unwrap();
            std::fs::write(d.join(name).join("flags"), flags).unwrap();
        }
        std::fs::write(d.join("bonding_masters"), "bond0\n").unwrap();
        assert_eq!(up_interfaces_in(&d), ["eth0"]);
        let _ = std::fs::remove_dir_all(&d);
        // What is remembered for `release` has an end.
        let mut kept = vec!["link-down:eth0".to_string()];
        for i in 0..2000 {
            kept = carry_over(&kept, vec![format!("link-down:veth{}", i)]);
        }
        assert_eq!(kept.len(), MAX_UNDO);
        assert!(
            kept.iter().any(|m| m == "link-down:eth0"),
            "the first stays"
        );
        // A network card that comes up late is brought back by release too.
        let hw = |dev: &str| dev.starts_with("eth");
        let now = vec!["link-down:eth1".into(), "link-down:vethx".into()];
        let late = carry_over_with(&kept, now, hw);
        assert!(late.iter().any(|m| m == "link-down:eth1"));
        assert!(!late.iter().any(|m| m == "link-down:vethx"));
    }

    #[test]
    fn dhcp_servers_come_from_the_leases() {
        let networkd = "ADDRESS=10.0.0.9\nSERVER_ADDRESS=10.0.0.1\nNEXT_SERVER=10.0.0.7\n";
        let dhclient = "lease {\n  option dhcp-server-identifier 10.0.0.2;\n}\nlease {\n  option dhcp-server-identifier 10.0.0.3;\n}\n";
        assert_eq!(dhcp_servers_in(networkd), ["10.0.0.1"]);
        let nm = "DHCP4.OPTION[3]:dhcp_lease_time = 3600\nDHCP4.OPTION[4]:dhcp_server_identifier = 10.0.0.4\n";
        assert_eq!(dhcp_servers_in(nm), ["10.0.0.4"]);
        assert_eq!(dhcp_servers_in(dhclient), ["10.0.0.2", "10.0.0.3"]);
        for bad in [
            "SERVER_ADDRESS=0.0.0.0",
            "SERVER_ADDRESS=x -j ACCEPT",
            "SERVER_ADDRESS=255.255.255.255",
        ] {
            assert!(dhcp_servers_in(bad).is_empty(), "{}", bad);
        }
    }

    #[test]
    fn reapplied_isolation_still_undoes_everything() {
        let v = |l: &[&str]| -> Vec<String> { l.iter().map(|s| s.to_string()).collect() };
        assert_eq!(
            carry_over(&v(&["iptables", "ipv6-disabled"]), v(&["iptables"])),
            v(&["iptables", "ipv6-disabled"])
        );
        assert_eq!(
            carry_over(&v(&["link-down:eth0"]), v(&["iptables", "ip6tables"])),
            v(&["iptables", "ip6tables", "link-down:eth0"])
        );
        assert_eq!(
            carry_over(&v(&["ipv6-open", "nftables"]), v(&["iptables"])),
            v(&["iptables"])
        );
    }

    #[test]
    fn interfaces_down_can_be_undone_completely() {
        assert!(interface_is_up("0x1003\n") && !interface_is_up("0x1002\n"));
        assert!(interface_is_up("?"), "when in doubt, cut it");
        let shown = "default via 172.18.0.1 dev eth0 proto dhcp metric 100 linkdown\nblackhole x\n";
        let m = default_routes("-4", shown);
        assert_eq!(m.len(), 1);
        assert_eq!(
            route_args(&m[0]).unwrap().join(" "),
            "-4 route replace default via 172.18.0.1 dev eth0 proto dhcp metric 100"
        );
        // A gateway outside the subnet; several ways; one that comes back by
        // itself.
        let shown = "default via 172.31.1.1 dev eth0 onlink\ndefault proto static\n\tnexthop via 10.0.0.1 dev a weight 1\n\tnexthop via 10.0.1.1 dev b weight 1 dead\ndefault via fe80::1 dev a proto ra metric 1 expires 1795sec\n\tnexthop via x\n";
        let m = default_routes("-4", shown);
        let args: Vec<String> = m.iter().map(|m| route_args(m).unwrap().join(" ")).collect();
        assert_eq!(
            args,
            [
                "-4 route replace default via 172.31.1.1 dev eth0 onlink",
                "-4 route replace default proto static nexthop via 10.0.0.1 dev a weight 1 nexthop via 10.0.1.1 dev b weight 1",
            ]
        );
        assert!(route_args("iptables").is_none());
        let v = |l: &[&str]| -> Vec<String> { l.iter().map(|s| s.to_string()).collect() };
        let kept = carry_over(&v(&["route:-4 default dev x"]), v(&["link-down:x"]));
        assert_eq!(kept, v(&["link-down:x", "route:-4 default dev x"]));
        let again = carry_over(&kept, v(&["route:-4 default dev planted", "link-down:y"]));
        assert_eq!(
            again,
            v(&["link-down:y", "link-down:x", "route:-4 default dev x"])
        );
    }

    #[test]
    fn allowed_addresses_do_not_overlap() {
        let v = |l: &[&str]| -> Vec<String> { l.iter().map(|s| s.to_string()).collect() };
        assert_eq!(
            without_overlap(&v(&[
                "10.20.3.4",
                "10.20.0.0/16",
                "10.20.0.0/16",
                "192.0.2.1",
                "fd00:1::5",
                "fd00:1::/64"
            ])),
            v(&["10.20.0.0/16", "192.0.2.1", "fd00:1::/64"])
        );
        assert_eq!(
            without_overlap(&v(&["0.0.0.0/0", "192.0.2.1", "::1"])),
            v(&["0.0.0.0/0", "::1"])
        );
    }

    #[test]
    fn only_people_known_here_are_locked() {
        let cfg = Config::default();
        let mut acc = std::collections::BTreeMap::new();
        acc.insert("alice".to_string(), 1001u32);
        acc.insert("www-data".to_string(), 33);
        let fs: Vec<_> = ["alice", "www-data", "bob.domain", "nobody-knows"]
            .iter()
            .map(|u| user_finding(u, Severity::Critical))
            .collect();
        let got = lock_candidates_among(&cfg, &fs, &acc, |u| u == "bob.domain");
        let mut want = vec!["alice".to_string(), "bob.domain".to_string()];
        if !cfg!(unix) {
            want.insert(1, "www-data".into());
        }
        assert_eq!(got, want);
    }

    #[test]
    fn a_lock_is_on_record_before_and_after_it_is_made() {
        let d = std::env::temp_dir().join(format!("tripvex-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut st = State::load(&d);
        // The second time for the same incident: it has a record already.
        for _ in 0..2 {
            let ok = lock_on_record(&mut st, "alice", "aaa", Default::default(), |u| {
                let saved = State::load(&d);
                assert_eq!(saved.locked_at[u], LOCKING, "if it is killed now");
                assert_eq!(accounts_to_unlock(&saved), ["alice"]);
                true
            });
            assert!(ok);
            let saved = State::load(&d);
            assert!(saved.locked_at["alice"] <= tripvex_common::now());
            assert_eq!(saved.locked_accounts, ["alice"]);
        }
        assert!(!lock_on_record(
            &mut st,
            "bob",
            "aaa",
            Default::default(),
            |_| false
        ));
        forget_lock(&mut st, "alice");
        st.save();
        let saved = State::load(&d);
        assert!(saved.locked_at.is_empty() && saved.lock_prior.is_empty());
        assert!(saved.locked_accounts.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_first_record_of_an_account_survives_retries_and_crashes() {
        let mut st = State::default();
        let first = crate::state::LockPrior {
            password_locked: false,
            expire: "20000".into(),
            incident: String::new(),
            ..Default::default()
        };
        let ours = crate::state::LockPrior {
            password_locked: true,
            expire: "1".into(),
            incident: String::new(),
            ..Default::default()
        };
        remember_prior(&mut st, "alice", "inc-1", first);
        remember_prior(&mut st, "alice", "inc-2", ours);
        let p = &st.lock_prior["alice"];
        assert_eq!(
            (p.password_locked, p.expire.as_str(), p.incident.as_str()),
            (false, "20000", "inc-1")
        );
        assert!(p.also.contains("inc-2"), "both want it locked");
        let seen = crate::state::LockPrior {
            password_locked: true,
            ..Default::default()
        };
        assert!(prior_for(&st, "carol", seen.clone()).password_locked);
        st.locked_accounts = vec!["carol".into()];
        assert!(
            !prior_for(&st, "carol", seen).password_locked,
            "our own lock"
        );
        // Crashed between recording and locking: still undone on release.
        st.locked_accounts = vec!["bob".into()];
        assert_eq!(accounts_to_unlock(&st), ["bob", "alice"]);
    }

    #[test]
    fn a_failed_response_is_tried_again_in_a_minute() {
        let cfg = cfg(ResponseKind::Isolate);
        let at = |now: u64, last: u64| {
            let s = Situation {
                now,
                last_response_ts: last,
                hold: Hold::None,
                startup: false,
                test: false,
            };
            decide(&cfg, s, Severity::Critical).response
        };
        assert!(
            cfg.response.cooldown_secs > 120,
            "the test needs a cooldown"
        );
        let last = retry_soon(1_000_000, cfg.response.cooldown_secs);
        assert_eq!(at(1_000_000 + 30, last), ResponseKind::Alert);
        assert_eq!(at(1_000_000 + 61, last), ResponseKind::Isolate);
    }

    #[test]
    fn only_known_live_isolation_is_kept_up() {
        let cfg = cfg(ResponseKind::Isolate);
        let mut st = State::default();
        st.isolation = vec!["iptables".into()];
        st.server_ips = vec!["192.0.2.1".into()];
        assert!(
            !should_maintain(&cfg, &st),
            "left over from an older version"
        );
        st.isolation_managed = true;
        assert!(should_maintain(&cfg, &st));
        st.server_ips.clear();
        assert!(!should_maintain(&cfg, &st), "would cut off the server");
        st.server_ips.push("192.0.2.1".into());
        let mut dry = cfg.clone();
        dry.response.dry_run = true;
        assert!(!should_maintain(&dry, &st));
        st.locked_accounts = vec!["tvx-no-such-user".into()];
        let notes = release(&mut st, std::path::Path::new("/nonexistent"), true);
        assert!(
            notes.iter().any(|n| n.contains("stays locked")),
            "{:?}",
            notes
        );
        assert_eq!(st.locked_accounts.len(), 1, "still known, to unlock later");
        assert!(!should_maintain(&cfg, &st), "released");
    }

    #[test]
    fn service_and_unnamed_accounts_are_never_locked() {
        let f = |u: &str| tripvex_common::Finding::new("r", Severity::Critical, "t").ev("user", u);
        let cfg = Config::default();
        let off = vec!["root".to_string(), "www-data".to_string()];
        let fs = [f("www-data"), f("1001"), f("container-uid:101"), f("alice")];
        assert_eq!(select_lock_candidates(&cfg, &fs, &off), ["alice"]);
    }
}
