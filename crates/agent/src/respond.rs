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
use tripvex_common::{Action, Finding, ResponseKind, Severity};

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
    /// The agent says something about itself, or its own isolation.
    pub own: bool,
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
        s.push_str(still_isolated(state));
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

/// Keep those for whoever arms this host later. Says whether there are any.
pub fn note_unheeded(
    cfg: &Config,
    state: &mut State,
    s: Situation,
    findings: &[tripvex_common::Finding],
) -> bool {
    let unheeded = unheeded(cfg, s, findings);
    if unheeded.is_empty() {
        return false;
    }
    state.note_would_have(unheeded.into_iter(), s.now);
    state.save();
    true
}

/// How `isolate` would cut this host off, found without changing anything.
pub fn isolation_method() -> String {
    #[cfg(target_os = "linux")]
    {
        let tables = fw_stdout("iptables", &strings(&["-S"]))
            .or_else(|| fw_stdout("iptables", &iptables_list_args("INPUT")))
            .is_some();
        let release = crate::util::read_lossy("/proc/sys/kernel/osrelease").unwrap_or_default();
        let nft = || cmd_ok("nft", &["list", "tables"]);
        linux_method(tables, nft_as_well(&release), nft)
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
fn linux_method(iptables: bool, nft_as_well: bool, nft: impl Fn() -> bool) -> String {
    if iptables && nft_as_well && nft() {
        "iptables and nftables".into()
    } else if iptables {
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
    if s.own {
        return alert(
            "about the agent itself: reported, never a reason to contain the host".into(),
        );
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
    if action.response == ResponseKind::Alert {
        return Vec::new();
    }
    if action.dry_run {
        crate::warn!(
            "DRY RUN: would now perform response '{}' {}",
            action.response,
            action.mode
        );
        return Vec::new();
    }
    // (This saves the state at once.)
    let isolate =
        |state: &mut State, failed: &mut Vec<String>| isolate_now(cfg, state, keep, cause, failed);
    let (failed, go_down) = contain(cfg, state, action, lock, cause, isolate, lock_account);
    if go_down {
        crate::warn!("SHUTTING DOWN HOST ({})", action.mode);
        shutdown(&action.mode);
    }
    failed
}

/// All of a response but the shutdown. Returns what could not be done, and
/// whether the host is to be shut down now.
fn contain(
    cfg: &Config,
    state: &mut State,
    action: &Action,
    lock: &[String],
    cause: &Cause,
    isolate: impl FnOnce(&mut State, &mut Vec<String>) -> bool,
    lock_one: impl FnMut(&mut State, &str, &str) -> bool,
) -> (Vec<String>, bool) {
    let mut failed = Vec::new();
    // (Before this is saved: see there.)
    release::follow_notes(cfg, state);
    state.last_response_ts = tripvex_common::now();
    // Cut the network first: locking accounts takes time (a minute each when
    // someone holds the password file), and an attacker can add accounts.
    let mut over = false;
    if action.response == ResponseKind::Isolate {
        over = isolate(state, &mut failed);
    } else {
        state.touch();
        state.save();
    }
    // (Not asked again: the release is not known any more once it is followed.)
    over = over || lock_all(cfg, state, cause, lock, &mut failed, lock_one);
    state.touch();
    state.save();
    let go_down = action.response == ResponseKind::Shutdown;
    if go_down && over {
        crate::warn!("not shutting down: this host was released meanwhile");
    }
    (failed, go_down && !over)
}

/// Lock the accounts of an incident. Returns whether somebody has released this
/// host, with its accounts, for that incident meanwhile: then no more of them.
fn lock_all(
    cfg: &Config,
    state: &mut State,
    cause: &Cause,
    users: &[String],
    failed: &mut Vec<String>,
    mut lock: impl FnMut(&mut State, &str, &str) -> bool,
) -> bool {
    release::note_locked(state, cause, users, tripvex_common::now());
    for user in users {
        crate::util::alive();
        // (Each can hang for a while.)
        if release::released(cfg, cause, true) {
            crate::warn!(
                "account '{}' and any after it are not locked: this host was released meanwhile",
                user
            );
            return true;
        }
        if lock(state, user, "") {
            crate::warn!("account '{}' locked and its sessions ended", user);
        } else {
            crate::error!("could not lock account '{}'", user);
            failed.push(format!(
                "account '{}' could not be locked on the host",
                user
            ));
        }
    }
    release::released(cfg, cause, true)
}

/// Returns whether somebody has released this host again before it was done,
/// with its accounts.
fn isolate_now(
    cfg: &Config,
    state: &mut State,
    keep: &[IpAddr],
    cause: &Cause,
    failed: &mut Vec<String>,
) -> bool {
    let allow = Allow::new(keep.iter().map(|ip| ip.to_string()).collect(), cfg);
    crate::warn!(
        "ISOLATING HOST from the network (still reachable: {:?}; TCP ports {} from {:?})",
        allow.full,
        allow.port_list(),
        allow.limited
    );
    let dir = &cfg.agent.state_dir;
    #[cfg(target_os = "linux")]
    let isolate = |state: &State, _: &[String]| on_this_host(dir, |h| isolate_on(h, state, &allow));
    #[cfg(not(target_os = "linux"))]
    let isolate = |_: &State, before: &[String]| isolate_again(&allow, dir, before);
    isolate_on_record(cfg, state, cause, failed, isolate)
}

/// `isolate` gets what was on record before, and returns what is to be.
pub(crate) fn isolate_on_record(
    cfg: &Config,
    state: &mut State,
    cause: &Cause,
    failed: &mut Vec<String>,
    isolate: impl FnOnce(&State, &[String]) -> Vec<String>,
) -> bool {
    let before = Before::isolating(state, &cfg.agent.state_dir, cause);
    let methods = isolate(state, &before.isolation);
    // That can have taken long: somebody may have released this host
    // meanwhile. (Not known any more once the notes are followed.)
    let released = release::released(cfg, cause, false);
    let over = release::released(cfg, cause, true);
    if released {
        use_kept_backup(&cfg.agent.state_dir);
    }
    if methods.is_empty() {
        crate::error!(
            "network isolation FAILED: no supported firewall and interfaces could not be disabled"
        );
        if !released {
            failed.push("the host could NOT be isolated from the network".to_string());
            state.last_response_ts = retry_soon(tripvex_common::now(), cfg.response.cooldown_secs);
        }
        before.put_back(state);
        release::follow_notes(cfg, state);
    } else {
        crate::warn!(
            "host isolated via {}. Undo with `tripvex-agent release`.",
            methods.join(", ")
        );
        let ipv6_open = methods.iter().any(|m| m == IPV6_OPEN);
        state.isolation = methods;
        if is_under_way(&before.isolation) {
            // (By an agent that ended then. That is yet to be told.)
            state.isolation.push(UNDER_WAY.into());
        }
        state.isolation_lapsed = false;
        #[cfg(target_os = "linux")]
        {
            state.isolation_boot = boot_id();
            state.isolation_retry = None;
        }
        // (Before this is saved.)
        release::follow_notes(cfg, state);
        // (If so, it is not to be isolated any more.)
        let wanted = state.isolation_managed;
        if wanted && ipv6_open {
            failed.push(IPV6_NOT_CUT.to_string());
        }
        #[cfg(target_os = "linux")]
        if wanted {
            let parts = firewall_parts(&state.isolation, &fw_stdout);
            let now = in_force(&state.isolation, &parts, links());
            state.isolation_lapsed = now.open().is_some();
            if let Some(why) = now.open() {
                crate::error!("the isolation is not in force: {}", why);
                failed.push(format!("the host may still be reachable ({})", why));
            } else if now == Force::Unknown {
                let why = "it can't be checked whether the host is cut off: the firewall tool gives no answer";
                crate::error!("{}", why);
                failed.push(why.to_string());
            }
        }
    }
    state.touch();
    state.save();
    over
}

/// In `State::isolation` while the host is being isolated. Something may hold
/// that up halfway, or end the agent: whoever releases the host then has to
/// know of it, and so does the next agent. That one keeps this until the server
/// has been told (`told`).
const UNDER_WAY: &str = "under-way";

/// An agent ended in the middle of that, and a firewall tool gives no answer:
/// it may have rules that are not on record.
const MAYBE_MORE: &str = "maybe-more";

/// What is wrong if the next agent finds that, and nothing else.
const ENDED_HALFWAY: &str = "the agent ended before it had isolated this host";

/// What was on record before an isolation.
struct Before {
    isolation: Vec<String>,
    managed: bool,
    boot: Option<String>,
    containments: Vec<crate::state::Containment>,
    dropped: u64,
}

impl Before {
    /// Put an isolation on record that is about to begin.
    fn isolating(state: &mut State, dir: &std::path::Path, cause: &Cause) -> Before {
        let before = Before {
            isolation: state.isolation.clone(),
            managed: state.isolation_managed,
            boot: state.isolation_boot.clone(),
            containments: state.containments.clone(),
            dropped: state.containments_dropped,
        };
        release::note_isolated(state, cause, tripvex_common::now());
        #[cfg(target_os = "linux")]
        in_this_boot(state, boot_id(), &undone);
        if state.isolation.is_empty() {
            // One that is found next to this mark is from this isolation.
            set_aside(dir, WFW_BACKUP);
        }
        if !is_under_way(&state.isolation) {
            state.isolation.push(UNDER_WAY.into());
        }
        state.isolation_managed = true;
        state.touch();
        state.save();
        before
    }

    /// It did not work.
    fn put_back(self, state: &mut State) {
        state.isolation = self.isolation;
        state.isolation_managed = self.managed;
        state.isolation_boot = self.boot;
        state.containments = self.containments;
        state.containments_dropped = self.dropped;
        state.touch();
    }
}

fn is_under_way(methods: &[String]) -> bool {
    methods.iter().any(|m| m == UNDER_WAY)
}

/// Something is about to be put on record that is done after a restart of the
/// host. What was on record from before it is undone, and must not make that
/// look as old. Whether there was a restart.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn in_this_boot(state: &mut State, boot: Option<String>, undone: &dyn Fn(&str) -> bool) -> bool {
    let restarted = restarted(state, &boot);
    if restarted {
        state
            .isolation
            .retain(|m| m == UNDER_WAY || m == "ipv6-disabled" && !undone(m));
    }
    if restarted || state.isolation.is_empty() {
        state.isolation_boot = boot;
        state.touch();
    }
    restarted
}

/// Isolate a host that may be isolated already (`before`).
#[cfg(not(target_os = "linux"))]
fn isolate_again(allow: &Allow, state_dir: &std::path::Path, before: &[String]) -> Vec<String> {
    match isolate(allow, state_dir, !before.is_empty()) {
        m if m.is_empty() => m,
        m => carry_over(before, m),
    }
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
    /// Also the metadata service of a cloud (see `METADATA`).
    metadata: bool,
}

/// Where a machine in a cloud asks who it is. cloud-init does so each time the
/// machine starts: without an answer it takes it for a new machine, and gives
/// it new SSH host keys. The addresses never leave the cloud's own host.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const METADATA: [&str; 2] = ["169.254.169.254", "fd00:ec2::254"];

impl Allow {
    fn new(full: Vec<String>, cfg: &Config) -> Self {
        Allow {
            full,
            limited: cfg.response.isolate_allow.clone(),
            ports: cfg.response.isolate_allow_ports.clone(),
            metadata: false,
        }
    }

    /// The entries of one address family (IPv6 when `v6`).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn family(&self, v6: bool) -> Self {
        Allow {
            full: family(&self.full, v6),
            limited: family(&self.limited, v6),
            ports: self.ports.clone(),
            metadata: self.metadata,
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
    if allow.metadata {
        let web = |way: &str, port: &str, own: &str| {
            let to = METADATA[usize::from(v6)];
            let rule = format!(
                "-A {} {} {} -p tcp {} 80 -m addrtype {} LOCAL -j ACCEPT",
                IPT_CHAIN, way, to, port, own
            );
            rule.split(' ').map(str::to_string).collect::<Vec<_>>()
        };
        v.push(web("-d", "--dport", "--src-type"));
        v.push(web("-s", "--sport", "--dst-type"));
    }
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

/// A rule of a built-in chain that packets meet before the isolation.
#[derive(Debug, Clone, PartialEq)]
struct Ahead {
    /// Where it sends the packet. Empty: nowhere, it only counts them.
    target: String,
    /// The rule as listed.
    rule: String,
}

impl Ahead {
    /// It lets nothing through that the isolation would have stopped.
    fn harmless(&self) -> bool {
        ["", "DROP", "REJECT", "LOG", "NFLOG", "ULOG"].contains(&self.target.as_str())
    }
}

/// The isolation as one built-in chain has it.
#[derive(Debug, Default, PartialEq)]
struct Hook {
    /// Rule numbers of the jumps to `IPT_CHAIN`, ascending.
    jumps: Vec<usize>,
    /// The rules before the first of them.
    ahead: Vec<Ahead>,
}

/// Read a built-in chain from `iptables -S <hook>`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn hook_in(hook: &str, listing: &str) -> Hook {
    let jump = format!("-A {} -j {}", hook, IPT_CHAIN);
    let mut h = Hook::default();
    let rules = listing.lines().map(str::trim_end);
    for (i, l) in rules.filter(|l| l.starts_with("-A ")).enumerate() {
        if l == jump {
            h.jumps.push(i + 1);
        } else if h.jumps.is_empty() {
            let mut words = l.split_whitespace();
            let to = words.any(|w| matches!(w, "-j" | "-g" | "--jump" | "--goto"));
            h.ahead.push(Ahead {
                target: words.next().filter(|_| to).unwrap_or_default().into(),
                rule: l.into(),
            });
        }
    }
    h
}

/// The same from an `iptables_list_args` listing.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn hook_in_old(listing: &str) -> Hook {
    let jumps = iptables_listed_rules(listing, IPT_CHAIN);
    let first = jumps.first().copied().unwrap_or(usize::MAX);
    let ahead = listing.lines().filter_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let num: usize = f.first()?.parse().ok()?;
        // num pkts bytes target, then the rest. (A rule without a target has
        // its protocol there.)
        (num < first && f.len() > 3).then(|| Ahead {
            target: f[3].into(),
            rule: f[3..].join(" "),
        })
    });
    let ahead = ahead.collect();
    Hook { jumps, ahead }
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
    if allow.metadata {
        for (ip, to) in ["ip", "ip6"].into_iter().zip(METADATA) {
            rules_in.push_str(&format!("{ip} saddr {to} tcp sport 80 accept; "));
            rules_out.push_str(&format!("{ip} daddr {to} tcp dport 80 accept; "));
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

/// Tells the isolation's packet filter rules from others.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const PF_LABEL: &str = "label \"tripvex\"";

/// pf ruleset: loopback untouched, the allowed addresses pass (pf is
/// last-match-wins, so they are `quick`), everything else is dropped.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn pf_rules(allow: &Allow) -> String {
    let mut rules = format!("set skip on lo0\nblock drop all {}\n", PF_LABEL);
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
    let aside = state_dir.join(WFW_OLD);
    let ours = netsh_ours(netsh);
    if ours && !backup.exists() {
        // The host is isolated, though that was not on record.
        let _ = std::fs::rename(&aside, &backup);
    }
    let plan = wfw_backup(ours, already, backup.exists());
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
            let _ = std::fs::remove_file(&aside);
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
/// isolated (so that the release can be tried again). `recorded`: the state
/// says that it was isolated.
#[cfg_attr(not(windows), allow(dead_code))]
fn netsh_release(
    state_dir: &std::path::Path,
    recorded: bool,
    netsh: &mut dyn FnMut(&[String]) -> bool,
) -> (String, bool) {
    let backup = state_dir.join(WFW_BACKUP);
    if !backup.exists() {
        let ours = netsh_ours(netsh);
        // Released before, and isolated again by an agent that hung then. (It
        // may still hang, and need the copy as well.) Or isolated all along,
        // though that was not on record.
        let copies = [WFW_KEPT, WFW_OLD].map(|f| state_dir.join(f));
        if ours && copies.iter().any(|f| copy_policy(f, &backup).is_ok()) {
            return netsh_release(state_dir, recorded, netsh);
        }
        if ours {
            return (
                "no saved firewall policy could be restored, and Tripvex's rules are still there: this host is still cut off. Import a backup of your own, or run `netsh advfirewall reset` as Administrator (Windows defaults; your own rules are lost), then release it again".into(),
                true,
            );
        }
        let mut note = match recorded {
            true => "no saved firewall policy could be restored; review Windows Firewall manually",
            false => "Windows Firewall has no isolation to undo",
        }
        .to_string();
        if let Some(old) = copies.iter().find(|f| f.exists()) {
            note.push_str(&format!(
                " (the policy from before the last isolation is in {}: if rules of your own are missing or disabled, `netsh advfirewall import` brings them back from there)",
                old.display()
            ));
        }
        return (note, false);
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
        // An agent that hung goes on. Or: agents up to 0.4.3 saved the
        // isolated policy over the original when they isolated a host twice.
        if state_dir.join(WFW_KEPT).exists() {
            return (
                "the network could not be reconnected: Tripvex's rules are there again. The agent may have gone on isolating this host meanwhile: release it once more. If this comes again, the saved Windows Firewall policy was itself the isolated one: import a backup of your own, or run `netsh advfirewall reset` as Administrator (Windows defaults; your own rules are lost)".into(),
                true,
            );
        }
        return (
            "the network could not be reconnected: the saved Windows Firewall policy was itself the isolated one. Import a backup of your own, or run `netsh advfirewall reset` as Administrator (Windows defaults; your own rules are lost)".into(),
            true,
        );
    }
    ("restored the saved Windows Firewall policy".into(), false)
}

/// A copy of `WFW_BACKUP`, for an agent that hangs.
const WFW_KEPT: &str = "firewall-backup.kept.wfw";

/// The policy from before an earlier isolation, as far as is known. Kept until
/// the next one has saved what is in force then.
const WFW_OLD: &str = "firewall-backup.old.wfw";

fn set_aside(state_dir: &std::path::Path, name: &str) {
    // (On other systems than Windows there is no such file.)
    let _ = std::fs::rename(state_dir.join(name), state_dir.join(WFW_OLD));
}

/// (A second name for the file needs no space, and is never half written.)
fn copy_policy(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    std::fs::hard_link(from, to).or_else(|_| std::fs::copy(from, to).map(|_| ()))
}

/// The command is about to release this host, which uses up the backup. The
/// agent hangs, perhaps while it isolates the host. Then it goes on with that
/// afterwards, and has to undo it once more.
pub fn keep_firewall_backup(state_dir: &std::path::Path) {
    let (backup, kept) = (state_dir.join(WFW_BACKUP), state_dir.join(WFW_KEPT));
    if backup.exists() {
        // (One from an earlier release must not pass for this one.)
        let _ = std::fs::remove_file(&kept);
        if let Err(e) = copy_policy(&backup, &kept) {
            crate::warn!("could not copy {}: {}", backup.display(), e);
            let _ = std::fs::remove_file(&kept);
        }
    }
}

/// Nobody is going to follow that release any more.
pub fn forget_kept_backup(state_dir: &std::path::Path) {
    set_aside(state_dir, WFW_KEPT);
}

/// The agent has isolated the host once more after such a release: the policy
/// is not the user's, even if Tripvex's own rules are not in it any more.
fn use_kept_backup(state_dir: &std::path::Path) {
    let (backup, kept) = (state_dir.join(WFW_BACKUP), state_dir.join(WFW_KEPT));
    if kept.exists() && !backup.exists() {
        let _ = std::fs::rename(&kept, &backup);
    }
}

/// The agent goes on after such a release, and is about to do the same.
pub fn firewall_backup_again(state_dir: &std::path::Path) {
    #[cfg(windows)]
    kept_backup(state_dir, &mut |a| run_args("netsh", a));
    let _ = state_dir;
}

/// The copy is only of use if the isolation is there again. (If that is not
/// known: it is what the user had, so putting it back does no harm.)
#[cfg_attr(not(windows), allow(dead_code))]
fn kept_backup(state_dir: &std::path::Path, netsh: &mut dyn FnMut(&[String]) -> bool) {
    if !state_dir.join(WFW_KEPT).exists() {
        return;
    }
    if netsh_ours(netsh) || !netsh(&strings(&["advfirewall", "show", "allprofiles"])) {
        use_kept_backup(state_dir);
    }
    forget_kept_backup(state_dir);
}

/// What an agent left that went on isolating the host after a release and then
/// ended, so that nothing is on record: the part that can be recognised.
/// `undo`: what was on record at the release.
pub fn left_behind(undo: &[String]) -> Vec<String> {
    let mut left = undo.to_vec();
    left.retain(|m| {
        m == "ipv6-disabled"
            || m.starts_with("link-down:")
            || m.starts_with("route:")
            // Then a firewall tool that is busy is asked again.
            || cfg!(target_os = "linux") && (m == UNDER_WAY || m == MAYBE_MORE)
    });
    #[cfg(target_os = "linux")]
    left.retain(|m| !undone(m));
    forget_routes(&mut left);
    #[cfg(target_os = "macos")]
    if crate::util::cmd_stdout("/sbin/pfctl", &["-s", "rules"])
        .is_some_and(|r| r.contains(PF_LABEL))
    {
        left.push("pf".into());
    }
    left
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

/// Runs a firewall tool, and returns what it printed if it succeeded:
/// `fw_stdout`, or in the tests a firewall made of lists.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
type Fw<'a> = &'a dyn Fn(&str, &[String]) -> Option<String>;

/// Run a firewall tool, also trying the sbin directories in case PATH lacks
/// them. Isolation and release both use this so release can always undo
/// what isolation did.
#[cfg(target_os = "linux")]
fn fw_stdout(bin: &str, args: &[String]) -> Option<String> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    // Wait for the firewall lock where that is supported (not before
    // iptables 1.4.20), so a busy firewall is not taken for a missing one.
    let mut waiting = vec!["-w", "5"];
    waiting.extend(&a);
    let started = std::time::Instant::now();
    // (A tool that hangs, 10 seconds each time, hangs by any name.)
    let run = |prog: &str, args: &[&str]| {
        let hangs = started.elapsed().as_secs() >= 9;
        (!hangs).then(|| crate::util::cmd_stdout(prog, args))?
    };
    let locks = bin.ends_with("tables");
    locks
        .then(|| run(bin, &waiting))
        .flatten()
        .or_else(|| run(bin, &a))
        .or_else(|| run(&format!("/sbin/{}", bin), &a))
        .or_else(|| run(&format!("/usr/sbin/{}", bin), &a))
}

/// Is this firewall tool installed at all?
#[cfg(target_os = "linux")]
fn has_tool(bin: &str) -> bool {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(["/sbin".into(), "/usr/sbin".into()])
        .any(|dir| dir.join(bin).is_file())
}

/// Does iptables do what it is told right now? (No: another program holds its
/// lock, it hangs, or it isn't there.) Asked with a change, because one that
/// can only list its rules is no use: our chain, which is needed anyway.
#[cfg(target_os = "linux")]
fn iptables_answers() -> bool {
    let run = |args: &[&str]| {
        let second = std::time::Duration::from_secs(1);
        ["iptables", "/sbin/iptables", "/usr/sbin/iptables"]
            .iter()
            .find_map(|p| crate::util::run_cmd(p, args, second))
            .filter(|o| o.ended)
    };
    // (It fails if the chain is there already.)
    run(&["-N", IPT_CHAIN])
        .is_some_and(|o| o.ok || run(&["-n", "-L", IPT_CHAIN]).is_some_and(|o| o.ok))
}

/// Cut the host off the network. Returns the methods that were applied
/// (empty = nothing worked).
#[cfg(target_os = "linux")]
fn isolate(allow: &Allow, state_dir: &std::path::Path) -> Vec<String> {
    let mut methods = Vec::new();
    // Another program may be loading its own rules at this moment. (Where that
    // took long, only once more, and if the tool answers by now: the host is
    // online for as long as this goes on.)
    let started = std::time::Instant::now();
    let mut last = false;
    for n in 0..3 {
        if n > 0 {
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        crate::util::alive();
        methods = firewall_isolate(allow, state_dir);
        if !methods.is_empty() {
            return methods;
        }
        if started.elapsed().as_secs() >= 2 {
            if last || !iptables_answers() {
                break;
            }
            last = true;
        }
    }
    crate::util::alive();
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
    let up = up_interfaces();
    let mut undo = methods.clone();
    undo.extend(up.iter().map(|name| format!("link-down:{}", name)));
    note_to_undo(state_dir, &undo);
    for name in up {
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

/// What is about to be done that would stay so if this agent ended, or hung,
/// before it could put it on record. (What is on record when it is done takes
/// the place of this.)
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub(crate) fn note_to_undo(state_dir: &std::path::Path, methods: &[String]) {
    let mut state = State::load(state_dir);
    #[cfg(target_os = "linux")]
    if in_this_boot(&mut state, boot_id(), &undone) && !is_under_way(&state.isolation) {
        // (Nothing cuts it off yet.)
        state.isolation.push(UNDER_WAY.into());
    }
    for m in methods {
        if !state.isolation.contains(m) {
            state.isolation.push(m.clone());
            state.touch();
        }
    }
    state.save();
    // (Last: a command that leaves its note after this reads what was saved.
    // One that left it before may save its own view of the state over it.)
    release::note_to_undo(state_dir, methods);
}

/// The same with the firewall only: nothing is applied if there is none.
#[cfg(target_os = "linux")]
fn firewall_isolate(allow: &Allow, state_dir: &std::path::Path) -> Vec<String> {
    let mut methods = Vec::new();
    let dhcp = dhcp_servers();
    let fw: Fw = &fw_stdout;
    let nft = || nft_isolate(allow, &dhcp, state_dir, fw);
    if iptables_isolate("iptables", &allow.family(false), &dhcp, fw) {
        methods.push("iptables".to_string());
        if has_ipv6() {
            let already = crate::util::read_lossy(IPV6_OFF).is_some_and(|v| v.trim() == "1");
            let switch_off = || {
                note_to_undo(state_dir, &strings(&["ipv6-disabled"]));
                std::fs::write(IPV6_OFF, "1").is_ok()
            };
            if iptables_isolate("ip6tables", &allow.family(true), &dhcp, fw) {
                methods.push("ip6tables".to_string());
            } else if already {
                // Off before us: nothing to cut, and nothing to turn on later.
            } else if switch_off() {
                methods.push("ipv6-disabled".to_string());
            } else {
                methods.push(IPV6_OPEN.to_string());
            }
        }
        let release = crate::util::read_lossy("/proc/sys/kernel/osrelease").unwrap_or_default();
        if nft_as_well(&release) && nft() {
            // (Which covers IPv6 too.)
            methods.retain(|m| m != IPV6_OPEN);
            methods.push("nftables".to_string());
        }
    } else if nft() {
        methods.push("nftables".to_string());
    }
    methods
}

#[cfg(target_os = "linux")]
const IPV6_OFF: &str = "/proc/sys/net/ipv6/conf/all/disable_ipv6";

#[cfg(target_os = "linux")]
fn has_ipv6() -> bool {
    std::path::Path::new("/proc/net/if_inet6").exists()
}

/// Whether to load the nftables table next to the iptables rules. What
/// iptables rejects or accepts depends on which rule comes first, and other
/// programs put theirs first (Docker does whenever it starts). What a table
/// of its own drops stays dropped, whatever is accepted elsewhere. Not on
/// older kernels, where nftables lacks too much.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn nft_as_well(release: &str) -> bool {
    let mut n = release
        .split(|c: char| !c.is_ascii_digit())
        .map(|n| n.parse::<u32>().unwrap_or(0));
    (n.next(), n.next()) >= (Some(4), Some(18))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn nft_isolate(allow: &Allow, dhcp: &[String], state_dir: &std::path::Path, fw: Fw) -> bool {
    let file = state_dir.join("isolate.nft");
    crate::util::write_private(&file, nft_script(allow, dhcp).as_bytes()).is_ok()
        && fw("nft", &strings(&["-f", &file.to_string_lossy()])).is_some()
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_isolate(bin: &str, allow: &Allow, dhcp: &[String], fw: Fw) -> bool {
    let run = |args: &[String]| fw(bin, args).is_some();
    // Isolated already: while its rules are replaced, nothing gets through.
    let again = !run(&strings(&["-N", IPT_CHAIN]));
    if again {
        if !run(&strings(&["-I", IPT_CHAIN, "1", "-j", "DROP"])) {
            return false;
        }
        repeat(|| run(&strings(&["-D", IPT_CHAIN, "2"])));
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
    if again {
        ok &= run(&strings(&["-D", IPT_CHAIN, "1"]));
    }
    if !ok {
        iptables_remove(bin, fw);
        return false;
    }
    for c in iptables_hook_cmds() {
        ok &= run(&c);
    }
    if ok {
        for h in IPT_HOOKS {
            iptables_one_jump(bin, h, fw);
        }
    }
    ok
}

/// Do something until it fails. (Not for ever.)
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn repeat(mut f: impl FnMut() -> bool) {
    for _ in 0..10_000 {
        if !f() {
            return;
        }
    }
}

/// How `hook` has the isolation. `None`: the tool gives no answer.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_hook(bin: &str, hook: &str, fw: Fw) -> Option<Hook> {
    fw(bin, &strings(&["-S", hook]))
        .map(|l| hook_in(hook, &l))
        // Old iptables has no -S: its -L listing has the rule numbers.
        .or_else(|| fw(bin, &iptables_list_args(hook)).map(|l| hook_in_old(&l)))
}

/// A host isolated again keeps one jump per hook, the first, not one per time.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_one_jump(bin: &str, hook: &str, fw: Fw) {
    let jumps = iptables_hook(bin, hook, fw).unwrap_or_default().jumps;
    for c in dup_jump_deletes(hook, jumps) {
        let _ = fw(bin, &c);
    }
}

/// Have packets meet the isolation first again, without taking it apart.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_put_first(bin: &str, fw: Fw) {
    for (h, cmd) in IPT_HOOKS.iter().zip(iptables_hook_cmds()) {
        let now = iptables_hook(bin, h, fw).unwrap_or_default();
        if now.jumps.first() != Some(&1) && fw(bin, &cmd).is_some() {
            iptables_one_jump(bin, h, fw);
        }
    }
}

/// Take the isolation out. Whether that included its chain.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_remove(bin: &str, fw: Fw) -> bool {
    let run = |args: &[String]| fw(bin, args).is_some();
    for c in iptables_unhook_cmds() {
        repeat(|| run(&c));
    }
    // (Both, also if the first fails.)
    iptables_teardown_cmds().iter().filter(|c| run(c)).count() == 2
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
        let names = list.split_whitespace().filter(|n| !n.starts_with("lo"));
        let undo: Vec<String> = names.clone().map(|n| format!("link-down:{}", n)).collect();
        note_to_undo(state_dir, &undo);
        for name in names {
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

/// Whether an isolation holds, the worst last.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum Force {
    Full,
    /// The firewall tool gives no answer. (The rules may well be there.)
    Unknown,
    /// Yes, but part of it has to be put right.
    Weak,
    /// Other rules come first, and may let traffic through. Which.
    Behind(String),
    /// What is missing.
    Gone(String),
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl Force {
    /// Why the host may be reachable, if it may.
    fn open(&self) -> Option<&str> {
        match self {
            Force::Behind(why) | Force::Gone(why) => Some(why),
            _ => None,
        }
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_force(bin: &str, fw: Fw) -> Force {
    let mut worst = Force::Full;
    for h in IPT_HOOKS {
        let Some(hook) = iptables_hook(bin, h, fw) else {
            return Force::Unknown;
        };
        let found = match hook.jumps.first() {
            None => Force::Gone(format!("Tripvex's {} rule was gone from {}", bin, h)),
            Some(1) => Force::Full,
            Some(_) => match hook.ahead.iter().find(|r| !r.harmless()) {
                Some(r) => Force::Behind(format!(
                    "in {} {}, this rule came before Tripvex's: {}",
                    bin,
                    h,
                    crate::state::plain(&r.rule, 200)
                )),
                None => Force::Weak,
            },
        };
        worst = worst.max(found);
    }
    // (The jumps are there, so the chain is, and can be listed.) Its last rule
    // drops everything, and none before it lets everything through.
    let drops = fw(bin, &strings(&["-S", IPT_CHAIN]))
        .map(|l| {
            let is = |l: &str, to: &str| l.trim_end() == format!("-A {} -j {}", IPT_CHAIN, to);
            l.lines().last().is_some_and(|l| is(l, "DROP"))
                && !l.lines().any(|l| is(l, "ACCEPT") || is(l, "RETURN"))
        })
        .or_else(|| {
            fw(bin, &iptables_list_args(IPT_CHAIN))
                .map(|l| !iptables_listed_rules(&l, "DROP").is_empty())
        });
    match drops {
        Some(true) => worst,
        Some(false) => Force::Gone(format!("Tripvex's {} chain no longer drops anything", bin)),
        None => worst.max(Force::Unknown),
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn nft_force(fw: Fw) -> Force {
    if let Some(l) = fw("nft", &strings(&["list", "table", "inet", NFT_TABLE])) {
        // (One policy for each of its three chains.)
        return if l.matches("policy drop").count() == IPT_HOOKS.len()
            && !l.lines().any(|l| l.trim() == "accept")
        {
            Force::Full
        } else {
            Force::Gone("Tripvex's nftables table no longer drops everything".into())
        };
    }
    match fw("nft", &strings(&["list", "tables"])) {
        Some(_) => Force::Gone("Tripvex's nftables table was gone".into()),
        None => Force::Unknown,
    }
}

/// What isolation did besides the firewall, as it is now.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Clone, Copy)]
struct Links {
    /// The host has IPv6, and it is not switched off.
    ipv6: bool,
    /// An interface other than loopback is up.
    up: bool,
}

#[cfg(target_os = "linux")]
fn links() -> Links {
    let off = crate::util::read_lossy(IPV6_OFF);
    Links {
        ipv6: has_ipv6() && off.is_none_or(|v| v.trim() != "1"),
        up: !up_interfaces().is_empty(),
    }
}

/// Each firewall tool in use, and whether its part holds.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn firewall_parts(methods: &[String], fw: Fw) -> Vec<(String, Force)> {
    methods
        .iter()
        .filter_map(|m| match m.as_str() {
            "iptables" | "ip6tables" => Some((m.clone(), iptables_force(m, fw))),
            "nftables" => Some((m.clone(), nft_force(fw))),
            _ => None,
        })
        .collect()
}

/// Is the host still cut off? (`parts`: see `firewall_parts`.)
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn in_force(methods: &[String], parts: &[(String, Force)], links: Links) -> Force {
    let of = |tool: &str| parts.iter().find(|(m, _)| m == tool).map(|(_, f)| f);
    if took_links_down(methods) {
        // Every one, also one that was not up then.
        if !links.up {
            return Force::Full;
        }
        // (What is left in ip6tables does nothing about IPv4.)
        if of("iptables").or(of("nftables")).is_none() {
            return Force::Gone("a network interface was up again".into());
        }
    }
    if parts.is_empty() {
        return match is_under_way(methods) {
            true => Force::Gone(ENDED_HALFWAY.into()),
            false => Force::Full,
        };
    }
    let mut worst = parts.iter().map(|(_, f)| f.clone()).max();
    let nft = of("nftables");
    let holds = |tool: &str| of(tool).is_some_and(|f| f.open().is_none());
    let without_nft = holds("iptables") && (holds("ip6tables") || !links.ipv6);
    match nft {
        // Whatever the others let through, or don't tell, is dropped here.
        Some(Force::Full) => {
            worst = worst.map(|w| match w {
                Force::Unknown => Force::Full,
                w => w.min(Force::Weak),
            });
        }
        Some(Force::Unknown) if without_nft => {
            let others = parts.iter().filter(|(m, _)| m != "nftables");
            worst = others.map(|(_, f)| f.clone()).max();
        }
        Some(_) if without_nft => worst = Some(Force::Weak),
        _ => {}
    }
    let ours = methods.iter().any(|m| m == "ipv6-disabled");
    if ours && links.ipv6 && of("ip6tables").is_none() && nft != Some(&Force::Full) {
        worst = worst.max(Some(Force::Gone("IPv6 was switched on again".into())));
    }
    worst.unwrap_or(Force::Full)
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
const IPV6_NOT_CUT: &str = "IPv6 could NOT be cut off (IPv4 is)";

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
    // The routes as they were at first: later ones may be anyone's. (Not once
    // their interface is up again: then the ones it has now are the host's.)
    let mut waiting = before.to_vec();
    forget_routes(&mut waiting);
    if waiting.iter().any(|m| m.starts_with("route:")) {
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
        if (undo || m == MAYBE_MORE) && !now.contains(m) {
            now.push(m.clone());
        }
    }
    now
}

/// A firewall tool that failed now can still have the rules it was given
/// before: `release` must know. (`now`: the methods that worked.)
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn keep_held(before: &[String], mut now: Vec<String>, fw: Fw) -> Vec<String> {
    for m in before {
        if !now.contains(m) && tool_holds(m, fw).is_some_and(|h| h != Some(false)) {
            now.push(m.clone());
        }
    }
    now
}

/// Does this firewall tool still hold the host? `Some(None)`: it gives no
/// answer. `None`: this method is no firewall tool.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn tool_holds(method: &str, fw: Fw) -> Option<Option<bool>> {
    match method {
        "iptables" | "ip6tables" => Some(iptables_holds(method, fw)),
        "nftables" => Some(nft_holds(fw)),
        _ => None,
    }
}

/// Firewall rules do not outlast a restart, and this changes with each.
#[cfg(target_os = "linux")]
fn boot_id() -> Option<String> {
    crate::util::read_lossy("/proc/sys/kernel/random/boot_id").map(|b| b.trim().to_string())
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

/// What `maintain` found.
#[derive(Debug, Default, PartialEq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub enum Upkeep {
    /// Nothing that anyone has to hear of.
    #[default]
    Fine,
    /// The host may have been reachable, and is not any more.
    PutBack {
        why: String,
        /// The rules were gone. (Not: others came before them.)
        gone: bool,
    },
    /// An agent ended while it isolated the host. This one has finished that.
    Finished(String),
    /// The host may be reachable.
    Failed(String),
    /// The same, and an agent ended while it isolated the host.
    NotFinished(String),
    /// The firewall tool has given no answer for a while. (It held before.)
    Unsure,
}

/// A firewall tool that gives no answer for this long is reported. (Another
/// program can hold the firewall lock for a while.)
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const NO_ANSWER_SECS: u64 = 60;

/// Keep an isolated host isolated: a reboot, a firewall reload or another
/// tool may have removed the rules, or put others before them. `refresh`:
/// apply it again anyway, for addresses that have changed. `held`: only look,
/// because this machine is not to be cut off.
pub fn maintain(cfg: &Config, state: &mut State, refresh: bool, held: bool) -> Upkeep {
    #[cfg(target_os = "linux")]
    {
        on_this_host(&cfg.agent.state_dir, |h| {
            maintain_on(h, cfg, state, refresh, held)
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = refresh;
        if !is_under_way(&state.isolation) {
            // (Also after a release that failed: it is still cut off.)
            state.isolation_lapsed = false;
            return Upkeep::Fine;
        }
        if held || !should_maintain(cfg, state) {
            // (Unless it was isolated before that, or something is on record
            // that was done.)
            state.isolation_lapsed = state.isolation.len() == 1;
            return Upkeep::Fine;
        }
        if release::requested(cfg) {
            return Upkeep::Fine;
        }
        finish(cfg, state, |allow, before| {
            isolate_again(allow, &cfg.agent.state_dir, before)
        })
    }
}

/// An agent ended while it isolated this host: the next one does it. (On Linux
/// that is part of `maintain_on`.)
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn finish(
    cfg: &Config,
    state: &mut State,
    isolate: impl FnOnce(&Allow, &[String]) -> Vec<String>,
) -> Upkeep {
    let allow = Allow::new(state.server_ips.clone(), cfg);
    let methods = isolate(&allow, &state.isolation);
    if release::requested(cfg) {
        // Released meanwhile, as in `isolate_on_record`.
        use_kept_backup(&cfg.agent.state_dir);
    }
    state.isolation_lapsed = methods.is_empty();
    if methods.is_empty() {
        crate::error!("isolation could NOT be applied: {}", ENDED_HALFWAY);
        return Upkeep::NotFinished(ENDED_HALFWAY.into());
    }
    state.isolation = methods;
    state.isolation.push(UNDER_WAY.into());
    state.touch();
    state.save();
    Upkeep::Finished(ENDED_HALFWAY.into())
}

/// The server has been told what `maintain` found. If that finished what an
/// ended agent had begun, it is an isolation like any other from now on.
pub fn told(state: &mut State, found: &Upkeep) {
    let finished = match found {
        Upkeep::Finished(_) => true,
        Upkeep::NotFinished(why) => why == IPV6_NOT_CUT,
        _ => false,
    };
    if finished && is_under_way(&state.isolation) {
        state.isolation.retain(|m| m != UNDER_WAY);
        state.touch();
        state.save();
    }
}

#[cfg(target_os = "linux")]
fn on_this_host<R>(dir: &std::path::Path, f: impl FnOnce(&Host) -> R) -> R {
    f(&Host {
        fw: &fw_stdout,
        links: &links,
        isolate: &|allow, whatever_it_takes| {
            if whatever_it_takes {
                isolate(allow, dir)
            } else {
                firewall_isolate(allow, dir)
            }
        },
        nft: &|allow| nft_isolate(allow, &dhcp_servers(), dir, &fw_stdout),
        undone: &undone,
        has: &has_tool,
        can_hold: &can_hold,
        connect: &|methods| {
            let mut notes = Vec::new();
            let left = links_back(methods, &mut notes);
            for n in notes {
                if n.contains("could not") {
                    crate::warn!("{}", n);
                } else {
                    crate::info!("{}", n);
                }
            }
            left
        },
        boot: boot_id(),
    })
}

/// Can this part of the firewall have rules of an isolation, also if it gives
/// no answer?
#[cfg(target_os = "linux")]
fn can_hold(tool: &str) -> bool {
    match tool {
        "nftables" => has_tool("nft"),
        "ip6tables" => has_ipv6() && has_tool(tool),
        _ => has_tool(tool),
    }
}

/// What an isolation works on: this host, or in the tests a model of one.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct Host<'a> {
    fw: Fw<'a>,
    links: &'a dyn Fn() -> Links,
    /// Isolate it. `true`: take its interfaces down if the firewall fails.
    isolate: &'a dyn Fn(&Allow, bool) -> Vec<String>,
    /// Only the part in nftables.
    nft: &'a dyn Fn(&Allow) -> bool,
    /// Is what a method did, other than firewall rules, undone by now?
    undone: &'a dyn Fn(&str) -> bool,
    /// Is this firewall tool installed?
    has: &'a dyn Fn(&str) -> bool,
    /// See `can_hold`.
    can_hold: &'a dyn Fn(&str) -> bool,
    /// Bring up the interfaces that were taken down, and restore their
    /// routes. Returns what did not work.
    connect: &'a dyn Fn(&[String]) -> Vec<String>,
    boot: Option<String>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl Host<'_> {
    fn look(&self, methods: &[String]) -> (Vec<(String, Force)>, Force) {
        let parts = firewall_parts(methods, self.fw);
        let found = in_force(methods, &parts, (self.links)());
        (parts, found)
    }

    /// What is on record and can still be so. A restart undoes it all:
    /// firewall rules, interfaces taken down, IPv6 switched off (unless that
    /// has been done since, see `isolate_at_boot`).
    fn before(&self, state: &State) -> Vec<String> {
        let mut before = state.isolation.clone();
        before.retain(|m| m != UNDER_WAY);
        if restarted(state, &self.boot) {
            before.retain(|m| m == "ipv6-disabled" && !(self.undone)(m));
        }
        before
    }

    /// Note what was applied. (`methods`: not empty.)
    fn record(&self, state: &mut State, methods: Vec<String>) {
        let before = self.before(state);
        let under_way = is_under_way(&state.isolation);
        state.isolation = carry_over(&before, keep_held(&before, methods, self.fw));
        if under_way {
            state.isolation.push(UNDER_WAY.into());
        }
        state.isolation_boot = self.boot.clone();
        state.touch();
        state.save();
    }

    /// The firewall failed once, and the interfaces were taken down. Now that
    /// it works, it cuts the host off, and the server can reach it again.
    fn reconnect(&self, cfg: &Config, state: &mut State) {
        let allow = &Allow::new(state.server_ips.clone(), cfg);
        let started = std::time::Instant::now();
        if state.isolation_retry.is_some_and(|t| started < t) {
            return;
        }
        let link = |m: &String| took_links_down(std::slice::from_ref(m)) || m.starts_with("route:");
        let rules = |state: &State| -> Vec<String> {
            let all = state.isolation.iter();
            all.filter(|m| !link(m)).cloned().collect()
        };
        // Would they do with the interfaces up, for IPv4 and for IPv6?
        let hold = |rules: &[String]| {
            let links = Links {
                up: true,
                ..(self.links)()
            };
            let has = |tool: &str| rules.iter().any(|m| m == tool);
            let ipv4 = has("iptables") || has("nftables");
            let ipv6 = has("ip6tables") || has("nftables") || !links.ipv6;
            let now = || in_force(rules, &firewall_parts(rules, self.fw), links);
            ipv4 && ipv6 && matches!(now(), Force::Full | Force::Weak)
        };
        let mut works = hold(&rules(state));
        if !works && release::requested(cfg) {
            return;
        }
        if !works {
            let methods = (self.isolate)(allow, false);
            if !methods.is_empty() {
                self.record(state, methods);
                works = hold(&rules(state));
            }
        }
        // The host is cut off, so there is no hurry: a tool that hangs must
        // not take up all the time there is for detection.
        let mut wait = started.elapsed() * 10;
        if works {
            let down = |methods: &[String]| methods.iter().filter(|m| cuts_off(m)).count();
            let mut now = rules(state);
            let only_rules = down(&now);
            let left = (self.connect)(&state.isolation);
            now.extend(left);
            if down(&now) < down(&state.isolation) {
                crate::warn!("the firewall works again and cuts this host off: its network interfaces were brought back up, so that the Tripvex server can reach it");
            }
            if down(&now) > only_rules {
                wait = wait.max(LINK_RETRY);
            }
            state.isolation = now;
            state.touch();
            state.save();
        }
        // (It comes back in 5 seconds at the earliest.)
        let pause = wait.as_secs() >= 5;
        state.isolation_retry = pause.then(|| std::time::Instant::now() + wait);
    }

    /// An agent ended while it isolated the host, which is cut off now. What
    /// it did in the firewall may not be on record, and a release has to know
    /// of it.
    fn look_for_more(&self, methods: &mut Vec<String>) {
        methods.retain(|m| m != MAYBE_MORE);
        let mut known = true;
        for tool in ["iptables", "ip6tables", "nftables"] {
            if methods.iter().any(|m| m == tool) {
                continue;
            }
            match tool_holds(tool, self.fw).flatten() {
                Some(true) => methods.push(tool.into()),
                Some(false) => {}
                None => known &= !(self.can_hold)(tool),
            }
        }
        if !known {
            methods.push(MAYBE_MORE.into());
        }
    }

    /// The same for an isolation on record. (A tool that gave no answer is
    /// asked again when an agent starts, and after a repair.)
    fn settle(&self, state: &mut State) {
        let mut now = state.isolation.clone();
        if !is_under_way(&now) && !now.iter().any(|m| m == MAYBE_MORE) {
            return;
        }
        self.look_for_more(&mut now);
        if now != state.isolation {
            state.isolation = now;
            state.touch();
            state.save();
        }
    }
}

/// When to try again to bring up an interface that did not come up.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const LINK_RETRY: std::time::Duration = std::time::Duration::from_secs(600);

/// Isolate a host, or renew that. Returns all that is then on record. Empty:
/// it did not work.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn isolate_on(host: &Host, state: &State, allow: &Allow) -> Vec<String> {
    let before = host.before(state);
    // Cut off already: no reason to take its interfaces down, only because
    // the firewall is busy. (A tool that is gone is not busy: nothing says
    // then that its rules are still there.)
    let held = || {
        let (parts, found) = host.look(&before);
        let gone = |tool: &str| !(host.has)(if tool == "nftables" { "nft" } else { tool });
        let no_answer = |(m, f): &(String, Force)| *f == Force::Unknown && gone(m);
        before.iter().any(|m| cuts_off(m))
            && found.open().is_none()
            && !(found == Force::Unknown && parts.iter().any(no_answer))
    };
    let already = held();
    let mut methods = (host.isolate)(allow, !already);
    if methods.is_empty() && already {
        // Halfway through, that may have taken it apart.
        if held() {
            return before;
        }
        methods = (host.isolate)(allow, true);
    }
    if methods.is_empty() {
        return methods;
    }
    carry_over(&before, keep_held(&before, methods, host.fw))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn maintain_on(host: &Host, cfg: &Config, state: &mut State, refresh: bool, held: bool) -> Upkeep {
    if state.isolation.is_empty() {
        state.isolation_lapsed = false;
        return Upkeep::Fine;
    }
    let gone = |f: &Force| matches!(f, Force::Gone(_));
    let halfway = is_under_way(&state.isolation);
    let failed = match halfway {
        true => Upkeep::NotFinished,
        false => Upkeep::Failed,
    };
    let restarted = restarted(state, &host.boot);
    if !held && should_maintain(cfg, state) && !restarted && took_links_down(&state.isolation) {
        host.reconnect(cfg, state);
    }
    let (mut parts, mut found) = host.look(&state.isolation);
    if found == Force::Unknown && restarted {
        found = Force::Gone(
            "this host was restarted, and the firewall tool does not say whether it is there"
                .into(),
        );
    }
    if held || !should_maintain(cfg, state) {
        state.isolation_lapsed = found.open().is_some();
        // (Not managed: from an old version, or a release that did not work.
        // Somebody wants it gone: once it is, nothing is left to release.)
        if !state.isolation_managed {
            let before = state.isolation.len();
            state.isolation.retain(|m| match tool_holds(m, host.fw) {
                Some(Some(false)) => false,
                Some(None) => !restarted,
                Some(_) => true,
                None => !(host.undone)(m),
            });
            forget_routes(&mut state.isolation);
            // As long as part of it is in the way, it can be released again.
            state.isolation_lapsed = !state.isolation.iter().any(|m| cuts_off(m));
            if state.isolation.len() != before {
                release::forget_released(state, !state.isolation.is_empty());
                state.touch();
                state.save();
            }
        }
        return Upkeep::Fine;
    }
    // That may have taken long, and somebody has released this host meanwhile:
    // that comes first (`release::serve`, which is next).
    if release::requested(cfg) {
        return Upkeep::Fine;
    }
    let allow = Allow::new(state.server_ips.clone(), cfg);
    if refresh && found.open().is_none() {
        // (It is cut off: no reason to take the interfaces down.)
        let methods = (host.isolate)(&allow, false);
        if !methods.is_empty() {
            host.record(state, methods);
            state.isolation_unsure = None;
            state.isolation_lapsed = false;
            host.settle(state);
            return whole(state, halfway, None);
        }
        crate::warn!("the isolation could not be applied again: the firewall tool failed");
        // Halfway through, that may have taken it apart.
        (parts, found) = host.look(&state.isolation);
    }
    if found == Force::Unknown {
        let since = *state
            .isolation_unsure
            .get_or_insert_with(std::time::Instant::now);
        if since.elapsed().as_secs() < NO_ANSWER_SECS {
            return Upkeep::Fine;
        }
        state.isolation_unsure = None;
        return Upkeep::Unsure;
    }
    state.isolation_unsure = None;
    if found == Force::Full {
        if state.isolation_boot != host.boot {
            state.isolation_boot = host.boot.clone();
            state.touch();
        }
        state.isolation_lapsed = false;
        if halfway || refresh {
            host.settle(state);
        }
        return whole(state, halfway, None);
    }
    if let Some(why) = found.open() {
        crate::warn!("isolation is not in force ({}): applying it again", why);
    }
    let iptables_gone = parts.iter().any(|(m, f)| m != "nftables" && gone(f));
    if iptables_gone || gone(&found) {
        let open = found.open().is_some();
        if !open {
            crate::info!("the isolation's rules in iptables are gone (nftables still holds): putting them back");
        }
        let methods = (host.isolate)(&allow, open);
        if !methods.is_empty() {
            if took_links_down(&methods) {
                // They are to come up as soon as the firewall works.
                state.isolation_retry = None;
            }
            host.record(state, methods);
        } else if open {
            crate::error!("isolation could NOT be re-applied");
            state.isolation_lapsed = true;
            // (On disk it may say what that was about to do.)
            state.touch();
            let why = found.open().unwrap_or("the firewall tool failed");
            return failed(why.to_string());
        }
    } else {
        for (m, f) in &parts {
            match f {
                Force::Full | Force::Unknown => {}
                _ if m != "nftables" => {
                    crate::info!("{}: putting the isolation before the other rules again", m);
                    iptables_put_first(m, host.fw);
                }
                // Here iptables cuts the host off without it.
                _ if !(host.nft)(&allow) => {
                    crate::warn!("the nftables part of the isolation could not be put back");
                    if nft_holds(host.fw) == Some(false) {
                        state.isolation.retain(|m| m != "nftables");
                    }
                }
                _ => {}
            }
        }
        state.touch();
        state.save();
    }
    let (_, now) = host.look(&state.isolation);
    state.isolation_lapsed = now.open().is_some();
    if !state.isolation_lapsed {
        host.settle(state);
    }
    match (now.open(), found.open()) {
        (Some(why), _) => {
            crate::error!("isolation could NOT be put back: {}", why);
            failed(why.to_string())
        }
        (None, why) if halfway => {
            let mut why = why.unwrap_or(ENDED_HALFWAY).to_string();
            if now == Force::Unknown {
                why.push_str(". It can't be checked whether the host is cut off now: the firewall tool gives no answer");
            }
            whole(state, halfway, Some(why))
        }
        (None, Some(why)) => Upkeep::PutBack {
            why: if took_links_down(&state.isolation) {
                format!("{} (its network interfaces were taken down then, because the firewall tool failed)", why)
            } else {
                why.to_string()
            },
            gone: gone(&found),
        },
        (None, None) => Upkeep::Fine,
    }
}

/// The isolation is in force, as far as the firewall tool says. If an agent
/// ended in the middle of it (`halfway`), that is to be told.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn whole(state: &State, halfway: bool, why: Option<String>) -> Upkeep {
    if !halfway {
        return Upkeep::Fine;
    }
    if state.isolation.iter().any(|m| m == IPV6_OPEN) {
        return Upkeep::NotFinished(IPV6_NOT_CUT.into());
    }
    Upkeep::Finished(why.unwrap_or_else(|| ENDED_HALFWAY.into()))
}

/// Does this method keep the host off the network? (Not a route that is to
/// be restored, nor IPv6 that is to be switched on again.)
fn cuts_off(method: &str) -> bool {
    !(matches!(method, "ipv6-disabled" | IPV6_OPEN | MAYBE_MORE) || method.starts_with("route:"))
}

/// Were the interfaces taken down, because there was no other way?
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn took_links_down(methods: &[String]) -> bool {
    methods
        .iter()
        .any(|m| m == ALL_DOWN || m.starts_with("link-down:"))
}

/// A route is only tried again together with the interface it needs.
fn forget_routes(left: &mut Vec<String>) {
    let down: Vec<String> = downed_interfaces(left)
        .into_iter()
        .map(String::from)
        .collect();
    left.retain(|m| match route_args(m) {
        Some(a) => a.windows(2).any(|w| w[0] == "dev" && down.contains(&w[1])),
        None => true,
    });
}

#[cfg(target_os = "linux")]
fn undone(method: &str) -> bool {
    match (method, method.strip_prefix("link-down:")) {
        ("ipv6-disabled", _) => crate::util::read_lossy(IPV6_OFF).is_none_or(|v| v.trim() != "1"),
        (IPV6_OPEN, _) => true,
        (ALL_DOWN, _) => !up_interfaces().is_empty(),
        (_, Some(dev)) => !has_interface(dev) || up_interfaces().iter().any(|u| u == dev),
        _ => false,
    }
}

#[cfg(target_os = "linux")]
fn has_interface(dev: &str) -> bool {
    std::path::Path::new(&format!("/sys/class/net/{}", dev)).exists()
}

/// Has this host been restarted since its rules were last known to be there?
/// (Not known for an isolation by a version up to 0.6.4.)
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn restarted(state: &State, boot: &Option<String>) -> bool {
    state.isolation_boot.is_some() && boot.is_some() && state.isolation_boot != *boot
}

/// `tripvex-agent isolate-at-boot`: the service manager runs this before it
/// brings the network up, so that a host that was isolated when it went down
/// is so from the start. The agent itself starts later, once there is a
/// network to reach its server over, and takes it from there.
pub fn isolate_at_boot(cfg: &Config) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        if !cfg.agent.state_dir.exists() {
            return Ok(());
        }
        // (Held to the end: a release must not come in between.)
        let lock = crate::open_lock(cfg);
        if lock.as_ref().is_ok_and(|l| l.try_lock().is_err()) {
            return Ok(());
        }
        let state = State::load(&cfg.agent.state_dir);
        if !should_maintain(cfg, &state) {
            return Ok(());
        }
        let node = hypervisor_hold(cfg, hypervisor::is_node) != Hold::None;
        if let Some(not) = left_to_the_agent(cfg, &state, node, release::requested(cfg)) {
            crate::warn!("this host was isolated before it was restarted, and is on the network until the agent decides about that: {}", not);
            return Ok(());
        }
        let mut allow = Allow::new(state.server_ips.clone(), cfg);
        // Until the agent applies the isolation again.
        allow.metadata = std::path::Path::new("/etc/cloud").is_dir();
        if !has_ipv6() {
            // It may be a module that comes with the network.
            let _ =
                cmd_ok("modprobe", &["-q", "ipv6"]) || cmd_ok("/sbin/modprobe", &["-q", "ipv6"]);
        }
        // Noted at once: this may be stopped before it is done.
        let state = std::cell::RefCell::new(state);
        let ipv6_off = std::cell::Cell::new(false);
        let note = |off: bool| {
            let mut st = state.borrow_mut();
            st.isolation.retain(|m| m != "ipv6-disabled");
            if off {
                st.isolation.push("ipv6-disabled".into());
            }
            st.touch();
            st.save();
        };
        let ipv6_on = || {
            if ipv6_off.take() {
                let _ = std::fs::write(IPV6_OFF, "0");
                note(false);
            }
        };
        let apply = || {
            // What an earlier try switched off, this one may do without.
            ipv6_on();
            let methods = firewall_isolate(&allow, &cfg.agent.state_dir);
            if methods.iter().any(|m| m == "ipv6-disabled") {
                ipv6_off.set(true);
                note(true);
            }
            methods
        };
        let hold = || {
            until_it_holds(
                apply,
                // (A tool that can't list what others added does not say.)
                |m| {
                    in_force(m, &firewall_parts(m, &fw_stdout), links())
                        .open()
                        .is_none()
                },
                || std::thread::sleep(std::time::Duration::from_millis(500)),
            )
        };
        let mut methods = hold();
        // firewalld says that it has started before it has: then it removes
        // the rules of others in iptables.
        let nft = |m: &Vec<String>| m.iter().any(|m| m == "nftables");
        if !methods.as_ref().is_some_and(nft) && firewalld_was_starting() {
            methods = hold();
        }
        let Some(methods) = methods else {
            ipv6_on();
            return Err("this host was isolated before it was restarted, and its firewall rules could not be put back: it is on the network until the agent starts".into());
        };
        crate::warn!(
            "this host was isolated before it was restarted: isolated again via {}, before the network comes up",
            methods.join(", ")
        );
        // For a release that comes before the agent has looked, and for the
        // agent: this is what holds now. (If an agent had ended halfway, that
        // stays on record too: it is yet to be told.)
        let st = &mut state.borrow_mut();
        on_this_host(&cfg.agent.state_dir, |h| h.record(st, methods));
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cfg;
    Ok(())
}

/// Why an isolated host is not cut off before its agent runs. What is not
/// certain is left to the agent: whether this is the server's machine, and a
/// release that it has not seen yet.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn left_to_the_agent(
    cfg: &Config,
    state: &State,
    node: bool,
    release_asked: bool,
) -> Option<&'static str> {
    if state.server_seen_ts != 0 && !cfg.response.contain_server_host {
        Some("the Tripvex server runs here, or did in the last days")
    } else if node {
        Some("it is a Proxmox VE node")
    } else if release_asked {
        Some("its release has been asked for")
    } else {
        None
    }
}

/// Wait for firewalld to be ready, if it is there. Whether it was.
#[cfg(target_os = "linux")]
fn firewalld_was_starting() -> bool {
    if !cmd_ok("systemctl", &["is-active", "--quiet", "firewalld"]) {
        return false;
    }
    for _ in 0..10 {
        if cmd_ok("firewall-cmd", &["--state"]) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    true
}

/// Isolate, and look for a moment whether that lasts. While the host starts, a
/// firewall service (firewalld) may still be loading its own rules: iptables
/// can fail meanwhile, or lose the rules again.
#[cfg(any(target_os = "linux", test))]
fn until_it_holds(
    mut isolate: impl FnMut() -> Vec<String>,
    mut holds: impl FnMut(&[String]) -> bool,
    mut pause: impl FnMut(),
) -> Option<Vec<String>> {
    // (About 10 seconds. The start of the host waits for this.)
    for _ in 0..10 {
        let methods = isolate();
        pause();
        if !methods.is_empty() && holds(&methods) {
            pause();
            if holds(&methods) {
                return Some(methods);
            }
        }
    }
    None
}

/// Tells the server when an isolation did not hold: at once, and then once an
/// hour while it goes on.
#[derive(Default)]
pub struct Lapses {
    /// When it was last told, and how often it happened since: put back after
    /// it was gone, or after others came first; finished; finished but for
    /// IPv6; not put back; no answer.
    gone: (Option<std::time::Instant>, u64),
    behind: (Option<std::time::Instant>, u64),
    finished: (Option<std::time::Instant>, u64),
    but_ipv6: (Option<std::time::Instant>, u64),
    failed: (Option<std::time::Instant>, u64),
    unsure: (Option<std::time::Instant>, u64),
}

impl Lapses {
    pub fn note(&mut self, u: &Upkeep, now: std::time::Instant) -> Option<Finding> {
        let (last, times) = match u {
            Upkeep::Fine => return None,
            Upkeep::PutBack { gone: true, .. } => &mut self.gone,
            Upkeep::PutBack { .. } => &mut self.behind,
            Upkeep::Finished(_) => &mut self.finished,
            Upkeep::NotFinished(why) if why == IPV6_NOT_CUT => &mut self.but_ipv6,
            Upkeep::Failed(_) | Upkeep::NotFinished(_) => &mut self.failed,
            Upkeep::Unsure => &mut self.unsure,
        };
        *times += 1;
        if last.is_some_and(|t| now.duration_since(t).as_secs() < 3600) {
            return None;
        }
        *last = Some(now);
        let n = std::mem::take(times);
        let f = match u {
            Upkeep::Fine => return None,
            Upkeep::PutBack { why, gone: true } => Finding::new(
                "agent.isolation_undone",
                Severity::High,
                "This host's isolation was gone, and has been put back",
            )
            .detail("The firewall rules that cut this host off were missing, so it was on the network until the agent put them back. Restarting or reloading the firewall removes them, and so can anyone who is root here. If the host has just been restarted, its service tripvex-agent-boot, which puts them back before the network comes up, is missing or failed.")
            .ev("found", why),
            Upkeep::PutBack { why, .. } => Finding::new(
                "agent.isolation_undone",
                Severity::Medium,
                "Another firewall rule came before this host's isolation",
            )
            .detail("A program put its own firewall rules before the isolation of this host, as Docker does when it starts, and they may have let traffic through, to and from containers for example. The agent has put the isolation first again.")
            .ev("found", why),
            Upkeep::Finished(why) => Finding::new(
                "agent.isolation_undone",
                Severity::High,
                "The agent ended while it was isolating this host, and has finished that now",
            )
            .detail("Tripvex was cutting this host off the network when its agent ended, so the host may have been reachable for a while, unless it was isolated before. The agent that runs now has applied the isolation. Accounts that were to be locked as well may still be open: check them. If nobody restarted the agent or the host, find out what ended the agent: anyone who is root here can.")
            .ev("found", why),
            Upkeep::NotFinished(why) => Finding::new(
                "response.failed",
                Severity::Critical,
                "The agent ended while it was isolating this host, and that could not be finished",
            )
            .detail("Tripvex was cutting this host off the network when its agent ended. The agent that runs now could not complete that. It tries again as long as nothing cuts the host off. Until then the host may be reachable: act by hand. Accounts that were to be locked as well may still be open: check them.")
            .ev("found", why),
            Upkeep::Failed(why) => Finding::new(
                "response.failed",
                Severity::Critical,
                "This host is no longer isolated, and its isolation could not be put back",
            )
            .detail("Tripvex had cut this host off the network. Its firewall rules no longer do that, and applying them again did not work. The agent keeps trying. Until then the host may be reachable: act by hand.")
            .ev("found", why),
            Upkeep::Unsure => Finding::new(
                "response.failed",
                Severity::High,
                "Whether this host is still isolated cannot be checked",
            )
            .detail("Tripvex has cut this host off the network, but for a minute the firewall tool has not told whether its rules are still there. Another program may hold the firewall's lock, or the tool was removed. The rules were in force when they could last be read, and the agent keeps looking."),
        };
        // (Once is what the title says.)
        Some(if n > 1 { f.ev("times", n) } else { f })
    }
}

/// For somebody who disarms the host: that does not reconnect it.
pub fn still_isolated(state: &State) -> &'static str {
    if state.isolation.is_empty() {
        ""
    } else if state.isolation_lapsed {
        "\nIts isolation is on record but not in force right now, so it may be reachable. The agent may still put it back, also while disarmed: `tripvex-agent release` ends that."
    } else {
        "\nIt is still isolated: `tripvex-agent release` reconnects it."
    }
}

/// Whether `release` left something undone (from its notes).
pub fn release_incomplete(notes: &[String]) -> bool {
    notes
        .iter()
        .any(|n| n.contains("could not") || n.starts_with("no saved firewall policy"))
}

/// Take Tripvex's firewall rules out, and look whether they are gone. Returns
/// what to tell, and the methods that still hold the host. A busy firewall
/// gets three tries, with a `pause` between them. `maybe`: this tool can have
/// rules that are not on record.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn firewall_release(
    methods: &[String],
    maybe: &dyn Fn(&str) -> bool,
    fw: Fw,
    pause: &dyn Fn(),
) -> (Vec<String>, Vec<String>) {
    let (mut notes, mut left) = (Vec::new(), Vec::new());
    // Halfway through an isolation, it is not known what it has used yet.
    let halfway = is_under_way(methods);
    let ask = halfway || methods.iter().any(|m| m == MAYBE_MORE);
    for tool in ["iptables", "ip6tables", "nftables"] {
        let used = methods.iter().any(|m| m == tool);
        let mut gone = false;
        let mut silent = false;
        for n in 0..3 {
            if n > 0 {
                pause();
            }
            let (removed, still) = if tool == "nftables" {
                nft_remove(fw)
            } else {
                let chain = iptables_remove(tool, fw);
                (chain, iptables_holds(tool, fw))
            };
            // The chain, or the table, can only be removed once nothing uses
            // it. (No answer: not installed, unless it was used to isolate.)
            silent = !removed && still.is_none();
            gone = removed || !still.unwrap_or_else(|| used || ask && maybe(tool));
            if gone {
                if removed {
                    notes.push(match tool {
                        "nftables" => "removed nftables isolation table".to_string(),
                        t => format!("removed {} isolation chain", t),
                    });
                }
                break;
            }
        }
        if gone && !(silent && maybe(tool)) {
            continue;
        }
        let by_hand = match tool {
            "nftables" => format!("nft {}", nft_release_args().join(" ")),
            t => iptables_unhook_cmds()
                .iter()
                .map(|c| format!("{} {}", t, c.join(" ")))
                .collect::<Vec<_>>()
                .join("; "),
        };
        if silent && !used && !halfway {
            // (No failure: most likely there is nothing. But whoever released
            // the host halfway through an isolation is told to do it again.)
            notes.push(format!(
                "{} gives no answer, so it is not known whether it has isolation rules. If this host is cut off, run on its console: {}",
                tool, by_hand
            ));
            continue;
        }
        if silent && !used {
            // (Not on record as isolated: it may never have had any.)
            notes.push(format!(
                "it could not be checked whether {} still has isolation rules, because it gives no answer. If this host is still cut off, release it again, or run on its console: {}",
                tool, by_hand
            ));
            continue;
        }
        left.push(tool.to_string());
        notes.push(format!(
            "the {} isolation rules could not be removed: this host is still cut off, and counts as isolated until they are gone. Release it again (if {} was uninstalled meanwhile, install it first). If that does not work either, run on its console: {}",
            tool, tool, by_hand
        ));
    }
    (notes, left)
}

/// Do packets still go through the isolation? `None`: the tool gives no
/// answer.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_holds(bin: &str, fw: Fw) -> Option<bool> {
    let mut any = false;
    for h in IPT_HOOKS {
        any |= !iptables_hook(bin, h, fw)?.jumps.is_empty();
    }
    Some(any)
}

/// Delete the table. Whether that worked, and whether it is still there.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn nft_remove(fw: Fw) -> (bool, Option<bool>) {
    if fw("nft", &nft_release_args()).is_some() {
        return (true, Some(false));
    }
    (false, nft_holds(fw))
}

/// Is the table there? `None`: the tool gives no answer.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn nft_holds(fw: Fw) -> Option<bool> {
    let tables = fw("nft", &strings(&["list", "tables"]))?;
    let mut names = tables.lines().map(|l| l.split_whitespace().nth(2));
    Some(names.any(|n| n == Some(NFT_TABLE)))
}

/// Bring up the interfaces that were taken down, and restore their routes.
/// Returns what did not work.
#[cfg(target_os = "linux")]
fn links_back(methods: &[String], notes: &mut Vec<String>) -> Vec<String> {
    let mut left = Vec::new();
    // (An interface that no longer exists needs no second try.)
    for dev in downed_interfaces(methods) {
        let up =
            cmd_ok("ip", &["link", "set", "dev", dev, "up"]) || cmd_ok("ifconfig", &[dev, "up"]);
        notes.push(if up {
            format!("interface {} brought up", dev)
        } else if has_interface(dev) {
            left.push(format!("link-down:{}", dev));
            format!("interface {} could not be brought up", dev)
        } else {
            format!("interface {} no longer exists", dev)
        });
    }
    for m in methods {
        let Some(args) = route_args(m) else {
            continue;
        };
        let route = args[3..].join(" ");
        let dev = args.iter().skip_while(|a| *a != "dev").nth(1);
        let another = || {
            let now = crate::util::cmd_stdout("ip", &[&args[0], "route", "show", "default"]);
            now.is_some_and(|r| !r.trim().is_empty())
        };
        notes.push(if run_args("ip", &args) {
            format!("route '{}' restored", route)
        } else if dev.is_some_and(|d| !has_interface(d)) {
            format!("route '{}' went with its interface", route)
        } else if another() {
            format!("route '{}' is not needed: there is a default route", route)
        } else {
            left.push(m.clone());
            format!("route '{}' could not be restored. If the host's network service does not bring one back, run: ip {}", route, args.join(" "))
        });
    }
    left
}

/// Said by `release` first, if so.
pub const NOT_ON_RECORD: &str = "no isolation recorded in state; attempting cleanup anyway";

/// Undo isolation (`tripvex-agent release`). Returns human-readable notes.
/// `keep_accounts`: reconnect the host, but leave locked accounts locked.
pub fn release(state: &mut State, state_dir: &std::path::Path, keep_accounts: bool) -> Vec<String> {
    let mut notes = Vec::new();
    let methods = std::mem::take(&mut state.isolation);
    state.isolation_managed = false;
    if methods.is_empty() {
        notes.push(NOT_ON_RECORD.to_string());
    }
    #[cfg(target_os = "linux")]
    {
        let pause = || {
            crate::util::alive();
            std::thread::sleep(std::time::Duration::from_secs(2));
        };
        // Rules from before a restart are gone, whether or not the tool says.
        let old = restarted(state, &boot_id());
        let used: Vec<String> = methods
            .iter()
            .filter(|m| {
                let unknown = [UNDER_WAY, MAYBE_MORE].contains(&m.as_str())
                    || tool_holds(m, &fw_stdout) == Some(None);
                !(old && unknown)
            })
            .cloned()
            .collect();
        let more = used.iter().any(|m| m == UNDER_WAY || m == MAYBE_MORE);
        let maybe = |tool: &str| (more || methods.is_empty()) && can_hold(tool);
        let (told, mut left) = firewall_release(&used, &maybe, &fw_stdout, &pause);
        notes.extend(told);
        if methods.iter().any(|m| m == "ipv6-disabled") {
            if std::fs::write(IPV6_OFF, "0").is_ok() {
                notes.push("re-enabled IPv6".to_string());
            } else if std::path::Path::new(IPV6_OFF).exists() {
                notes.push("IPv6 could not be re-enabled: release the host again".to_string());
                left.push("ipv6-disabled".to_string());
            }
        }
        left.extend(links_back(&methods, &mut notes));
        // (The note says what to do about a route.)
        forget_routes(&mut left);
        let _ = state_dir;
        // Still isolated, for whoever asks. But the agent does not put back
        // what somebody wants gone: `isolation_managed` stays off.
        state.isolation = left;
    }
    #[cfg(target_os = "macos")]
    {
        let ours = methods.iter().any(|m| m == "pf" || m == UNDER_WAY);
        // (Never on the machine that runs the tests.)
        if !cfg!(test) && (ours || methods.is_empty()) {
            if cmd_ok("/sbin/pfctl", &["-f", "/etc/pf.conf"]) {
                notes.push("restored /etc/pf.conf packet filter rules".to_string());
            } else if ours {
                notes.push("the packet filter rules could not be restored: this host is still cut off. Release it again, or run `pfctl -f /etc/pf.conf` as root".to_string());
                state.isolation.push("pf".to_string());
            }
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
        // (Halfway through an isolation, there may be nothing to undo yet.)
        let recorded = methods.iter().any(|m| m != UNDER_WAY);
        let (note, still) = netsh_release(state_dir, recorded, &mut |a| run_args("netsh", a));
        notes.push(note);
        if still {
            state.isolation = vec!["windows-firewall".to_string()];
            state.isolation_managed = !methods.is_empty();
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
        // Its rules are gone, and could not be put back.
        st.isolation_lapsed = true;
        let said = set_arming(&c, &mut st, false, "bob", NOW).unwrap();
        assert!(
            said.contains("not in force") && !said.contains("still isolated"),
            "{}",
            said
        );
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
        // Somebody disarms the host while it is about to act.
        let mut st = host(None, 0);
        assert!(!note_unheeded(&c, &mut st, sit(NOW), &fs));
        assert!(note_unheeded(&c, &mut st, held(Hold::Work(NOW + 9)), &fs));
        assert_eq!(st.would_have.len(), 1);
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
        assert_eq!(linux_method(true, true, || false), "iptables");
        assert_eq!(linux_method(true, false, || true), "iptables");
        assert_eq!(linux_method(true, true, || true), "iptables and nftables");
        assert_eq!(linux_method(false, false, || true), "nftables");
        assert!(linux_method(false, true, || false).contains("remote release will not work"));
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

    /// It must not read as if the agent had chosen not to isolate the host.
    #[test]
    fn what_the_agent_says_about_itself_is_no_start_up_finding() {
        let s = Situation {
            startup: true,
            own: true,
            ..sit(1_800_000_000)
        };
        for kind in [ResponseKind::Isolate, ResponseKind::Alert] {
            let a = decide(&cfg(kind), s, Severity::Critical);
            assert_eq!(a.response, ResponseKind::Alert);
            assert!(a.reason.contains("about the agent itself"), "{}", a.reason);
        }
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
            metadata: false,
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
        let dups = |hook: &str, l: &str| dup_jump_deletes(hook, hook_in(hook, l).jumps);
        assert_eq!(
            joined(&dups("INPUT", listing)),
            vec!["-D INPUT 5", "-D INPUT 3"]
        );
        // One jump (or none): nothing to remove.
        assert!(dups("INPUT", "-P INPUT ACCEPT\n-A INPUT -j TRIPVEX_ISOLATE\n").is_empty());
        assert!(dups("OUTPUT", "-P OUTPUT ACCEPT\n").is_empty());
        // Another hook's jumps are not this hook's.
        assert!(dups("OUTPUT", listing).is_empty());
    }

    /// A host's firewall, made of lists. It answers as the tools do.
    #[derive(Default)]
    struct FakeFw {
        /// (tool, chain) -> its rules as `-S` lists them, without the "-A ".
        chains: std::cell::RefCell<std::collections::BTreeMap<(String, String), Vec<String>>>,
        nft: std::cell::Cell<bool>,
        /// What somebody added to Tripvex's own table.
        nft_more: std::cell::RefCell<String>,
        /// The interfaces were taken down.
        down: std::cell::Cell<bool>,
        /// Not installed.
        missing: Vec<&'static str>,
        /// iptables 1.3.5: no -S.
        old: bool,
        /// Commands that fail, by how they start, and how often.
        fails: std::cell::RefCell<Vec<(&'static str, usize)>>,
        /// Once set: was there a moment when a packet got through?
        watch: std::cell::Cell<bool>,
        leaked: std::cell::Cell<bool>,
        pauses: std::cell::Cell<usize>,
        /// What can't be brought up or restored, and how often that was tried.
        stuck: Vec<&'static str>,
        connects: std::cell::Cell<usize>,
        no_ipv6_off: bool,
        /// See `firewall_release`.
        maybe: Vec<&'static str>,
    }

    impl FakeFw {
        fn new() -> FakeFw {
            let fw = FakeFw::default();
            for tool in ["iptables", "ip6tables"] {
                for h in IPT_HOOKS {
                    fw.rules(tool, h, &[]);
                }
            }
            fw
        }

        fn rules(&self, tool: &str, chain: &str, rules: &[&str]) {
            let rules = rules.iter().map(|r| r.to_string()).collect();
            let mut c = self.chains.borrow_mut();
            c.insert((tool.into(), chain.into()), rules);
        }

        fn listed(&self, tool: &str, chain: &str) -> Vec<String> {
            let c = self.chains.borrow();
            c.get(&(tool.into(), chain.into()))
                .cloned()
                .unwrap_or_default()
        }

        /// Another program puts a rule at the top.
        fn on_top(&self, tool: &str, chain: &str, rule: &str) {
            let mut c = self.chains.borrow_mut();
            let rules = c.get_mut(&(tool.into(), chain.into())).unwrap();
            rules.insert(0, rule.into());
        }

        /// Does a packet from anywhere get through `hook`? (Only rules without
        /// a match apply to it.)
        fn passes(&self, tool: &str, hook: &str) -> bool {
            if self.nft.get() {
                return false;
            }
            for r in self.listed(tool, hook) {
                if r == format!("-j {}", IPT_CHAIN) {
                    let ours = self.listed(tool, IPT_CHAIN);
                    if ours.iter().any(|r| r == "-j DROP") {
                        return false;
                    }
                } else if r.starts_with("-j ") && r != "-j DROP" && r != "-j LOG" {
                    return true;
                }
            }
            true
        }

        fn open(&self) -> bool {
            ["iptables", "ip6tables"]
                .iter()
                .any(|t| IPT_HOOKS.iter().any(|h| self.passes(t, h)))
        }

        fn run(&self, tool: &str, args: &[String]) -> Option<String> {
            let line = args.join(" ");
            if self.missing.contains(&tool) {
                return None;
            }
            for (start, times) in self.fails.borrow_mut().iter_mut() {
                if *times > 0 && format!("{} {}", tool, line).starts_with(*start) {
                    *times -= 1;
                    return None;
                }
            }
            let out = if tool == "nft" {
                self.nft_run(args)
            } else {
                self.ipt_run(tool, args)
            };
            if self.watch.get() && self.open() {
                self.leaked.set(true);
            }
            out
        }

        fn nft_run(&self, args: &[String]) -> Option<String> {
            match args[0].as_str() {
                "-f" => self.nft.set(true),
                "delete" if self.nft.get() => self.nft.set(false),
                "list" if args[1] == "tables" => {
                    let ours = format!("table inet {}\n", NFT_TABLE);
                    let ours = if self.nft.get() { ours } else { String::new() };
                    return Some(format!("table ip filter\n{}", ours));
                }
                "list" if self.nft.get() => {
                    let policy = " type filter hook input priority raw; policy drop;\n";
                    return Some(policy.repeat(3) + &self.nft_more.borrow());
                }
                _ => return None,
            }
            Some(String::new())
        }

        fn ipt_run(&self, tool: &str, args: &[String]) -> Option<String> {
            let key = |c: &str| (tool.to_string(), c.to_string());
            let mut all = self.chains.borrow_mut();
            let chain = args[1].as_str();
            if args[0] == "-N" {
                let new = !all.contains_key(&key(chain));
                all.entry(key(chain)).or_default();
                return new.then(String::new);
            }
            let used = all
                .iter()
                .any(|((t, _), r)| t == tool && r.contains(&format!("-j {}", chain)));
            let rules = all.get_mut(&key(chain))?;
            match args[0].as_str() {
                "-S" if self.old => return None,
                "-S" => {
                    let head = format!("-P {} ACCEPT\n", chain);
                    let of = |r: &String| format!("-A {} {}\n", chain, r);
                    return Some(head + &rules.iter().map(of).collect::<String>());
                }
                "-L" => {
                    let mut l = format!("Chain {} (policy ACCEPT 0 packets, 0 bytes)\nnum   pkts bytes target     prot opt in     out     source               destination\n", chain);
                    for (i, r) in rules.iter().enumerate() {
                        let (more, to) = r.rsplit_once("-j ").unwrap();
                        l += &format!(
                            "{}  0  0 {}  all  --  *  *  0.0.0.0/0  0.0.0.0/0 {}\n",
                            i + 1,
                            to,
                            more
                        );
                    }
                    return Some(l);
                }
                "-F" => rules.clear(),
                "-X" if rules.is_empty() && !used => {
                    all.remove(&key(chain));
                }
                "-A" => rules.push(args[2..].join(" ")),
                "-I" => rules.insert(args[2].parse::<usize>().unwrap() - 1, args[3..].join(" ")),
                "-D" => {
                    let at = match args[2].parse::<usize>() {
                        Ok(n) => Some(n - 1).filter(|n| *n < rules.len()),
                        Err(_) => rules.iter().position(|r| *r == args[2..].join(" ")),
                    };
                    rules.remove(at?);
                }
                _ => return None,
            }
            Some(String::new())
        }

        fn isolate(&self) {
            for t in ["iptables", "ip6tables"] {
                let ok = iptables_isolate(t, &full(allow()), &[], &|b, a| self.run(b, a));
                assert!(ok, "{}", t);
            }
        }

        fn found(&self, methods: &[&str]) -> Force {
            let methods = strings(methods);
            let parts = firewall_parts(&methods, &|b, a| self.run(b, a));
            in_force(&methods, &parts, LINKS)
        }

        /// What `isolate` and `firewall_isolate` do on a real host.
        fn cut_off(&self, allow: &Allow, whatever_it_takes: bool) -> Vec<String> {
            let run: Fw = &|b, a| self.run(b, a);
            let mut m = Vec::new();
            for (tool, v6) in [("iptables", false), ("ip6tables", true)] {
                if !iptables_isolate(tool, &allow.family(v6), &[], run) {
                    if v6 && self.no_ipv6_off {
                        m.push(IPV6_OPEN.into());
                    }
                    break;
                }
                m.push(tool.to_string());
            }
            if self.run("nft", &strings(&["-f", "x"])).is_some() {
                m.push("nftables".into());
            }
            if m.is_empty() && whatever_it_takes {
                self.down.set(true);
                m.push("link-down:eth0".into());
            }
            m
        }

        fn on<R>(&self, boot: &str, f: impl FnOnce(&Host) -> R) -> R {
            let host = Host {
                fw: &|b, a| self.run(b, a),
                links: &|| Links {
                    up: !self.down.get(),
                    ..LINKS
                },
                isolate: &|a, all| self.cut_off(a, all),
                nft: &|_| self.run("nft", &strings(&["-f", "x"])).is_some(),
                undone: &|m| m.starts_with("link-down:") && !self.down.get(),
                has: &|tool| !self.missing.contains(&tool),
                can_hold: &|tool| {
                    let tool = if tool == "nftables" { "nft" } else { tool };
                    !self.missing.contains(&tool)
                },
                connect: &|_| {
                    self.connects.set(self.connects.get() + 1);
                    self.down.set(false);
                    strings(&self.stuck)
                },
                boot: Some(boot.into()),
            };
            f(&host)
        }

        /// As the agent does it: it tells the server what was found.
        fn maintain(&self, state: &mut State, refresh: bool, held: bool, boot: &str) -> Upkeep {
            let found = self.on(boot, |h| {
                maintain_on(h, &cfg(ResponseKind::Isolate), state, refresh, held)
            });
            told(state, &found);
            found
        }

        /// `iptables -F`
        fn flush(&self, tool: &str) {
            for h in IPT_HOOKS.iter().chain([&IPT_CHAIN]) {
                self.rules(tool, h, &[]);
            }
        }

        fn missing_nft(&self) {
            self.fails.borrow_mut().push(("nft", 999));
        }

        fn release(&self, methods: &[&str]) -> (Vec<String>, Vec<String>) {
            let pause = || self.pauses.set(self.pauses.get() + 1);
            let maybe = |tool: &str| self.maybe.contains(&tool);
            let fw: Fw = &|b, a| self.run(b, a);
            firewall_release(&strings(methods), &maybe, fw, &pause)
        }
    }

    const BOTH: &[&str] = &["iptables", "ip6tables"];
    const ALL: &[&str] = &["iptables", "ip6tables", "nftables"];
    const LINKS: Links = Links {
        ipv6: true,
        up: true,
    };

    #[test]
    fn a_rule_put_before_the_isolation_is_noticed_and_goes_behind_it() {
        for old in [false, true] {
            let mut fw = FakeFw::new();
            fw.old = old;
            fw.rules("iptables", "FORWARD", &["-j DOCKER-USER"]);
            assert!(matches!(fw.found(BOTH), Force::Gone(_)), "not isolated yet");
            fw.isolate();
            assert_eq!(fw.found(BOTH), Force::Full);
            assert!(!fw.open());

            // Docker starts. The jump to the isolation is still there.
            fw.on_top("iptables", "FORWARD", "-j DOCKER-FORWARD");
            assert!(fw.open());
            let Force::Behind(why) = fw.found(BOTH) else {
                panic!("{:?}", fw.found(BOTH));
            };
            assert!(why.contains("FORWARD") && why.contains("DOCKER-FORWARD"));

            iptables_put_first("iptables", &|b, a| fw.run(b, a));
            assert!(!fw.open());
            assert_eq!(fw.found(BOTH), Force::Full);
            assert_eq!(
                fw.listed("iptables", "FORWARD"),
                ["-j TRIPVEX_ISOLATE", "-j DOCKER-FORWARD", "-j DOCKER-USER"],
                "one jump, and the other rules are left alone"
            );
        }
    }

    #[test]
    fn rules_that_only_block_or_count_do_not_undo_the_isolation() {
        let fw = FakeFw::new();
        fw.isolate();
        for r in ["-s 192.0.2.66/32 -j DROP", "-j LOG", "-p tcp -j REJECT"] {
            fw.on_top("iptables", "INPUT", r);
        }
        assert_eq!(fw.found(BOTH), Force::Weak, "not a lapse, but put right");
        fw.on_top("iptables", "INPUT", "-p tcp --dport 22 -j f2b-sshd");
        assert!(matches!(fw.found(BOTH), Force::Behind(_)), "who knows");
        // Without a target; and one that goes to a chain.
        let h = hook_in("INPUT", "-A INPUT -p tcp\n-A INPUT -g other\n");
        let to: Vec<&str> = h.ahead.iter().map(|r| r.target.as_str()).collect();
        assert_eq!(to, ["", "other"]);
        assert!(h.ahead[0].harmless() && !h.ahead[1].harmless());
    }

    /// With the table as well, nothing that comes first elsewhere matters.
    #[test]
    fn the_nftables_table_holds_whatever_comes_first_elsewhere() {
        let fw = FakeFw::new();
        fw.isolate();
        fw.nft.set(true);
        assert_eq!(fw.found(ALL), Force::Full);
        fw.on_top("iptables", "FORWARD", "-j DOCKER-FORWARD");
        assert!(!fw.open());
        assert_eq!(fw.found(ALL), Force::Weak, "put right, without an alarm");
        // The table alone is gone, and iptables holds; then both let through.
        iptables_put_first("iptables", &|b, a| fw.run(b, a));
        fw.nft.set(false);
        assert_eq!(fw.found(ALL), Force::Weak);
        fw.on_top("iptables", "FORWARD", "-j ACCEPT");
        assert!(matches!(fw.found(ALL), Force::Gone(_)));
        // IPv6 was only cut off by the table.
        assert!(matches!(
            fw.found(&["iptables", "nftables"]),
            Force::Gone(_)
        ));

        for (release, yes) in [
            ("4.18.0-553.el8.x86_64", true),
            ("6.8.0-51-generic", true),
            ("5.4", true),
            ("4.15.0-20-generic", false),
            ("3.10.0-957.el7.x86_64", false),
            ("2.6.18-398.el5", false),
            ("", false),
        ] {
            assert_eq!(nft_as_well(release), yes, "{}", release);
        }
    }

    #[test]
    fn nothing_gets_through_while_the_isolation_is_applied_again() {
        let fw = FakeFw::new();
        fw.isolate();
        fw.watch.set(true);
        fw.isolate();
        assert!(!fw.leaked.get());
        let chain = fw.listed("iptables", IPT_CHAIN);
        let drops = chain.iter().filter(|r| *r == "-j DROP").count();
        assert_eq!((drops, chain.last().unwrap().as_str()), (1, "-j DROP"));
        assert_eq!(fw.listed("iptables", "INPUT"), ["-j TRIPVEX_ISOLATE"]);
        assert_eq!(fw.found(BOTH), Force::Full);
    }

    #[test]
    fn a_firewall_that_does_not_answer_is_not_one_without_the_isolation() {
        let mut fw = FakeFw::new();
        fw.isolate();
        fw.missing = vec!["iptables"];
        assert_eq!(fw.found(BOTH), Force::Unknown);
        fw.missing.clear();
        // Emptied by a reload, or only its last rule.
        fw.rules("iptables", IPT_CHAIN, &["-i lo -j ACCEPT"]);
        assert!(matches!(fw.found(BOTH), Force::Gone(_)));
    }

    /// Isolated with these tools, in the boot "b1".
    fn isolated_with(methods: &[&str], managed: bool) -> State {
        let mut st = State::default();
        st.isolation = strings(methods);
        st.isolation_managed = managed;
        st.isolation_boot = Some("b1".into());
        st.server_ips = vec!["198.51.100.10".into()];
        st
    }

    #[test]
    fn a_firewall_tool_that_fails_is_not_forgotten() {
        let fw = FakeFw::new();
        let mut st = isolated_with(ALL, true);
        fw.cut_off(&full(allow()), false);
        assert_eq!(fw.maintain(&mut st, false, false, "b1"), Upkeep::Fine);
        // iptables is emptied while nft gives no answer: its table stays.
        *fw.fails.borrow_mut() = vec![("nft", 1000)];
        fw.rules("iptables", "INPUT", &[]);
        let found = fw.maintain(&mut st, false, false, "b1");
        assert!(matches!(found, Upkeep::PutBack { gone: true, .. }));
        assert_eq!(st.isolation, ALL, "the release has to know of all three");
        // With iptables in order, that nft does not answer is no reason to act.
        assert_eq!(fw.maintain(&mut st, false, false, "b1"), Upkeep::Fine);
        assert!(st.isolation_unsure.is_none());
        // Rules that are seen to be gone need no release.
        fw.fails.borrow_mut().clear();
        fw.nft.set(false);
        *fw.fails.borrow_mut() = vec![("nft -f", 1000)];
        assert_eq!(fw.maintain(&mut st, false, false, "b1"), Upkeep::Fine);
        assert_eq!(st.isolation, BOTH);
    }

    /// Another program holds the lock: the rules are there, and the way to
    /// the server must not be cut because of that.
    #[test]
    fn a_busy_firewall_is_no_reason_to_take_the_interfaces_down() {
        let mut fw = FakeFw::new();
        fw.isolate();
        fw.missing = vec!["iptables", "ip6tables", "nft"];
        let mut st = isolated_with(BOTH, true);
        for refresh in [true, false] {
            assert_eq!(fw.maintain(&mut st, refresh, false, "b1"), Upkeep::Fine);
        }
        let long_ago =
            std::time::Instant::now().checked_sub(std::time::Duration::from_secs(NO_ANSWER_SECS));
        st.isolation_unsure = Some(long_ago.expect("this machine has run for a minute"));
        assert_eq!(fw.maintain(&mut st, false, false, "b1"), Upkeep::Unsure);
        assert_eq!(st.isolation, BOTH);
        assert!(!st.isolation_lapsed && !fw.down.get());
        // After a restart the rules are gone, whether or not the tool says.
        let found = fw.maintain(&mut st, false, false, "b2");
        assert!(matches!(found, Upkeep::PutBack { gone: true, .. }));
        assert!(fw.down.get() && st.isolation.contains(&"link-down:eth0".into()));
    }

    #[test]
    fn a_refresh_that_fails_halfway_does_not_leave_the_host_open() {
        let fw = FakeFw::new();
        fw.isolate();
        let mut st = isolated_with(BOTH, true);
        // The new rules are not accepted, so the old ones are taken out.
        *fw.fails.borrow_mut() = vec![
            ("nft", 1000),
            ("iptables -A TRIPVEX_ISOLATE -s", 2),
            ("ip6tables -I", 1),
        ];
        let found = fw.maintain(&mut st, true, false, "b1");
        assert!(matches!(found, Upkeep::PutBack { .. }) || !fw.open());
        assert!(!fw.open() && !st.isolation_lapsed);
    }

    /// What a failed release left is not put back; and once it is gone, by hand
    /// or with a restart, the host is not called isolated any more.
    #[test]
    fn what_was_to_be_released_ends_when_it_is_gone() {
        let mut fw = FakeFw::new();
        fw.isolate();
        let mut st = isolated_with(BOTH, false);
        assert_eq!(fw.maintain(&mut st, false, false, "b1"), Upkeep::Fine);
        assert_eq!((st.isolation.len(), st.isolation_lapsed), (2, false));
        // No answer is not yet a reason to forget it.
        fw.missing = vec!["ip6tables"];
        fw.maintain(&mut st, false, false, "b1");
        assert_eq!(st.isolation, BOTH);
        fw.release(&["iptables"]);
        fw.maintain(&mut st, false, false, "b1");
        assert_eq!(st.isolation, ["ip6tables"]);
        fw.maintain(&mut st, true, false, "b2");
        assert!(st.isolation.is_empty() && !fw.down.get(), "restarted");
        fw.maintain(&mut st, false, false, "b2");
        assert!(!st.isolation_lapsed);

        // Half of it is in the way: still to be released.
        fw.missing.clear();
        fw.isolate();
        fw.rules("iptables", "INPUT", &[]);
        let mut st = isolated_with(BOTH, false);
        fw.maintain(&mut st, false, false, "b1");
        assert_eq!((st.isolation.len(), st.isolation_lapsed), (2, false));
    }

    #[test]
    fn interfaces_taken_down_in_need_come_up_once_the_firewall_works() {
        let fw = FakeFw::new();
        fw.isolate();
        let mut st = isolated_with(BOTH, true);
        // A reload removes the rules of iptables, and what the agent adds.
        fw.flush("iptables");
        *fw.fails.borrow_mut() = vec![("iptables -N", 9), ("iptables -I", 9), ("nft", 99)];
        let Upkeep::PutBack { why, gone: true } = fw.maintain(&mut st, false, false, "b1") else {
            panic!()
        };
        assert!(why.contains("interfaces were taken down"), "{why}");
        assert!(fw.down.get());
        assert_eq!(st.isolation, ["link-down:eth0", "ip6tables"]);
        assert!(!st.isolation_lapsed);
        // IPv6 is cut off, and nothing else, once somebody brings one up.
        fw.down.set(false);
        assert!(matches!(
            fw.on("b1", |h| h.look(&st.isolation).1),
            Force::Gone(_)
        ));
        fw.down.set(true);
        // It still fails, and then works.
        assert_eq!(fw.maintain(&mut st, false, false, "b1"), Upkeep::Fine);
        assert!(fw.down.get() && !st.isolation_lapsed);
        fw.fails.borrow_mut().clear();
        fw.missing_nft();
        assert_eq!(fw.maintain(&mut st, false, false, "b1"), Upkeep::Fine);
        assert!(!fw.down.get() && !fw.open());
        assert_eq!(st.isolation, BOTH);
    }

    #[test]
    fn a_second_incident_leaves_the_interfaces_alone_while_the_rules_hold() {
        let mut fw = FakeFw::new();
        fw.isolate();
        let st = isolated_with(BOTH, true);
        let again = |fw: &FakeFw| fw.on("b1", |h| isolate_on(h, &st, &full(allow())));
        *fw.fails.borrow_mut() = vec![("iptables", 999), ("ip6tables", 999), ("nft", 999)];
        assert_eq!(again(&fw), BOTH, "busy");
        assert!(!fw.down.get());
        fw.fails.borrow_mut().clear();
        fw.missing = vec!["nft"];
        assert_eq!(again(&fw), BOTH);
        // They are gone, and cannot be put back.
        fw.flush("iptables");
        fw.fails.borrow_mut().push(("iptables -I", 99));
        assert_eq!(again(&fw), ["link-down:eth0", "ip6tables"]);
        assert!(fw.down.get());
    }

    /// Somebody who has root took the rules away, and then the tools.
    #[test]
    fn a_second_incident_does_not_rely_on_tools_that_are_gone() {
        let mut fw = FakeFw::new();
        fw.isolate();
        let st = isolated_with(BOTH, true);
        fw.flush("iptables");
        fw.missing = vec!["iptables", "ip6tables", "nft"];
        let now = fw.on("b1", |h| isolate_on(h, &st, &full(allow())));
        assert!(now.contains(&"link-down:eth0".to_string()), "{now:?}");
        assert!(fw.down.get());
    }

    #[test]
    fn interfaces_stay_down_as_long_as_ipv6_would_be_open() {
        let mut fw = FakeFw::new();
        fw.missing = vec!["ip6tables", "nft"];
        fw.no_ipv6_off = true;
        fw.down.set(true);
        let mut st = isolated_with(&["link-down:eth0"], true);
        assert_eq!(fw.maintain(&mut st, false, false, "b1"), Upkeep::Fine);
        assert!(fw.down.get() && !st.isolation_lapsed);
        assert_eq!(st.isolation, ["iptables", IPV6_OPEN, "link-down:eth0"]);
        fw.missing = vec!["nft"];
        st.isolation_retry = None;
        assert_eq!(fw.maintain(&mut st, false, false, "b1"), Upkeep::Fine);
        assert!(!fw.down.get() && !fw.open());
        assert_eq!(st.isolation, BOTH);
    }

    #[test]
    fn what_did_not_come_up_is_tried_again_later_and_stays_on_record() {
        const ROUTE: &str = "route:-6 default via 2001:db8::1 dev eth0";
        let mut fw = FakeFw::new();
        fw.missing = vec!["nft"];
        fw.down.set(true);
        fw.stuck = vec!["link-down:eth1", ROUTE];
        let mut st = isolated_with(&["link-down:eth0", "link-down:eth1", ROUTE], true);
        for _ in 0..3 {
            assert_eq!(fw.maintain(&mut st, false, false, "b1"), Upkeep::Fine);
            assert_eq!(
                st.isolation,
                ["iptables", "ip6tables", "link-down:eth1", ROUTE]
            );
        }
        assert_eq!(fw.connects.get(), 1);
        // Ten minutes later. The route waits for the release.
        st.isolation_retry = None;
        fw.stuck = vec![ROUTE];
        for _ in 0..3 {
            fw.maintain(&mut st, false, false, "b1");
            st.isolation_retry = None;
        }
        assert_eq!(fw.connects.get(), 2);
        assert_eq!(st.isolation, ["iptables", "ip6tables", ROUTE]);
    }

    /// The pause is for the interface that did not come up, not for the ones
    /// that are taken down after that.
    #[test]
    fn interfaces_taken_down_a_second_time_do_not_wait_for_the_first() {
        let mut fw = FakeFw::new();
        fw.missing = vec!["nft"];
        fw.down.set(true);
        fw.stuck = vec!["link-down:eth1"];
        let mut st = isolated_with(&["link-down:eth0", "link-down:eth1"], true);
        assert_eq!(fw.maintain(&mut st, false, false, "b1"), Upkeep::Fine);
        assert!(!fw.down.get() && st.isolation_retry.is_some());
        // The rules are gone, and the tool fails for a moment.
        fw.flush("iptables");
        fw.flush("ip6tables");
        *fw.fails.borrow_mut() = vec![("iptables -I", 99)];
        fw.maintain(&mut st, false, false, "b1");
        assert!(fw.down.get());
        fw.fails.borrow_mut().clear();
        fw.maintain(&mut st, false, false, "b1");
        assert!(!fw.down.get() && !fw.open());
        assert_eq!(fw.connects.get(), 2);
    }

    /// Rules do not outlast a restart, and a tool that is not there any more
    /// must not count for them: that could never be released.
    #[test]
    fn a_restart_ends_what_was_on_record() {
        let mut fw = FakeFw::new();
        fw.missing = vec!["iptables", "ip6tables"];
        let old = ["iptables", "ip6tables", "nftables", "link-down:eth0"];
        let mut st = isolated_with(&old, true);
        fw.maintain(&mut st, true, false, "b2");
        assert_eq!(st.isolation, ["nftables"]);
        assert_eq!(st.isolation_boot.as_deref(), Some("b2"));
        let (_, left) = fw.release(&["nftables"]);
        assert!(left.is_empty(), "{left:?}");
        // The same for an incident before the agent has looked.
        let st = isolated_with(&old, true);
        let now = fw.on("b2", |h| isolate_on(h, &st, &full(allow())));
        assert_eq!(now, ["nftables"]);
    }

    #[test]
    fn an_interface_that_is_up_again_ends_what_was_to_be_released() {
        let fw = FakeFw::new();
        let route = "route:-4 default via 192.0.2.1 dev eth0";
        let other = "route:-6 default via 2001:db8::1 dev eth1";
        let mut st = isolated_with(&["link-down:eth0", route, other, "ipv6-disabled"], false);
        fw.down.set(true);
        fw.maintain(&mut st, false, false, "b1");
        assert_eq!(st.isolation, ["link-down:eth0", route, "ipv6-disabled"]);
        assert!(!st.isolation_lapsed);
        // A route or IPv6 that is still to be restored is no isolation.
        fw.down.set(false);
        fw.maintain(&mut st, false, false, "b1");
        assert_eq!(st.isolation, ["ipv6-disabled"]);
        assert!(st.isolation_lapsed);
    }

    /// The server's own machine, or a hypervisor, isolated by an old version.
    #[test]
    fn a_machine_that_must_not_be_cut_off_is_only_looked_at() {
        let fw = FakeFw::new();
        let mut st = isolated_with(BOTH, true);
        assert_eq!(fw.maintain(&mut st, true, true, "b1"), Upkeep::Fine);
        assert!(fw.open() && st.isolation_lapsed);
        assert_eq!(st.isolation, BOTH);
    }

    #[test]
    fn a_way_through_its_own_rules_is_noticed() {
        let fw = FakeFw::new();
        fw.isolate();
        fw.on_top("iptables", IPT_CHAIN, "-j ACCEPT");
        assert!(matches!(fw.found(BOTH), Force::Gone(_)));
        let mut st = isolated_with(BOTH, true);
        let found = fw.maintain(&mut st, false, false, "b1");
        assert!(matches!(found, Upkeep::PutBack { gone: true, .. }));
        assert!(!fw
            .listed("iptables", IPT_CHAIN)
            .contains(&"-j ACCEPT".into()));
        fw.nft.set(true);
        assert_eq!(nft_force(&|b, a| fw.run(b, a)), Force::Full);
        *fw.nft_more.borrow_mut() = "\t\taccept\n".into();
        assert!(matches!(nft_force(&|b, a| fw.run(b, a)), Force::Gone(_)));
    }

    #[test]
    fn some_hosts_wait_for_the_agent_after_a_restart() {
        let mut cfg = cfg(ResponseKind::Isolate);
        let mut st = State::default();
        let why = |cfg: &Config, st: &State, node, asked| {
            left_to_the_agent(cfg, st, node, asked).unwrap_or_default()
        };
        assert_eq!(why(&cfg, &st, false, false), "");
        assert!(why(&cfg, &st, true, false).contains("Proxmox"));
        assert!(why(&cfg, &st, false, true).contains("release"));
        st.server_seen_ts = 1;
        assert!(why(&cfg, &st, false, false).contains("server"));
        cfg.response.contain_server_host = true;
        assert_eq!(why(&cfg, &st, false, false), "");
    }

    #[test]
    fn a_cloud_machine_can_ask_who_it_is_while_it_starts() {
        let mut a = full(allow());
        let web = |a: &Allow| {
            let v4 = iptables_family_rules(&a.family(false), false);
            let v6 = iptables_family_rules(&a.family(true), true);
            let all = [v4, v6].concat();
            let of = |r: &&Vec<String>| r.contains(&"80".to_string());
            assert_eq!(all.last().unwrap()[2..], ["-j", "DROP"]);
            all.iter()
                .filter(of)
                .map(|r| r.join(" "))
                .collect::<Vec<_>>()
        };
        assert!(web(&a).is_empty() && !nft_script(&a, &[]).contains("169.254"));
        a.metadata = true;
        assert_eq!(
            web(&a)[..2],
            [
                "-A TRIPVEX_ISOLATE -d 169.254.169.254 -p tcp --dport 80 -m addrtype --src-type LOCAL -j ACCEPT",
                "-A TRIPVEX_ISOLATE -s 169.254.169.254 -p tcp --sport 80 -m addrtype --dst-type LOCAL -j ACCEPT",
            ]
        );
        assert!(web(&a)[2].contains("-d fd00:ec2::254 -p tcp"));
        let nft = nft_script(&a, &[]);
        assert!(nft.contains("ip daddr 169.254.169.254 tcp dport 80 accept;"));
        assert!(nft.contains("ip6 saddr fd00:ec2::254 tcp sport 80 accept;"));
    }

    #[test]
    fn interfaces_count_only_where_no_firewall_was_used() {
        let f = |m: &[&str], up| in_force(&strings(m), &[], Links { up, ipv6: true });
        assert_eq!(f(&["link-down:eth0"], false), Force::Full);
        assert!(matches!(f(&["link-down:eth0"], true), Force::Gone(_)));
        let fw = FakeFw::new();
        fw.isolate();
        // Kept for the release, from before there was a firewall.
        let mixed = [BOTH, &["link-down:eth0", "ipv6-disabled"]].concat();
        assert_eq!(fw.found(&mixed), Force::Full);
        assert!(matches!(
            fw.found(&["iptables", "ipv6-disabled"]),
            Force::Gone(_)
        ));
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("tripvex-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// An agent was killed while it isolated the host.
    #[test]
    fn the_next_agent_finishes_an_isolation() {
        for refresh in [true, false] {
            // Nothing done yet; halfway; and with no firewall that works.
            for (halfway, works) in [(false, true), (true, true), (false, false)] {
                let fw = FakeFw::new();
                if halfway {
                    fw.isolate();
                    fw.rules("iptables", "OUTPUT", &[]);
                }
                if !works {
                    *fw.fails.borrow_mut() =
                        vec![("nft", 1000), ("iptables", 1000), ("ip6tables", 1000)];
                }
                let mut st = isolated_with(&[UNDER_WAY], true);
                let found = fw.maintain(&mut st, refresh, false, "b1");
                assert!(matches!(found, Upkeep::Finished(_)), "{found:?}");
                assert!(!fw.open() || fw.down.get());
                // (What the firewall has is not known if it never works.)
                let want = if works {
                    ALL
                } else {
                    &["link-down:eth0", MAYBE_MORE]
                };
                assert_eq!(st.isolation, want);
                assert!(!st.isolation_lapsed);
                for refresh in [true, false] {
                    assert_eq!(fw.maintain(&mut st, refresh, false, "b1"), Upkeep::Fine);
                }
                assert_eq!(st.isolation, want);
            }
        }
        // It is not to be cut off, or that is not known: it says so.
        let fw = FakeFw::new();
        let mut st = isolated_with(&[UNDER_WAY], true);
        assert_eq!(fw.maintain(&mut st, true, true, "b1"), Upkeep::Fine);
        assert!(st.isolation_lapsed && fw.open());
        // The same for one that was isolated before.
        fw.isolate();
        let marked = |m: &[&str]| isolated_with(&[m, &[UNDER_WAY]].concat(), true);
        let mut st = marked(BOTH);
        let found = fw.maintain(&mut st, true, false, "b1");
        assert!(matches!(found, Upkeep::Finished(_)), "{found:?}");
        assert_eq!(st.isolation, ALL);
        // That is told once, however it is finished: it was whole, and the
        // firewall is busy; another rule came first; the interfaces are to be
        // brought up.
        for case in 0..3 {
            let mut fw = FakeFw::new();
            fw.missing = vec!["nft"];
            fw.isolate();
            let mut st = marked(BOTH);
            match case {
                0 => *fw.fails.borrow_mut() = vec![("iptables", 1), ("ip6tables", 1)],
                1 => fw.on_top("iptables", "FORWARD", "-j DOCKER-FORWARD"),
                _ => {
                    fw.flush("iptables");
                    fw.flush("ip6tables");
                    st = marked(&["link-down:eth0"]);
                }
            }
            let found = fw.maintain(&mut st, case == 0, false, "b1");
            assert!(matches!(found, Upkeep::Finished(_)), "{case}: {found:?}");
            assert_eq!(st.isolation, BOTH, "{case}");
            assert_eq!(fw.maintain(&mut st, false, false, "b1"), Upkeep::Fine);
        }
        // Its interfaces are down, and it has no firewall.
        let mut fw = FakeFw::new();
        fw.missing = vec!["nft", "iptables", "ip6tables"];
        fw.down.set(true);
        let mut st = marked(&["link-down:eth0"]);
        let found = fw.maintain(&mut st, true, false, "b1");
        assert!(matches!(found, Upkeep::Finished(_)), "{found:?}");
        assert_eq!(st.isolation, ["link-down:eth0"]);
        assert_eq!(fw.maintain(&mut st, false, false, "b1"), Upkeep::Fine);
        // The last agent loaded the table, and did not get to put it on
        // record. The firewall is busy, and only then says so.
        for silent in [false, true] {
            let fw = FakeFw::new();
            fw.isolate();
            fw.run("nft", &strings(&["-f", "x"])).unwrap();
            let busy = |nft| vec![("iptables", 1), ("ip6tables", 1), ("nft", nft)];
            *fw.fails.borrow_mut() = busy(if silent { 1000 } else { 1 });
            let mut st = marked(BOTH);
            let found = fw.maintain(&mut st, true, false, "b1");
            assert!(matches!(found, Upkeep::Finished(_)), "{found:?}");
            let more: &[&str] = if silent { &[MAYBE_MORE] } else { &["nftables"] };
            assert_eq!(st.isolation, [BOTH, more].concat());
            // An isolation that goes wrong later is told as any other.
            fw.fails.borrow_mut().clear();
            assert_eq!(fw.maintain(&mut st, false, false, "b1"), Upkeep::Fine);
            if silent {
                *fw.fails.borrow_mut() = busy(0);
                assert_eq!(fw.maintain(&mut st, true, false, "b1"), Upkeep::Fine);
            }
            assert_eq!(st.isolation, ALL, "{silent}");
        }
        // (Told already: it is an isolation like any other.)
        let fw = FakeFw::new();
        let mut st = isolated_with(&[BOTH, &[MAYBE_MORE]].concat(), true);
        let found = fw.maintain(&mut st, false, false, "b1");
        assert!(matches!(found, Upkeep::PutBack { .. }), "{found:?}");
        assert_eq!(st.isolation, ALL);
        // IPv6 is open.
        let mut fw = FakeFw::new();
        fw.missing = vec!["nft", "ip6tables"];
        fw.no_ipv6_off = true;
        let mut st = marked(&["iptables", IPV6_OPEN]);
        let found = fw.maintain(&mut st, true, false, "b1");
        assert_eq!(found, Upkeep::NotFinished(IPV6_NOT_CUT.into()));
        assert_eq!(st.isolation, ["iptables", IPV6_OPEN]);
        // Other systems than Linux.
        let c = cfg(ResponseKind::Isolate);
        let mut st = isolated_with(&[UNDER_WAY], true);
        assert!(matches!(
            finish(&c, &mut st, |_, _| vec![]),
            Upkeep::NotFinished(_)
        ));
        assert!(st.isolation_lapsed && is_under_way(&st.isolation));
        let found = finish(&c, &mut st, |_, before| {
            assert_eq!(before.len(), 1, "a backup is from before it began");
            strings(&["pf"])
        });
        assert!(matches!(found, Upkeep::Finished(_)));
        assert!(!st.isolation_lapsed && st.isolation == ["pf", UNDER_WAY]);
        told(&mut st, &found);
        assert_eq!(st.isolation, ["pf"]);
        // Nothing works, not even the last resort.
        let mut fw = FakeFw::new();
        fw.missing = vec!["nft", "iptables", "ip6tables"];
        let mut st = isolated_with(&[UNDER_WAY], true);
        let host = |h: &Host, st: &mut State| {
            let none = |_: &Allow, _| vec![];
            let h = Host {
                isolate: &none,
                fw: h.fw,
                links: h.links,
                nft: h.nft,
                undone: h.undone,
                has: h.has,
                can_hold: h.can_hold,
                connect: h.connect,
                boot: h.boot.clone(),
            };
            maintain_on(&h, &c, st, false, false)
        };
        let found = fw.on("b1", |h| host(h, &mut st));
        assert!(matches!(found, Upkeep::NotFinished(_)), "{found:?}");
        assert!(st.isolation_lapsed && is_under_way(&st.isolation));
    }

    /// The next agent ends as well, before it has told the server.
    #[test]
    fn an_isolation_that_was_finished_is_told_by_whoever_can() {
        let c = cfg(ResponseKind::Isolate);
        let fw = FakeFw::new();
        let mut st = isolated_with(&[UNDER_WAY], true);
        for refresh in [true, true, false] {
            let found = fw.on("b1", |h| maintain_on(h, &c, &mut st, refresh, false));
            assert!(matches!(found, Upkeep::Finished(_)), "{found:?}");
            assert!(!fw.open() && !st.isolation_lapsed);
        }
        // What does not finish it does not count.
        let on_record = st.isolation.clone();
        for other in [
            Upkeep::Fine,
            Upkeep::Unsure,
            Upkeep::NotFinished("x".into()),
        ] {
            told(&mut st, &other);
            assert_eq!(st.isolation, on_record);
        }
        told(&mut st, &Upkeep::Finished("x".into()));
        assert_eq!(st.isolation, ALL);
        assert_eq!(fw.maintain(&mut st, true, false, "b1"), Upkeep::Fine);
    }

    /// An ended agent loaded the table without a note, and nft is silent: that
    /// stays on record until it is known, whatever else happens.
    #[test]
    fn what_a_silent_tool_may_have_stays_on_record() {
        let marked = |m: &[&str], mark| isolated_with(&[m, &[mark]].concat(), true);
        let more = [BOTH, &[MAYBE_MORE]].concat();
        let host = || {
            let fw = FakeFw::new();
            fw.run("nft", &strings(&["-f", "x"])).unwrap();
            *fw.fails.borrow_mut() = vec![("nft", 1000)];
            fw
        };
        // Another rule comes first while it is finished.
        let fw = host();
        let mut st = marked(&[], UNDER_WAY);
        let found = fw.on("b1", |h| {
            let isolate = |a: &Allow, all| {
                let m = fw.cut_off(a, all);
                fw.rules("iptables", "OUTPUT", &[]);
                m
            };
            let h = Host {
                isolate: &isolate,
                fw: h.fw,
                links: h.links,
                nft: h.nft,
                undone: h.undone,
                has: h.has,
                can_hold: h.can_hold,
                connect: h.connect,
                boot: h.boot.clone(),
            };
            maintain_on(&h, &cfg(ResponseKind::Isolate), &mut st, false, false)
        });
        assert!(matches!(found, Upkeep::NotFinished(_)), "{found:?}");
        assert!(is_under_way(&st.isolation));
        let found = fw.maintain(&mut st, false, false, "b1");
        assert!(matches!(found, Upkeep::Finished(_)), "{found:?}");
        assert_eq!(st.isolation, more);
        // Its interfaces come up again.
        for mark in [UNDER_WAY, MAYBE_MORE] {
            let fw = host();
            fw.down.set(true);
            let mut st = marked(&["link-down:eth0"], mark);
            let found = fw.maintain(&mut st, false, false, "b1");
            assert_eq!(matches!(found, Upkeep::Finished(_)), mark == UNDER_WAY);
            assert!(!fw.down.get());
            let mut now = st.isolation.clone();
            now.sort_by_key(|m| m == MAYBE_MORE);
            assert_eq!(now, more, "{mark}");
        }
        // The host is isolated for another incident, also while no tool
        // answers. That does not hide that an agent ended.
        let mut c = cfg(ResponseKind::Isolate);
        c.agent.state_dir = tmp("another");
        let another = Cause {
            incident: "bbb",
            title: "t",
        };
        for (mark, busy) in [
            (UNDER_WAY, false),
            (UNDER_WAY, true),
            (MAYBE_MORE, false),
            (MAYBE_MORE, true),
        ] {
            let fw = host();
            fw.isolate();
            if busy {
                let all = [("nft", 1000), ("iptables", 1000), ("ip6tables", 1000)];
                *fw.fails.borrow_mut() = all.to_vec();
            }
            let mut st = marked(BOTH, mark);
            st.isolation_boot = None;
            isolate_on_record(&c, &mut st, &another, &mut Vec::new(), |st, _| {
                fw.on("b1", |h| isolate_on(h, st, &full(allow())))
            });
            assert_eq!(st.isolation, [BOTH, &[mark]].concat(), "{busy}");
            *fw.fails.borrow_mut() = vec![("nft", 1000)];
            st.isolation_boot = Some("b1".into());
            let found = fw.maintain(&mut st, false, false, "b1");
            assert_eq!(matches!(found, Upkeep::Finished(_)), mark == UNDER_WAY);
            assert_eq!(st.isolation, more, "{mark} {busy}");
        }
        let _ = std::fs::remove_dir_all(&c.agent.state_dir);
        // An agent that follows a release asks as often as the command did.
        #[cfg(target_os = "linux")]
        assert_eq!(left_behind(&strings(&more)), [MAYBE_MORE]);
        // Then a release says that this is not known, and is no failure.
        let mut fw = host();
        fw.maybe = vec!["nftables"];
        let (notes, left) = fw.release(&more);
        assert!(left.is_empty() && !release_incomplete(&notes));
        assert!(notes.iter().any(|n| n.starts_with("nftables gives no")));
        // Rules do not outlast a restart, but that an agent ended does.
        let mut st = marked(BOTH, MAYBE_MORE);
        assert!(in_this_boot(&mut st, Some("b2".into()), &|_| false));
        assert!(st.isolation.is_empty());
        let fw = host();
        let mut st = marked(BOTH, UNDER_WAY);
        fw.on("b2", |h| h.record(&mut st, strings(BOTH)));
        assert_eq!(st.isolation, [BOTH, &[UNDER_WAY]].concat());
    }

    /// It is not to be cut off any more: nobody knows whether it is.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn an_isolation_that_is_not_finished_does_not_count() {
        let c = cfg(ResponseKind::Isolate);
        for (methods, lapsed) in [
            (&[UNDER_WAY][..], true),
            (&["pf", UNDER_WAY], false),
            (&["pf"], false),
            (&[], false),
        ] {
            let mut st = isolated_with(methods, true);
            // (From before a release that failed.)
            st.isolation_lapsed = !lapsed;
            assert_eq!(maintain(&c, &mut st, true, true), Upkeep::Fine);
            assert_eq!(st.isolation_lapsed, lapsed, "{methods:?}");
        }
        // Nor for a later one.
        let mut st = isolated_with(&[], false);
        st.isolation_lapsed = true;
        assert_eq!(maintain(&c, &mut st, false, false), Upkeep::Fine);
        assert!(!st.isolation_lapsed);
    }

    /// What is done after a restart is not taken for undone by it.
    #[test]
    fn what_is_noted_belongs_to_this_start_of_the_host() {
        let old = [ALL, &["link-down:eth0", "ipv6-disabled", UNDER_WAY]].concat();
        let run = |methods: &[&str], boot: &str, undone: bool| {
            let mut st = isolated_with(methods, true);
            let r = in_this_boot(&mut st, Some(boot.into()), &|_| undone);
            assert_eq!(st.isolation_boot.as_deref(), Some(boot));
            (r, st.isolation)
        };
        assert_eq!(run(&old, "b1", true), (false, strings(&old)));
        let left = strings(&["ipv6-disabled", UNDER_WAY]);
        assert_eq!(run(&old, "b2", false), (true, left));
        assert_eq!(run(&old, "b2", true), (true, strings(&[UNDER_WAY])));
        assert_eq!(run(&[], "b1", true), (false, vec![]));
        // An agent took the interfaces down after a restart, and ended before
        // it had that on record: they come up with the firewall.
        let fw = FakeFw::new();
        fw.down.set(true);
        let mut st = isolated_with(&[UNDER_WAY, "link-down:eth0"], true);
        st.isolation_boot = Some("b2".into());
        fw.maintain(&mut st, true, false, "b2");
        assert!(!fw.open() && !fw.down.get());
        assert_eq!(st.isolation, ALL);
    }

    /// What is on record while the host is being isolated does not count as
    /// cut off.
    #[test]
    fn a_host_without_a_firewall_is_cut_off_all_the_same() {
        let fw = FakeFw::new();
        *fw.fails.borrow_mut() = vec![("nft", 1000), ("iptables", 1000), ("ip6tables", 1000)];
        let st = isolated_with(&[UNDER_WAY], true);
        let methods = fw.on("b1", |h| isolate_on(h, &st, &full(allow())));
        assert_eq!(methods, ["link-down:eth0"]);
        assert!(fw.down.get());
    }

    /// Somebody releases the host while the firewall tool holds up the agent.
    #[test]
    fn a_release_that_waits_comes_before_the_isolation_is_put_back() {
        let mut c = cfg(ResponseKind::Isolate);
        c.agent.state_dir = tmp("waits");
        std::fs::write(c.agent.state_dir.join("release.request"), "release").unwrap();
        let fw = FakeFw::new();
        let mut st = isolated_with(BOTH, true);
        for refresh in [true, false] {
            let found = fw.on("b1", |h| maintain_on(h, &c, &mut st, refresh, false));
            assert_eq!(found, Upkeep::Fine);
            assert!(fw.open());
        }
        std::fs::remove_file(c.agent.state_dir.join("release.request")).unwrap();
        let found = fw.on("b1", |h| maintain_on(h, &c, &mut st, false, false));
        assert!(matches!(found, Upkeep::PutBack { .. }) && !fw.open());
        let _ = std::fs::remove_dir_all(&c.agent.state_dir);
    }

    /// Each account can take a minute. After a release, no more of them.
    #[test]
    fn accounts_are_not_locked_for_an_incident_that_was_released() {
        for keep in [false, true] {
            let mut c = Config::default();
            c.agent.state_dir = tmp("locks");
            let notes = c.agent.state_dir.join("release.already");
            std::fs::create_dir_all(&notes).unwrap();
            let mut st = State::default();
            let (mut failed, mut locked) = (Vec::new(), Vec::new());
            let cause = Cause {
                incident: "aaa",
                title: "t",
            };
            let users = strings(&["tvx-a", "tvx-b", "tvx-c"]);
            let over = lock_all(&c, &mut st, &cause, &users, &mut failed, |_, user, _| {
                locked.push(user.to_string());
                if user == "tvx-b" {
                    // (Of another incident; of this one.)
                    for (n, i) in [("1", "x:aab"), ("2", "account:tvx-a:aaa")] {
                        let note = format!(r#"{{"keep_accounts":{keep},"items":["{i}"]}}"#);
                        std::fs::write(notes.join(format!("{n}.json")), note).unwrap();
                    }
                }
                true
            });
            assert_eq!(over, !keep);
            assert_eq!(locked, users[..if keep { 3 } else { 2 }]);
            assert!(failed.is_empty());
            let _ = std::fs::remove_dir_all(&c.agent.state_dir);
        }
    }

    /// What an incident brings about when the host is released meanwhile.
    #[test]
    fn a_released_host_is_not_shut_down() {
        use ResponseKind::{Isolate, Shutdown};
        // (When it is released: before any of it, while the first account is
        // locked, or never.)
        for (response, released, locks, down) in [
            (Isolate, "at once", 0, false),
            (Isolate, "never", 2, false),
            (Shutdown, "at a lock", 1, false),
            (Shutdown, "at a lock, but not the accounts", 2, true),
            (Shutdown, "never", 2, true),
        ] {
            let mut c = cfg(response);
            c.agent.state_dir = tmp("shutdown");
            let notes = c.agent.state_dir.join("release.already");
            std::fs::create_dir_all(&notes).unwrap();
            let action = Action {
                response,
                mode: "graceful".into(),
                accounts: vec![],
                dry_run: false,
                blocked: Default::default(),
                reason: Default::default(),
            };
            let cause = Cause {
                incident: "aaa",
                title: "t",
            };
            let users = strings(&["tvx-a", "tvx-b"]);
            let mut locked = 0;
            let isolate = |st: &mut State, _: &mut Vec<String>| {
                assert_eq!(response, Isolate);
                // (The note is followed there, and gone after that.)
                st.isolation_managed = released != "at once";
                released == "at once"
            };
            let lock = |_: &mut State, _: &str, _: &str| {
                locked += 1;
                if locked == 1 && released.starts_with("at a lock") {
                    let keep = released.ends_with("accounts");
                    let items = if keep { "" } else { r#""account:tvx-a:aaa""# };
                    let note = format!(r#"{{"keep_accounts":{keep},"items":[{items}]}}"#);
                    std::fs::write(notes.join("1.json"), note).unwrap();
                }
                true
            };
            let mut st = State::default();
            let got = contain(&c, &mut st, &action, &users, &cause, isolate, lock);
            assert_eq!(got, (vec![], down), "{response} {released}");
            assert_eq!(locked, locks, "{response} {released}");
            let _ = std::fs::remove_dir_all(&c.agent.state_dir);
        }
    }

    /// Halfway through an isolation, a tool can have rules that nobody noted.
    #[test]
    fn a_release_says_so_if_it_cannot_look_for_rules() {
        let mut fw = FakeFw::new();
        fw.missing = vec!["iptables"];
        assert_eq!(fw.release(&[]), (vec![], vec![]), "not installed");
        fw.maybe = vec!["iptables", "ip6tables", "nftables"];
        // Nothing on record: no failure, but whoever was told to release the
        // host again hears that it is still not known. (Without waiting.)
        let (notes, left) = fw.release(&[]);
        assert!(left.is_empty() && !release_incomplete(&notes));
        assert!(notes.len() == 1 && notes[0].starts_with("iptables gives no answer"));
        assert_eq!(fw.pauses.get(), 0);
        // The same if an ended agent may have left some: but it is asked
        // three times.
        assert_eq!(fw.release(&[MAYBE_MORE]), (notes, left));
        assert_eq!(fw.pauses.get(), 2);
        let (notes, left) = fw.release(&[UNDER_WAY]);
        assert!(release_incomplete(&notes));
        assert!(left.is_empty(), "it may never have had any");
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("could not be checked whether iptables"));
        assert!(notes[0].contains("iptables -D INPUT"));
        // It answers again.
        fw.missing.clear();
        for on_record in [&[][..], &[MAYBE_MORE], &[UNDER_WAY]] {
            fw.isolate();
            let (notes, left) = fw.release(on_record);
            assert!(left.is_empty() && !release_incomplete(&notes) && fw.open());
        }
    }

    #[test]
    fn a_release_looks_whether_the_rules_are_gone() {
        let isolated = || {
            let fw = FakeFw::new();
            fw.rules("iptables", "FORWARD", &["-j DOCKER-USER"]);
            fw.isolate();
            fw.nft.set(true);
            fw
        };
        let fw = isolated();
        let (notes, left) = fw.release(ALL);
        assert!(left.is_empty() && !release_incomplete(&notes), "{notes:?}");
        assert_eq!(notes.len(), 3);
        assert!(fw.open() && fw.pauses.get() == 0);
        assert_eq!(fw.listed("iptables", "FORWARD"), ["-j DOCKER-USER"]);

        // The firewall is busy for a moment.
        let fw = isolated();
        *fw.fails.borrow_mut() = vec![("iptables -D INPUT", 1), ("nft delete", 2)];
        let (notes, left) = fw.release(ALL);
        assert!(left.is_empty() && !release_incomplete(&notes), "{notes:?}");

        // It can remove the rules, but not list them: they are gone.
        let fw = isolated();
        *fw.fails.borrow_mut() = vec![("iptables -S", 1000), ("iptables -L", 1000)];
        let (notes, left) = fw.release(ALL);
        assert!(left.is_empty() && !release_incomplete(&notes), "{notes:?}");
        assert!(fw.open());

        // It does not let go.
        for (fails, tool) in [
            ("iptables -D OUTPUT", "iptables"),
            ("ip6tables ", "ip6tables"),
            ("nft ", "nftables"),
        ] {
            let fw = isolated();
            *fw.fails.borrow_mut() = vec![(fails, 1000)];
            let (notes, left) = fw.release(ALL);
            assert_eq!(left, [tool]);
            assert!(release_incomplete(&notes), "{notes:?}");
            let note = notes.iter().find(|n| n.contains("still cut off")).unwrap();
            let by_hand = match tool {
                "nftables" => "nft delete table inet tripvex_isolate".to_string(),
                t => format!("{t} -D OUTPUT -j TRIPVEX_ISOLATE"),
            };
            assert!(note.contains(&by_hand), "{note}");
            // Tried again later, it works.
            fw.fails.borrow_mut().clear();
            assert!(fw.release(&[tool]).1.is_empty() && fw.open());
        }

        // Nothing on record, and no such tools: nothing to complain about.
        let mut fw = FakeFw::new();
        assert_eq!(fw.release(&[]), (vec![], vec![]));
        fw.missing = vec!["iptables", "ip6tables", "nft"];
        assert_eq!(fw.release(&[]), (vec![], vec![]));
        // Nothing on record, but there it is.
        let fw = isolated();
        *fw.fails.borrow_mut() = vec![("iptables -D INPUT", 1000)];
        assert_eq!(fw.release(&[]).1, ["iptables"]);
    }

    #[test]
    fn at_boot_the_isolation_has_to_last() {
        use std::cell::Cell;
        // (What becomes of each try, what was found when looking.)
        let run = |tries: &[bool], looks: &[bool]| {
            let (t, l, pauses) = (Cell::new(0), Cell::new(0), Cell::new(0));
            let next = |c: &Cell<usize>, of: &[bool]| {
                c.set(c.get() + 1);
                of.get(c.get() - 1).copied().unwrap_or(*of.last().unwrap())
            };
            let done = until_it_holds(
                || strings(if next(&t, tries) { &["iptables"] } else { &[] }),
                |_| next(&l, looks),
                || pauses.set(pauses.get() + 1),
            );
            (done.is_some(), t.get(), pauses.get())
        };
        assert_eq!(run(&[true], &[true]), (true, 1, 2));
        // iptables was busy; another service took the rules away, late.
        assert_eq!(run(&[false, false, true], &[true]), (true, 3, 4));
        assert_eq!(run(&[true], &[true, false, true]), (true, 2, 4));
        // It must not keep the host from starting.
        assert_eq!(run(&[false], &[true]), (false, 10, 10));
        assert_eq!(run(&[true], &[true, false].repeat(10)), (false, 10, 20));
    }

    #[test]
    fn an_isolation_that_did_not_hold_is_reported_once_an_hour() {
        let mut l = Lapses::default();
        let t = std::time::Instant::now();
        let at = |s: u64| t + std::time::Duration::from_secs(s);
        let back = |gone| Upkeep::PutBack {
            why: "x".into(),
            gone,
        };
        assert!(l.note(&Upkeep::Fine, t).is_none());
        let f = l.note(&back(false), t).unwrap();
        assert_eq!(
            (f.rule.as_str(), f.severity),
            ("agent.isolation_undone", Severity::Medium)
        );
        assert!(l.note(&back(false), at(5)).is_none());
        // That it was gone is worse, and has not been told yet.
        let f = l.note(&back(true), at(6)).unwrap();
        assert_eq!(f.severity, Severity::High);
        assert!(l.note(&back(true), at(7)).is_none());
        // One that could not be put back is another matter.
        let f = l.note(&Upkeep::Failed("y".into()), at(10)).unwrap();
        assert_eq!(
            (f.rule.as_str(), f.severity),
            ("response.failed", Severity::Critical)
        );
        assert!(!f.evidence.contains_key("times"));
        // An agent that ended halfway is told as such, and not said to have
        // been reachable because of somebody else.
        let f = l.note(&Upkeep::Finished("z".into()), at(10)).unwrap();
        assert_eq!(
            (f.rule.as_str(), f.severity),
            ("agent.isolation_undone", Severity::High)
        );
        assert!(f.title.contains("agent ended"), "{}", f.title);
        let mut new = Lapses::default();
        let f = new.note(&Upkeep::NotFinished("z".into()), t).unwrap();
        assert_eq!(
            (f.rule.as_str(), f.severity),
            ("response.failed", Severity::Critical)
        );
        assert!(f.title.contains("agent ended"), "{}", f.title);
        assert!(new.note(&Upkeep::Failed("z".into()), at(5)).is_none());
        // That only IPv6 is open must not keep back that all is.
        let mut new = Lapses::default();
        assert!(new
            .note(&Upkeep::NotFinished(IPV6_NOT_CUT.into()), t)
            .is_some());
        assert!(new.note(&Upkeep::Failed("z".into()), at(5)).is_some());
        let f = l.note(&Upkeep::Unsure, at(11)).unwrap();
        assert_eq!(
            (f.rule.as_str(), f.severity),
            ("response.failed", Severity::High)
        );
        let f = l.note(&back(true), at(3607)).unwrap();
        assert_eq!(
            (f.severity, f.evidence["times"].as_str()),
            (Severity::High, "2")
        );
        // Both are reported with the default profile.
        for rule in ["agent.isolation_undone", "response.failed"] {
            assert!(crate::detect::HIGH_CERTAINTY.contains(&rule));
        }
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
                "block drop all label \"tripvex\"",
                &format!("pass out quick to {} keep state", t),
                &format!("pass in quick from {} keep state", t),
            ]
        );
        // pf mixes families in one table, so IPv6 servers stay reachable.
        let none = pf_rules(&Allow::default());
        assert_eq!(none, "set skip on lo0\nblock drop all label \"tripvex\"\n");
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
            } else if line.contains("show allprofiles") {
                true
            } else {
                self.policy.push_str(&format!("\n{}", line));
                true
            }
        }
    }

    fn wfw(name: &str) -> (std::path::PathBuf, Allow, FakeWfw) {
        let d = tmp(&format!("wfw-{}", name));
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
            let (note, still) = netsh_release(&d, true, &mut |a| fw.run(a));
            assert_eq!(fw.policy, "the user's own rules");
            assert!(!still && !release_incomplete(&[note]));
            assert!(!d.join(WFW_BACKUP).exists());
            std::fs::remove_dir_all(&d).unwrap();
        }
    }

    #[test]
    fn windows_without_its_saved_policy_stays_isolated_until_the_rules_are_gone() {
        let (d, allow, mut fw) = wfw("no-backup");
        assert!(!netsh_isolate(&allow, &d, false, &mut |a| fw.run(a)).is_empty());
        std::fs::remove_file(d.join(WFW_BACKUP)).unwrap();
        let (note, still) = netsh_release(&d, true, &mut |a| fw.run(a));
        assert!(still && note.contains("netsh advfirewall reset"));
        assert!(release_incomplete(&[note]));
        fw.policy = "Windows defaults".into();
        let (note, still) = netsh_release(&d, true, &mut |a| fw.run(a));
        assert!(!still && note.contains("review Windows Firewall"));
        std::fs::remove_dir_all(&d).unwrap();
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
        netsh_release(&d, true, &mut |a| fw.run(a));
        assert_eq!(fw.policy, "the user's own rules");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The command released the host while the agent was isolating it.
    #[test]
    fn windows_is_released_again_if_the_agent_went_on() {
        for goes_on in [true, false] {
            let (d, allow, mut fw) = wfw("goes-on");
            netsh_isolate(&allow, &d, false, &mut |a| fw.run(a));
            let isolated = fw.policy.clone();
            keep_firewall_backup(&d);
            let (_, still) = netsh_release(&d, true, &mut |a| fw.run(a));
            assert!(!still && fw.policy == "the user's own rules");
            if goes_on {
                fw.policy = isolated;
            }
            kept_backup(&d, &mut |a| fw.run(a));
            assert!(!d.join(WFW_KEPT).exists());
            assert_eq!(d.join(WFW_BACKUP).exists(), goes_on);
            assert_eq!(d.join(WFW_OLD).exists(), !goes_on, "in case it is wrong");
            let (note, still) = netsh_release(&d, goes_on, &mut |a| fw.run(a));
            assert!(!still, "{note}");
            assert_eq!(fw.policy, "the user's own rules");
            let _ = std::fs::remove_dir_all(&d);
        }
        // The release came between its rules and the last command: it is cut
        // off without them, and only the agent knows.
        let (d, allow, mut fw) = wfw("goes-on");
        netsh_isolate(&allow, &d, false, &mut |a| fw.run(a));
        keep_firewall_backup(&d);
        netsh_release(&d, true, &mut |a| fw.run(a));
        fw.policy.push_str("\nblocked");
        use_kept_backup(&d);
        kept_backup(&d, &mut |a| fw.run(a));
        let (note, still) = netsh_release(&d, true, &mut |a| fw.run(a));
        assert!(!still, "{note}");
        assert_eq!(fw.policy, "the user's own rules");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The same with the next agent, which finishes an isolation.
    #[test]
    fn windows_is_released_while_the_next_agent_isolates_it() {
        for at in ["enable=no", "TripvexIsolateIn", "firewallpolicy"] {
            let (d, _, mut fw) = wfw("next-agent");
            let mut c = cfg(ResponseKind::Isolate);
            c.agent.state_dir = d.clone();
            let mut released = false;
            let mut netsh = |a: &[String]| {
                if !released && a.join(" ").contains(at) && !a.contains(&"show".to_string()) {
                    released = true;
                    std::fs::create_dir_all(d.join("release.already")).unwrap();
                    std::fs::write(d.join("release.already/1.json"), "{}").unwrap();
                    keep_firewall_backup(&d);
                    assert!(!netsh_release(&d, true, &mut |a| fw.run(a)).1);
                    assert_eq!(fw.policy, "the user's own rules");
                }
                fw.run(a)
            };
            let mut st = isolated_with(&[UNDER_WAY], true);
            let found = finish(&c, &mut st, |allow, _| {
                netsh_isolate(allow, &d, true, &mut netsh)
            });
            assert!(matches!(found, Upkeep::Finished(_)));
            assert!(fw.policy.contains("blockoutbound"), "{at}");
            kept_backup(&d, &mut |a| fw.run(a));
            assert!(!netsh_release(&d, true, &mut |a| fw.run(a)).1);
            assert_eq!(fw.policy, "the user's own rules", "{at}");
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// The agent went on after a release, and ended before it noted that.
    #[test]
    fn windows_finds_the_policy_again_after_a_release() {
        let (d, allow, mut fw) = wfw("again");
        let released_and_isolated = |fw: &mut FakeWfw| {
            netsh_isolate(&allow, &d, false, &mut |a| fw.run(a));
            let isolated = fw.policy.clone();
            keep_firewall_backup(&d);
            netsh_release(&d, true, &mut |a| fw.run(a));
            assert_eq!(fw.policy, "the user's own rules");
            fw.policy = isolated;
        };
        // netsh gives no answer when the next agent starts.
        released_and_isolated(&mut fw);
        fw.fail = "show";
        kept_backup(&d, &mut |a| fw.run(a));
        fw.fail = "";
        assert!(!netsh_release(&d, false, &mut |a| fw.run(a)).1);
        assert_eq!(fw.policy, "the user's own rules");
        // The command is run again, whether the agent still hangs or not.
        released_and_isolated(&mut fw);
        let isolated = fw.policy.clone();
        for _ in 0..2 {
            fw.policy = isolated.clone();
            keep_firewall_backup(&d);
            let (note, still) = netsh_release(&d, false, &mut |a| fw.run(a));
            assert!(!still && note.starts_with("restored"), "{note}");
            assert_eq!(fw.policy, "the user's own rules");
        }
        // Nobody has started the agent for days: the note is dropped.
        fw.policy = isolated.clone();
        forget_kept_backup(&d);
        assert!(!netsh_release(&d, false, &mut |a| fw.run(a)).1);
        assert_eq!(fw.policy, "the user's own rules");
        // The agent goes on while the policy is being restored.
        fw.policy = isolated;
        keep_firewall_backup(&d);
        std::fs::write(d.join(WFW_BACKUP), "the user's own rules").unwrap();
        std::fs::write(d.join(WFW_KEPT), "the user's own rules").unwrap();
        let (note, still) = netsh_release(&d, true, &mut |a| {
            let r = fw.run(a);
            if a.contains(&"import".to_string()) {
                fw.policy.push_str("\nname=TripvexIsolateOut");
            }
            r
        });
        assert!(still && note.contains("release it once more"), "{note}");
        assert!(release_incomplete(&[note]));
        assert!(!netsh_release(&d, true, &mut |a| fw.run(a)).1);
        assert_eq!(fw.policy, "the user's own rules");
        // A copy from then is not taken for one of a later release.
        fw.policy = "newer rules".into();
        netsh_isolate(&allow, &d, false, &mut |a| fw.run(a));
        keep_firewall_backup(&d);
        assert_eq!(
            std::fs::read_to_string(d.join(WFW_KEPT)).unwrap(),
            "newer rules"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A backup is left from an isolation long ago.
    #[test]
    fn windows_does_not_restore_a_policy_from_an_earlier_isolation() {
        let cause = Cause {
            incident: "aaa",
            title: "t",
        };
        let begin = |d: &std::path::Path| {
            std::fs::write(d.join(WFW_BACKUP), "a stale policy").unwrap();
            Before::isolating(&mut State::default(), d, &cause);
            assert!(!d.join(WFW_BACKUP).exists());
        };
        // The agent ended before it had saved the policy. The next one does.
        let (d, allow, mut fw) = wfw("stale");
        begin(&d);
        assert!(!netsh_isolate(&allow, &d, true, &mut |a| fw.run(a)).is_empty());
        assert!(!d.join(WFW_OLD).exists());
        assert!(!netsh_release(&d, true, &mut |a| fw.run(a)).1);
        assert_eq!(fw.policy, "the user's own rules");
        // It was isolated, and only the record is gone: then it is not old.
        netsh_isolate(&allow, &d, false, &mut |a| fw.run(a));
        begin(&d);
        assert!(!netsh_isolate(&allow, &d, false, &mut |a| fw.run(a)).is_empty());
        assert!(!netsh_release(&d, true, &mut |a| fw.run(a)).1);
        assert_eq!(fw.policy, "a stale policy");
        // The policy in force cannot be saved: the old one does not pass for it.
        fw.policy = "newer rules".into();
        for already in [false, true] {
            begin(&d);
            fw.fail = "export";
            assert!(netsh_isolate(&allow, &d, already, &mut |a| fw.run(a)).is_empty());
            fw.fail = "";
            let (note, still) = netsh_release(&d, false, &mut |a| fw.run(a));
            assert!(!still && note.contains(WFW_OLD), "{note}");
            assert_eq!(fw.policy, "newer rules");
            assert!(!netsh_isolate(&allow, &d, already, &mut |a| fw.run(a)).is_empty());
            assert!(!netsh_release(&d, true, &mut |a| fw.run(a)).1);
            assert_eq!(fw.policy, "newer rules");
        }
        // It is isolated, only the record is gone, and the agent hangs at once.
        netsh_isolate(&allow, &d, false, &mut |a| fw.run(a));
        begin(&d);
        std::fs::write(d.join(WFW_OLD), "newer rules").unwrap();
        assert!(!netsh_release(&d, true, &mut |a| fw.run(a)).1);
        assert_eq!(fw.policy, "newer rules");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn windows_release_that_fails_can_be_tried_again() {
        let (d, allow, mut fw) = wfw("retry");
        netsh_isolate(&allow, &d, false, &mut |a| fw.run(a));
        fw.fail = "import";
        let (note, still) = netsh_release(&d, true, &mut |a| fw.run(a));
        assert!(still && release_incomplete(&[note]));
        fw.fail = "";
        let (_, still) = netsh_release(&d, true, &mut |a| fw.run(a));
        assert!(!still);
        assert_eq!(fw.policy, "the user's own rules");
        // A backup that an older version overwrote is not called a success.
        netsh_isolate(&allow, &d, false, &mut |a| fw.run(a));
        std::fs::write(d.join(WFW_BACKUP), &fw.policy).unwrap();
        let (note, still) = netsh_release(&d, true, &mut |a| fw.run(a));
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
        // Its interface came up again, only the route did not. The routes the
        // host has now are its own.
        let left = v(&["iptables", "route:-6 default dev x", "link-down:z"]);
        let again = carry_over(&left, v(&["route:-4 default dev x", "link-down:x"]));
        assert_eq!(
            again,
            v(&[
                "route:-4 default dev x",
                "link-down:x",
                "route:-6 default dev x",
                "link-down:z"
            ])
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
                own: false,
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
