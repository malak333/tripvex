//! Breach response: alert only, network isolation, or shutdown.
//!
//! Safety rails that apply to every response other than `alert`:
//! * findings from the start-up scan never trigger it,
//! * after it fires it will not fire again for `cooldown_secs`,
//! * `dry_run` logs the decision instead of acting.
//!
//! Together these stop a persistent finding from boot-looping a host.

use crate::config::Config;
use crate::state::State;
use crate::util::cmd_ok;
use std::net::IpAddr;
use tripvex_common::{Action, ResponseKind, Severity};

/// Facts `decide` needs besides the configuration.
#[derive(Clone, Copy, Debug, Default)]
pub struct Situation {
    pub now: u64,
    /// When a containment response last fired (0 = never).
    pub last_response_ts: u64,
    /// End of the alert-only period (0 = none).
    pub alert_only_until: u64,
    /// The findings came from the scan run at agent start-up.
    pub startup: bool,
    /// `tripvex-agent test-alert`.
    pub test: bool,
}

/// End of the alert-only period for this host (0 = armed from the start).
pub fn alert_only_until(cfg: &Config, first_seen_ts: u64) -> u64 {
    if cfg.response.action == ResponseKind::Alert || cfg.response.alert_only_days == 0 {
        0
    } else {
        first_seen_ts.saturating_add(cfg.response.alert_only_days.saturating_mul(86_400))
    }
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
    if s.now < s.alert_only_until {
        return alert(format!(
            "alert-only period: '{}' arms on {} (response.alert_only_days = {})",
            r.action,
            crate::util::timestamp(s.alert_only_until),
            r.alert_only_days
        ));
    }
    if s.startup {
        return alert(format!(
            "found during the start-up scan: '{}' suppressed so a persistent finding cannot boot-loop the host",
            r.action
        ));
    }
    if s.last_response_ts != 0 && s.now.saturating_sub(s.last_response_ts) < r.cooldown_secs {
        return alert(format!(
            "'{}' already fired {}s ago (cooldown {}s): alerting only",
            r.action,
            s.now.saturating_sub(s.last_response_ts),
            r.cooldown_secs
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
    let uid0: Vec<String> = crate::detect::accounts::current()
        .map(|m| {
            m.into_iter()
                .filter(|(_, uid)| *uid == 0)
                .map(|(n, _)| n)
                .collect()
        })
        .unwrap_or_default();
    select_lock_candidates(cfg, findings, &uid0)
}

/// `lock_candidates` with the host's uid-0 account names given. Pure.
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
        if safe && !superuser && !protected && !out.contains(u) {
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
        out.push(format!(
            "{}Account '{}': locked on this host and its sessions ended.",
            pre, u
        ));
    }
    out
}

pub fn lock_account(user: &str) -> bool {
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

pub fn unlock_account(user: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        cmd_ok("usermod", &["-U", "-e", "", user])
            || cmd_ok("/usr/sbin/usermod", &["-U", "-e", "", user])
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
pub fn execute(cfg: &Config, state: &mut State, action: &Action, keep: &[IpAddr], lock: &[String]) {
    if action.response == ResponseKind::Alert {
        return;
    }
    if action.dry_run {
        crate::warn!(
            "DRY RUN: would now perform response '{}' {}",
            action.response,
            action.mode
        );
        return;
    }
    state.last_response_ts = tripvex_common::now();
    state.touch();
    state.save();
    for user in lock {
        if lock_account(user) {
            crate::warn!("account '{}' locked and its sessions ended", user);
            if !state.locked_accounts.contains(user) {
                state.locked_accounts.push(user.clone());
            }
        } else {
            crate::error!("could not lock account '{}'", user);
        }
    }
    state.touch();
    state.save();
    match action.response {
        ResponseKind::Isolate => {
            let mut allow: Vec<String> = keep.iter().map(|ip| ip.to_string()).collect();
            allow.extend(cfg.response.isolate_allow.iter().cloned());
            crate::warn!(
                "ISOLATING HOST from the network (still reachable: {:?})",
                allow
            );
            let methods = isolate(&allow, &cfg.agent.state_dir);
            if methods.is_empty() {
                crate::error!("network isolation FAILED: no supported firewall and interfaces could not be disabled");
            } else {
                crate::warn!(
                    "host isolated via {}. Undo with `tripvex-agent release`.",
                    methods.join(", ")
                );
                state.isolation = methods;
                state.touch();
                state.save();
            }
        }
        ResponseKind::Shutdown => {
            crate::warn!("SHUTTING DOWN HOST ({})", action.mode);
            shutdown(&action.mode);
        }
        ResponseKind::Alert => {}
    }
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
        unsafe {
            libc::sync();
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

/// Rules appended to the isolation chain, in order: loopback in and out,
/// every allowed address in both directions, then drop everything else.
/// There is deliberately no ESTABLISHED/RELATED rule: open sessions to any
/// other host (an attacker's shell included) are cut at once.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_chain_rules(allow: &[String]) -> Vec<Vec<String>> {
    let mut v = vec![
        strings(&["-A", IPT_CHAIN, "-i", "lo", "-j", "ACCEPT"]),
        strings(&["-A", IPT_CHAIN, "-o", "lo", "-j", "ACCEPT"]),
    ];
    for a in allow {
        v.push(strings(&["-A", IPT_CHAIN, "-s", a, "-j", "ACCEPT"]));
        v.push(strings(&["-A", IPT_CHAIN, "-d", a, "-j", "ACCEPT"]));
    }
    v.push(strings(&["-A", IPT_CHAIN, "-j", "DROP"]));
    v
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

/// The isolation chain for one address family.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_family_rules(allow: &[String], v6: bool) -> Vec<Vec<String>> {
    let mut v = iptables_chain_rules(allow);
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

/// Commands that send all traffic through the isolation chain first.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn iptables_hook_cmds() -> Vec<Vec<String>> {
    IPT_HOOKS
        .iter()
        .map(|h| strings(&["-I", h, "1", "-j", IPT_CHAIN]))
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

/// nftables ruleset for hosts without iptables: same policy as the
/// iptables chain, in a table of its own that `release` deletes.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn nft_script(allow: &[String]) -> String {
    let (v4, v6) = (
        family(allow, false).join(", "),
        family(allow, true).join(", "),
    );
    // IPv6 neighbour/router discovery stays on the local link; see ND_TYPES.
    let nd = "icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept; ";
    let mut rules_in = format!("iif \"lo\" accept; {}", nd);
    let mut rules_out = format!("oif \"lo\" accept; {}", nd);
    if !v4.is_empty() {
        rules_in.push_str(&format!("ip saddr {{ {} }} accept; ", v4));
        rules_out.push_str(&format!("ip daddr {{ {} }} accept; ", v4));
    }
    if !v6.is_empty() {
        rules_in.push_str(&format!("ip6 saddr {{ {} }} accept; ", v6));
        rules_out.push_str(&format!("ip6 daddr {{ {} }} accept; ", v6));
    }
    format!(
        "table inet {t} {{\n chain in {{ type filter hook input priority -300; policy drop; {i} }}\n chain out {{ type filter hook output priority -300; policy drop; {o} }}\n chain fwd {{ type filter hook forward priority -300; policy drop; }}\n}}\n",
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
fn pf_rules(allow: &[String]) -> String {
    let mut rules = String::from("set skip on lo0\nblock drop all\n");
    if !allow.is_empty() {
        let table = allow.join(", ");
        rules.push_str(&format!(
            "pass out quick to {{ {t} }} keep state\npass in quick from {{ {t} }} keep state\n",
            t = table
        ));
    }
    rules
}

/// netsh commands adding the allow rules for isolation (none when nothing
/// is allowed).
#[cfg_attr(not(windows), allow(dead_code))]
fn netsh_allow_cmds(allow: &[String]) -> Vec<Vec<String>> {
    if allow.is_empty() {
        return Vec::new();
    }
    let ips = format!("remoteip={}", allow.join(","));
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
        })
        .collect()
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
    run_args(bin, args)
        || run_args(&format!("/sbin/{}", bin), args)
        || run_args(&format!("/usr/sbin/{}", bin), args)
}

/// Cut the host off the network. Returns the methods that were applied
/// (empty = nothing worked).
#[cfg(target_os = "linux")]
fn isolate(allow: &[String], state_dir: &std::path::Path) -> Vec<String> {
    let mut methods = Vec::new();
    if iptables_isolate("iptables", &family(allow, false)) {
        methods.push("iptables".to_string());
        if std::path::Path::new("/proc/net/if_inet6").exists() {
            if iptables_isolate("ip6tables", &family(allow, true)) {
                methods.push("ip6tables".to_string());
            } else if std::fs::write("/proc/sys/net/ipv6/conf/all/disable_ipv6", "1").is_ok() {
                methods.push("ipv6-disabled".to_string());
            }
        }
        return methods;
    }
    // nftables-only hosts.
    let script = nft_script(allow);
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
    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name == "lo" {
                continue;
            }
            if cmd_ok("ip", &["link", "set", "dev", &name, "down"])
                || cmd_ok("ifconfig", &[&name, "down"])
                || cmd_ok("/sbin/ifconfig", &[&name, "down"])
            {
                any = true;
                methods.push(format!("link-down:{}", name));
            }
        }
    }
    if !any {
        methods.clear();
    }
    methods
}

#[cfg(target_os = "linux")]
fn iptables_isolate(bin: &str, allow: &[String]) -> bool {
    let run = |args: &[String]| fw_run(bin, args);
    let _ = run(&strings(&["-N", IPT_CHAIN]));
    if !run(&strings(&["-F", IPT_CHAIN])) {
        return false;
    }
    let v6 = bin.ends_with("ip6tables");
    let mut ok = iptables_family_rules(allow, v6).iter().all(|r| run(r));
    if !ok {
        for c in iptables_teardown_cmds() {
            let _ = run(&c);
        }
        return false;
    }
    for c in iptables_hook_cmds() {
        ok &= run(&c);
    }
    ok
}

#[cfg(target_os = "macos")]
fn isolate(allow: &[String], state_dir: &std::path::Path) -> Vec<String> {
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
fn isolate(allow: &[String], state_dir: &std::path::Path) -> Vec<String> {
    // Save the current firewall policy so `release` can restore it exactly.
    let backup = state_dir.join("firewall-backup.wfw");
    let _ = std::fs::remove_file(&backup);
    if !cmd_ok(
        "netsh",
        &["advfirewall", "export", &backup.to_string_lossy()],
    ) {
        crate::error!("could not back up the firewall policy; refusing to modify it");
        return Vec::new();
    }
    let _ = cmd_ok(
        "netsh",
        &[
            "advfirewall",
            "firewall",
            "set",
            "rule",
            "name=all",
            "new",
            "enable=no",
        ],
    );
    for c in netsh_allow_cmds(allow) {
        let _ = run_args("netsh", &c);
    }
    let ok = netsh_block_cmds().iter().all(|c| run_args("netsh", c));
    if ok {
        vec!["windows-firewall".to_string()]
    } else {
        let _ = cmd_ok(
            "netsh",
            &["advfirewall", "import", &backup.to_string_lossy()],
        );
        Vec::new()
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn isolate(_allow: &[String], _state_dir: &std::path::Path) -> Vec<String> {
    Vec::new()
}

/// Undo isolation (`tripvex-agent release`). Returns human-readable notes.
pub fn release(state: &mut State, state_dir: &std::path::Path) -> Vec<String> {
    let mut notes = Vec::new();
    let methods = std::mem::take(&mut state.isolation);
    if methods.is_empty() {
        notes.push("no isolation recorded in state; attempting cleanup anyway".to_string());
    }
    for user in std::mem::take(&mut state.locked_accounts) {
        if unlock_account(&user) {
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
        let backup = state_dir.join("firewall-backup.wfw");
        if backup.exists()
            && cmd_ok(
                "netsh",
                &["advfirewall", "import", &backup.to_string_lossy()],
            )
        {
            notes.push("restored the saved Windows Firewall policy".to_string());
            let _ = std::fs::remove_file(&backup);
        } else {
            notes.push(
                "no saved firewall policy could be restored; review Windows Firewall manually"
                    .to_string(),
            );
        }
        let _ = &methods;
    }
    state.touch();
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
                    alert_only_until: now + 1,
                    ..sit(now)
                },
                Severity::Critical
            ),
            "alert-only period"
        );
        assert!(!alert_only(
            Situation {
                alert_only_until: now,
                ..sit(now)
            },
            Severity::Critical
        ));

        let mut c = cfg(ResponseKind::Isolate);
        c.response.dry_run = true;
        c.response.min_severity = Severity::High;
        let a = decide(&c, sit(now), Severity::High);
        assert_eq!((a.response, a.dry_run), (ResponseKind::Isolate, true));
    }

    #[test]
    fn alert_only_period_and_defaults() {
        let c = Config::default();
        assert_eq!(
            c.response.action,
            ResponseKind::Isolate,
            "network cut-off is the default"
        );
        assert_eq!(alert_only_until(&c, 1000), 1000 + 14 * 86_400);
        let mut c2 = c.clone();
        c2.response.alert_only_days = 0;
        assert_eq!(alert_only_until(&c2, 1000), 0);
        assert_eq!(alert_only_until(&cfg(ResponseKind::Alert), 1000), 0);
    }

    #[test]
    fn account_cut_off_candidates_and_wording() {
        let c = Config::default();
        let f = |user: &str, sev| {
            tripvex_common::Finding::new("account.admin_added", sev, "x").ev("user", user)
        };
        let got = lock_candidates(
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
        execute(&c, &mut st, &dry, &[], &["someone".to_string()]);
        execute(&c, &mut st, &Action::default(), &[], &[]);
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
        // The alert-only period is reported before the start-up gate.
        let a = decide(
            &c,
            Situation {
                startup: true,
                alert_only_until: 10_000_001,
                ..sit(10_000_000)
            },
            Severity::Critical,
        );
        assert!(a.reason.contains("alert-only period"), "{}", a.reason);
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

    #[test]
    fn alert_only_until_saturates() {
        let mut c = Config::default();
        c.response.alert_only_days = u64::MAX;
        assert_eq!(alert_only_until(&c, 5), u64::MAX);
        c.response.alert_only_days = 1;
        assert_eq!(alert_only_until(&c, u64::MAX - 10), u64::MAX);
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
        // is uid 0 everywhere this runs and must never come back.
        let c = Config::default();
        let got = lock_candidates(
            &c,
            &[
                user_finding("root", Severity::Critical),
                user_finding("mallory", Severity::Critical),
            ],
        );
        assert_eq!(got, vec!["mallory".to_string()]);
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
                "-A TRIPVEX_ISOLATE -s 198.51.100.10 -j ACCEPT",
                "-A TRIPVEX_ISOLATE -d 198.51.100.10 -j ACCEPT",
                "-A TRIPVEX_ISOLATE -s 10.20.0.0/16 -j ACCEPT",
                "-A TRIPVEX_ISOLATE -d 10.20.0.0/16 -j ACCEPT",
                "-A TRIPVEX_ISOLATE -j DROP",
            ]
        );
        // Every address passed in is allowed in both directions, as a single
        // argument (no shell, so no splitting or injection).
        for cmd in iptables_chain_rules(&v4) {
            assert!(cmd.iter().all(|a| !a.contains(' ')));
        }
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
            .any(|r| r == "-A TRIPVEX_ISOLATE -s 2001:db8::10 -j ACCEPT"));
        assert!(v6
            .iter()
            .any(|r| r == "-A TRIPVEX_ISOLATE -d fd00:1::/64 -j ACCEPT"));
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
        let v6 = iptables_family_rules(&["2001:db8::1".to_string()], true);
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
        let v4 = iptables_family_rules(&["192.0.2.1".to_string()], false);
        assert!(!v4.iter().any(|r| r.join(" ").contains("icmpv6")));
        assert!(nft_script(&[]).contains("nd-neighbor-solicit"));
    }

    #[test]
    fn nft_script_mirrors_the_iptables_policy() {
        let s = nft_script(&allow());
        assert!(s.starts_with("table inet tripvex_isolate {\n"));
        let line = |chain: &str| {
            s.lines()
                .find(|l| l.trim_start().starts_with(&format!("chain {} ", chain)))
                .unwrap_or_else(|| panic!("no chain {} in {}", chain, s))
                .to_string()
        };
        let (cin, cout, fwd) = (line("in"), line("out"), line("fwd"));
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
        let only_v4 = nft_script(&["192.0.2.1".to_string()]);
        assert!(only_v4.contains("ip saddr { 192.0.2.1 } accept;"));
        assert!(!only_v4.contains("ip6 "));
        let none = nft_script(&[]);
        assert!(!none.contains("saddr") && !none.contains("daddr"));
        assert!(none.contains("iif \"lo\" accept;"));
        // An empty set "{ }" would be a syntax error.
        assert!(!none.contains("{  }"));
    }

    #[test]
    fn nft_release_deletes_the_table_isolation_created() {
        let s = nft_script(&allow());
        let rel = nft_release_args();
        assert_eq!(rel, strings(&["delete", "table", "inet", NFT_TABLE]));
        assert!(s.starts_with(&format!("table {} {} {{", rel[2], rel[3])));
    }

    #[test]
    fn pf_rules_pass_allowed_hosts_both_ways_and_block_the_rest() {
        let r = pf_rules(&allow());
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
        let none = pf_rules(&[]);
        assert_eq!(none, "set skip on lo0\nblock drop all\n");
    }

    #[test]
    fn netsh_rules_allow_the_servers_in_and_out() {
        let a = vec!["198.51.100.10".to_string(), "2001:db8::10".to_string()];
        let cmds = joined(&netsh_allow_cmds(&a));
        assert_eq!(
            cmds,
            vec![
                "advfirewall firewall add rule name=TripvexIsolateOut dir=out action=allow remoteip=198.51.100.10,2001:db8::10",
                "advfirewall firewall add rule name=TripvexIsolateIn dir=in action=allow remoteip=198.51.100.10,2001:db8::10",
            ]
        );
        assert!(netsh_allow_cmds(&[]).is_empty(), "no empty remoteip= rule");
        let block = joined(&netsh_block_cmds());
        assert_eq!(
            block,
            vec![
                "advfirewall set allprofiles state on",
                "advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound",
            ]
        );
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
}
