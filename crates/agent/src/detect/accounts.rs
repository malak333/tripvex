//! Local account monitoring: new accounts and new uid-0 accounts.

use crate::state::State;
use std::collections::{BTreeMap, HashMap};
use tripvex_common::{Finding, Severity};

/// Parse passwd-format text into name -> uid.
///
/// When a name appears twice the first entry wins, as it does for
/// getpwnam(): a uid-0 line inserted above a user's real entry is the one
/// that takes effect, so it is the one that must be seen.
pub fn parse_passwd(text: &str) -> BTreeMap<String, u32> {
    let mut m = BTreeMap::new();
    for l in text.lines() {
        if l.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 3 {
            // The C library also reads " 0" and "-0" as uid 0.
            let digits = f[2].trim().trim_start_matches(['+', '-']);
            let signed = digits.len() != f[2].trim().len();
            if let Ok(uid) = digits.parse::<u32>() {
                if signed && uid != 0 {
                    continue;
                }
                m.entry(f[0].to_string()).or_insert(uid);
            }
        }
    }
    m
}

/// The accounts in passwd-format text that have a shell to log in to. (An
/// empty one is /bin/sh.)
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn with_a_shell(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for l in text.lines().filter(|l| !l.starts_with(['#', '+', '-'])) {
        let f: Vec<&str> = l.split(':').collect();
        let [name, _, _, _, _, _, shell] = f[..] else {
            continue;
        };
        let shell = crate::util::basename(shell.trim());
        let none = ["nologin", "false", "sync", "halt", "shutdown"].contains(&shell);
        if !none && (1..=64).contains(&name.len()) {
            out.push(name.to_string());
        }
    }
    out
}

/// The accounts of this host that somebody can log in to, where a file lists
/// them.
pub fn can_log_in() -> Vec<String> {
    if !cfg!(target_os = "linux") {
        return Vec::new();
    }
    with_a_shell(&crate::util::read_lossy("/etc/passwd").unwrap_or_default())
}

/// uid -> name, for labelling processes.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn uid_names() -> HashMap<u32, String> {
    let mut m = HashMap::new();
    if let Some(t) = crate::util::read_lossy("/etc/passwd") {
        for (name, uid) in parse_passwd(&t) {
            m.entry(uid).or_insert(name);
        }
    }
    m
}

/// The account a process runs under, from `/proc/<pid>/status`. (The owner of
/// `/proc/<pid>` does not say it: a process can have that shown as root.)
#[cfg(any(target_os = "linux", test))]
pub fn real_uid(status: &str) -> Option<u32> {
    uids(status).first().copied()
}

/// All of them: real, effective, saved, for files. They differ in a setuid
/// program. Empty if the line can't be read.
#[cfg(any(target_os = "linux", test))]
pub fn uids(status: &str) -> Vec<u32> {
    let ids = status.lines().find_map(|l| l.strip_prefix("Uid:"));
    let ids = ids.unwrap_or("").split_whitespace().map(str::parse);
    ids.collect::<Result<_, _>>().unwrap_or_default()
}

/// Accounts from here on are people's; those below belong to the system.
#[cfg(target_os = "linux")]
pub fn first_uid() -> u32 {
    first_uid_in(&crate::util::read_lossy("/etc/login.defs").unwrap_or_default())
}

#[cfg(any(target_os = "linux", test))]
fn first_uid_in(login_defs: &str) -> u32 {
    login_defs
        .lines()
        .filter_map(|l| l.trim().strip_prefix("UID_MIN"))
        .find_map(|v| v.trim().parse().ok())
        // CentOS 6 and older start at 500.
        .filter(|n| (100..=1000).contains(n))
        .unwrap_or(1000)
}

/// May this local account ever be locked? Only people's accounts: locking a
/// service account (www-data, postgres) takes the service down, on every
/// host when a fleet lockout is involved.
pub fn lockable_uid(uid: u32) -> bool {
    let first = if cfg!(target_os = "linux") {
        1000
    } else if cfg!(target_os = "macos") {
        500
    } else {
        1
    };
    uid >= first && uid != 65534 && uid != u32::MAX - 1
}

/// Current local accounts, or None when they cannot be enumerated here.
pub fn current() -> Option<BTreeMap<String, u32>> {
    if cfg!(target_os = "linux") {
        crate::util::read_lossy("/etc/passwd").map(|t| parse_passwd(&t))
    } else if cfg!(target_os = "macos") {
        let out = crate::util::cmd_stdout("/usr/bin/dscl", &[".", "-list", "/Users", "UniqueID"])?;
        let mut m = BTreeMap::new();
        for l in out.lines() {
            let mut it = l.split_whitespace();
            if let (Some(n), Some(u)) = (it.next(), it.next()) {
                if let Ok(uid) = u.parse::<u32>() {
                    m.insert(n.to_string(), uid);
                }
            }
        }
        if m.is_empty() {
            None
        } else {
            Some(m)
        }
    } else {
        // Windows account changes come from the Security event log instead.
        None
    }
}

pub fn scan(state: &mut State, now: &BTreeMap<String, u32>) -> Vec<Finding> {
    let mut out = Vec::new();
    if !state.users_learned {
        state.users = now.clone();
        state.users_learned = true;
        state.touch();
        return out;
    }
    for (name, uid) in now {
        let old = state.users.get(name).copied();
        if old == Some(*uid) {
            continue;
        }
        if *uid == 0 && name != "root" {
            out.push(
                Finding::new("account.uid0", Severity::Critical, format!("Account '{}' now has uid 0 (root)", name))
                    .key(name)
                    .detail("A second account with uid 0 has full root privileges under another name. This is a classic backdoor account.")
                    .ev("user", name)
                    .ev("uid", uid)
                    .ev("previous_uid", old.map(|u| u.to_string()).unwrap_or_else(|| "none (new account)".into())),
            );
        } else if old.is_none() {
            out.push(
                Finding::new("account.created", Severity::High, format!("New local account '{}' (uid {})", name, uid))
                    .key(name)
                    .detail("A local account was created since the last check. Attackers add accounts to keep access.")
                    .ev("user", name)
                    .ev("uid", uid),
            );
        }
    }
    for name in state.users.keys() {
        if !now.contains_key(name) {
            out.push(
                Finding::new(
                    "account.removed",
                    Severity::Low,
                    format!("Local account '{}' was removed", name),
                )
                .key(name)
                .ev("user", name),
            );
        }
    }
    if state.users != *now {
        state.users = now.clone();
        state.touch();
    }
    out
}

const ADMIN_GROUPS: &[&str] = &["sudo", "wheel", "admin", "root"];

/// Groups whose members can become root without being told so: whoever may
/// talk to Docker or LXD, or write to the raw disk, owns the host.
const ROOT_EQUIVALENT: &[&str] = &["docker", "lxd", "lxc", "disk", "libvirt", "kmem"];

/// "group:user" for everyone in one of `groups`, as a listed member or as
/// their primary group (which the group's own line does not show).
pub fn group_members(
    group: &str,
    passwd: &str,
    groups: &[&str],
) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    let mut by_gid: BTreeMap<u32, Vec<&str>> = BTreeMap::new();
    for l in group.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() < 4 || !groups.contains(&f[0]) {
            continue;
        }
        if let Ok(gid) = f[2].trim().parse::<u32>() {
            by_gid.entry(gid).or_default().push(f[0]);
        }
        for m in f[3].split(',').map(str::trim).filter(|m| !m.is_empty()) {
            out.insert(format!("{}:{}", f[0], m));
        }
    }
    for l in passwd.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() < 4 {
            continue;
        }
        let gid = f[3].trim().parse::<u32>().ok();
        for g in gid.and_then(|g| by_gid.get(&g)).into_iter().flatten() {
            out.insert(format!("{}:{}", g, f[0]));
        }
    }
    out
}

/// Members of `ROOT_EQUIVALENT` groups (Linux only).
pub fn current_root_groups() -> Option<std::collections::BTreeSet<String>> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let g = crate::util::read_lossy("/etc/group")?;
    let p = crate::util::read_lossy("/etc/passwd")?;
    Some(group_members(&g, &p, ROOT_EQUIVALENT))
}

pub fn scan_root_groups(
    state: &mut State,
    now: &std::collections::BTreeSet<String>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    if state.root_groups_learned {
        for entry in now.difference(&state.root_groups) {
            let (group, user) = entry.split_once(':').unwrap_or(("", entry));
            out.push(
                Finding::new(
                    "account.root_group_added",
                    Severity::High,
                    format!("Account '{}' joined '{}', which amounts to root", user, group),
                )
                .key(entry)
                .detail("Members of this group can take over the host without a password (for example by starting a container with the host's disk in it).")
                .ev("user", user)
                .ev("group", group),
            );
        }
    }
    if !state.root_groups_learned || state.root_groups != *now {
        state.root_groups = now.clone();
        state.root_groups_learned = true;
        state.touch();
    }
    out
}

/// Current members of administrative groups, or None where the Windows
/// Security event log covers this instead.
pub fn current_admins() -> Option<std::collections::BTreeSet<String>> {
    if cfg!(target_os = "linux") {
        let g = crate::util::read_lossy("/etc/group")?;
        let p = crate::util::read_lossy("/etc/passwd")?;
        Some(group_members(&g, &p, ADMIN_GROUPS))
    } else if cfg!(target_os = "macos") {
        let out = crate::util::cmd_stdout(
            "/usr/bin/dscl",
            &[".", "-read", "/Groups/admin", "GroupMembership"],
        )?;
        let members = out.split_once(':')?.1;
        Some(
            members
                .split_whitespace()
                .map(|m| format!("admin:{}", m))
                .collect(),
        )
    } else {
        None
    }
}

/// Admin group members by the group file alone.
fn listed_members() -> Option<std::collections::BTreeSet<String>> {
    crate::util::read_lossy("/etc/group").map(|t| group_members(&t, "", ADMIN_GROUPS))
}

pub fn scan_admins(state: &mut State, now: &std::collections::BTreeSet<String>) -> Vec<Finding> {
    // Elsewhere primary groups are not looked at: nothing to catch up on.
    let listed = if cfg!(target_os = "linux") {
        listed_members()
    } else {
        None
    };
    scan_admins_with(state, now, listed)
}

fn scan_admins_with(
    state: &mut State,
    now: &std::collections::BTreeSet<String>,
    listed: Option<std::collections::BTreeSet<String>>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    if !state.admins_learned {
        state.admins = now.clone();
        state.admins_learned = true;
        state.admins_primary = true;
        state.touch();
        return out;
    }
    if !state.admins_primary {
        // Learned by a version that did not look at primary groups (system
        // accounts such as "operator" have gid 0): take those as they are.
        if let Some(listed) = listed {
            state
                .admins
                .extend(now.iter().filter(|e| !listed.contains(*e)).cloned());
        }
        state.admins_primary = true;
        state.touch();
    }
    for entry in now.difference(&state.admins) {
        let (group, user) = entry.split_once(':').unwrap_or(("", entry));
        out.push(
            Finding::new(
                "account.admin_added",
                Severity::Critical,
                format!("Account '{}' was given administrator rights (group '{}')", user, group),
            )
            .key(entry)
            .detail("An account was added to a group that grants full administrative rights. Attackers do this to keep control of a host.")
            .ev("user", user)
            .ev("group", group),
        );
    }
    if state.admins != *now {
        state.admins = now.clone();
        state.touch();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn admin_members(group: &str) -> BTreeSet<String> {
        group_members(group, "", ADMIN_GROUPS)
    }

    #[test]
    fn accounts_with_a_shell() {
        let passwd =
            "root:x:0:0:root:/root:/bin/bash\n#old:x:5:5::/:/bin/sh\n+nis:x:6:6::/:/bin/sh\n\
            sync:x:4:65534:sync:/bin:/bin/sync\nwww:x:33:33::/var/www:/usr/sbin/nologin\n\
            git:x:998:998::/srv/git:/usr/bin/git-shell\nx:x:1:1::/:/bin/false\nempty:x:7:7::/:\n\
            short:x:8\n:x:9:9::/:/bin/sh\n";
        assert_eq!(with_a_shell(passwd), ["root", "git", "empty"]);
    }

    #[test]
    fn primary_groups_count_and_upgrades_are_quiet() {
        let group = "root:x:0:\nsudo:x:27:alice\ndocker:x:999:bob\n";
        let passwd = "root:x:0:0::/root:/bin/sh\noperator:x:11:0::/root:/sbin/nologin\neve:x:1005:27::/home/eve:/bin/sh\nmal:x:1006:999::/:/bin/sh\n";
        let got = group_members(group, passwd, ADMIN_GROUPS);
        for want in ["sudo:alice", "sudo:eve", "root:operator"] {
            assert!(got.contains(want), "{}: {:?}", want, got);
        }
        assert_eq!(
            group_members(group, passwd, ROOT_EQUIVALENT),
            BTreeSet::from(["docker:bob".to_string(), "docker:mal".to_string()])
        );
        // State from a version that knew listed members only.
        let mut st = State::default();
        st.admins_learned = true;
        st.admins = BTreeSet::from(["root:nobody-listed".to_string()]);
        let now = BTreeSet::from([
            "root:nobody-listed".to_string(),
            "root:tvx-not-in-any-group-file".to_string(),
        ]);
        let mut mac = State::default();
        mac.admins_learned = true;
        let on_mac = scan_admins_with(&mut mac, &now, None);
        assert_eq!(on_mac.len(), 2, "nothing is taken on trust there");
        let listed = BTreeSet::from(["root:nobody-listed".to_string()]);
        let f = scan_admins_with(&mut st, &now, Some(listed));
        assert!(f.is_empty(), "upgrade is quiet");
        let mut later = now.clone();
        later.insert("sudo:eve".into());
        let f = scan_admins(&mut st, &later);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].evidence["user"], "eve");
        // Root-equivalent groups: learned, then reported.
        let mut st = State::default();
        let none = BTreeSet::from(["docker:bob".to_string()]);
        assert!(scan_root_groups(&mut st, &none).is_empty());
        let more = BTreeSet::from(["docker:bob".to_string(), "docker:mal".to_string()]);
        let f = scan_root_groups(&mut st, &more);
        assert_eq!(f.len(), 1);
        assert_eq!(
            (f[0].rule.as_str(), f[0].severity),
            ("account.root_group_added", Severity::High)
        );
        assert!(scan_root_groups(&mut st, &more).is_empty());
    }

    #[test]
    fn only_peoples_accounts_may_be_locked() {
        for uid in [0, 65534, u32::MAX - 1] {
            assert!(!lockable_uid(uid), "{}", uid);
        }
        assert!(lockable_uid(1000) && lockable_uid(60_001));
        if cfg!(target_os = "linux") {
            assert!(!lockable_uid(33) && !lockable_uid(999));
        }
    }

    #[test]
    fn peoples_accounts_start_where_the_system_says() {
        let real = "# comment\nUID_MIN\t\t\t 1000\nUID_MAX 60000\nSYS_UID_MIN 201\n";
        assert_eq!(first_uid_in(real), 1000);
        assert_eq!(first_uid_in("UID_MIN                   500\n"), 500);
        for odd in [
            "",
            "#UID_MIN 500\n",
            "UID_MIN x\n",
            "UID_MIN 60000\n",
            "UID_MIN 0\n",
        ] {
            assert_eq!(first_uid_in(odd), 1000, "{}", odd);
        }
        assert_eq!(real_uid("Name:\tx\nUid:\t1000\t0\t0\t0\n"), Some(1000));
        assert_eq!(real_uid("Name:\tx\n"), None);
    }

    /// The C library reads all of these as uid 0.
    #[test]
    fn odd_spellings_of_uid_0_are_seen() {
        let m = parse_passwd("a:x: 0:0::/:/bin/sh\nb:x:-0:0::/:/bin/sh\nc:x:+0:0::/:/bin/sh\n");
        assert_eq!(m.len(), 3);
        assert!(m.values().all(|u| *u == 0));
    }

    #[test]
    fn account_changes() {
        let base = parse_passwd("root:x:0:0:root:/root:/bin/bash\n# comment\nalice:x:1000:1000::/home/alice:/bin/bash\n");
        assert_eq!(base.len(), 2);
        let mut st = State::default();
        assert!(scan(&mut st, &base).is_empty());
        let mut next = base.clone();
        next.insert("support".into(), 1001);
        next.insert("toor".into(), 0);
        let f = scan(&mut st, &next);
        let rules: Vec<_> = f.iter().map(|f| (f.rule.as_str(), f.severity)).collect();
        assert!(rules.contains(&("account.created", Severity::High)));
        assert!(rules.contains(&("account.uid0", Severity::Critical)));
        assert!(scan(&mut st, &next).is_empty());
        let mut esc = next.clone();
        esc.insert("alice".into(), 0);
        assert_eq!(scan(&mut st, &esc)[0].rule, "account.uid0");
        assert_eq!(scan(&mut st, &base)[0].rule, "account.removed");
    }

    #[test]
    fn admin_group_changes() {
        let base = admin_members("root:x:0:\nsudo:x:27:alice\nusers:x:100:bob,carol\n");
        assert_eq!(base.len(), 1);
        let mut st = State::default();
        assert!(scan_admins(&mut st, &base).is_empty());
        let next = admin_members("sudo:x:27:alice,mallory\nwheel:x:10:mallory\n");
        let f = scan_admins(&mut st, &next);
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].rule, "account.admin_added");
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(f[0].evidence["user"], "mallory");
        assert!(scan_admins(&mut st, &next).is_empty());
    }

    #[test]
    fn passwd_parsing_skips_malformed_lines() {
        let m = parse_passwd(
            "root:x:0:0:root:/root:/bin/bash\n\
             \n\
             # alice:x:0:0::/:/bin/sh\n\
             +::::::\n\
             broken line\n\
             short:x\n\
             baduid:x:abc:1::/:/bin/sh\n\
             neg:x:-1:1::/:/bin/sh\n\
             nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n\
             svc:x:1001:1001\n",
        );
        let names: Vec<&str> = m.keys().map(String::as_str).collect();
        assert_eq!(names, vec!["nobody", "root", "svc"]);
        assert_eq!(m["nobody"], 65534);
    }

    #[test]
    fn duplicate_passwd_entry_first_wins() {
        // getpwnam("alice") returns the first line: alice is now root.
        let m = parse_passwd(
            "alice:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n",
        );
        assert_eq!(m["alice"], 0);
        let mut st = State::default();
        assert!(scan(
            &mut st,
            &parse_passwd("root:x:0:0::/:/bin/sh\nalice:x:1000:1000::/:/bin/sh\n")
        )
        .is_empty());
        let f = scan(
            &mut st,
            &parse_passwd(
                "root:x:0:0::/:/bin/sh\nalice:x:0:0::/:/bin/sh\nalice:x:1000:1000::/:/bin/sh\n",
            ),
        );
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule, "account.uid0");
        assert_eq!(f[0].evidence["previous_uid"], "1000");
    }

    #[test]
    fn new_uid0_account_is_only_reported_as_uid0() {
        let base = parse_passwd("root:x:0:0::/:/bin/sh\n");
        let mut st = State::default();
        scan(&mut st, &base);
        let mut next = base.clone();
        next.insert("sysbackup".into(), 0);
        let f = scan(&mut st, &next);
        assert_eq!(f.len(), 1, "not also account.created");
        assert_eq!(
            (f[0].rule.as_str(), f[0].severity),
            ("account.uid0", Severity::Critical)
        );
        assert_eq!(f[0].evidence["previous_uid"], "none (new account)");
        assert_eq!(f[0].evidence["uid"], "0");
    }

    #[test]
    fn uid_changes_other_than_to_zero_are_quiet() {
        let mut st = State::default();
        let mut m = parse_passwd("root:x:0:0::/:/bin/sh\nalice:x:1000:1000::/:/bin/sh\n");
        scan(&mut st, &m);
        m.insert("alice".into(), 1500);
        assert!(scan(&mut st, &m).is_empty());
        assert_eq!(st.users["alice"], 1500, "baseline follows the change");
        // root itself is never an "extra" uid-0 account.
        let mut fresh = State::default();
        scan(&mut fresh, &BTreeMap::new());
        let f = scan(&mut fresh, &parse_passwd("root:x:0:0::/:/bin/sh\n"));
        assert_eq!(rules_of(&f), vec!["account.created"]);
    }

    #[test]
    fn removed_accounts_are_low_and_reported_once() {
        let mut st = State::default();
        let all = parse_passwd("root:x:0:0::/:/bin/sh\nbob:x:1001:1001::/:/bin/sh\n");
        scan(&mut st, &all);
        let fewer = parse_passwd("root:x:0:0::/:/bin/sh\n");
        let f = scan(&mut st, &fewer);
        assert_eq!(f.len(), 1);
        assert_eq!(
            (f[0].rule.as_str(), f[0].severity),
            ("account.removed", Severity::Low)
        );
        assert_eq!(f[0].evidence["user"], "bob");
        assert!(scan(&mut st, &fewer).is_empty());
    }

    fn rules_of(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.rule.as_str()).collect()
    }

    #[test]
    fn admin_group_parsing() {
        let g = admin_members(
            "root:x:0:\n\
             adm:x:4:syslog, alice\n\
             wheel:x:10:,bob,,\n\
             admin:x:110:carol\n\
             sudo:x:27\n\
             docker:x:999:mallory\n\
             sudoers:x:28:eve\n\
             garbage\n",
        );
        let v: Vec<&str> = g.iter().map(String::as_str).collect();
        assert_eq!(v, vec!["admin:carol", "wheel:bob"]);
    }

    #[test]
    fn admin_rights_granted_per_group_and_removals_are_quiet() {
        let mut st = State::default();
        let base = admin_members("sudo:x:27:alice\nwheel:x:10:\n");
        assert!(scan_admins(&mut st, &base).is_empty());
        // alice into a second admin group is new admin rights there.
        let next = admin_members("sudo:x:27:alice\nwheel:x:10:alice\n");
        let f = scan_admins(&mut st, &next);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].evidence["group"], "wheel");
        assert_eq!(f[0].evidence["user"], "alice");
        assert_eq!(f[0].key, "account.admin_added|wheel:alice");
        // Losing admin rights is not an intrusion signal.
        assert!(scan_admins(&mut st, &admin_members("sudo:x:27:\n")).is_empty());
        // Re-adding later is reported again.
        assert_eq!(scan_admins(&mut st, &next).len(), 2);
    }

    #[test]
    fn empty_first_snapshot_is_still_a_baseline() {
        let mut st = State::default();
        assert!(scan_admins(&mut st, &BTreeSet::new()).is_empty());
        assert!(st.admins_learned);
        let f = scan_admins(&mut st, &admin_members("sudo:x:27:mallory\n"));
        assert_eq!(f.len(), 1);
    }
}
