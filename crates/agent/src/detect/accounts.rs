//! Local account monitoring: new accounts and new uid-0 accounts.

use crate::state::State;
use excubitor_common::{Finding, Severity};
use std::collections::{BTreeMap, HashMap};

/// Parse passwd-format text into name -> uid.
pub fn parse_passwd(text: &str) -> BTreeMap<String, u32> {
    let mut m = BTreeMap::new();
    for l in text.lines() {
        if l.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 3 {
            if let Ok(uid) = f[2].parse::<u32>() {
                m.insert(f[0].to_string(), uid);
            }
        }
    }
    m
}

/// uid -> name, for labelling processes.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn uid_names() -> HashMap<u32, String> {
    let mut m = HashMap::new();
    if let Ok(t) = std::fs::read_to_string("/etc/passwd") {
        for (name, uid) in parse_passwd(&t) {
            m.entry(uid).or_insert(name);
        }
    }
    m
}

/// Current local accounts, or None when they cannot be enumerated here.
pub fn current() -> Option<BTreeMap<String, u32>> {
    if cfg!(target_os = "linux") {
        std::fs::read_to_string("/etc/passwd")
            .ok()
            .map(|t| parse_passwd(&t))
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

const ADMIN_GROUPS: &[&str] = &["sudo", "wheel", "admin", "root", "adm"];

/// Parse group-format text into "group:member" entries for admin groups.
pub fn parse_admin_groups(text: &str) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 4 && ADMIN_GROUPS.contains(&f[0]) {
            for m in f[3].split(',').map(str::trim).filter(|m| !m.is_empty()) {
                out.insert(format!("{}:{}", f[0], m));
            }
        }
    }
    out
}

/// Current members of administrative groups, or None where the Windows
/// Security event log covers this instead.
pub fn current_admins() -> Option<std::collections::BTreeSet<String>> {
    if cfg!(target_os = "linux") {
        std::fs::read_to_string("/etc/group")
            .ok()
            .map(|t| parse_admin_groups(&t))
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

pub fn scan_admins(state: &mut State, now: &std::collections::BTreeSet<String>) -> Vec<Finding> {
    let mut out = Vec::new();
    if !state.admins_learned {
        state.admins = now.clone();
        state.admins_learned = true;
        state.touch();
        return out;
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
        let base = parse_admin_groups("root:x:0:\nsudo:x:27:alice\nusers:x:100:bob,carol\n");
        assert_eq!(base.len(), 1);
        let mut st = State::default();
        assert!(scan_admins(&mut st, &base).is_empty());
        let next = parse_admin_groups("sudo:x:27:alice,mallory\nwheel:x:10:mallory\n");
        let f = scan_admins(&mut st, &next);
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].rule, "account.admin_added");
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(f[0].evidence["user"], "mallory");
        assert!(scan_admins(&mut st, &next).is_empty());
    }
}
