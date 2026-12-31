//! "What to check" guidance attached to every finding, so the person who
//! gets paged knows the next three moves without being a security expert.

use tripvex_common::Finding;

pub(super) fn steps(rule: &str) -> &'static [&'static str] {
    match rule {
        "honeytoken.tripped" | "canary.tripped" => &[
            "Look at the sessions and processes in this incident's evidence call to see who was on the host when it tripped.",
            "Assume real secrets on this host were also read: rotate the credentials stored on it.",
            "Check whether other hosts reported the same thing around the same time.",
        ],
        "account.uid0" | "account.admin_added" | "account.created" => &[
            "Ask your administrators whether anyone created or promoted this account on purpose.",
            "If nobody did: remove the account and review what it did (shell history, authentication log).",
            "Change the passwords and keys of the administrator who appears to have made the change.",
        ],
        "log.cleared" | "log.truncated" => &[
            "Find out which account cleared the log (the evidence lists who was logged in).",
            "Treat everything before the clearing as unknown: check for new accounts, services and scheduled tasks.",
            "Pull the logs your central log system already holds for this host.",
        ],
        "log.clear_attempt" => &[
            "Check whether log.cleared was also raised for this host: that means the log really was cleared.",
            "Ask the user in the evidence whether they ran this command, and why.",
            "If nobody can explain it, look at what that account and the parent process did just before.",
        ],
        "proc.socket_shell" => &[
            "Treat the host as compromised: the remote address in the evidence is controlling a shell on it.",
            "Block the remote address at the perimeter and look for it in other hosts' connections and logs.",
            "Find how the shell was started from its parent process and user in the evidence.",
        ],
        "proc.service_shell" => &[
            "Read the shell's command line in the evidence, and the service's access log around the alert time, to find the request that caused it.",
            "Look for recently changed files in the web root and upload directories (web shells).",
            "Patch or redeploy the service before reconnecting the host.",
        ],
        "proc.service_dropped_exe" => &[
            "Ask who runs the application whether it unpacks and runs a helper from a temp directory. If it does, add that path to allow.process_paths.",
            "If nobody knows the file, keep a copy of it (`dropped` in the evidence) and look in the service's access log for the request made at that moment.",
            "Look for recently changed files in the web root and upload directories (web shells).",
        ],
        "proc.piped_shell" => &[
            "Read `sender_cmdline` in the evidence: does someone on your team know that address, and did they run an installer just now?",
            "If not, fetch the same address from a machine you can throw away to see what was run here, and block it.",
            "Look at what else the user in the evidence did, and at new cron jobs, services and SSH keys.",
        ],
        "proc.suid_crash" => &[
            "Check whether the program in the evidence was just updated, and whether it also crashes for other users. A broken update explains it.",
            "If not, ask the user in the evidence what they ran, and look at the parent process and at files they recently put in /tmp or their home.",
            "Install pending security updates for the program and the C library, and look for new root sessions, accounts and setuid files.",
        ],
        "proc.kills_rivals" => &[
            "Ask whether someone is cleaning this host up right now: such a script looks the same.",
            "If not, treat the host as infected. Look at the process and its command line in the evidence, and at the cron jobs of that user.",
            "Find how it got in: exposed Docker, Redis, SSH passwords and unpatched web applications are the usual ways.",
        ],
        "proc.hidden_exe" => &[
            "Ask the package manager who owns the file (`dpkg -S` or `rpm -qf` with the path). No owner is a bad sign.",
            "Keep a copy of the file, then find what starts it: units, cron jobs and the parent process in the evidence.",
            "If it belongs to software you know, add its directory to allow.process_paths.",
        ],
        "fim.sudoers" | "fim.authorized_keys" => &[
            "Look at what changed (changed_lines or what_changed) and remove what nobody recognises. If the alert does not show it, compare the file with your backup or configuration management copy.",
            "Ask whoever changed it (writer, writer_login and writer_from; otherwise the sessions in the evidence call) whether it was them.",
            "If it was not them, rotate that account's password and keys.",
        ],
        "auth.guessed_login" => &[
            "Treat that password as known to someone else: change it now, or lock the account, and end its sessions. For root or a service account, don't lock it or kill all its processes: change the password and end that one session.",
            "Ask the account's owner whether the login was theirs, then review what the session did: new SSH keys, accounts, scheduled tasks, sudo.",
            "Look for the source address in the other hosts' logins, and turn off password logins over SSH where keys will do.",
        ],
        "auth.login_from_banned" => &[
            "Ask the account's owner: did they mistype their password, get locked out and then log in? That is the usual explanation, and nothing more is needed.",
            "If it was not them, change the password, end the account's sessions and review what they did.",
            "If many people share the address (an office, a VPN), check which of them the failed attempts belong to.",
        ],
        "auth.bruteforce_success" | "auth.unknown_user" | "auth.unknown_source" | "auth.root_remote_login" => &[
            "Contact the account owner: was this login them?",
            "If not, change the password, remove unknown SSH keys, and review what the session did.",
            "Restrict where this account may log in from.",
        ],
        "proc.reverse_shell" | "proc.attack_tool" | "proc.ransomware_prep" | "proc.fileless" | "proc.lolbin" => &[
            "Identify the parent process and user in the evidence to find how it was started.",
            "Preserve the binary and command line for investigation before cleaning up.",
            "Check other hosts for the same process name or command line.",
        ],
        "agent.stopped" => &[
            "Confirm someone on your team stopped or upgraded the agent.",
            "If nobody did, treat the host as compromised: review recent logins and restart the agent.",
        ],
        "agent.isolation_undone" => &[
            "Check on the host that it is cut off now: `iptables -S FORWARD`, `INPUT` and `OUTPUT` each start with the jump to TRIPVEX_ISOLATE, or `nft list tables` shows tripvex_isolate.",
            "Look at what the host did while it was reachable: new connections, logins and downloads since the time in this alert.",
            "Find out what changed the firewall: a restart of the host, of Docker or of the firewall service explains it. If nothing does, someone who is root on the host may have done it.",
        ],
        "response.failed" => &[
            "Treat the host as still on the network: cut it off by hand now, at the switch, in the hypervisor or by pulling the cable.",
            "On its console, `journalctl -u tripvex-agent` (or agent.log) says which step failed and why.",
            "Then go on with the incident that the containment was for.",
        ],
        _ => &[
            "Review the evidence above and the host snapshot in the evidence call.",
            "Confirm with the host's owner whether the change was planned.",
            "If nobody can explain it, treat the host as compromised.",
        ],
    }
}

/// Fill in `next_steps` for findings that do not carry their own.
pub fn annotate(f: &mut Finding) {
    if f.next_steps.is_empty() {
        f.next_steps = steps(&f.rule).iter().map(|s| s.to_string()).collect();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tripvex_common::Severity;

    #[test]
    fn every_finding_gets_steps() {
        for rule in [
            "honeytoken.tripped",
            "fim.sudoers",
            "proc.service_shell",
            "proc.socket_shell",
            "proc.service_dropped_exe",
            "proc.piped_shell",
            "proc.suid_crash",
            "proc.kills_rivals",
            "proc.hidden_exe",
            "agent.isolation_undone",
            "response.failed",
            "something.unknown",
        ] {
            let mut f = Finding::new(rule, Severity::High, "x");
            annotate(&mut f);
            assert!(f.next_steps.len() >= 2, "{}", rule);
        }
    }
}
