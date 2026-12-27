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
        "fim.sudoers" | "fim.authorized_keys" => &[
            "Compare the file with your backup or configuration management copy and remove entries nobody recognises.",
            "Find the session that made the change (evidence call) and confirm with that person.",
            "If it was not them, rotate that account's password and keys.",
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
            "something.unknown",
        ] {
            let mut f = Finding::new(rule, Severity::High, "x");
            annotate(&mut f);
            assert!(f.next_steps.len() >= 2, "{}", rule);
        }
    }
}
