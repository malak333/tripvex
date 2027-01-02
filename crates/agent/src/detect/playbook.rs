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
        "auth.new_network" => &[
            "Ask the owner by phone or in person, not by a message to this account: were they travelling, on a VPN, or with a new internet provider?",
            "If it was not them, end the session, change the password, remove SSH keys nobody knows (on Proxmox VE also API tokens), and look at what was done since the login.",
            "If it was them, there is nothing to do: this network is now known. Only if everybody logs in from fixed addresses, list those in allow.login_sources: from anywhere else it is then high, and a host that isolates itself on high goes offline.",
        ],
        "auth.unused_account" => &[
            "Find out whose account this is and whether it is still needed. Ask that person, not the account.",
            "If nobody can say, lock it (Linux: `usermod -L -e 1 NAME`, Windows: `net user NAME /active:no`, Proxmox VE: `pveum user modify NAME --enable 0`), end its sessions, and look at what it did.",
            "Lock the other accounts that nobody uses.",
        ],
        "auth.bruteforce_success" | "auth.unknown_user" | "auth.unknown_source" | "auth.root_remote_login" => &[
            "Contact the account owner: was this login them?",
            "If not, change the password, remove unknown SSH keys, and review what the session did.",
            "Restrict where this account may log in from.",
        ],
        "proc.reverse_shell" | "proc.attack_tool" | "proc.ransomware_prep" | "proc.lolbin" => &[
            "Identify the parent process and user in the evidence to find how it was started.",
            "Preserve the binary and command line for investigation before cleaning up.",
            "Check other hosts for the same process name or command line.",
        ],
        "proc.fileless" => &[
            "Copy the program while it still runs: `cp /proc/<pid>/exe <file>`, with the pid from the evidence. It is gone once the process ends.",
            "Find out from the parent process and the user in the evidence how it was started. Container and security tools do this on purpose: does this host have one that is new or was just updated?",
            "Check other hosts for the same process name or command line.",
        ],
        "proc.service_program" => &[
            "Read the command line in the evidence, and ask who runs the application whether it starts this program for its work. If it does, there is nothing to do: the same program is not reported again.",
            "If nobody knows it, look in the service's access log for the request made at that moment, and in its web root and upload directories for new files.",
            "If it turns out harmless but keeps coming back, add the program to allow.process_paths or allow.process_names.",
        ],
        "proc.app_shell" => &[
            "Read \"command\" in the evidence and ask who runs the application whether it does this, perhaps since an update, or whether somebody opened a terminal that the application offers in the browser. If so, there is nothing to do: it is not reported again as long as it goes on.",
            "If nobody knows it, assume that somebody can run commands through the application. Save its log and the access log of the web server in front of it, then take it off the network (\"app\" in the evidence names its systemd unit or container).",
            "Before it goes back on, update it, and replace every key, token and password it could read: those in its environment and in its configuration files.",
        ],
        "cred.dump" => &[
            "Ask the user in the evidence, and whoever runs your backups, whether this was theirs. If it was, there is nothing to do: the same command is not reported again.",
            "If not, take every account that was signed in to this machine as stolen: change those passwords from another machine, administrators first. For ntds.dit that is every account of the domain.",
            "Look at the program that started it (`ppid` and `started_by` in the evidence), and find the file it wrote before somebody takes it away.",
        ],
        "malware.found" => &[
            "Open Windows Security > Virus & threat protection > Protection history, and check that the file in the evidence was really removed.",
            "Find out how it got here: who was signed in, what was downloaded or opened just before, and whether a service in the evidence wrote it.",
            "If it was not removed, or was running, take the host off the network, and look for the same file name on your other hosts.",
        ],
        "proc.campaign_name" => &[
            "Is a security test booked for this host? Then ask the testers whether this is theirs.",
            "If not, treat the host as taken over: look at cron jobs, units, accounts and SSH keys that are new, and keep copies before you remove anything.",
            "Search the other hosts for the same name, and change the passwords and keys that were on this one.",
        ],
        "proc.tunnel" => &[
            "Ask who runs this host whether the tunnel is theirs: a support contract, remote access or a home server. If it is, there is nothing to do. (`allow.process_paths` keeps a program of yours from being reported at all.)",
            "If nobody knows it, block the destination at the perimeter first, then stop the process and keep a copy of its file.",
            "Find what starts it again (cron jobs, units, `started_by` in the evidence), and look for logins that came from this host itself.",
        ],
        "net.drop_site" => &[
            "Ask the user in the evidence whether they are testing something with this site. If so, there is nothing to do.",
            "If not, open the address in the evidence from another machine: many of these sites show what they received. Take all of it as public, and change the passwords and keys that are in it.",
            "Block the site at the perimeter, and look at what started the program: whatever gave this command probably gave others.",
        ],
        "web.script_written" => &[
            "Look at the file (`path` in the evidence) before you delete it, and keep a copy. Did someone just install or update the application or one of its add-ons?",
            "If not, find the request that wrote it in the web server's access log, and search the log for requests to the file itself: they show what was done with it.",
            "Close the way in (an upload form, an add-on, a stolen login) before you remove the file, and make sure scripts in the upload directory are not run.",
        ],
        "fs.mass_encryption" => &[
            "Look at two or three of the files in the evidence. If you cannot open them and no job of yours encrypts files there, take the host off the network now.",
            "Stop the process in the evidence. Don't switch the host off: the key may still be in its memory.",
            "Check that your backups are out of reach of this host, and look for the same thing on the hosts that share these files.",
        ],
        "cred.read" => &[
            "Ask the user in the evidence whether they ran this. Backups and administrators read these files too.",
            "If nobody did, take every password and key in those files as known to someone else: change them, starting with those that open other hosts.",
            "Look at what the same user and its parent process did next, above all at uploads and at logins on other hosts.",
        ],
        "cred.metadata" => &[
            "Do you know the command or script in the evidence? Some deployment and backup scripts fetch these keys.",
            "If not, end the role's current sessions in the cloud console (AWS: revoke the role's active sessions), and look in its audit log for use from other addresses.",
            "Look at what the same user and its parent process did before and after. Have the machine's metadata service answer only requests with a token (AWS: require IMDSv2).",
        ],
        "honeytoken.touched" => &[
            "Look at the user and process in the evidence. If it is a backup or scanner of yours with an account of its own, add its program to allow.process_paths.",
            "If it is the account of a web application, take the application as broken into: look in its access log for the request made at that moment, and for new files in its directories.",
            "Change the passwords and keys which that account can read, those in its own settings first.",
        ],
        "proc.upload" => &[
            "Is the destination in the evidence yours, or a backup service you use? Then this is a backup or a deployment.",
            "If not, `sent` and `sender_cmdline` say what left the host. Take it as public, and change the passwords and keys that were in it.",
            "Block the destination at the perimeter, and look for it in the connections of other hosts.",
        ],
        "fim.program_changed" => &[
            "Did someone just install or build software here by hand? Then this is it.",
            "Compare the file with the package it should come from: `dpkg -V` or `rpm -V`, best with a copy of the package from another host.",
            "If nobody can explain it, keep a copy of the file, don't log in to the host with a password (the changed program may be there to collect it), and plan to reinstall.",
        ],
        "fim.setuid_added" => &[
            "Look at the file in the evidence. A copy of a shell or an interpreter with this permission has no good reason to exist.",
            "If nobody on your team made it, remove the permission (`chmod u-s,g-s` or `setcap -r`) and keep the file.",
            "Whoever made it was root already: look for new accounts, keys, jobs and services on this host.",
        ],
        "fim.run_hook" | "fim.shell_profile" => &[
            "Read the file in the evidence: which command does it run, and does somebody on your team know it?",
            "If not, keep a copy, take the lines out, and look for the program they start.",
            "Look at who was logged in when it changed, and for other changes at that time: whoever adds one of these often adds several.",
        ],
        "log.emptied" | "log.history_cleared" => &[
            "Ask who was logged in (evidence call) whether they cleaned up.",
            "If nobody did, take the time before as unknown: look for new accounts, keys, jobs and services.",
            "Get the lines from your central log system, if this host sends its logs to one.",
        ],
        "net.dns_changed" => &[
            "Is the new server one of yours or your provider's? A new network or VPN explains it.",
            "If not, put the old servers back (`known_servers` in the evidence), and don't log in to anything from this host until then.",
            "Find what changed it: the network manager, DHCP, or someone with root on this host.",
        ],
        "net.firewall_off" => &[
            "Ask whether someone is looking for a network problem on this host, and make sure they switch the firewall on again.",
            "If nobody is, load the rules again and look for listeners that were not reachable before.",
            "Look at the user and the parent process in the evidence: whoever did this has root here.",
        ],
        "defense.tool_off" => &[
            "Ask whoever looks after this host whether they switched it off, or installed another product in its place. `cmdline` and `started_by` in the evidence say how it was done, if the agent saw it.",
            "If nobody did, switch it on again and look a few times whether it stays on: something may be switching it off again and again, and the agent only reports that once it has been on for ten minutes. On Linux, `systemctl status` with its name says whether it failed, was stopped or is masked; SELinux comes back with `setenforce 1`.",
            "Whoever did this had full rights here. Look closely at what was started or changed while it was off: new accounts, keys, jobs and services.",
        ],
        "backup.destroyed" => &[
            "Is somebody on your team making room, retiring a system or moving backups right now? Ask the user in the evidence.",
            "If not, take this host off the network and look at once whether files or guests are being encrypted: this usually comes just before. Don't switch it off.",
            "Make sure that your other backups are safe: disconnect them, and change the passwords and keys with which this host reaches them. Don't restore before you know how they got in.",
        ],
        "vm.mass_removed" => &[
            "Is this planned maintenance, or a job that destroys guests to build them again? Ask the Proxmox user in the evidence whether it was them: a stolen password looks the same. (Before such work, run `tripvex-agent disarm --for 2h`.)",
            "If not, cut the node off from the network now and leave it switched on. Don't start the guests again before you have looked at their disks.",
            "In Proxmox, end all sessions, change the passwords of root and of that user, delete API tokens nobody knows, and look at the other nodes: whoever is in one can reach all of them. Check that your backups are still there.",
        ],
        "agent.config_changed" => &[
            "`effect` in the evidence says what the change does. Was it made by you, or by your configuration management?",
            "If not, put the file back from your copy, then run `tripvex-agent check` and restart the agent.",
            "Someone with root here tried to blind the agent: treat the host as compromised.",
        ],
        "proc.new_program" => &[
            "Did someone just install, unpack or deploy something in that directory? Then this is it.",
            "If not, keep a copy of the file, and find out how it got there from the parent process and user in the evidence.",
            "Look for what starts it again: jobs, units, shell start-up files.",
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
        let unusual = &super::super::logins::UNUSUAL;
        for rule in super::super::extended::RULES.iter().chain(unusual) {
            let f = Finding::new(rule, Severity::High, "x");
            assert_ne!(steps(&f.rule), steps("something.unknown"), "{}", rule);
        }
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
            "cred.dump",
            "malware.found",
            "defense.tool_off",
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
