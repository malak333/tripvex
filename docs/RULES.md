# Detection rules

Every finding carries a rule id, a severity, a plain-language explanation and
structured evidence (the "why it was flagged" data sent with each alert).

Severities: `info` < `low` < `medium` < `high` < `critical`.

- Findings at or above `alert.min_severity` (default `medium`) open an incident
  and are sent to the server. Lower ones are only written to the agent log.
- Findings at or above `response.min_severity` (default `critical`) trigger the
  configured `response.action`.

## Profiles

`detect.profile` chooses which rules are active:

- **`high_certainty`** (default): only the rules marked **HC** below. These
  are almost never benign, so there is nothing to tune.
- **`extended`**: every rule on this page.

A single extended rule can be switched on while staying on the high-certainty
set with `enabled = true`.

Override any rule in the agent config:

```toml
[rules."net.new_listener"]
severity = "low"

[rules."proc.suspicious_path"]
enabled = false

[rules."proc.reverse_shell"]
enabled = true   # add one extended rule to the high-certainty profile
```

## Processes

| Rule | Default | Fires when | Platforms |
|---|---|---|---|
| `proc.reverse_shell` | critical | A command line matches a reverse-shell pattern: shell redirected to `/dev/tcp`, `nc -e`, `mkfifo` + netcat, `socat exec:`, python/perl/php/ruby socket one-liners, PowerShell `TCPClient` | all |
| `proc.service_shell` **HC** | critical (web tier), high (databases and other daemons) | A shell is started by a network service (nginx, apache, php-fpm, IIS `w3wp`, tomcat, ... or mysqld, postgres, redis, ...). Extend with `detect.service_names` | all |
| `proc.attack_tool` | critical (miners, mimikatz, implants), high (other offensive tools) | Process name matches a known tool, or the command line contains a `stratum+tcp://` mining URL. Extend with `detect.bad_process_names` | all |
| `proc.ransomware_prep` | critical | Shadow copies or the backup catalog are being deleted, or Windows recovery is being disabled | Windows |
| `proc.lolbin` | high | Built-in tools abused to fetch or run code: encoded PowerShell, `certutil -urlcache`, `mshta http`, `regsvr32 /i:http`, `bitsadmin /transfer`, `curl ... \| sh` | all |
| `proc.fileless` | high | A process runs from an anonymous in-memory file (`memfd`) | Linux |
| `proc.deleted_exe` | high | A process runs from a binary that was deleted, outside system directories | Linux |
| `proc.suspicious_path` | high (medium for per-user temp on Windows) | A program runs from `/tmp`, `/dev/shm`, `/var/tmp`, `C:\Users\Public`, `C:\Windows\Temp`, the recycle bin, ... | all |

`allow.process_names` and `allow.process_paths` exempt known-good software
from every process rule.

## Network

| Rule | Default | Fires when |
|---|---|---|
| `net.backdoor_port` | high | Something starts listening on a port popular with bind shells and bots (4444, 1337, 31337, 6667, ...) |
| `net.new_listener` | medium | Any new non-loopback TCP listener appears after the baseline. Exempt ports with `allow.listen_ports` |

## Logins and accounts

| Rule | Default | Fires when | Platforms |
|---|---|---|---|
| `auth.bruteforce_success` | high | A successful login from a source with `detect.bruteforce_threshold` or more failures in the previous 10 minutes | Linux (sshd), Windows (RDP / network logon) |
| `auth.unknown_user` | high | `allow.users` is set and someone else logs in | all |
| `auth.unknown_source` | high | `allow.login_sources` is set and a remote login comes from elsewhere | all |
| `auth.root_remote_login` | medium | A remote login directly as root / Administrator | all |
| `auth.sudo_denied` | medium | A refused sudo attempt | Linux |
| `auth.bruteforce` | low | Many failed logins from one source | Linux, Windows |
| `auth.login` | info | Any other new interactive session | all |
| `account.uid0` **HC** | critical | An account other than root has uid 0 | Linux, macOS |
| `account.admin_added` **HC** | critical | An account is added to `sudo` / `wheel` / `admin` / `root` (as a member or as its primary group), or to the Windows Administrators group | all |
| `account.root_group_added` | high | An account joins a group that amounts to root: `docker`, `lxd`, `lxc`, `disk`, `libvirt`, `kmem` | Linux |
| `account.created` | high | A local account is created | all |
| `account.removed` | low | A local account is removed | Linux, macOS |

## Integrity and persistence

| Rule | Default | Watches |
|---|---|---|
| `honeytoken.tripped` **HC** | critical | A decoy credential file planted by the agent was read, changed or deleted |
| `canary.tripped` **HC** | critical | Paths listed in `watch.canaries`: created, modified or deleted |
| `fim.ld_preload` | critical (`/etc/ld.so.preload`), high (`ld.so.conf*`) | Dynamic linker hooks (Linux) |
| `fim.authorized_keys` **HC** | critical (root), high (other users) | SSH authorized keys (`authorized_keys`, `authorized_keys2`) of root and of every user who can log in, wherever the home is. Users change their own keys, so theirs page but do not contain the host; set `[rules."fim.authorized_keys"] severity = "critical"` to contain for everyone. A home that appears with keys in it is reported too |
| `fim.sudoers` **HC** | critical | `/etc/sudoers`, `/etc/sudoers.d` |
| `fim.sshd_config` | high | SSH daemon configuration |
| `fim.pam` | high | `/etc/pam.d` |
| `fim.system_binary` | high | `sshd`, `sudo`, `su`, `login`, `passwd`, shells, `ps`, `netstat`, `ls` (Linux). Package upgrades also change these |
| `fim.accessibility_binary` | high | `sethc.exe`, `utilman.exe`, `osk.exe`, ... (Windows logon-screen backdoors) |
| `fim.startup` | high | All-users Startup folder (Windows) |
| `persist.run_key` | high | `HKLM` Run / RunOnce / Winlogon values (Windows) |
| `persist.service_installed` | medium, high when the image path looks suspicious | New Windows service (event 7045) |
| `fim.watched` | high | Paths listed in `watch.files` |
| `fim.passwd`, `fim.shadow` | medium | Account databases (Linux) |
| `fim.cron`, `fim.systemd_unit`, `fim.init`, `fim.shell_profile` | medium | Scheduled jobs, units, boot scripts, system shell profiles (Linux) |
| `fim.launchd` | medium | LaunchDaemons / LaunchAgents (macOS) |
| `fim.scheduled_task` | medium | `System32\Tasks` (Windows) |
| `fim.hosts` | low | hosts file |

## Evidence tampering and agent health

| Rule | Default | Fires when |
|---|---|---|
| `log.cleared` **HC** | critical | A Windows event log is cleared (events 1102 / 104, or `wevtutil cl`) |
| `log.truncated` **HC** | high | The auth log shrinks without being rotated (Linux) |
| `kernel.module_loaded` | low | A kernel module is loaded after the agent started (Linux) |
| `agent.stopped` **HC** | medium | The agent received a termination signal (sent by the agent on its way out) |
| `agent.offline` | high | Raised by the **server** when an agent stops sending heartbeats without a clean stop or an announced containment |
| `honeytoken.used_elsewhere` | critical | Raised by the **server** when a canary decoy planted on a host is used from anywhere (DNS lookup, HTTPS request, or a CloudTrail call with a decoy AWS key). See [HONEYTOKENS.md](HONEYTOKENS.md) |
| `correlation.multi_host` | as the group | Raised by the **server** as a summary when the same rule and indicator have fired on 2, 5, 10, ... hosts within `correlation.window_secs` |

## Honeytokens

With `honeytokens.enabled = true` (default) the agent plants three decoys in
the superuser's home directory (`C:\Backup` on Windows), unique per machine:

| File | Looks like |
|---|---|
| `.aws/credentials.bak` | An AWS access key and secret |
| `.ssh/id_rsa.bak` | An OpenSSH private key |
| `db_backup_passwords.txt` | Production database passwords |

The names are ones no tool loads automatically, so the decoys cannot interfere
with real AWS, SSH or database clients, and existing files are never
overwritten. `uninstall` removes them.

- **Changes and deletions** are detected on every platform.
- **Reads** are detected through the file's access time. That requires a
  filesystem that records access times: it does not work on mounts using
  `noatime`, or on Windows unless last-access updates are enabled. The agent
  logs a warning at start when reads cannot be seen.
- The keys are fake and are not registered with AWS, so use of a stolen key
  elsewhere is not detected. See the roadmap.
- Anything that reads every file as root (some backup or antivirus scanners)
  will trip a decoy. Exclude the three paths in that tool, or move the decoys
  with `honeytokens.dir`.

## How detection works, and its limits

Tripvex polls (default every 5 seconds) instead of hooking the kernel. That is
what lets one static binary run from a 2.6.18 kernel to current systems with
no drivers, but it has consequences you should know:

- A process that starts and exits between two passes is not seen.
- On Windows, command lines are fetched only for the interpreters and system
  tools the rules care about.
- An attacker who already has root/SYSTEM can stop or blind any host agent.
  The server-side `agent.offline` dead-man switch and the `agent.stopped`
  alert exist for that case; keep `offline_after_secs` tight.
- Everything present when the agent first runs becomes the baseline. Install
  on a host you believe is clean, and run `tripvex-agent baseline` after
  planned changes.
