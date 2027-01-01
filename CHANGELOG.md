# Changelog

All notable changes to Tripvex. Each version links to its GitHub release,
which has the binaries, packages and `SHA256SUMS`.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

All new detection rules are in the extended profile, and none of them is
critical, so none contains a host by default. They first learn what is normal on
a host: most for a few minutes, `proc.app_shell` and the rules about secrets for
7 or 8 days, those about logins for 14 and 60. That time begins with the update.

**When you upgrade**

- **Is anything in `detect.service_names`?** Then read the first line under
  "Changed", whatever your profile is: shells that were not reported before can
  isolate the host.
- **Does a host contain from `response.min_severity = "high"` and use the
  extended profile?** Run `tripvex-agent disarm` on it before the update. It
  keeps alerting. After two weeks, when the rules have learned,
  `tripvex-agent arm` lists what would have contained it. Which everyday work is
  rated high is in
  [What the extended profile adds](docs/RULES.md#what-the-extended-profile-adds).
- The default profile gets no new rule. What changes in it is at the top of
  "Changed".

### Added

- 13 new detection rules in the extended profile (Linux, unless it says
  otherwise):
  - `proc.app_shell`, high or medium: an application in Node.js, Python, Java,
    Go and the like starts a command that it has not started before (medium), or
    does what an intruder does first (high).
  - `cred.metadata`, high or medium: a command fetches the cloud keys of the
    machine. High only for a network service or an application, on a machine that
    really is in that cloud.
  - `honeytoken.touched`, high or medium: somebody reads a decoy that you
    planted for other accounts than root, with the new setting
    `[[honeytokens.extra]]`. Nothing is planted without it. **Take the setting
    out before you go back to an older version**: that one refuses the file and
    does not start.
  - `proc.tunnel` (all systems), high or medium: a program lets others in
    through this host. chisel and ligolo-ng are high under any name; `ssh -R`,
    cloudflared, frp, socat and others are medium, once for each destination.
  - `net.drop_site` (all systems), medium: a program contacts a site where
    anybody can leave something for others, such as `webhook.site` or
    `transfer.sh`.
  - `proc.campaign_name` (all systems), high or medium: names that the attack
    tool ARTEX gives to what it leaves behind. Findings of other rules say so
    too, and a new cron job, unit or Windows service with such a name is high
    instead of medium.
  - `auth.new_network` and `auth.unused_account` (all systems), medium: an
    account signs in from a network it never used, or after 60 days or more. For
    SSH, the web interface and API of Proxmox VE, and on Windows remote desktop
    and network logons. Logins that are reported anyway say in their evidence
    whether the network is new.
  - `defense.tool_off` (Linux and Windows), medium: something that protects the
    host was at work and has been off for 90 seconds, however that was done. It
    knows auditd, the system log, fail2ban, CrowdSec, Falco, Wazuh and others,
    SELinux, AppArmor and kernel audit. On Windows: Microsoft Defender was
    switched off or told to look away.
  - `cred.dump` (Windows), high or medium: a command copies the memory of LSASS,
    the SAM or a domain's `ntds.dit`.
  - `malware.found` (Windows), high or medium: what Microsoft Defender found.
    High if it could not be removed, was allowed, or was running; never high for
    what Defender itself rates low or moderate.
  - `backup.destroyed`, high or medium: snapshots or backups are deleted so that
    none are left (ZFS, btrfs, LVM, snapper, timeshift, restic, borg, Proxmox
    Backup Server's client, and the local backups of a Proxmox VE node).
    Ransomware does this right before it encrypts.
  - `vm.mass_removed` (Proxmox VE), high or medium: several guests are destroyed
    or stopped within ten minutes, also through the web interface or the API.
    **Does a job of yours destroy guests to build them again, or do you retire
    several? Run `tripvex-agent disarm --for 2h` before it.** Otherwise the agent
    isolates the node, where `response.min_severity = "high"` is set. Guests that
    are only stopped are medium, and high if five or more snapshots or backups
    are deleted in the same ten minutes.
- Rules of the extended profile that find more:
  - `cred.read` also reports three kinds of credentials that one login session,
    service or program reads one after the other within ten minutes. **On a host
    that acts on high this can contain it.** It also watches the logins of AI
    tools (Claude Code, Codex, Gemini, Copilot, OpenCode, Cursor).
  - `proc.service_program` is high when a network service uses `cat`, `grep` or
    the like on a file with secrets: a `.env`, a `wp-config.php`, a shell history
    or the environment of a process (Linux; medium in the first eight days). The
    rule now also works on Windows, for the other programs it knows.
  - `proc.attack_tool` knows the "potato" tools, PetitPotam, AdaptixC2,
    Neo-reGeorg, fscan and Impacket's scripts, and as medium nmap, nuclei and
    ffuf.
  - `proc.lolbin` finds encoded and downloaded PowerShell commands in every
    spelling, and shows the decoded text.
- Windows, extended profile: commands that end before the agent looks are seen,
  if Windows records program starts (event 4688). `tripvex-agent check` says
  whether it does and how to switch it on.
- GCP deployment: `deploy/gcp/monitoring.sh` also mails you when the server
  cannot store alerts (`/readyz`, asked from several regions), when its disk is
  80% full, and when no new backup has reached the bucket for 12 hours, also if
  that is because the VM is gone. The guide creates the VM with deletion
  protection and keeps its disk if the VM is deleted, and says how to turn both
  on for a VM that runs.

### Changed

In every profile:

- `detect.service_names` also matches the name of the program's file, and not
  only that of the process. Two kinds of programs are newly covered:
  - with `node` in there, applications that run with Node.js 24, which calls its
    process `MainThread`;
  - a compiled program in there that gives its process another name. (An
    application in Node.js, Python or another interpreter that does so still has
    to be named by that name.)

  **Every shell that these start is now critical and isolates an armed host**, if
  the system started the application. Before you update such a host, add an
  `[[allow.service_shells]]` entry for each command that the applications are
  known to run, for example `service = "node"`,
  `command = "/usr/bin/git rev-parse HEAD"`. The agent logs at its start which
  running programs are covered in this way.
- Login logs are read before the list of sessions. If both show the same login,
  the finding is the one from the log, which names the method.
- Windows: an event counts only if it comes from the system's own provider.
  Before, one with the right number was believed whoever had written it, such as
  "the log was cleared" from an account that may write to the Security log.
- Windows: a service that had only been given the number of a program's real
  parent, which had ended, was taken for its parent. Processes now have their
  start time, and a parent that began later is none.
- Windows: `allow.process_paths` no longer distinguishes upper and lower case,
  as Windows itself does not.
- Windows: command lines are read from the kernel, whole, and no longer by
  starting PowerShell for each (Windows 7 and 8 still do). The agent does not
  wait for a process that holds up the answer, and names it in its log.

In the extended profile:

- A program that runs from a copy of itself in memory is judged by every rule as
  the program on disk: one started from `/tmp` is now `proc.suspicious_path`
  too.
- `proc.lolbin` on Windows reports the same command of the same program and user
  once, and again after 35 days without it, not at every start.
- `proc.fileless` has its own steps in the alert.

On the server:

- Notifiers also go by the rules that are named in a finding's `also`: where
  several rules of the extended profile report the same start, the agent sends
  one finding. `only_rules = ["honeytoken.*"]` gets it if a decoy was read, and
  `except_rules` does not drop it because of the other rule.

### Fixed

- `proc.fileless` decides by the content of a program in memory and by who can
  have put the program on disk that it is a copy of. Before, it could be
  avoided. What cannot be compared is medium, never high. **Update hosts that
  use the extended profile.**
- Copies that `crun`, LXD, Incus, rootless podman and NVIDIA's container tools
  make of themselves are no longer reported as `proc.fileless`.
- `proc.reverse_shell` was critical for commands that only ask something of the
  network, and a host that acts on it was cut off: `/bin/sh -c "python3 -c
  'import socket; ...'"` (the shell's own path was taken for the shell the code
  starts), health checks with PHP's `fsockopen`, Ruby's `TCPSocket` or
  PowerShell's `TcpClient` that only see whether a port answers, bash lines that
  wait until a port of another machine answers
  (`until (echo > /dev/tcp/db/5432) 2>/dev/null; do sleep 1; done`), and those
  that ask a service of the same host through bash's `/dev/tcp`.
- **A visitor could cut a host off by typing something.** Where an application
  passes text on to `grep`, `curl`, `git` or the like, a reverse shell or a
  `stratum+tcp://` address in that text was `proc.reverse_shell` or
  `proc.attack_tool`, both critical, and `curl ... | sh` in it was `proc.lolbin`.
  These rules now look at what a line runs, not at the text in it: in quotes,
  in a here document, or what a script or `sh -c '... "$1"' sh TEXT` is given.
  The same in a line within the line (`docker exec web sh -c "grep '...' x"`,
  `eval`, `ssh`).
  They also find some lines they missed: with other file numbers
  (`exec 196<>/dev/tcp/...`), `python3 -c` and `perl -e` that run what comes from
  the connection, and `busybox nc -e`.
- `proc.service_program` was high when a service was asked to search for
  `/etc/passwd` or the like, and again for each such search. That is medium now,
  and told once for each file.
- On Ubuntu 26.04, where `cp` and others are links to `gnucp`, the rules of the
  extended profile did not know them by that name.
- `proc.lolbin` was high when a tool made with Node.js opened a page in the
  browser on Windows (`vite`, the login of a command line tool): that starts
  PowerShell with an encoded command. It is left alone if opening one web address
  is all it does.
- Windows: the agent's log says so when the Security log takes too long to search
  for logins.
- The evidence `ran` of `proc.service_shell` says so when the program it names
  may have been started by another process.
- `cred.read` on systems without fanotify missed files that were named relative
  to a directory (`cat credentials`).
- The value of `X-aws-ec2-metadata-token` and other headers that end in `-token`
  is hidden in findings.
- GCP deployment: the uptime check that `deploy/gcp/monitoring.sh` made always
  failed, because it checked the server's certificate, which is from a private
  CA. Its one incident stayed open for good, so nobody was told when agents could
  not reach a server that ran (firewall, address, network). A stopped server or
  VM was still reported, by "the server is down". **Run the script once more**,
  with `ALERT_EMAIL`: it repairs the check, and now ends by seeing that the
  uptime checks pass.
- GCP deployment: `deploy/gcp/monitoring.sh` says so when nobody is mailed about
  its alerts, or when a policy looks at another VM or bucket than the one named.
- GCP deployment: the alert "notification deliveries failed" missed the first
  failed delivery of each notifier. If you have this alert, delete it and run
  `deploy/gcp/monitoring.sh` again, with `ALERT_EMAIL`.
- The restore guides, after a full rehearsal on a new machine, say step by step
  how to rebuild a lost server
  ([OPERATIONS.md](docs/OPERATIONS.md#on-a-new-machine),
  [deploy/gcp](deploy/gcp/README.md#restore)): what the agents need to come back
  by themselves, that their port stays closed until the database is back, and how
  soon after the start it has to be open. The check after a restore on Google
  Cloud failed as it was written; it needs `sudo`.

## [0.8.0] - 2026-12-31

Only the agent changed: the server does what 0.7.0 does, and the database stays
as it is.

### Added

- 14 new detection rules in the extended profile (Linux). They find what an
  intruder does without starting a shell, and what follows a break-in:
  `web.script_written`, `proc.service_program`, `proc.new_program`,
  `proc.upload`, `cred.read`, `fs.mass_encryption`, `fim.program_changed`,
  `fim.setuid_added`, `fim.run_hook`, `log.emptied`, `log.history_cleared`,
  `net.dns_changed`, `net.firewall_off` and `agent.config_changed`.
  `fim.shell_profile` now also watches the shell start-up files in every home;
  a `severity` set for it no longer raises what is most likely harmless.
  None is critical, so none contains a host by default. **If your hosts contain
  from `response.min_severity = "high"` and use the extended profile, read
  [What the extended profile adds](docs/RULES.md#what-the-extended-profile-adds)
  before you upgrade.** The default profile reports what it did before.
- With the extended profile, `proc.service_shell` also sees very short-lived
  shells on systems where the shell is busybox, such as Alpine. As elsewhere it
  is critical for the web tier, so it contains the host. Name the commands your
  application runs in `allow.service_shells` before you upgrade such hosts.
- With the extended profile, an agent that hangs while it looks at a program or
  a file stops its heartbeats, also if only a part of it hangs: the server then
  reports `agent.offline`.
- With the extended profile the agent watches written files, so it uses more
  processor time while many files are written. It raises its own limit of open
  files to 65536 if that is allowed.

### Fixed

- In every profile: the agent no longer waits for a file system that does not
  answer. Before Linux 5.6 this does not hold for every check: watch the server
  for `agent.offline` there.
- Passwords in the changed lines of a file are also hidden where they are written
  as `setenv NAME value` or `set -gx NAME value`, and behind `!curl` and the like.

## [0.7.0] - 2026-12-31

Upgrade the server first, then the agents.

### Added

- **An alarm when a host goes quiet.** `agent.quiet`, critical: the server has not
  heard from a host for 15 minutes (`quiet_after_secs`), also when its agent was
  stopped politely, which an intruder with root can do too. Until now a clean stop
  raised a medium `agent.stopped` and nothing more. An upgrade or a restart takes
  less time and raises nothing. Hosts that go quiet together share one alarm, and a
  host that falls silent because Tripvex cut it off raises none. For a laptop,
  or a host that is no longer used: "If it goes quiet" on the dashboard's Agents
  tab, or `tripvex-server agent quiet <agent id> --allow always` (or `--allow 2h`
  before longer work). See
  [Hosts that go quiet](docs/OPERATIONS.md#hosts-that-go-quiet).

  Hosts that are already offline or stopped at the upgrade raise no alarm until
  they have reported once more. The next time one of your machines that are not
  always on is off for 15 minutes, you do get one: name them after the upgrade.
- **Planned work that ends by itself.** `tripvex-agent disarm --for 2h`: the host only
  alerts for so long and then arms itself again. Whoever asked for it is told
  before it ends, and what changed until the end still counts as part of the work.
  See [Arming](docs/RESPONSE.md#arming).
- **What changed in a file, and who changed it.** An alert about a watched file says
  which lines were added and removed, or for `authorized_keys` which key came or
  went (type, fingerprint and comment), and for `/etc/shadow` whose password
  changed. On Linux with kernel audit it also names the program that made the
  change, the user who had logged in to start it and, over SSH, from which address.
  Until now that needed `allow.config_management`.

  For this the agent keeps a copy of the small text files of the built-in watch list
  in its state directory, readable by root alone, and none of the password hashes.
  What looks like a password, key or token is replaced by `[hidden]` before
  anything leaves the host, or by `[hidden, 3 words]` where it is more than one
  word. The lines are shown on the dashboard. Notifiers and the
  AI review get only their number, unless you set `file_lines = true` at the
  notifier or `send_file_lines = true` under `[ai]`. To switch it off:
  `show_changes = "off"` under `[watch]` and `file_writers = false` under
  `[detect]` in the agent's config. See
  [What changed in a file](docs/RULES.md#what-changed-in-a-file).
- **Choose which alerts go where.** A notifier can take or leave alerts by rule and by
  host: `also_rules`, `only_rules`, `except_rules`, `only_hosts` and `except_hosts`.
  For example `min_severity = "critical"` with `also_rules = ["auth.guessed_login"]`
  sends a guessed SSH password to your phone without every other high alert. Without
  these settings nothing changes. That a host was cut off, or that cutting it off
  failed, is always told.
  `tripvex-server check-config` now prints who is told of what. See
  [Which alerts go where](docs/OPERATIONS.md#which-alerts-go-where).

### Changed

- The database gets new columns (schema version 12). To go back to an earlier
  version you need the copy from before the upgrade: see
  [Rolling back](docs/OPERATIONS.md#rolling-back). An older agent does not start
  with the new settings (`show_changes`, `file_writers`) in its config: take them
  out before you go back.

### Fixed

- `tripvex-agent disarm` said "It is still isolated" of a host whose isolation was on
  record but not in force. Now it says that instead.
- When somebody ran `disarm` while the host was about to act, the finding was missing
  from the list that `tripvex-agent arm` shows.

## [0.6.5] - 2026-12-31

Upgrade the agents. The server needs no upgrade for this.

**When you upgrade**

- On Linux with systemd, `systemctl status tripvex-agent-boot` should then say
  `active (exited)`. If the unit is not there, or did not run, the host has an agent
  unit that does not start it: run `tripvex-agent install` again where only the program
  was replaced, and if you keep a `tripvex-agent.service` of your own, add what the new
  one says about `tripvex-agent-boot` and deploy that unit as well. (The Ansible and
  Puppet examples do.)
- An agent that is started by hand, with a configuration of its own such as
  `/opt/tvx/agent.toml`, has no service and is not running after a restart. To make it
  one, run `tripvex-agent install --config /opt/tvx/agent.toml` and then stop the one
  you started. Without `--config` the new service would have an empty configuration.
- A web application is critical for `proc.service_shell` only if the system starts it. If
  yours runs under an ordinary account, look whether it is started from a login, with
  `su`, in a container without root, or without systemd: a break-in through it would now
  raise an alert and not isolate the host. The same holds under an account of the system,
  such as `www-data` or `tomcat`, if it is started with `sudo -u` from a login, or by a job
  scheduler or a CI runner. A systemd unit with `User=` keeps the isolation
  ([which programs count](docs/RULES.md#which-programs-count-as-a-service)).

### Security

- `proc.service_shell` is stricter about what counts as a service: it looks at the program
  that runs and at who started it. Upgrade soon where people have accounts on a host that
  is set to isolate. With `response.min_severity = "high"`, read
  [what remains](docs/RULES.md#which-programs-count-as-a-service).
- Linux: an isolation stays in force when other programs change the firewall. Where
  `nftables` is available (kernel 4.18 or newer) the agent blocks traffic there as well,
  and it looks every 5 seconds whether the isolation still holds. If not, it puts it back
  and raises `agent.isolation_undone`, or `response.failed` if it can't. The dashboard
  shows a host as contained only while it is
  ([details](docs/RESPONSE.md#an-isolated-host-stays-isolated)).
- Linux: an isolated host that is restarted is cut off again before its network comes up,
  by the new service `tripvex-agent-boot`.

### Fixed

- `tripvex-agent release` names a firewall rule that it could not remove, and how to remove
  it by hand, and exits with an error. The host counts as isolated until the rule is gone.
  The same holds for a release from the dashboard.
- An isolated host keeps its network interfaces when the firewall tool gives no answer for
  a while: its rules still hold, and the server can still release it. The agent raises
  `response.failed` (high) if it can't check them for a minute. Where the interfaces had to
  be taken down because the firewall failed, they come up again once it works and cuts the
  host off.
- Windows: a release without the saved firewall policy keeps the host on record as isolated
  while Tripvex's rules are still there, and says how to remove them.
- An alert about the agent itself no longer says that it was found during the start-up scan.
- An entry in `allow.service_shells` also holds for processes of the service that have a
  name of their own, as Samba 4.22 gives them (`smbd[192.0.2.10]`).
- Server: failed containments on two hosts at the same time are no longer announced as one
  attack that spreads.

## [0.6.4] - 2026-12-30

Only the agent changes. The server needs no upgrade.

### Fixed

- `net.backdoor_port` and `net.new_listener` report a port again when it opens after
  it was closed for a while: 10 minutes for a backdoor port (4444, 31337, ...), 26
  hours for any other. Until now the agent reported each port once and never again,
  so a backdoor that came back on the same port raised no alert. Ports of the
  baseline stay known, and so does the port of a service that restarts
  ([Network](docs/RULES.md#network)).

  This matters only where these rules are on: with `detect.profile = "extended"`, or
  switched on one by one. Before you upgrade such a host, look at what is listening
  on it and in its containers: ports that the agent already knew and that are open at
  the first start count as the host's own from then on, and those that are closed are
  forgotten like any other. If a service of yours uses a backdoor port, put it in
  `allow.listen_ports`. Otherwise, with `response.min_severity = "high"`, an armed host
  is isolated when that service comes back after more than 10 minutes.

## [0.6.3] - 2026-12-30

Only the server changes. Upgrade it if a notifier's `min_severity` is above what
your hosts isolate themselves for. The agents need no upgrade.

### Added

- `deploy/gcp/deploy.sh` adds your notifiers (`~/tvx-gcp/notifiers.toml`) to the
  server's settings, so that an upgrade keeps them, and says when there are none.
  An upgrade with invalid settings stops before it changes anything.

### Changed

- Every notifier now says when Tripvex isolates a host or shuts it down, also
  when the finding is below the notifier's `min_severity`. Until now a host with
  `response.min_severity = "high"` could cut itself off without a message from a
  notifier set to `critical`. Nothing changes for a notifier whose `phases` leave
  out `"action"`, or for dry runs.

## [0.6.2] - 2026-12-30

For those who run two or more servers. Nothing is urgent with one.

Upgrade all servers, one soon after the other, and then the agents: the fix for
clocks that differ works once each server has it, and a host is isolated sooner
when its agent has it. If the database's clock is more than a minute off, put it
right before you upgrade the first server ([Upgrades](docs/OPERATIONS.md#6-upgrades)).

### Added

- The server's log says when its machine's clock and the database's are 30
  seconds or more apart, and `/metrics` has the difference
  (`tripvex_clock_difference_seconds`). See
  [Clocks](docs/OPERATIONS.md#clocks).

### Changed

- Servers on PostgreSQL go by the database's clock for everything they store:
  incident times, the audit log, who was seen when. With SQLite nothing changes.
- No old incident or audit entry is deleted while a server's clock and the
  database's are more than 10 minutes apart. A server that started with a clock
  months ahead deleted everything that looked old by it.

### Fixed

- Two servers whose clocks differ no longer get in each other's way. About four
  minutes apart, one reported healthy hosts as silent, and notifications went out
  twice. Smaller differences could hold back notifications and account lockouts,
  let a release undo a newer isolation, or have one refused because "the host
  isolated itself again" when it had not.
- When the database moves to a machine whose clock is ahead, or a server's clock
  is set ahead, no healthy host is called silent: the servers wait until the
  hosts had time to report by the new time. When its clock is behind, the
  notifications and account lockouts that are waiting are not held back by it.
- A server whose clock is more than 10 minutes off still takes the agents' calls
  if the database's clock is right. It refused them all, which showed only once
  the other server was gone.
- After a server's clock was set back, blocking an agent or resetting its key
  takes effect within seconds again, not when the clock has caught up.
- A host is isolated sooner when its first server does not answer: about 3
  seconds after detection instead of 34 with the AI review on, if the second
  server answers. The agent gives a server that is not there 2 seconds instead of
  5 while it has another one, remembers it for the next calls, and leaves time to
  ask the second server for the review, which it never got to before.
- An alert that one server refuses for good (a proxy's size limit, for example)
  is kept while another one could not be asked, and the rest of its incident is
  sent all the same. It was dropped, or held up the rest, depending on the order
  of the servers.
- A slow name lookup no longer uses up the time for the call itself.

## [0.6.1] - 2026-12-29

### Fixed

- A host you released while its agent hung stays released, also if the agent
  hung for more than a day and goes on only while it is being stopped. In 0.6.0
  the next start isolated the host again.
- An account that several incidents had locked is unlocked when the last of them
  ends, also after a release during which the agent hung. In 0.6.0 it could stay
  locked until you ran `tripvex-agent release` again.
- An account you lock by hand after a release stays locked. If the agent hung
  during the release, it unlocked the account once more when it went on.

## [0.6.0] - 2026-12-29

### Added

- The agent says when it watches a path only in part. It looks at up to 2,000
  entries of a directory or a pattern such as `/home/*`, and until now it did
  not say that there were more. The path is now named in the agent's log, in
  `tripvex-agent check`, on the dashboard's Agents tab and as `partly_watched` in
  the API. See
  [Directories with very many entries](docs/RULES.md#directories-with-very-many-entries).
- The database gets a new column for this (schema version 11). To go back to an
  earlier version you need the copy from before the upgrade: see
  [Rolling back](docs/OPERATIONS.md#rolling-back).

### Changed

- `tripvex-agent release` lists the incidents and accounts it is about to
  release, and asks. It releases everything that holds the host, also an
  isolation newer than the one you looked into. If the host isolates itself
  again before you answer, nothing is released and it asks again. **Scripts need
  `--yes`**: without it and without a terminal the command releases nothing and
  fails.
- A release from the dashboard waits an hour for a host that does not report,
  then it is given up and shown as not carried out. Until now it waited without
  limit, and reconnected the host whenever it came back. The dashboard and the
  API (`expires_ts`) say until when it waits. An agent whose `heartbeat_secs` is
  above 1800 may miss a release, and says so in its log when it starts.

### Fixed

- A path listed in `files` under `[watch]`, with the rule `fim.watched` turned on,
  is now reported in every profile. If a built-in rule that is off in the default profile
  covered it too, such as `/etc/ssh/sshd_config` or a file in `/etc/cron.d`, a
  change to it went unreported.

## [0.5.3] - 2026-12-29

### Fixed

- On CentOS 5 the agent of 0.5.2 keeps one processor busy all the time. It still
  detects and reports as usual. The thread that looks up package updates now
  only runs while there is something to look up. Other systems have a newer
  kernel and are not affected.

## [0.5.2] - 2026-12-29

### Added

- `deploy/gcp-ha`: scripts that set up two servers in two Google Cloud regions
  on one PostgreSQL database that is copied synchronously to both, for a
  rehearsal: they run failure tests against them and delete everything again.
  The same setup runs in local containers. See
  [its guide](deploy/gcp-ha/README.md).

### Fixed

- An automatic update of `sudo` (or of another program that
  `fim.system_binary` watches) no longer isolates a host whose
  `response.min_severity` is `high`. If the new file is exactly what dpkg, rpm
  or pacman has on record, with the same owner and permissions as before, the
  finding is now medium and names the package. Any other change is rated high as
  before. The finding is sent when that has been looked up, usually within a
  second or two. See [Package updates](docs/RULES.md#package-updates).
- `/readyz` answered 200 although the database's disk was full and no incident
  could be stored: with PostgreSQL for minutes, with SQLite for some seconds. It
  now also asks for room on that disk, and answers 503 within about ten seconds.
  Agents keep their incidents meanwhile and send them later, as before.
- With PostgreSQL, the log said only `database: db error` or `error connecting
  to server`. It now says what happened, such as `No space left on device`.
- A server that isn't ready no longer reports agents as silent, also not right
  after a start. A load balancer sends such a server no agents, so all of them
  would have looked silent.
- Approving or rejecting an enrollment while the database fails answers 500 and
  logs the reason. It answered 409, as if the request were at fault.

## [0.5.1] - 2026-12-29

### Fixed

- A release that a host didn't answer (its agent restarted at that moment, or
  the connection broke) was sent again ten minutes later. By then it could undo
  a newer isolation and unlock the accounts locked with it, and until then the
  host couldn't be released from the dashboard. A release is now sent again only
  for 90 seconds. After that the dashboard says that there was no answer, and
  you can release the host again. The server needs the update for this; if
  several servers share a database, update all of them, because one that is
  still on 0.5.0 sends the releases it handed out again.
- A release from the dashboard no longer undoes an isolation that is newer than
  the release. This could happen when the release waited for a host that was
  away, when the host isolated itself while it couldn't reach a server, or when
  the release arrived while the agent was isolating the host for something else.
  Such a release is now not carried out, and the dashboard names the newer
  incident. (Update both the server and the agent: each does a part of this.)
- A release that only partly worked is reported as failed, also when the host
  receives it a second time. (Needs the update of the agent.)
- The agent carries out a release as soon as it receives it, not after its next
  pass. If the server doesn't answer when the agent reports the result, the
  agent tries again for a minute.
- A release that was asked for while the agent was being stopped or the host
  restarted waits until the agent is back. Before, the stopping agent's last
  message could fetch it, and it got lost.
- After a release, the Agents tab could show the host as isolated for up to
  another minute.
- After the server's clock was set back, releases and account locks waited
  until the clock had reached the old time again.
- When more than 20 commands were waiting for a host, the rest, possibly with a
  release among them, waited for up to ten more minutes.
- A Proxmox VE node no longer isolates itself when its web service starts and
  removes a repeated key from root's `authorized_keys`. On every host,
  `fim.authorized_keys` ignores a rewrite that only removes repeated keys. A key
  that is added, removed or changed is reported as before.
- `log.truncated` no longer reports systemd's journal making room as tampering
  when the clock was set back at boot (common on virtual machines), after a
  crash, or when a busy host fills its whole journal within an hour. If you
  lowered `response.min_severity` to `high`, this could isolate a host.
- `log.truncated` missed a deleted journal when a new journal file got its place
  on the disk (its inode), as after `rm -rf /var/log/journal/*` and a restart of
  journald on ext4.

### Security

- A local user who put a link to a device in place of their `authorized_keys` at
  the right moment could make the agent open the device as root. On Linux 3.6
  and later the agent now checks what it has before it opens it.

## [0.5.0] - 2026-12-28

**Read before upgrading.** Upgrade the server first, then the agents, and take
a backup of the database and `/etc/tripvex` before you start.

- Agents that were already acting (the alert-only period was over) stay armed.
  Every other host now only alerts until you run `tripvex-agent arm` on it.
  `arming = "auto"` in `[response]` brings the old behaviour back.
- An application that runs commands through a shell (`exec()`, image
  conversion, PDF export) still isolates an armed web server. Look for
  `proc.service_shell` incidents first, and allow the commands you know with
  `[[allow.service_shells]]`.
- Windows and macOS agents without a `response.action` line go from isolating
  to alerting. To keep isolation, add `action = "isolate"` before you upgrade.
  If you add it later, also run `tripvex-agent arm` on the host.
- An agent on the Tripvex server's own machine no longer contains it. Set
  `action = "alert"` by hand on proxies, load balancers and database hosts the
  server depends on: the agent can't recognise those.
- After 5 hosts in an hour were contained only for a routine admin change,
  further hosts with only such findings alert but stay connected. Treat
  `fleet.containment_held` as urgent.
- Where you set `response.min_severity = "high"`, new rules can isolate or shut
  down an armed Linux host: `auth.guessed_login`, `proc.kills_rivals` and
  `proc.suid_crash`; in the extended profile also `proc.piped_shell`,
  `proc.service_dropped_exe`, `proc.hidden_exe`, and `proc.lolbin` for more
  commands, such as an installer run as `curl ... | sudo bash`. To only be
  alerted by one of them, lower it, for example
  `[rules."auth.guessed_login"]` with `severity = "medium"`.
- On Linux `auth.bruteforce_success` now reports only logins with a password, and
  one that looks guessed arrives as `auth.guessed_login` instead. Adjust your
  `[rules]` overrides and SIEM filters for it.
- The database moves to schema version 10. A copy of a SQLite database is made
  first, so leave room for it. On PostgreSQL take a `pg_dump`: it is the only
  way back.
- With `enrollment = "open"`, look through the Agents tab for hosts you don't
  know: they count towards the fleet brake after a day. Better, set
  `enrollment = "approval"`.
- On Linux hosts without systemd, run the installer again to get the corrected
  init script, then check with `/etc/init.d/tripvex-agent status`. Stopping or
  restarting can take two minutes while the server is away.
- Running an old install command again for an `http://` server on another
  machine now needs `--allow-http`.
- If `/readyz` is your container's liveness probe, use `/healthz` instead:
  `/readyz` now also fails on a full disk.
- To go back to 0.4, see [Compatibility](docs/COMPATIBILITY.md). 0.4 refuses
  settings it doesn't know and arms by the calendar.

### Added

- `[crowdsec]` on the server bans the attacker's address in CrowdSec when a
  host was contained, so that it cannot try the others. Off by default, and
  needs `server.public_url`. Private addresses, the networks you list in
  `never_ban`, the addresses operators and agents connect from, and CrowdSec's
  allowlists are never banned. Tripvex does not know your public office, VPN
  and server addresses: put them into `never_ban`. Bans end by themselves (4
  hours) and are capped per hour. A guessed login alone bans no one unless you
  set `ban_without_containment`. The incident shows them with an **Unban**
  button (`POST /api/v1/incidents/{id}/unban-addresses`), a ban that failed
  raises `crowdsec.ban_failed` (high), and `tripvex-server test-crowdsec`
  checks the connection. See [CROWDSEC.md](docs/CROWDSEC.md).
- `tripvex-agent arm` and `tripvex-agent disarm`. `arm` first lists what would
  have isolated or shut down this host so far, how isolation would work on it,
  and which accounts are never locked. It asks before going on when the list is
  not empty (`--yes` for scripts). `disarm` makes a host alert only again until
  the next `arm`. Both are reported to the server (`agent.armed` low,
  `agent.disarmed` medium), and the dashboard shows which hosts are armed.
- `tripvex-agent install` and `install.sh agent` take `--ca-file` for a server
  with a certificate of your own, `--replace-config` to write a new
  configuration (the old one is kept), and `--allow-http`.
- `auth.guessed_login` (high, on by default, Linux): an address that failed to
  log in as several accounts, or was banned by fail2ban or CrowdSec after many
  failures, then got in with a password. Like every high finding it contains
  the host only where `response.min_severity` was lowered to `high`.
- `auth.login_from_banned` (medium, extended profile, Linux): a password login
  from an address that was banned within the last day. Often the same person
  after a lockout.
- High and critical findings about a process in an SSH session name the address
  the session came from (`session_source`, Linux).
- `[[allow.service_shells]]` names the commands an application is known to run
  through a shell, exactly or by prefix. The alert shows the entry to paste.
  Linux only. Rule `proc.service_shell_allowed` (low) records their use.
- The fleet brake (`[fleet_brake]` on the server): a new administrator, sudoers
  change or SSH key pushed to many hosts at once cuts off at most 5 of them an
  hour, and one critical alarm lists the others. A host with any other
  critical finding is contained as before.
- Limits per agent (`[limits]` on the server): 300 new incidents and 100 MB an
  hour. The agent keeps what is refused and sends it again, part of each limit
  is kept for high and critical incidents, and one `agent.flooding` alarm an
  hour names the host.
- `agent.alerts_dropped` (high) says how many alerts an agent had to give up
  because more than 500 were waiting. It never contains the host.
- Rule `proc.kills_rivals` (high, on by default, Linux): one process kills 3 or
  more different known miners and bots by name within 30 seconds.
- Rule `proc.suid_crash` (on by default, Linux, needs kernel audit): a setuid
  program such as `su` or `sudo` crashed for a user who is not root. One crash
  is only logged (low); 3 within a minute are high. Like `proc.kills_rivals`, it
  contains a host only where `response.min_severity` was lowered to `high`.
- Rule `proc.piped_shell` (high, extended profile, Linux): a download or decoded
  data piped into a shell or interpreter, found by the pipe itself, so also when
  typed at a prompt or run inside a script.
- Rule `proc.service_dropped_exe` (high, extended profile, Linux): a network
  service runs a program or script from a temp directory, with or without a
  shell.
- Rule `proc.hidden_exe` (high, extended profile, Linux): a program with a hidden
  name or directory among the system's own files.
- `proc.lolbin` also finds `| /bin/sh`, `| sudo bash`, `| env bash`, downloads
  piped into Python, Perl, Ruby or PHP, `base64 --decode`, `openssl` and `xxd`
  as decoders, and `sh <(curl ...)`.
- `tripvex-server restore --from <file>` puts a SQLite backup back. It refuses
  while a server is running, checks the backup, and keeps the database it
  replaces.
- Before an upgrade changes the layout of a SQLite database, the server writes
  a copy next to it and keeps the last three.
- Connection limits and timeouts on the server: `max_connections`,
  `max_connections_per_address`, `header_timeout_secs`, `idle_timeout_secs`,
  with metrics for each.
- Releases are signed: every binary, package, `SHA256SUMS` and the container
  image has a build provenance attestation. `install.sh` checks it when the
  GitHub CLI is installed; `TRIPVEX_REQUIRE_ATTESTATION=1` makes that
  mandatory. [SECURITY.md](SECURITY.md) shows how to verify by hand.
- The server's container image can be pulled without signing in, is published
  for arm64 as well as amd64, and is tagged both `vX.Y.Z` and `X.Y.Z`.
- End-to-end tests of upgrading from the last release and going back, on SQLite
  and PostgreSQL, and of losing one of two servers or the PostgreSQL primary.
  They run on every change, and a release waits for them.
- [What stays compatible](docs/COMPATIBILITY.md) between versions, and
  [the soak](docs/SOAK.md): how to measure false alarms on real hosts. The soak
  has not been run yet.
- `response.contain_hypervisor = false` makes the agent on a Proxmox VE node only
  alert. Without it a node is contained like any other host, as before, which
  can cut off its guests and its cluster: see
  [Proxmox VE](docs/RESPONSE.md#proxmox-ve).
- Test lab: NixOS and Proxmox VE targets on Hyper-V, CrowdSec on the monitor,
  and scenarios for guessed logins and banned addresses (20), bans in CrowdSec
  (21) and droppers (22). `TVX_LAB_HOSTS` limits `labctl` to some of the hosts.

### Changed

- A new host only alerts until someone arms it. It no longer arms by itself
  after 14 days; from then on it says so in its log every day.
- Windows and macOS agents only alert by default.
- `auth.bruteforce_success` on Linux fires only for logins with a password. A
  login with a key after failures from the same address is no longer reported:
  a key is not guessed.
- Wrong passwords that go through PAM's conversation (`keyboard-interactive`)
  are counted from the first one. The only line read before is one that sshd
  writes for existing accounts after several failures on one connection.
- The packaged `server.toml` sets `enrollment = "approval"` and
  `agent_auth = "per_agent"`. Existing files keep their meaning; a server with
  open enrollment warns at start. After `agent-key reset`, the host's next
  enrollment always waits for `tripvex-server agent approve`.
- Notifications take turns by host, so a host with thousands waiting delays the
  alerts of others by a few places at most. Every incident still notifies on its
  own.
- Alerts waiting on a host are sent most severe first. An agent that has to give
  some up gives up the least severe, not the oldest. When the server refuses its
  calls for being too many, it waits as long as the server asks and still sends
  the more severe ones.
- A report the server refuses for that reason no longer holds containment, also
  with `review_unreachable = "hold"`.
- For agents on the shared token, the limits count per agent and address, so
  someone else with the token can't use up a real host's budget.
- A notifier that answers 429 is left alone for as long as it asks, without
  using up delivery attempts or holding up others. After a whole day of
  refusals, notifications older than a day are recorded as failed.
- `/readyz` fails when the database takes no writes. systemd restarts the
  server only when it hangs, not when the disk is full.
- Where the kernel reports no process events, the agent learns of process
  starts from fanotify. It sees short-lived processes it missed before, so
  expect more findings on such hosts.
- A shell that ended before its command could be read is judged by the programs
  it ran, and the alert shows them. It is high instead of critical when those
  are all named in the service's `allow.service_shells` entries, or are only the
  mail program under PHP or Apache. Kernels before 5.0 don't report programs:
  there it is high when PHP or Apache started it, or the service has entries.
- The `.deb` packages no longer make `dpkg` ask about an edited `agent.toml` or
  `server.toml`, which stopped unattended upgrades half way. The example is now
  in `/usr/share/tripvex-agent` and `/usr/share/tripvex-server`.
- GCP deployment: at most 10 backups are kept, on the VM and in the bucket: the
  latest 3, and one a day for the 7 days before. `deploy.sh` brings this to the
  VM; for the bucket run `deploy/gcp/backup-retention.sh --run` (without `--run`
  it only shows what it would delete). The VM still can't delete backups.
- A fix released for an older version isn't marked as the latest release, so
  `install.sh` doesn't take newer installations back to it.
- The first-deployment guide uses TLS from the first step, approves each agent,
  and arms by hand. New configurations for an `http://` server on another
  machine need `--allow-http`.
- The false-alarm report lists at most 200 rules. The totals still count every
  incident.

### Fixed

- Running the install command again reset `agent.toml` to defaults, so a host
  set to alert only went back to isolating. The file is now kept, and running
  the same command again is the way to upgrade.
- Copying a backup over `tripvex.db`, as the documentation said to, could be
  undone by a leftover `-wal` file or damage the database. Use
  `tripvex-server restore`.
- PHP's `mail()` isolated an armed web server.
- `proc.lolbin` took `curl ... | sha256sum` (also `| shuf`, and `|| sh`) for a
  download piped into a shell.
- Web shells of services with a private `/tmp` (Apache on Debian) were missed
  where the agent relies on fanotify alone.
- One very large entry in the systemd journal stopped the login checks for good.
- A wrong clock at start could arm a host too early, leave an armed one waiting,
  or suppress containment.
- A damaged or deleted state file is reported even if the agent is stopped
  first.
- One alert the server can't take no longer blocks the others waiting on that
  host.
- After a database outage of some minutes, the server could report every agent
  as offline.
- Linux hosts without systemd: an upgrade could leave the host without a running
  agent although the installer reported success.
- macOS: the agent starts at every boot, and installing over an unfinished
  config no longer stops the running one.
- `install.sh` works where `/tmp` is mounted `noexec`, and
  `sudo tripvex-agent` works on RHEL, Rocky and AlmaLinux.
- A backup on a file system that can't sync a directory no longer reports a
  failure after writing the file.
- The agent on the Tripvex server's own machine could isolate it, which cut off
  every other host.
- On Proxmox VE nodes, losing or regaining quorum changed the mode of root's
  `authorized_keys`, and a restart of the cluster file system could make it
  seem deleted. Both were critical and could isolate an armed node, or one node
  of a small cluster after the other. Changed keys are still critical.
  `/etc/cron.d/vzdump` was reported as changed in the same way (`fim.cron`,
  medium).
- `pct exec` and `pct enter` on Proxmox VE, and `lxc-attach` elsewhere, were
  reported as `proc.fileless`.
- After a PostgreSQL failover, connections to the old, now read-only, database
  failed until a restart.
- A signal that arrived while the agent or the server waited for an answer made
  the call fail (a false "heartbeat failed" in the agent's log).
- Where the agent relies on fanotify alone (containers, WSL), it missed a program
  that ran from memory, or from a disk mounted after the agent started, when the
  process had been another program just before.
- `tripvex-agent check` answered from the defaults when `agent.toml` had an
  error in it. It now names the error.
- A log line longer than 1 MiB stopped the agent from reading that log.
- Upgrading the server's `.deb` with `install.sh` stopped at a question about
  an edited `server.toml`.
- Test lab: the dry-run scenario failed at times because it read the incident
  before the agent's last call; releasing the Windows VM could hang the run for
  good; cleanup steps stopped halfway and left test files and processes
  behind; and the agent's configuration, which holds the agent token, was
  readable by every user of the lab VMs. For a lab provisioned earlier, run
  `chmod 600 /opt/tvx/agent.toml` on each Linux target.

### Security

- One harmless change pushed to every host can no longer isolate the fleet.
- One compromised host can no longer hold up everyone's alerts or fill the
  database without limit. Everything an agent sends is cut to documented sizes.
- Clients that open connections and send slowly or nothing can no longer tie up
  the server.
- Whoever has the agent token can no longer take over an agent id after its key
  was reset, or fill the list of waiting enrollments.
- A local user can't switch containment off by starting the installed
  `tripvex-server`, nor can someone who controls DNS or DHCP by pointing the
  server's address at the host.
- Where logins are read from the journal, a local user could forge them with a
  program named `sshd`. Only entries of an `sshd` run by root count now.
- A command logged by `sudo`, or a user name logged by a mail or FTP server,
  could pass for a login or a failed login by `sshd` when it quoted such a line.
- A local user could keep the agent busy for minutes with a shell that had a
  huge environment.
- The agent's memory for failed logins, process starts and audit events is
  bounded, and password guessing is still reported during a flood.
- A damaged state file leaves a host unarmed and is reported to the server.
- Backups are readable by their owner only.
- Everything the build uses is pinned to a commit, digest or hash, and each CI
  job has only the permissions it needs.

## [0.4.4] - 2026-12-26

### Fixed

- `fim.pam` was high for the temporary files package tools put in `/etc/pam.d`
  for a moment (`sudo.dpkg-new`, and `common-auth.pam-new` from Debian's
  `pam-auth-update`), so a routine `sudo` update isolated hosts set to contain
  at high. Those files, and the versions package tools set aside (`.rpmnew`,
  `.pacnew`), are now reported at medium, unless another file in the directory
  mentions them. A changed PAM file is still high.
- `kernel.module_hidden` (extended profile) took modules unloaded while auditd
  was stopped for hidden ones, where the agent reads auditd's log (CentOS 6
  and 7). Shutting down CentOS 6 stops auditd and then unloads the firewall's
  modules, so the host was isolated at its next start. A module that goes
  missing while audit is interrupted is now reported at medium; otherwise it
  is still critical.
- On macOS, `install` left `/usr/local/sbin/tripvex-agent` owned by the user
  who had downloaded it, although root runs it: any program of that user could
  replace it and become root. The installed binary now always belongs to root,
  and `install` stops if it cannot make it so. On a Mac with an earlier
  version, run `sudo chown root:wheel /usr/local/sbin/tripvex-agent` or
  install again.
- On Windows, a host isolated a second time before it was released (a new
  critical finding after `response.cooldown_secs`) saved the isolated firewall
  policy over the original, so `release` reported success and left the host
  cut off. The original policy is now kept until it is restored. A release that
  could not restore it says so and can be tried again; for a backup that an
  earlier version overwrote, it says how to reconnect the host.
- The Windows agent did not start on a Windows without the Visual C++ runtime,
  such as a fresh install: it exited with 0xC0000135 and no message, and so
  did `install`. The runtime is now built into the `.exe`.
- `fim.ld_preload` was high for the temporary file a libc upgrade puts in
  `/etc/ld.so.conf.d` for a moment (`x86_64-linux-gnu.conf.dpkg-new`), so a
  routine `apt upgrade` isolated hosts set to contain at high. Files there
  that no `include` in `ld.so.conf` matches are now reported at medium: the
  linker does not read them. A file it does read is still high.

## [0.4.3] - 2026-12-25

### Added

- `install.sh`: one-command install of the agent or server from a GitHub
  release, checked against its `SHA256SUMS`.
- `CONTRIBUTING.md`, this changelog, and issue and pull request templates.
- Release automation: the Release PR workflow (`scripts/release.sh`)
  bumps the version and rolls this changelog forward, and merging it tags
  and publishes the release, with this changelog's section as its notes.
- `THIRD_PARTY_NOTICES.md`: the licenses of every crate in the binaries.
- CI checks dependencies with cargo-deny (advisories, licenses, banned
  crates, sources); CodeQL and weekly mutation testing workflows.
- README showcases: five real runs (code run through a web app, a fleet-wide
  account lockout, a backdoor grouped across three hosts, a stolen decoy AWS
  key, and release from the Agents tab).
- `examples/`: configurations for a small fleet, PostgreSQL HA and an
  alert-only rollout, and agent deployment with Puppet and Ansible.
- `docs/GETTING-STARTED.md`, `docs/FAQ.md`, `DISCLAIMER.md` and `AGENTS.md`
  (instructions for coding agents).
- Test lab: Debian 12 and 13, Fedora 45 and Arch Linux targets on Hyper-V.
  Agent 0.4.2 passed every on-host scenario on Debian and Arch; on Fedora, the
  three that need kernel audit are skipped (see below).

### Changed

- README: the Linux agent is marked stable and the macOS and Windows agents
  alpha, and a new Known gaps section lists what is untested or not built.
- Docs: Debian 12 and 13, Fedora and Arch are listed as tested. On Fedora the
  default audit rule `-a task,never` stops the kernel events the agent uses
  (ptrace, very short-lived listeners and modules); `docs/RULES.md` says how
  to remove it.
- The server reads PEM CA files with `rustls-pki-types` instead of the
  unmaintained `rustls-pemfile` (RUSTSEC-2025-0134).
- Dependencies: rustls 0.23.49, tokio 1.54.2, serde 1.0.230 and postgres
  0.19.15. TLS still uses the ring crypto provider, which rustls now marks
  deprecated because it has no post-quantum key exchange. TLS connections now
  agree their keys with P-384 instead of X25519. Agents and servers on 0.4.2
  and 0.4.3 still connect to each other; a 0.4.2 agent takes one more round
  trip per connection to a 0.4.3 server.
- Dependencies: sha2 0.11 and hmac 0.13. Request signatures and file hashes
  are the same as before, so old and new agents and servers work together.
- Dependencies: toml 1.2 (existing configuration files read the same),
  tower-http 0.7 and, on Windows, windows-sys 0.61. The server container image
  is built with Rust 1.99.

### Fixed

- A package upgrade could cut a host off the network with the default
  settings. Two causes:
  - `fim.sudoers` was critical for the temporary files dpkg puts in
    `/etc/sudoers.d` for a moment (`README.dpkg-new`). sudo does not read files
    whose names contain a dot or end in `~` (also `.rpmnew`, `.rpmsave` and
    editor backups); they are now reported at medium, unless an `@include`
    could make sudo read them.
  - `proc.service_shell` took a package's own script for the web server it is
    named after (`nginx-common.postinst`). Shell scripts are no longer counted
    as the service, unless listed in `detect.service_names`.
- `log.truncated` no longer reports a deleted journal when journald archives a
  file on btrfs (the default on Fedora, common on Arch), where it replaces the
  file with a complete copy.
- On hosts with an old iptables (before 1.4.11, such as CentOS 5 and 6) an
  isolated host was isolated again on every pass, adding another copy of the
  same firewall rule each time. The agent now reads the rule listing that every
  iptables has, and removes the copies
  ([#12](https://github.com/malak333/tripvex/pull/12)).

### Removed

- The `tripvex_notifications_grouped_total` metric: grouping no longer holds
  back notifications, so there is nothing to count. Remove it from Prometheus
  alerts and dashboards.

### Security

- Agent: `log.cleared` no longer contains a host because of words on a command
  line. Any local user, or a remote client of a service that shows client text
  in its process title (PostgreSQL), could cut a host off the network on any
  OS. It now fires only on the events Windows writes when a log was really
  cleared. The commands themselves raise the new `log.clear_attempt`, only on
  Windows and only from `wevtutil`, `wmic`, `cmd` or PowerShell. It is high, so
  it contains a host only if you lowered `response.min_severity` to high. If
  you have an override for `log.cleared`, add the same one for
  `log.clear_attempt` before upgrading.
- Agent: `proc.ransomware_prep` (extended profile) had the same flaw. It is
  critical only when the Windows tool itself runs from its system folder, high
  when a Windows shell has the command on its command line, and ignores the
  words in any other program. It now applies only on Windows.
- Server: every incident now notifies, even when it joins a cross-host group.
  One compromised agent could open a group first and keep the alerts of other
  hosts under attack from being sent. Expect alerts from every host, plus the
  summaries at `correlation.notify_at_hosts`, during an attack on many hosts.
  Restarting or upgrading agents does the same: each host reports
  `agent.stopped` (medium), which is two messages per host with the default
  notifier settings. See `docs/OPERATIONS.md`, section 6.

## [0.4.2] - 2026-12-13

### Added

- The Tripvex logo in the dashboard header and as its favicon, with brand
  files in `docs/brand`
  ([#27](https://github.com/malak333/tripvex/pull/27)).

### Changed

- Licensed under MIT OR Apache-2.0, at your option
  ([#26](https://github.com/malak333/tripvex/pull/26)).

## [0.4.1] - 2026-12-13

### Added

- Dashboard **Agents** tab: each host's server connection, breach and
  isolation status, with a release button
  ([#24](https://github.com/malak333/tripvex/pull/24)).

## [0.4.0] - 2026-12-13

### Added

- **Release host** button in the dashboard's incident view. The isolated
  agent picks up the signed release in its next heartbeat answer and reports
  what it reconnected and unlocked
  ([#19](https://github.com/malak333/tripvex/pull/19)).
- AI analysis with a Claude or ChatGPT key, set from the dashboard
  ([#22](https://github.com/malak333/tripvex/pull/22)).

### Changed

- Account changes made by allowed configuration management (Puppet, Chef,
  Ansible, Salt) are excused like its file changes
  ([#21](https://github.com/malak333/tripvex/pull/21)).

### Security

- Closed four resource and access findings
  ([#20](https://github.com/malak333/tripvex/pull/20)).

## [0.3.1] - 2026-12-06

### Changed

- While a host is isolated, `isolate_allow` hosts reach only the TCP ports in
  `isolate_allow_ports` (default `[22]`, SSH), not every port
  ([#17](https://github.com/malak333/tripvex/pull/17)).
- Production hardening for a single server on SQLite, with a GCP deployment
  ([#16](https://github.com/malak333/tripvex/pull/16)).

## [0.3.0] - 2026-12-04

The first published release.

### Added

- The agent, the server and the shared signed wire protocol, with three API
  calls per incident (`detected`, `evidence`, `action`)
  ([#1](https://github.com/malak333/tripvex/pull/1)).
- Production-ready Linux support: packages, hardened systemd units, isolation
  with iptables or nftables, shutdown, release
  ([#3](https://github.com/malak333/tripvex/pull/3)).
- A multi-VM test lab for breach-response scenarios, with extended rule
  coverage ([#5](https://github.com/malak333/tripvex/pull/5),
  [#6](https://github.com/malak333/tripvex/pull/6)).
- Logins from journald, real-time listeners, module loads and ptrace from
  kernel audit, and support for old kernels back to 2.6.18
  ([#8](https://github.com/malak333/tripvex/pull/8),
  [#10](https://github.com/malak333/tripvex/pull/10)).
- `allow.config_management`, which tells configuration management's file
  changes apart from an attacker's
  ([#11](https://github.com/malak333/tripvex/pull/11)).
- Enrollment approval and `admin_networks`
  ([#13](https://github.com/malak333/tripvex/pull/13)).

### Fixed

- Isolation keeps DHCP working, release keeps network cards that appear late,
  and the DNS decoy listener is tested over UDP
  ([#7](https://github.com/malak333/tripvex/pull/7),
  [#9](https://github.com/malak333/tripvex/pull/9)).

[Unreleased]: https://github.com/malak333/tripvex/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/malak333/tripvex/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/malak333/tripvex/compare/v0.6.5...v0.7.0
[0.6.5]: https://github.com/malak333/tripvex/compare/v0.6.4...v0.6.5
[0.6.4]: https://github.com/malak333/tripvex/compare/v0.6.3...v0.6.4
[0.6.3]: https://github.com/malak333/tripvex/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/malak333/tripvex/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/malak333/tripvex/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/malak333/tripvex/compare/v0.5.3...v0.6.0
[0.5.3]: https://github.com/malak333/tripvex/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/malak333/tripvex/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/malak333/tripvex/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/malak333/tripvex/compare/v0.4.4...v0.5.0
[0.4.4]: https://github.com/malak333/tripvex/compare/v0.4.3...v0.4.4
[0.4.3]: https://github.com/malak333/tripvex/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/malak333/tripvex/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/malak333/tripvex/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/malak333/tripvex/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/malak333/tripvex/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/malak333/tripvex/releases/tag/v0.3.0
