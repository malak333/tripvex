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
- **`extended`**: every rule on this page. It finds more of what an intruder
  does after the first step, and also reports more of what administrators do:
  see [What the extended profile adds](#what-the-extended-profile-adds).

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
| `proc.socket_shell` **HC** | critical | A shell (`sh`, `bash`, `dash`, ...) has a TCP connection it made to another machine as its standard input, output or error. Catches reverse shells however they were started, including `bash -i >& /dev/tcp/...` (whose redirection never appears in a command line), `nc -e`, and python/perl/php one-liners that hand a socket to `/bin/sh`. Connections accepted on a port this host listens on (inetd, socket-activated services) and connections to the host itself are not counted | Linux |
| `proc.service_shell` **HC** | critical (web tier), high (databases and other daemons) | A shell is started by a network service (nginx, apache, php-fpm, IIS `w3wp`, tomcat, ... or mysqld, postgres, redis, ...). A shell script that is only named after a service, such as the `nginx-common.postinst` a package upgrade runs, is not counted as one. Critical only if the program is that of the service, and the system started it: see [below](#which-programs-count-as-a-service). Extend with `detect.service_names`; name commands your application is known to run in `allow.service_shells` (see [below](#applications-that-run-commands)) | all |
| `proc.service_shell_allowed` **HC** | low | A service ran a command named in `allow.service_shells`, or PHP's `mail()` with its default command. Only logged: when the command is first used, then at most once an hour with how often it was used since | Linux |
| `proc.attack_tool` | critical (miners, mimikatz, implants), high (other offensive tools) | Process name matches a known tool, or the command line contains a `stratum+tcp://` mining URL. Extend with `detect.bad_process_names` | all |
| `proc.ransomware_prep` | critical / high | Shadow copies or the backup catalog are being deleted, or Windows recovery is being disabled. Critical when the Windows tool itself runs from its system folder (`vssadmin`, `wmic`, `wbadmin`, `bcdedit`); high when `cmd` or PowerShell has the command on its command line, or a program of that name runs from elsewhere | Windows |
| `proc.lolbin` | high | Built-in tools abused to fetch or run code: encoded PowerShell, `certutil -urlcache`, `mshta http`, `regsvr32 /i:http`, `bitsadmin /transfer`, and in a shell's command line a download or decoded data that is run at once: `curl ... \| sh`, `\| sudo bash`, `\| python3`, `base64 -d \| sh` (also `openssl` and `xxd`), `sh <(curl ...)`. The last is seen only while the shell that was given the line is still running: `bash -c "bash <(curl ...)"` replaces itself at once and is mostly missed, and typed at a prompt it is not seen. Data piped into anything else (`\| sha256sum`, `\| python3 -m json.tool`) is not reported | all |
| `proc.fileless` | high | A process runs from an anonymous in-memory file (`memfd`). Not `runc`, nor `lxc-attach` (Proxmox's `pct exec`) as long as it is a copy of `/usr/bin/lxc-attach`: both do this on purpose | Linux |
| `proc.deleted_exe` | high | A process runs from a binary that was deleted, outside system directories; checked on every pass, so a program that deletes itself after starting is caught too | Linux |
| `proc.suspicious_path` | high (medium for per-user temp on Windows) | A program runs from `/tmp`, `/dev/shm`, `/var/tmp`, `C:\Users\Public`, `C:\Windows\Temp`, the recycle bin, ... | all |
| `proc.piped_shell` | high | The output of `curl`, `wget`, `base64`, `openssl` or `xxd` and the input of a shell or interpreter that runs whatever it reads are the same pipe. Finds `curl ... \| sh` typed at a prompt or inside a script, which no command line shows. Installers do the same (nvm, rustup, Tripvex's own `install.sh`), so read the sender's command line in the evidence. Not seen: a filter in between (`curl ... \| gunzip \| sh`), and a sender that ended before its descriptors were read | Linux |
| `proc.service_dropped_exe` | high | A network service (the ones `proc.service_shell` knows, and `detect.service_names`), or a program it started, runs a program or a script from `/tmp`, `/var/tmp` or `/dev/shm`. Catches a web shell that runs what it dropped without a shell. Applications that unpack a helper and run it look the same (jave2 with ffmpeg, AppImages): add the path of the program or script to `allow.process_paths`. Not seen: a script named without its full path (`python3 x.py` run in `/tmp`) | Linux |
| `proc.hidden_exe` | high | A program with a hidden name, or in a hidden directory, runs from `/usr`, `/bin`, `/sbin`, `/lib*`, `/etc`, `/boot` or `/dev`, such as `/usr/bin/.sshd`. Home directories, `/opt`, `/srv`, `/var`, `/usr/local`, `/usr/src` and the Nix store are left out: harmless programs have such paths there. `/dev/shm` is `proc.suspicious_path`'s | Linux |
| `proc.service_program` | high; medium for programs that are not remarkable by themselves (web tier only) | A network service starts a program without a shell in between. High for what someone new on a machine starts first (`id`, `crontab`, `nc`, ...), a program in an upload folder or among the files the web server hands out where the service itself can write, a script in a temp or upload directory, and an interpreter that gets its program on the command line or through a pipe. `timeout`, `xargs`, `nice` and the like, the dynamic loader and busybox are looked through: the program they start counts. Everything else a web server starts for the first time is reported once, at medium, and is known from then on; what already runs when the agent is first started is known, too. A known tool (`curl`, `wget`, `cp`, `tar`, ...) is reported again when it names a script in a web, upload or temp directory, or saves something from an address that is new. Where the arguments could not be read because the program had already ended, the finding says so and is medium at most, unless the program itself or the place it lies in is the reason. Applications that call `ffmpeg`, `convert` or `git` directly are reported once like this | Linux |
| `proc.new_program` | medium; low in a home directory, but not in hidden folders other than those of known developer tools, for what pip installed, and for `configure` in a source tree | A program runs that was put on this host within the last 10 minutes, wherever it lies, also in `/usr/bin`, and also if it was deleted or renamed after it started. Not reported if a package owns it, if a compiler, build tool or package manager started it, for a package's own scripts and git's hooks, and in temp directories, which are `proc.suspicious_path`'s. Java, Node.js, Python, Perl, Ruby, PHP and .NET count as a build only with a build tool or a project file: what a server or a script writes and starts is reported. Left out are `/nix`, `/gnu` and `/snap`, and in `/run` what container engines, NixOS and removable disks have there. A program that `fim.program_changed` reports as new, too, is one finding, unless you have set a `severity` for one of the two rules. If you replace the agent itself by hand, it is reported like any other program. A package that is installed, used and removed again within seconds is reported, too: its records are gone by the time they are read. Tools from npm, gem, composer and pipx are medium at their first start, once each. A script counts only in containers, where the kernel reports it by its own name; elsewhere scripts are found in the directories that `fim.program_changed` watches. Not seen: a program that is gone within a few thousandths of a second, and where process starts are polled, one that ends or is deleted between two looks. In the system's own directories it is reported once for each time it was written. Elsewhere it is known by its path without the numbers, commits and random ids in it, so the next version in `/opt/app-1.3` or `/srv/app/releases/a3f9c1e` is not reported again. A new Python virtual environment is reported once for each tool started from it | Linux |
| `proc.upload` | medium; low for `ssh`, `scp`, `sftp` and `rsync` | `curl`, `wget`, `nc`, `socat`, `telnet` or `openssl s_client` sends an archive, a database dump or a key, or what `tar`, `gzip`, `mysqldump` and the like write into a pipe. A file is told by its name or by its first bytes, so an archive called `notes.txt` counts. Reported once for each user, program and destination: backups and deployments do the same. Only transfers by these programs are found, not those a script makes itself | Linux |
| `proc.kills_rivals` **HC** | high | Within 30 seconds one process tells `pkill` or `killall` to end 3 or more different known miners and bots (`xmrig`, `xmr-stak`, `minerd`, `cpuminer`, `ccminer`, `ethminer`, `nbminer`, `kinsing`, `kdevtmpfsi`). Mining malware does this first, to have the machine to itself. A clean-up script written after an infection looks the same. Searching for the names (`grep`, `pgrep`, `pkill -0`) does not count. Not seen: `kill` with process ids found some other way, and, where the agent has to poll for processes (`check` says so; many containers), a `pkill` that ended before the next pass. With fanotify alone some are missed too (see Process starts below) | Linux |
| `proc.suid_crash` **HC** | low (one crash), high (3 or more of the same program by the same user within 60 seconds) | A program that runs as root for whoever starts it (`su`, `sudo`, `pkexec`, ...) crashed with SIGILL, SIGTRAP, SIGABRT, SIGBUS or SIGSEGV, started by a user who is not root. Failed attempts to become root through a flaw in it look like this (CVE-2023-4911, for example). So does an update that broke the program, and any user can cause it on purpose, which is why it is never critical. An exploit that crashes nothing is not seen. Needs kernel audit (see below). Kernels before 3.14 (CentOS 5 to 7) don't name the program's file: there a crash counts only if the agent sees the process before it is gone, which it mostly won't. The same goes for programs outside `/usr`, `/bin`, `/sbin` and `/lib*`, and for `/usr/local`: their files may lie on a file server that does not answer, so they are not looked at | Linux |
| `proc.ptrace_attach` | high (the target holds credentials or is pid 1: `sshd`, `sudo`, `su`, `login`, `ssh-agent`, `gpg-agent`, ...; the call writes the target's memory; or the tracer runs from a temp location, memory or a deleted file), medium otherwise | One process attaches to another with ptrace, or reads or writes its memory directly (`process_vm_readv` / `process_vm_writev`): how credentials are lifted from `sshd` or `sudo` and how code is injected. A debugger or profiler (`gdb`, `strace`, `perf`, `py-spy`, ...) on its own user's processes, and any process on its own child, are not reported. Needs kernel audit (see below) | Linux |

`allow.process_names` and `allow.process_paths` exempt known-good software
from every process rule.

The ideas behind `proc.piped_shell`, `proc.kills_rivals`, `proc.hidden_exe`
and `proc.suid_crash` come from the auditd scenarios of the
[CrowdSec hub](https://github.com/crowdsecurity/hub) (MIT license, Copyright
(c) 2025 CrowdSecurity). The rules here are written anew and judge other
things.

### Which programs count as a service

Anybody with an account on a host can start a program and give it any name. So
a name alone never makes `proc.service_shell` critical, and with the default
`response.min_severity` never cuts the host off. The rule looks at the program
that is running, and at who started it:

| The process | Rated |
|---|---|
| The program of a web service (`nginx`, `php-fpm`, gunicorn in Python, Tomcat in Java, ...), started by the system | critical |
| The same, started by somebody with an account: from a login (also with `sudo -u www-data`), `cron`, `at`, `systemd --user`, or a desktop session on Windows | high |
| The same, and it can't be told who started it | high |
| Another program that only has the name of a service, run by the system, or it can't be told by whom | high |
| The same, run by somebody with an account | not reported |
| A program in a place users can write to, such as `/home` or `/tmp` | not reported, unless `detect.service_names` names it |

A shell counts for the nearest web service above it that is beyond doubt. The
reason for a lower rating is in the alert, as `doubt`.

**"Started by the system"** means on Linux that nobody logged in to start it, and
one of these:

- its account is one of the system's: below `UID_MIN` in `/etc/login.defs`,
  usually 1000;
- it belongs to a container that root started: Docker, Kubernetes, containerd,
  podman as root, LXC;
- it belongs to a systemd unit, has no terminal, and nothing but systemd, `su`,
  `sudo` and the like, or a process of the same account is above it.

A unit that runs what people with an account tell it to does not count, whatever
its account. Tripvex knows the usual ones by the name of the unit: cron, SSH, mail
servers, job schedulers, web terminals, VNC and other remote desktops, CI runners.
(A cron job of root's own that starts a program under an account of the system, with
`sudo -u www-data` for example, does count.)
**Any other unit through which people get a shell counts as the system.**

The first process of the service counts, so a php-fpm pool that runs under a
customer's account is the system's. On Windows it means one of the accounts of
the system or of IIS, or a service that Windows itself started. On macOS only the
account counts.

What follows from that:

- A web application that you start by hand from your own login (`nohup`,
  `screen`, `pm2 start`) is rated high, so a break-in through it raises an alert
  and does not cut the host off. Run it as a service: a systemd unit with
  `User=` is enough, if its interpreter is not under `/home` (as with pyenv, uv,
  rbenv or nvm). If it is, name the service in `detect.service_names` as well.
- A unit or init script that changes to an ordinary account with `su` (with or
  without the dash) or `runuser -l` opens a login session for it, and is rated high.
  So is one that runs the application in `screen` or `tmux`. Use `User=`. To check:
  `systemctl status` of the unit must list the application's processes.
- A container without root (rootless podman or Docker, Quadlet under
  `~/.config/containers`) is rated high, because anybody with an account can start
  one. Run it as root's container, or as a systemd unit with `User=`.
- Without systemd (CentOS 6, Alpine), a service that runs under an ordinary
  account is rated high. Under an account of the system it is critical, also when
  somebody starts it with `sudo -u`.
- A service of your own that runs commands for people with an account, under their
  accounts, is not known to this rule. What they start through it can count as
  started by the system.
- Whoever can put a script into a web site can have the web server start a shell, and
  so bring about a critical finding on purpose: a customer on shared hosting with a
  php-fpm pool, or somebody with CGI scripts in their home directory. On such hosts
  set `[rules."proc.service_shell"]` to `severity = "high"` and leave
  `min_severity` at `critical`, or switch off the functions that start commands in
  those pools (`disable_functions` in PHP).
- With `response.min_severity = "high"` the ratings above decide nothing: whoever
  has an account can bring about a finding that isolates the host. Keep it at
  `critical` on hosts with accounts you don't trust, or set
  `[rules."proc.service_shell"]` to `severity = "medium"` there.

### Applications that run commands

Some web applications start a shell in ordinary use: PHP's `exec()`,
`shell_exec()`, `system()` and `popen()`, `subprocess` with `shell=True` in
Python, backticks in Ruby. `proc.service_shell` can't tell these from an
intruder's, so on an armed host **the first one isolates it**. Find them before
arming: they show up as `proc.service_shell` incidents while the agent only
alerts. Exercise the whole application in that time, including uploads,
exports, password mails and scheduled jobs.

For each command the application is known to run, add an entry to the agent's
configuration and restart the agent. The alert's last step shows the entry for
the command it saw, ready to paste:

```toml
[[allow.service_shells]]
service = "php-fpm"                        # also covers php-fpm8.2
command = "/usr/bin/git rev-parse HEAD"    # exactly this command

[[allow.service_shells]]
service = "php-fpm"
command = "/usr/bin/convert "              # this program, with any arguments
match = "prefix"
```

**Add an entry only if you know the application runs that command.** An alert
shows whatever command was run, an intruder's as well. If nobody can explain
it, treat it as an intrusion.

How an entry is judged:

- `service` is the name of the service's process or, where the process has a name of its
  own, of its program: `smbd` also covers Samba's `smbd[192.0.2.10]`.
- By what the shell was given after `-c`, read from the kernel as the shell
  starts. An interactive shell, a shell with other options and a shell running
  a script file never match.
- `exact` (default) means the whole command, character for character.
- With `prefix`, only plain arguments may follow. Anything a shell would act
  on (`;`, `|`, `&`, `$`, backquotes, redirections, wildcards, line breaks and
  other control characters) is still critical. File names quoted the way PHP's
  `escapeshellarg()` does it are accepted, so quote every argument with it.
- A prefix trusts the program with any argument. Don't use one for a program
  that can start others or write files where it's told to (`find`, `tar`,
  `git`, `curl`): put the exact call in a script and allow the script. Shells,
  interpreters without a fixed script, and launchers such as `sudo` and `env`
  are refused.
- A program also reads settings of its own (ImageMagick and git in the home
  directory of their user, for example). An entry trusts those as well: keep
  that directory out of the application's reach.
- Name programs by their full path, in the application too.
- PHP's thread-safe builds (the official Docker images with Apache among them)
  put `cd '<directory>' ; ` before every command. You'll see it in the alert;
  leave it out of the entry.
- A shell started with a variable that can make programs run other code
  (`LD_PRELOAD`, `PHPRC`, `OPENSSL_CONF` and others) never matches, unless the
  service has the same value or it names only system files that the service's
  user can't change. The same goes for a `PATH` with a directory that user can
  write to, and for a shell with a library loaded from such a place. The alert
  says which it was. If the application needs such a variable, set it for the
  service itself.
- Commands longer than 4,096 bytes never match.
- A shell can end before the agent reads its command, within about a
  millisecond. It is then judged by the programs it was seen to run. If those
  are all ones that the service's entries name, or `/usr/sbin/sendmail` from a
  shell PHP or Apache started itself (which is what `mail()` does; on a host
  without that program, `mail()` starts a shell that runs nothing), it is
  reported at high: it alerts, at most once per `alert.dedup_secs`, but
  doesn't contain. If it ran anything else, or nothing, it is critical. What
  one of those programs starts in turn (sendmail hands the message to another
  program) counts too, unless that program was itself started with a listed
  command or the way `mail()` does. The alert shows what it `ran`. An intruder
  can hope for this: a changed variable such as `LD_PRELOAD` can go
  unnoticed in a shell that is over so soon. Don't dismiss these alerts on a
  site that sends no mail at that moment.
  Kernels before 5.0 don't tell which programs a shell ran. There, a shell that
  could not be read is high if the service has entries or if PHP or Apache
  started it itself, and critical otherwise.
- A script you allow should begin with `#!/bin/sh` or `#!/bin/bash`. With
  `#!/usr/bin/env bash` the service has a second shell, which never matches.

An entry covers one shell and no more. What that shell starts is judged by
every rule as before. If a script you allowed runs commands in a shell of its
own, those need entries too.

PHP's `mail()` starts a shell too. Its default command (`/usr/sbin/sendmail -t
-i`, with or without `-i` and one plain `-f` sender address) is known and only
logged. Any other `sendmail_path` or extra parameter needs an entry.

### Planned changes on an armed host

Some things an administrator does look exactly like an intrusion: editing
sudoers, adding an administrator, changing root's `authorized_keys`, trying a
new version of an application that runs commands. On an armed host, disarm it
first:

1. `tripvex-agent disarm`: the agent keeps alerting and contains nothing.
2. Make the change. Wait for its alerts (up to a minute) and check that they
   show your change and nothing else.
3. `tripvex-agent arm`.

Or give the work an end: `tripvex-agent disarm --for 2h`. The host then arms
itself again, also if you forget step 3 ([RESPONSE.md](RESPONSE.md#arming)).
After a plain `disarm` it stays disarmed until someone arms it.

For a change to many hosts, do this on all of them before the first one
changes, or make the change with configuration management named in
`allow.config_management`.

## Network

| Rule | Default | Fires when |
|---|---|---|
| `net.backdoor_port` | high | Something starts listening on a port popular with bind shells and bots: 1337, 4444, 4445, 5555, 6666, 6667, 6697, 9001, 12345, 31337, 54321 |
| `net.new_listener` | medium | Any new non-loopback TCP listener appears after the baseline. Exempt ports with `allow.listen_ports` |
| `net.firewall_off` | medium; low if only single ports were closed before and no command for it was seen, or if there was no firewall to switch off | There were rules that turn away incoming traffic, and none is left for 15 seconds (Linux). An accept for everybody in front of them counts as none left. If a command did it (`iptables -F`, `nft flush ruleset`, `ufw disable`, `systemctl stop firewalld`, a default policy set to accept), the finding names it and who gave it. The rules are read once a minute, and shortly after a program that changes them was started. Where they cannot be read, the command alone is reported. A ban of single addresses is not a firewall. A restart of the firewall, or a script that sets it up again, is not reported, nor are the rules of fail2ban, Docker and other programs that come and go |
| `net.dns_changed` | medium; low for a resolver or a module that came with a package | The host asks a DNS server it has not used before (`/etc/resolv.conf`, systemd-resolved, NetworkManager; Linux). Each server is reported once. A laptop that changes networks reports each network's servers the first time. A server on the host itself (127.0.0.1) is low if a known resolver such as dnsmasq, unbound or systemd-resolved answers there or was installed within the last hour (`resolver`), otherwise medium: look at what listens on port 53. A new module in the `hosts:` line of `/etc/nsswitch.conf` is reported as well (`module`, `file`), low if a package ships it |

On Linux with kernel audit (see below), a listener is reported as it opens,
with the process that opened it, even if it closes again within a second.
Without it, listeners are read every pass (5 seconds) and one that comes and
goes in between is missed. Listeners inside a container are reported only with
kernel audit, when they open while the agent runs.

A port is reported once while it stays open, and stays known while its service
or container restarts. After it has been closed for 10 minutes (a backdoor port)
or 26 hours (any other), or for `alert.dedup_secs` if that is longer, the agent
forgets it and reports it again when it opens. A port that is open in a
container counts as open. If the ports of the containers cannot all be read (there
are very many, for example), no port is forgotten and the agent's log says so.

Ports that were open when the baseline was learned are never forgotten. (Those
open only inside a container are not in the baseline.) Versions up to 0.6.3 did
not note which ports these were. After an upgrade from one of them, the ports
that the agent already knew and that are open at the first start take their
place, also those in containers.

Put a port in `allow.listen_ports` if a service of yours uses one of the
backdoor ports, or opens its port only now and then (a weekly job, for example).
Otherwise it is reported each time it comes back, and with
`response.min_severity = "high"` a backdoor port isolates an armed host. For a
program that opens a different port each time, such as an FTP server in passive
mode, lower the severity of `net.new_listener`.

The agent knows a port by its number only: another program that takes over a
known port is not reported.

## Logins and accounts

| Rule | Default | Fires when | Platforms |
|---|---|---|---|
| `auth.guessed_login` **HC** | high | Someone got in over SSH with a password, from an address that had been guessing. Either it failed with 3 or more accounts within a day, the one that got in among them, and was banned or reached `detect.bruteforce_threshold` failures in 10 minutes; or it was banned and had failed 20 times or more, all for that account or for 3 or more accounts together. A script that keeps failing as someone else behind the same address does not count against a colleague. See [below](#guessed-passwords-and-banned-addresses) | Linux (sshd) |
| `auth.login_from_banned` | medium | Someone got in over SSH with a password from an address that fail2ban or CrowdSec banned within the last day, and it does not look like guessing. Mostly the same person after a lockout | Linux (sshd) |
| `auth.bruteforce_success` | high | A successful login from a source with `detect.bruteforce_threshold` or more failures in the previous 10 minutes. On Linux only logins with a password, and not those reported as `auth.guessed_login` | Linux (sshd), Windows (RDP / network logon) |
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

### Guessed passwords and banned addresses

`auth.guessed_login` and `auth.login_from_banned` compare a login with what the
address did before. They need no settings:

- **Failures.** The agent remembers for a day which accounts each address failed
  to log in as. When an account gets in, its own failures are forgotten, so
  colleagues behind one address who mistype and then get in don't add up. A
  restart of the agent forgets all of them.
- **fail2ban.** Bans by its SSH jails (the name contains `ssh`) are read from
  `/var/log/fail2ban.log`, or from the journal of `fail2ban.service` where
  there is no such file. At start the agent reads back up to a day, and reports
  nothing for it. Bans that go to `/var/log/messages` (EPEL 6) are not read: any
  local user can write there.
- **CrowdSec.** After such a login the agent asks `cscli` about that address, in
  the background. Bans for an SSH scenario and bans made by hand count;
  community and other block lists don't. A ban that Tripvex itself asked for
  counts only for `auth.login_from_banned`. If `cscli` is missing, fails or
  takes more than 10 seconds, there is no answer and no finding.

Logins with a key and logins from `allow.login_sources` are never reported by
these two rules. Neither rule contains the host by default: where logins are
read from a syslog file, a local user can write such lines, and so cause a ban.
With `response.min_severity = "high"`, `auth.guessed_login` does contain it.

**When `auth.guessed_login` fires**, assume that the password is known to
someone else:

1. Cut the login off:
   - **A person's account:** lock it (`usermod -L -e 1 NAME`) and end its
     sessions (`pkill -KILL -u NAME`), or change its password first if you
     can't.
   - **root or a service account: don't run those two commands.** For root they
     end every system process, `sshd` and the agent included, and lock you out
     at the console. Change the password, and turn password logins off in
     `sshd_config` (`PermitRootLogin prohibit-password` for root,
     `PasswordAuthentication no` for all). Then end only that session:
     `ss -tnp` shows the `sshd` processes connected to `source`. If you can't
     tell what else it started, take the host off the network.
2. Ask the owner whether the login was theirs. `failed_accounts` in the evidence
   says how many accounts the address tried: a person rarely fails as three.
3. If it wasn't them, review what the account did since the login: SSH keys,
   accounts, scheduled tasks, `sudo`. Look for `source` on your other hosts.

**When `auth.login_from_banned` fires**, ask the owner whether they were locked
out and tried again. If so, nothing more is needed.

If a shared address (an office, a VPN) keeps raising either rule, you can add it
to `allow.login_sources`. Add every other address people log in from as well:
once that list is not empty, `auth.unknown_source` reports logins from anywhere
else in the extended profile.

### Where a process came from

High and critical findings that name a process (`pid`) carry `session_source`
when the process belongs to an SSH session: the address of the client, taken
from the connection that root's `sshd` accepted, not from anything the session
can write (Linux). It is left out when it can't be told for certain: the process
detached from its session, it runs in a container, it is a network service that
Tripvex knows by name or was started by one, or the session came from the host
itself (`ssh` to its own address). If people reach the host through a jump host,
it is the jump host's address.

## Integrity and persistence

| Rule | Default | Watches |
|---|---|---|
| `honeytoken.tripped` **HC** | critical | A decoy credential file planted by the agent was read, changed or deleted |
| `canary.tripped` **HC** | critical | Paths listed in `watch.canaries`: created, modified or deleted |
| `fim.ld_preload` | critical (`/etc/ld.so.preload`), high (`ld.so.conf*`); medium for files the linker skips | Dynamic linker hooks (Linux). The linker reads only the files in `/etc/ld.so.conf.d` that an `include` in `ld.so.conf` matches, normally `*.conf`. Others, such as the `.dpkg-new` files of a libc upgrade, are reported at medium |
| `fim.authorized_keys` **HC** | critical (root), high (other users) | SSH authorized keys (`authorized_keys`, `authorized_keys2`) of root and of every user who can log in, wherever the home is. Users change their own keys, so theirs page but do not contain the host; set `[rules."fim.authorized_keys"] severity = "critical"` to contain for everyone. A home that appears with keys in it is reported too. On a Proxmox VE node, where root's file is on the cluster file system, the mode change that comes with losing or regaining quorum is not reported. A rewrite that only removes repeated keys is not reported either, on any host: the same keys with the same options stay, in the same order. Adding a key is always reported, also one that is already there |
| `fim.sudoers` **HC** | critical; medium for files sudo skips | `/etc/sudoers`, `/etc/sudoers.d`. sudo does not read files in `sudoers.d` whose names contain a dot or end in `~`, which package upgrades and editors use for temporary files (`README.dpkg-new`): those are reported but do not contain the host, unless an `@include` could make sudo read them or there is no `/etc/sudoers` to tell |
| `fim.sshd_config` | high | SSH daemon configuration |
| `fim.pam` | high; medium for package tools' temporary files | `/etc/pam.d`. Files a package tool is installing or has set aside (`sudo.dpkg-new`, `common-auth.pam-new`, `.rpmnew`, `.pacnew` and the like) are reported but rated medium, unless another file in the directory mentions them. A package that changes a PAM file itself still reports high |
| `fim.system_binary` | high; medium for a package update | `sshd`, `sudo`, `su`, `login`, `passwd`, shells, `ps`, `netstat`, `ls` (Linux). See [Package updates](#package-updates) |
| `fim.accessibility_binary` | high | `sethc.exe`, `utilman.exe`, `osk.exe`, ... (Windows logon-screen backdoors) |
| `fim.startup` | high | All-users Startup folder (Windows) |
| `persist.run_key` | high | `HKLM` Run / RunOnce / Winlogon values (Windows) |
| `persist.service_installed` | medium, high when the image path looks suspicious | New Windows service (event 7045) |
| `fim.watched` | high | Paths listed in `watch.files`. The default profile does not report them: turn the rule on when you list some. A path that another rule covers as well, such as `/etc/sudoers`, is reported by that rule if it is on |
| `fim.program_changed` | high (changed, or replaced by a link out of the system); medium (new, not on record, or an alternative that leads elsewhere); low (new link, installed by pip, only touched) | Linux: any program in `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/libexec`, any library in `/lib*` and `/usr/lib*`, any PAM module, and the programs of OpenSSH, sudo, git, apt and systemd in their own directories. High when a program or library that was there before has content that differs from its package's record, or became a link to a file outside the system's directories; medium when an unknown one appears, or when a link in `/etc/alternatives` leads to a file that no package has. Also medium: a program in `/usr/local` that takes the place of a system program of the same name, a library in `/usr/local/lib*` with the name of a system library, `sudo`, `su`, `ssh`, `passwd`, `doas`, `gpg` or `login` in a user's `~/bin` or `~/.local/bin`, and a program elsewhere that root's cron jobs or a unit in `/etc/systemd/system` runs. Installations and updates by dpkg, rpm, pacman and apk are only logged, one line for each update. Files are compared by size, time and inode every `fim_interval_secs`; their content is read only when one of these changed |
| `fim.setuid_added` | high; low if a package has it on record or it is an exact copy of the system's own | Linux: a program gets the setuid bit for root, the setgid bit for root or for a group that leads to root (`shadow`, `disk`, `docker`, `sudo`, `wheel`, `adm`, `kmem`, `lxd`), or a capability that amounts to being root (`cap_setuid`, `cap_sys_admin`, `cap_mknod`, ...). Looked for in the system's program directories, homes, `/opt`, `/srv`, `/var/tmp`, `/tmp`, `/dev/shm`, and in every file that was just written or started, wherever it is, also if it is removed right after it was used. A known setuid program whose content is replaced counts as new. Not reported: what was there before the rule was switched on, files that only root can reach (they are reported once others can), capabilities that hold only inside a user namespace, and the image stores of container engines |
| `fim.run_hook` | medium; low if a package has it on record, or if nothing in it runs a command | Linux: files that run something by themselves and that no other rule covers: `/etc/cron.daily` and the like, jobs of `at`, message-of-the-day scripts, apt, dpkg, dnf, pacman, apk and needrestart hooks, install and remove scripts of Debian packages (looked at every 5 minutes), logrotate and network scripts, udev rules, kernel module configuration, `tmpfiles.d`, `binfmt.d`, a program set as `kernel.core_pattern`, units, drop-ins and generators of systemd outside `/etc/systemd/system`, drop-ins (`*.d/*.conf`) everywhere, units in `/run` that systemd did not make itself, units of a user, boot image and kernel update scripts, `/etc/ssh/sshrc`, `/etc/sudo.conf`, polkit rules in `/etc/polkit-1/rules.d`, start-up files of Python and Perl, variables such as `LD_PRELOAD` in `/etc/default` and `/etc/sysconfig`, and commands in ssh, git and vim configuration. Where only some lines of a file run something, only a new line of that kind is reported, with the line in `changed_lines`. A link to `/dev/null` (a masked unit) is low. The configuration of services (Apache, PHP, rsyslog, mail) can start programs as well and is not watched: name such files in `watch.files` |
| `fim.passwd`, `fim.shadow` | medium | Account databases (Linux) |
| `fim.cron`, `fim.systemd_unit`, `fim.init` | medium | Scheduled jobs, units, boot scripts (Linux) |
| `fim.shell_profile` | medium; low for a user's own file without anything remarkable in it, and for a system file that a package has on record | System shell profiles, and the start-up and logout files of bash, zsh, csh and fish and `.ssh/rc` in every home (Linux). Those of root are medium. Those of other users are medium if a line downloads something and runs it, runs something from a temp or hidden directory, opens a network connection, puts a hidden directory first in `PATH`, or replaces `sudo` or `ssh` with another program |
| `web.script_written` | high if the script runs what a visitor sends it, or lies in a directory for uploads; medium for an ordinary script; low for protection files, scripts without code and cache directories | Linux: a web server, PHP or Tomcat, or a program one of them started, puts a script where a web server can run it, which is how web shells get onto a host. It is found however it gets there: written, uploaded, renamed or linked. Code hidden in a picture and settings that make the web server run other files (`.htaccess`, `.user.ini`) count, too. A script that runs what a visitor sends it is always named on its own, also in the middle of an update; in a cache directory it is medium. Medium otherwise: applications that update themselves or install add-ons do this. More than 20 files in one go are one finding at medium, and the next update of the same application is not reported again. For a high finding `changed_lines` has the line that runs the visitor's input, with long strings blanked; for the others no content is sent |
| `fs.mass_encryption` | high | Linux: 20 or more files that people or programs had can't be read any more within a minute: they were overwritten with content that looks encrypted, or an encrypted copy was written next to them and the original was then deleted, emptied or overwritten (up to 5 minutes later). Counted for each program of each user, or for everything one process started. The finding names the process and the directory with the most files; if several programs took part it lists them and names no single process. Copies and restores of encrypted files, new encrypted dumps, video segments, compressed files and pictures do not count. Also reported: `openssl`, `gpg`, `age`, `ccrypt`, `7z` or `zip` started 20 times within a minute to encrypt files they are given by name, once for each such command. It does not contain the host at the default `response.min_severity`, so [keep backups the host cannot reach](RESPONSE.md) |
| `cred.read` | high, medium, low | Linux: password hashes, private keys and the credentials of cloud and database clients are opened by a program that has no use for them. Watched are `/etc/shadow` and its copies, the SSH host keys, the TLS keys in `/etc/ssl/private`, `/etc/pki/tls/private` and `/etc/letsencrypt`, and in every home the credential files and each private key in `~/.ssh`, whatever its name. High for a copy of the password hashes by name (`cp /etc/shadow`), every time, and for one program or script that reads three or more different kinds of credentials. Medium for other tools that show, copy or pack files, and for code on a command line, from a pipe or at a prompt (`python3 -c`, `perl -e`, `bash -c`) that reads one of them. Low, and once, for package managers, security checks (`lynis`, `rkhunter`, `chkrootkit`, `tiger`, `debsecan`), `dracut`, `git` over `/etc` and searches through whole directories for something else (`grep -r word /etc`). The programs these files are for (`sshd`, `sudo`, `ssh`, `aws`, `kubectl`, `nginx`, `certbot`, ...) are not reported if they lie in the system's directories. A backup is reported once, a tool once for each file and script that starts it (at a prompt: once in a session). A program that reads several kinds is reported once for each version of it if only root can change it, and otherwise every time. `tripvex-agent check` from a copy of the agent that is not the installed one is reported, too. Add programs of yours to `allow.process_names` or `allow.process_paths` |
| `fim.launchd` | medium | LaunchDaemons / LaunchAgents (macOS) |
| `fim.scheduled_task` | medium | `System32\Tasks` (Windows) |
| `fim.hosts` | low | hosts file |

### What the extended profile adds

These rules exist to be read, not to act by themselves. None is critical, so
none contains a host at the default `response.min_severity`. **If you have set
`response.min_severity = "high"`, the extended profile contains hosts for what
is rated high above**, a program replaced by hand in `/usr/bin` for example. Try
it in `dry_run` first, or lower the severity of single rules. Automatic updates
of web applications are the most likely reason: some well-known add-ons and
applications have scripts that run what an administrator sends them, and each of these is reported
once as high by `web.script_written`.

What these rules rate low is most likely harmless: a package's own file, for
example. A `severity` that you set for a rule does not raise those, it only
replaces the higher ones.

To keep it quiet:

- What a package manager installs or updates is looked up in its records
  (dpkg, rpm, pacman, apk) and only logged. A finding about a program waits
  until these have been read, normally a few seconds, and up to two minutes
  while a package manager is at work. A file that is put back in that time is not
  reported, and someone who is root can change the records: that nothing was
  reported is no proof that a file is harmless.
- What was there before the agent was first started is not reported. What changed
  while the agent was stopped is found at its next start for programs, setuid
  programs, files that run something, start-up files, name servers, the firewall
  and the agent's own configuration. For the first three the finding says so in
  `noticed`. None of this contains the host, except that a firewall that is
  gone is reported about three minutes after the start like any other finding.
  **Web scripts, emptied logs, histories and uses of credentials from
  that time are not reported.** The server tells you that a host was silent:
  look at those yourself.
- Programs that a service starts, readers of credentials and destinations of
  uploads are remembered, and reported once.
- Copies of the system (nightly backups, a chroot with dpkg or apk records of
  its own) are low and come as one finding. If you replace a program on purpose
  with `dpkg-divert`, the finding is medium and says so.

What it needs: `web.script_written`, `fs.mass_encryption` and `cred.read` hear
of files from the kernel (fanotify, which needs `CAP_SYS_ADMIN`), and
`fim.setuid_added` does so as well. The agent's log says at start what it has
(`written files`, `credential reads`, `process starts`), and
`tripvex-agent check` says `decoy reads: fanotify available` where it works.
Where it does not:

| | `web.script_written` | `fs.mass_encryption` | `cred.read` | `fim.setuid_added` |
|---|---|---|---|---|
| CentOS and RHEL 6 and older | New, renamed and linked files in the web server's directories are found every `fim_interval_secs`; files changed in place are not | Only encryption programs that are started again and again | Only if a program that shows, copies or packs files was given the file by name | Only in the listed directories, and when it is started |
| Containers without the capability | The same, but not a file that is older than the last change of its new directory and does nothing suspicious | The same, if `process starts` in the log says that they come from the kernel | The same | The same, if process starts come from the kernel |
| CentOS and RHEL 7, other kernels before 4.20 | What services with `PrivateTmp` or another mount namespace of their own write is found like that, too | Not for such services | Reported | Not when such services write it, but in the listed directories |

Good to know when a finding is missing or late:

- What it costs, measured on one machine in percent of one processor core: 0.2 to
  0.3 when nothing happens (0.1 to 0.2 without these rules), 7 to 8 with 200
  program starts a second (4 to 6), 2 with 100,000 files among the system's
  libraries (0.3), and 40 to 55 while 15,000 to 30,000 small files a second are
  unpacked (0.2). Memory: 5 to 20 MB (3 to 12). On CentOS 6 and 7 with two cores:
  0.5 to 0.6 when nothing happens (0.2 to 0.3), 6 to 8 with 270 program starts a
  second (4 to 5). While files are unpacked, 56 on CentOS 7, where that then takes
  about twice as long, and 2 on CentOS 6, whose kernel can report less.
- Files are looked at without changing their access time and without waiting. A
  file on which a program holds a lease (file servers such as Samba do that)
  cannot be looked at: the agent counts these and says so in its log at most
  once an hour. `grep LEASE /proc/locks` shows who holds one.
- If files are written or opened faster than the agent can look at them, it
  leaves some out and says so in its log. It shares its time between the users,
  so one of them can't keep it from looking at the files of the others for long,
  but somebody who writes very many files at the right moment can hide a single
  one among them.
- A program that starts and is gone within a few milliseconds is missed where the
  agent has to look for processes every `interval_secs` (`process starts` in the
  log says so): many containers, and hosts without the kernel's process events.
- The kernel allows a user only so many fanotify listeners. If the log says
  `not watched (fanotify unavailable: ...)`, raise
  `sysctl fs.fanotify.max_user_groups` and restart the agent. Containers whose
  root is the host's root count together.
- File systems of other machines (NFS, CIFS, sshfs and other FUSE mounts) are
  not searched, so that one that does not answer does not stop the agent. (If an
  agent hangs all the same, the server reports `agent.offline`.) Web roots on one
  are named in the log once a day.
- `cred.read` watches at most 50 files in one home and 4,000 on a host. In homes
  only files count that belong to the owner of the home or to root. `.npmrc`,
  `.docker/config.json` and `.netrc` are watched only if there is a secret in
  them. Keys that you keep in other places are not watched.
- Start-up files in homes are read within limits: 200 files and 1 MB for each
  home. A user who has more gets one low finding that says so.
- `fs.mass_encryption` counts what was known when the finding was written: while
  it goes on, more files are affected than it says. A job that encrypts all its
  dumps and then deletes the readable ones looks like ransomware the first
  time. If it is reported again, lower the rule under
  `[rules."fs.mass_encryption"]`.
- `tripvex-agent baseline` also resets what these rules remember. A change of
  the agent's own configuration is reported all the same.

A web server, database or other service is known by its name
(`proc.service_shell` has the list). Applications that are their own server
(Node.js, Python, Go) are covered only if you name them in
`detect.service_names`.

### What changed in a file

An alert about a watched file says more than that it changed:

| Evidence | What it says |
|---|---|
| `lines_added`, `lines_removed` | How many lines |
| `changed_lines` | The lines, `+` added and `-` removed: up to 20, of 200 characters each. If there are more, comments and empty lines are left out first, and in sudoers `Defaults` |
| `what_changed` | In words. For `authorized_keys` which keys came or went, by type, fingerprint (as `ssh-keygen -l` prints it) and comment, with their options. For `/etc/shadow` whose password changed, or was set, emptied or locked |
| `not_shown` | Why there are no lines: not a text file, larger than 256 KB, no copy from before, the agent stopped while it looked at them, or `show_changes = "off"` |
| `changed_at` | When, by the file system |
| `old_mode`, `new_mode`, `old_owner`, `new_owner` | Permissions, and the owner if that changed |
| `writer`, `writer_exe`, `writer_cmdline`, `writer_parents` | The program that made the last change (Linux with kernel audit) |
| `writer_login` | The user whose login or cron job started it, whatever `sudo` made of them since, or that it was a service |
| `writer_from` | The address they were connected from over SSH. A service, anything in `tmux` or in a `screen` that was detached once, and what they left running when they logged out have none |

To compare, the agent keeps a copy of each file as it was at the last check: small
text files of the built-in watch list, for the rules that are on, in `copies` in its
state directory (`/var/lib/tripvex`). Only root can read them. Of the password
hashes in `/etc/shadow` it keeps none, only enough to tell that one changed. Other
files with password hashes (`/etc/gshadow`, `master.passwd`, `opasswd`) are neither
copied nor shown. When a file is no longer watched, its copy goes.

```toml
[watch]
show_changes = "defaults"   # "all": also the files you list yourself; "off": none

[detect]
file_writers = true         # false: don't ask the kernel who changes them
```

**Secrets.** The agent replaces what looks like a password, key or token by
`[hidden]` before it sends anything: values of settings with such names,
passwords in addresses and on command lines, private keys, password hashes, and
long random strings. It goes by names and shapes, so a password that nothing marks
as one can get through, and so can what follows an escaped blank or sign in one
(`PASSWORD=first\ second`). Now and then something harmless is hidden. A command, a
path or an address in such a place is shown, because an intruder could hide one there
(`TOKEN=$(curl ... | sh)`). Where more than one word is hidden, the alert says how many:
`TOKEN=[hidden, 4 words]` can be a passphrase, but in a script it can also be a command,
so look at the file itself. The agent's own log has the numbers but not the lines. That is why
your own files (`watch.files`) are shown only with `show_changes = "all"`, and why
the lines go no further than the server and its dashboard: a notifier gets only
their number unless it has `file_lines = true`, and so does the AI review unless
`[ai]` has `send_file_lines = true`. Whoever may read incidents on the server can
read them.

**Who changed it** comes from watch rules in the kernel's audit subsystem (the same
as `auditctl -w <path> -p wa`, key `tripvex`), so no program can hide by its name. If
you have rules of your own for the same files, the kernel reports a change under your
key, and the agent reads those reports as well. Without kernel audit (in most
containers and WSL) only the file's owner and the time are known, and `writer` says
why. On macOS and Windows, and with `file_writers = false`, there is no `writer`. A file
on a network file system that was changed on another machine has no writer here.
Of what only the extended profile watches, the hooks (such as `/etc/update-motd.d`) and
the start-up files of root's shell are watched for this like the others. The start-up
files in the homes of ordinary users have no writer, and files of which only some lines
run something (`/etc/default`, `/etc/sysconfig`, `sysctl`, and the settings of ssh, git
and vim) have one only with `allow.config_management`.

A directory you list in `watch.files` is not watched for this, only files you list by
name: there can be any amount of writing in a directory tree. If the kernel loses audit
records all the same, the agent takes these rules out for an hour and says so in its
log. The address in `writer_from` is never banned: it is most often your own.

### Directories with very many entries

The agent looks at up to 2,000 entries of each watched path. For a directory
such as `/etc/cron.d` those are the files in it, for a pattern such as
`/home/*/.ssh/authorized_keys` the directories in `/home`. If there are more,
the others are not watched, and the file system decides which ones those are.

You are told when that happens: the agent's log says `watched only in part` and
names the path, `tripvex-agent check` prints the same, and the dashboard's Agents
tab shows it at the host. It goes away about ten minutes after there are few
enough entries again.

Until then, name the files that matter one by one, turn on the rule that
reports them, and restart the agent. Each of these is watched whatever else is
in its directory. (The notice stays: the files you did not name are still not
watched.)

```toml
[watch]
files = ["/home/alice/.ssh/authorized_keys", "/home/bob/.ssh/authorized_keys"]

# Without this the default profile reports no change to them.
[rules."fim.watched"]
enabled = true
```

### Package updates

Updates replace the programs that `fim.system_binary` watches, often at night
and without anyone logged in. When one of them changes, the agent looks up the
new content in the package manager's records (dpkg, rpm or pacman). The finding
is medium and names the package (`package`) if that is exactly what a package
has on record for this file, and the file has the same owner and permissions and
is in the same place as before. Everything else stays high:

- content that no package has on record, such as a trojaned `sudo`,
- a program that became setuid, was deleted, is new, or is now a link to
  another one, also when a package did that,
- hosts with another package manager (Alpine's apk), and on CentOS 5 and 6
  programs that `prelink` rewrote,
- a program that changed while the agent was not running. That is found by its
  start-up scan, which never contains the host.

The finding is sent once the answer is there, usually within a second or two.
A package manager puts a program in place just before it records it. So while
one is running, content that is not on record is looked up again for up to 30
seconds before it is reported as high. The finding also goes out as high, and
says why, if

- the package manager's records cannot be read, or not within 40 seconds,
- the file is changed again before its content was looked up,
- the agent is stopped in the meantime. It does not contain the host then. When
  it is started again within ten minutes, it looks the content up again and
  reports the result,
- another finding is about to power the host off (`response.action =
  "shutdown"`): both are in one alert.

rpm is asked as an unprivileged user, so that the question can neither lock nor
damage its database.

This is no proof that a change is harmless. Someone who is already root can
change the package database, replace the package manager, or install a package
of their own. So a package update is still reported. To have every change rated
high again:

```toml
[rules."fim.system_binary"]
severity = "high"
```

### Configuration management

Puppet, Chef, Salt and Ansible change the same files an intruder would. On a
managed host, a run that rewrites a sudoers drop-in looks the same, to a polled
integrity check, as a backdoor being planted. Puppet writes a temporary file
next to the drop-in, checks it with `visudo` and renames it into place. Name
the tool, and on Linux with kernel audit the agent tells its changes apart:

```toml
[allow]
config_management = ["puppet"]
```

The agent has kernel audit watch rules on the watched paths
(`auditctl -w <path> -p wa`, key `tripvex`): directories as trees, files on
their own. (Without this setting, only on those whose rules are on, and not on
directories you list yourself.) The kernel reports every write and attribute change there with the
process that made it, its login uid and, from `/proc`, its parents. A change
found by the next integrity pass is **expected** when all of these hold:

- since the last pass, kernel audit ran and lost no events, and a watch rule
  covered the path the whole time;
- at least one reported write named the path, and every write that named it
  came from an allowed run;
- no other process wrote to a watched file under a name that is not watched
  (a hard link, a bind mount) or under no name at all;
- the file has not changed since the last allowed write (2 s allowance).

An expected change is still reported, at most `high`, with the run that made
it as evidence (`config_management`, `writer`, `writer_exe`,
`writer_login`, `writer_parents`). It never contains the host, whatever
`response.min_severity` is. A change that is not excused carries the reason
in `not_config_management`. Every integrity finding names its writer when the
kernel reported one.

On Linux the account checks are judged the same way, by the file the change
was read from: `account.created` and `account.removed` by `/etc/passwd`,
`account.admin_added` and `account.root_group_added` by `/etc/group`. A
`user` resource applied by an allowed Puppet run (`useradd` under the run) is
therefore reported, not contained. `account.uid0` is never excused.

A process is a **run** of the tool when the program the kernel says it runs is
the tool's interpreter (ruby or python) and its script is the tool's installed
entry point: `/opt/puppetlabs/puppet/bin/puppet agent|apply` (or
`/usr/bin/puppet`), Chef's `chef-client` and `cinc-client`, `salt-minion` and
`salt-call`, Ansible's `AnsiballZ_*.py` module or its `BECOME-SUCCESS`
wrapper. `ruby -e ...`, `ruby -I/tmp ...` or a copy of the script elsewhere
are not runs. A writer started by a run (`useradd`, `yum`, `visudo`) counts as
the run.

**Who started the run** decides whether it is trusted:

| Entry | Trusted runs |
|---|---|
| `"puppet"`, `"chef"`, `"salt"` | Started with no login uid: the tool's service or daemon |
| `"puppet@root"` | Also those started from root's login, or from root's crontab on RHEL and CentOS (their cron sets the login uid) |
| `"puppet@alice"` | Also `sudo puppet agent -t` typed by alice |
| `"ansible@deploy"` | Ansible connecting as `deploy` (Ansible always arrives through an SSH login, so a bare `"ansible"` is refused) |

The login uid survives `sudo`, `su` and daemonising, so someone at a root shell
who runs `puppet apply evil.pp` is not a trusted run unless their login is
listed.

**What it does not stop.** Root can start the tool with no login uid
(`systemd-run`), change the tool's script or the catalogue on the Puppet
server, or rewrite its own command line. Such a change is reported (at most
high) with the writer named, but it does not contain the host. An `@user`
entry trusts everyone who can log in as that user. Without kernel audit (in a
container, with `detect.kernel_audit = "off"`, or on a locked audit
configuration) nothing is excused. Changes in the first minute after the
agent starts are not excused either, until the watch rules have covered a
whole pass. While watched files keep changing, the integrity pass waits until
they have been quiet for 2 s, or for at most 10 s. A tool's write, check and
rename is then seen once, finished. Canaries are never excused.

## Evidence tampering and agent health

| Rule | Default | Fires when |
|---|---|---|
| `log.cleared` **HC** | critical | A Windows event log was cleared (events 1102 / 104, which Windows writes only when it really happened) |
| `log.clear_attempt` **HC** | high | `wevtutil`, `wmic`, `cmd` or PowerShell runs a command that clears an event log (`wevtutil cl`, `Clear-EventLog`, `Remove-EventLog`). Windows only. Anyone can run the command and it fails without administrator rights, so at the default `response.min_severity` (critical) it alerts but does not contain the host; if it succeeds, `log.cleared` does. An override for `log.cleared` does not cover this rule: set one for each |
| `log.truncated` **HC** | high | The auth log shrinks without being rotated, or systemd journal files are deleted or emptied in a way journald itself never does: the file being written disappears, an archive is deleted while an older one is kept, an archive that was written to in the last hour is deleted and little is kept (for the system's own journal, a user's journal counts only if it began later), or a file is truncated (Linux). journald deleting its oldest archives to make room is not reported, also on a busy host and after the clock was set back. Someone who deletes only the oldest archives looks the same: that is seen only when little is left and the last of them was written to within the hour. With more than about 50 users logged in, journald can reach its limit of 100 files (`SystemMaxFiles=` in `journald.conf`) and delete files it has just closed, which is reported: raise that limit. On btrfs, journald replaces a file it archives with a copy; a complete copy is not reported, unless the other archives disappeared with it |
| `log.emptied` | medium; low for a log that was deleted while a package was installed or removed, or after nobody had written to it for a week | Linux: a log below `/var/log` lost content that is not in another file next to it: emptied, cut short, replaced by a shorter one, written anew, edited in place, deleted, or renamed and deleted within the hour. In `wtmp` and `btmp` also a record that was overwritten. A log directory that disappears is one finding with the names in `files`, and so are more than four logs at once. `auth.log` and `secure` emptied in place are `log.truncated`'s where that rule reads them; deleted or replaced they are reported here. What logrotate does is told by its own configuration, and by an older file next to the log that is as large as the log was or packed. A program or job that starts its log anew each time is reported once, a daemon's log up to three times; that is remembered for 35 days. The logs of well-known programs count at once, others with `log` in their name once the agent has seen them grow, and any other file after it has grown several times. Not watched: files with a date or a number in the name and packed ones, that is what rotation leaves behind. What is put back before the next look (`fim_interval_secs`) is not reported. At most 8,000 logs are watched, at most three directories deep, and none on a network or FUSE file system: the agent's log says so once |
| `log.history_cleared` | medium; low if only some commands are missing | Linux: the command history of root or a user (bash, zsh, ash, fish, MySQL, PostgreSQL, Python) was emptied, deleted, cut to almost nothing, or now leads to nowhere, such as `/dev/null`. Low: commands were taken out of the middle or the end of a shell's history. A shell that drops its oldest lines, or keeps each command only once, is not reported. Histories on a network or FUSE file system are not read |
| `kernel.module_hidden` | critical; medium while audit was interrupted | Linux, with kernel audit: the kernel reported a module load, but `/proc/modules` or `/sys/module` never listed it, or a module left one of those lists without being unloaded. A module that takes itself off the list is how kernel rootkits hide (Diamorphine and its many copies). Loads followed by unloads, parallel loads and audit losses are accounted for: the books are reset, not judged, after any loss. If auditd was stopped or restarted, or the agent's audit rules were missing, at about that time, an ordinary unload would not have been recorded either (a CentOS 6 shutdown stops auditd, then unloads the firewall's modules): that is reported at medium. Not in the high-certainty profile yet |
| `kernel.module_loaded` | low | A kernel module is loaded after the agent started (Linux). With kernel audit it is reported as it happens, names the process that loaded it (and its parent and login uid), and is reported even if the module was unloaded again before the list was read (on kernels before 4.x, which do not name the module in the audit record, as loaded and unloaded by its loader) |
| `agent.isolation_undone` **HC** | high (the isolation was gone), medium (another rule came before it) | Linux: an isolated host was, or may have been, reachable for a moment, and the agent has isolated it again. Something removed the firewall rules (a restart or reload of the firewall, or of the host) or, on a host without `nftables` or with a kernel before 4.18, put its own before them (Docker does, when it starts). The agent looks every 5 seconds. At most one alert an hour for each of the two; the next one says how often it happened. What the table in `nftables` still blocked is only logged. On every system, also high: the last agent ended while it was isolating the host, and this one has finished that. It never contains the host. See [RESPONSE.md](RESPONSE.md#an-isolated-host-stays-isolated) |
| `response.failed` **HC** | critical; high if it is not known | The agent announced that it would isolate the host, shut it down or lock an account, and could not, or not completely; or an isolation is gone and could not be put back, or could not be finished after the agent had ended in the middle of it. **The host is not contained**: act by hand. The alert says what failed and, if there is one, names the incident (`incident`). Notifiers are told of it like of a cut-off, whatever their `min_severity`. High: for a minute the firewall tool has not told whether the rules of an isolation are still there. That is an alert like any other high one |
| `agent.stopped` **HC** | medium | The agent received a termination signal (sent by the agent on its way out). If it does not come back, `agent.quiet` follows |
| `agent.config_changed` | high if the change weakens the agent; low if only remarks or the layout changed; medium otherwise | The agent's own configuration file was changed or deleted, or the agent was started with another file. The finding lists the settings that changed (`changes`, names only: values and secrets are not in it) and what they do (`effect`). High if, for example, a rule was switched off, the profile made smaller, `dry_run` switched on, or the server's address changed. A setting the agent has no opinion on is named as not judged. A change made while the agent was stopped is found when it starts, also if it switches this rule off or raises `alert.min_severity`: what counts is how it was set before. A change takes effect only at the next start, so there is time to put it right |
| `agent.alerts_dropped` **HC** | high | More than 500 calls were waiting for a server that was unreachable or refused them, and the agent gave some up, the least severe first. Sent once a server takes calls again, at most once an hour. It never contains the host |
| `agent.armed` **HC** | low | An administrator ran `tripvex-agent arm` on the host: from now on a finding that reaches `response.min_severity` contains it. Names who asked and when. The server keeps it on record; notifiers get it only if they ask for low. Also sent when planned work (`disarm --for`) is over and the host has armed itself again: medium, with a list, if something during the work would have contained the host (`would_have_contained`), so that somebody checks that it was the work |
| `agent.disarmed` **HC** | medium | An administrator ran `tripvex-agent disarm`, so the host only alerts until someone runs `tripvex-agent arm` on it, or until the time in `until` with `disarm --for`. Also sent when the agent's saved state cannot be read: whether the host was armed is then not known, and it only alerts (with `alert_only_days = 0` it is armed again: the alert says so, disarm it if it should not be). If nobody on your team did this, someone else is root on the host: treat it as compromised |
| `agent.flooding` | high | Raised by the **server** when one agent, or all new hosts at one address together, went over an hourly limit in the server's `[limits]`. Further calls are refused until the next full hour; agents keep them and send them again. At most one alarm per host (or address) and hour. Either something harmless sets off a rule again and again, or someone is burying real alerts: look at the host's newest incidents |
| `fleet.containment_held` | critical | Raised by the **server** when a routine kind of administrative change (`fleet_brake.rules`: new administrators, sudoers, authorized keys) has cut off `fleet_brake.max_hosts` hosts within `fleet_brake.window_minutes`, and another host reports one. The hosts it lists as held are **not contained**. If nobody made this change on purpose, it is an attack spreading over the fleet: cut them off yourself. Sent again as the number of held hosts grows |
| `directory.lockout_failed` | high | Raised by the **server** when an account that an incident asked to lock in a directory was not locked, or not completely. It may still be in use: lock it by hand and end its sessions. See [DIRECTORY.md](DIRECTORY.md) |
| `crowdsec.ban_failed` | high | Raised by the **server** when an attacker's address could not be banned in CrowdSec, a limit kept it from being banned, or a ban could not be taken back. Do it by hand. See [CROWDSEC.md](CROWDSEC.md) |
| `agent.offline` | high | Raised by the **server** when an agent stops sending heartbeats without a clean stop or an announced containment |
| `agent.quiet` | critical | Raised by the **server** when nothing was heard from a host for `server.quiet_after_secs` (15 minutes), however its agent ended: also after a clean stop. Hosts that go quiet at about the same time share one alarm (up to 1,000). Not raised for a host that falls silent at the moment Tripvex shuts it down or isolates it, nor for hosts you allow to be silent ([Hosts that go quiet](OPERATIONS.md#hosts-that-go-quiet)). It cannot contain anything: the host does not listen |
| `honeytoken.used_elsewhere` | critical | Raised by the **server** when a canary decoy planted on a host is used from anywhere (DNS lookup, HTTPS request, or a CloudTrail call with a decoy AWS key). See [HONEYTOKENS.md](HONEYTOKENS.md) |
| `correlation.multi_host` | as the group | Raised by the **server** as a summary when the same rule and indicator have fired on 2, 5, 10, ... hosts within `correlation.window_secs`. It is sent in addition to each host's own alert, never instead of it |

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
- **Reads** are detected two ways. On Linux the kernel reports every open
  of a decoy as it happens, whatever the mount options (`noatime`
  included): through fanotify, which also names the process and user, or,
  on kernels without it (CentOS 5 and 6, some containers), through inotify,
  which names the process only if it still has the file open. Everywhere,
  the agent also checks the file's access time, which needs a filesystem
  that records it (not `noatime`; on Windows, last-access updates
  enabled). Allow-listed processes (`allow.process_names`,
  `allow.process_paths`) do not trip a decoy by opening it.
- The keys are fake and are not registered with AWS, so use of a stolen key
  elsewhere is not detected. See the roadmap.
- Anything that reads every file as root (some backup or antivirus scanners)
  will trip a decoy. Exclude the three paths in that tool, or move the decoys
  with `honeytokens.dir`.

## How detection works, and its limits

Tripvex runs a pass every 5 seconds (`agent.interval_secs`). On Linux it
also listens to the kernel, with interfaces that exist from 2.6.13 to
current kernels and need no drivers, eBPF or kernel headers:

- **Process starts** come from the kernel's process-events connector
  (netlink). Each new program is captured the moment it starts, with its
  parents, so one that exits before the next pass is still judged by every
  process rule. A start that looks suspicious brings the next pass forward.
  On Linux 5.0 and later, fanotify also reports every file opened to be
  executed; it holds on to the file, so even a program that exits within a
  millisecond is known by its path. A shell is read as soon as either reports
  it. The connector names processes as the initial PID namespace sees them: an
  agent in another one (a WSL distribution, a container) checks this at start
  and, if so, captures starts from fanotify alone. So does one that gets no connector at all (a
  container with its own network, a kernel built without it). There, only the
  command lines of shells, `pkill` and `killall` are read at once; that of any
  other program, BusyBox's `pkill` included, only by the next pass, if it still
  runs. A program that lasts a millisecond or two can also be missed there right
  after a shell that replaced itself with another (`ssh host 'bash script.sh'`).
- **Changes to watched files** (inotify) bring the integrity and account
  checks forward instead of waiting `detect.fim_interval_secs`. Where kernel
  audit is available, its watch rules also name the process that wrote each one
  ([What changed in a file](#what-changed-in-a-file)).
- **Opens of the decoys** (fanotify or inotify), see Honeytokens.
- **Files that were written, and opens of credential files** (fanotify), only
  while one of the rules that need them is on. The agent reads the first bytes of
  a file that was written to tell a script or encrypted content from
  anything else. If more is written than it can look at, some of it is left
  out, and the log says so.
- **Logins** are read from `/var/log/auth.log` or `/var/log/secure` while a
  syslog daemon writes them, and otherwise from the systemd journal (Debian
  12 and later, Fedora and Arch log only there). From the journal only
  entries that journald attributes to `sudo`, or to an `sshd` run by root,
  count, so a local user cannot forge logins. Repeated lines folded by
  syslog ("message repeated N times", "last message repeated N times") are
  counted N times, and failed `keyboard-interactive` logins count like
  failed passwords. With `UseDNS yes`, sshd can name a host instead of the
  address there: then only its later failures on one connection count.

- **Listeners, kernel module loads and unloads, and ptrace** (and, with
  `detect.audit_connect = true`, outbound connections) come from the
  kernel's audit subsystem, which reports single system calls from 2.6.18 to
  current kernels without eBPF or kernel headers. The agent adds about a
  dozen rules for rare calls (`bind`, `listen`, `init_module`,
  `finit_module`, `delete_module`, `ptrace` attach and seize,
  `process_vm_readv` / `process_vm_writev`), for 64-bit and, on x86, 32-bit
  programs, all keyed `tripvex`. Crashes (`proc.suid_crash`) need no rule: the
  kernel reports them whenever audit is on. It never changes or removes anyone else's
  rules, and removes its own when it stops. It reads the records:
  - by **multicast** on 3.16 and later, read-only, beside auditd and journald;
  - from **auditd's log** where auditd runs on an older kernel (CentOS 6 and
    7 by default);
  - as **the audit daemon** where nothing else is (CentOS 5, Ubuntu 14.04
    without auditd). Records that are not the agent's (SELinux denials,
    PAM's login records) then go to syslog, as the kernel would otherwise
    have printed them.

  An auditd restart removes every rule; the agent puts its own back within
  30 seconds. Where audit is off and the kernel was not booted with
  `audit=0`, the agent switches it on and back off when it stops.

`tripvex-agent check` prints which of these the host allows; the agent logs
it at start. Where one is refused (a container without `CAP_NET_ADMIN`, an
old kernel without fanotify), the agent falls back to polling for it. What
remains true:

- Without the process-events connector and without fanotify exec events, a
  process that starts and exits between two passes is not seen. With the
  connector but without fanotify exec events (kernels before 5.0, such as
  CentOS 5 to 7), one that exits within about a millisecond can still be
  missed: 14 of 20 were caught on CentOS 5 in a test. With fanotify, shells that ran a single short command
  one after the other were caught 589 times of 600 on a quiet Debian 12
  machine, and 516 times when the machine under it was overloaded.
- On a host so busy that the agent falls behind, more short-lived shells go
  unread or unseen. Its log says when process starts were lost.
- A reverse shell that never gives the shell the socket as its standard
  input or output (a loop reading from a separate descriptor, or a pty
  spawned by a script) is found only by its command line.
- Kernel audit is refused outside the initial PID namespace (a WSL
  distribution, most containers), where the configuration is locked
  (`auditctl -e 2`), and on an old kernel (before 3.16) where an audit
  daemon other than auditd holds the events. Listeners and modules are then
  polled, and ptrace is not seen.
- Fedora's default audit rules start with `-a task,never`, which stops
  syscall auditing for every process started after it. The agent's own
  test call never arrives, so it polls instead, and ptrace is not seen. The
  agent leaves the rule alone (it never changes other rules). To get kernel
  events on Fedora, remove that line from `/etc/audit/rules.d/audit.rules`
  and run `augenrules --load`.
- Where the agent had to switch audit on, programs that were already running
  are not audited until they restart: the kernel decides at process start.
  On such hosts (Ubuntu and Debian without auditd), boot with `audit=1`, or
  install auditd, to cover them from the start.
- From auditd's log, events arrive a fraction of a second later than by
  multicast, so a finding raised at once may lack the connections
  (`audit_connect`) its process made.
- Outbound connections are off by default: on a busy server they load the
  audit queue (2,000 connections took 0.37 s instead of 0.23 s in a test).
  If the kernel starts losing records, the agent stops recording
  connections and says so in its log.
- On Windows, command lines are fetched only for the interpreters and system
  tools the rules care about.
- An attacker who already has root/SYSTEM can stop or blind any host agent.
  The server-side `agent.offline` and `agent.quiet` alarms and the
  `agent.stopped` alert exist for that case; keep `offline_after_secs` tight.
- Everything present when the agent first runs becomes the baseline. Install
  on a host you believe is clean, and run `tripvex-agent baseline` after
  planned changes.
