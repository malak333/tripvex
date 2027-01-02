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
| `proc.reverse_shell` | critical | A command line matches a reverse-shell pattern: shell redirected to `/dev/tcp`, `nc -e`, `mkfifo` + netcat, `socat exec:`, python/perl/php/ruby socket one-liners that also run something, a PowerShell `TCPClient` whose stream is used. It has to be that program's own command line, or a shell's. Not what only sees whether a port answers, on this or another machine, nor what asks a service of this host through `/dev/tcp`, nor such a line as text: in a search, a comment or a message, or given to a script. A copy of a shell under another name is not known by its command line; `proc.socket_shell` sees what it starts | all |
| `proc.socket_shell` **HC** | critical | A shell (`sh`, `bash`, `dash`, ...) has a TCP connection it made to another machine as its standard input, output or error. Catches reverse shells however they were started, including `bash -i >& /dev/tcp/...` (whose redirection never appears in a command line), `nc -e`, and python/perl/php one-liners that hand a socket to `/bin/sh`. Connections accepted on a port this host listens on (inetd, socket-activated services) and connections to the host itself are not counted | Linux |
| `proc.service_shell` **HC** | critical (web tier), high (databases and other daemons) | A shell is started by a network service (nginx, apache, php-fpm, IIS `w3wp`, tomcat, ... or mysqld, postgres, redis, ...). A shell script that is only named after a service, such as the `nginx-common.postinst` a package upgrade runs, is not counted as one. Critical only if the program is that of the service, and the system started it: see [below](#which-programs-count-as-a-service). Extend with `detect.service_names`; name commands your application is known to run in `allow.service_shells` (see [below](#applications-that-run-commands)) | all |
| `proc.service_shell_allowed` **HC** | low | A service ran a command named in `allow.service_shells`, or PHP's `mail()` with its default command. Only logged: when the command is first used, then at most once an hour with how often it was used since | Linux |
| `proc.app_shell` | high; medium for a command that is only new, and in the first 7 days | An application that is its own server (Node.js, Python, Java, Go, ...) starts a command that it has not started before, or does what an intruder does first. See [Applications that are their own server](#applications-that-are-their-own-server) | Linux |
| `proc.attack_tool` | critical (miners, mimikatz, implants), high (other offensive tools), medium (network scanners, and scripts whose name may be your own) | Process name matches a known tool, or a program is given a `stratum+tcp://` address to connect to (not one that only searches, shows or sends text). Among the tools are those that turn a service's account into SYSTEM on Windows (PrintSpoofer, GodPotato and the like) and the scripts of Impacket, run by Python (`secretsdump.py`, `wmiexec.py`, ...). Medium: `nmap`, `nuclei`, `ffuf`, and script names such as `psexec.py` if the command line has neither `user:password@host` nor `-hashes`. What is medium, and a script whose name may be your own, is reported once for the same file and user. Extend with `detect.bad_process_names` | all |
| `proc.ransomware_prep` | critical / high | Shadow copies or the backup catalog are being deleted, or Windows recovery is being disabled. Critical when the Windows tool itself runs from its system folder (`vssadmin`, `wmic`, `wbadmin`, `bcdedit`); high when `cmd` or PowerShell has the command on its command line, or a program of that name runs from elsewhere | Windows |
| `proc.lolbin` | high; medium for a script that was only saved (Windows) | Built-in tools abused to fetch or run code: PowerShell with an encoded command, however the switch is written (`-e`, `-enc`, `/ec`; `decoded` has the text; not if all it does is open a web page in the browser, as tools made with Node.js do), or with one that downloads something and runs it, `certutil -urlcache`, `mshta http`, `regsvr32 /i:http`, `bitsadmin /transfer`, and in a shell's command line a download or decoded data that is run at once: `curl ... \| sh`, `\| sudo bash`, `\| python3`, `base64 -d \| sh` (also `openssl` and `xxd`), `sh <(curl ...)`. The last is seen only while the shell that was given the line is still running: `bash -c "bash <(curl ...)"` replaces itself at once and is mostly missed, and typed at a prompt it is not seen. Data piped into anything else (`\| sha256sum`, `\| python3 -m json.tool`) is not reported, and neither is such a line in quotes, as text for another program. On Windows the same command, started by the same program for the same user, is reported once: management tools do this all day. Medium, Windows only: `curl.exe` or PowerShell saves a script, or a program in a folder where everybody can put files | all |
| `proc.fileless` | high; medium if it could not be checked | A process runs from an anonymous in-memory file (`memfd`). Container tools do this on purpose with a copy of themselves (`runc`, `crun`, podman, LXD, Incus, and `lxc-attach`, which is Proxmox's `pct exec`). So the agent compares the content with programs on disk: a copy is not reported, and every other rule judges it as the program it is a copy of. See [Programs in memory](#programs-in-memory) | Linux |
| `proc.deleted_exe` | high | A process runs from a binary that was deleted, outside system directories; checked on every pass, so a program that deletes itself after starting is caught too | Linux |
| `proc.suspicious_path` | high (medium for per-user temp on Windows) | A program runs from `/tmp`, `/dev/shm`, `/var/tmp`, `C:\Users\Public`, `C:\Windows\Temp`, the recycle bin, ... | all |
| `proc.piped_shell` | high | The output of `curl`, `wget`, `base64`, `openssl` or `xxd` and the input of a shell or interpreter that runs whatever it reads are the same pipe. Finds `curl ... \| sh` typed at a prompt or inside a script, which no command line shows. Installers do the same (nvm, rustup, Tripvex's own `install.sh`), so read the sender's command line in the evidence. Not seen: a filter in between (`curl ... \| gunzip \| sh`), and a sender that ended before its descriptors were read | Linux |
| `proc.service_dropped_exe` | high | A network service (the ones `proc.service_shell` knows, and `detect.service_names`), or a program it started, runs a program or a script from `/tmp`, `/var/tmp` or `/dev/shm`. Catches a web shell that runs what it dropped without a shell. Applications that unpack a helper and run it look the same (jave2 with ffmpeg, AppImages): add the path of the program or script to `allow.process_paths`. Not seen: a script named without its full path (`python3 x.py` run in `/tmp`) | Linux |
| `proc.hidden_exe` | high | A program with a hidden name, or in a hidden directory, runs from `/usr`, `/bin`, `/sbin`, `/lib*`, `/etc`, `/boot` or `/dev`, such as `/usr/bin/.sshd`. Home directories, `/opt`, `/srv`, `/var`, `/usr/local`, `/usr/src` and the Nix store are left out: harmless programs have such paths there. `/dev/shm` is `proc.suspicious_path`'s | Linux |
| `proc.service_program` | high; medium for programs that are not remarkable by themselves (web tier only) | A network service starts a program without a shell in between. High for what someone new on a machine starts first (`id`, `crontab`, `nc`, ...), a program in an upload folder or among the files the web server hands out where the service itself can write, a script in a temp or upload directory, and an interpreter that gets its program on the command line or through a pipe. Also high, once for each file: a command on `/etc/shadow`, `/etc/passwd` or the like, and `cat`, `grep` and the like on [a file with secrets](#files-with-secrets-that-a-service-shows); medium where a visitor may have typed the name. `timeout`, `xargs`, `nice` and the like, the dynamic loader and busybox are looked through: the program they start counts. Everything else a web server starts for the first time is reported once, at medium, and is known from then on; what already runs when the agent is first started is known, too. A known tool (`curl`, `wget`, `cp`, `tar`, ...) is reported again when it names a script in a web, upload or temp directory, or saves something from an address that is new. Where the arguments could not be read because the program had already ended, the finding says so and is medium at most, unless the program itself or the place it lies in is the reason. Applications that call `ffmpeg`, `convert` or `git` directly are reported once like this. For Windows see [Short commands on Windows](#short-commands-on-windows) | Linux, Windows |
| `cred.dump` | high; medium if the command had no administrator rights or that could not be told any more, and for what already ran when the agent was first started | A command copies the passwords that Windows keeps: the memory of LSASS (`procdump -ma lsass`, `comsvcs.dll` with `MiniDump` or its number, `sqldumper`, `createdump`, `rdrleakdiag` and others that are given the process id of LSASS), the SAM or the LSA secrets (`reg save hklm\sam`), or the database of a domain (`ntdsutil ... ifm`, a copy of `ntds.dit`). Backup and support tools can do the same: the same command of the same user, started by the same program, is reported once | Windows |
| `malware.found` | high if it could not be removed, somebody allowed it, or it was running or set to start by itself; medium otherwise | Microsoft Defender found malware. The agent reads Defender's own log and waits up to a minute for what became of it, and as long again if a first try to remove it failed. Medium is what was only lying there and is gone, or lies in an archive that Defender cannot take it out of: anybody can upload a file. Always medium: what Defender itself rates low or moderate, unwanted software, suspicious behaviour without a name, and the harmless test file (EICAR). Also medium: no outcome in the log. See [Microsoft Defender](#microsoft-defender) | Windows |
| `proc.new_program` | medium; low in a home directory, but not in hidden folders other than those of known developer tools, for what pip installed, and for `configure` in a source tree | A program runs that was put on this host within the last 10 minutes, wherever it lies, also in `/usr/bin`, and also if it was deleted or renamed after it started. Not reported if a package owns it, if a compiler, build tool or package manager started it, for a package's own scripts and git's hooks, and in temp directories, which are `proc.suspicious_path`'s. Java, Node.js, Python, Perl, Ruby, PHP and .NET count as a build only with a build tool or a project file: what a server or a script writes and starts is reported. Left out are `/nix`, `/gnu` and `/snap`, and in `/run` what container engines, NixOS and removable disks have there. A program that `fim.program_changed` reports as new, too, is one finding, unless you have set a `severity` for one of the two rules. If you replace the agent itself by hand, it is reported like any other program. A package that is installed, used and removed again within seconds is reported, too: its records are gone by the time they are read. Tools from npm, gem, composer and pipx are medium at their first start, once each. A script counts only in containers, where the kernel reports it by its own name; elsewhere scripts are found in the directories that `fim.program_changed` watches. Not seen: a program that is gone within a few thousandths of a second, and where process starts are polled, one that ends or is deleted between two looks. In the system's own directories it is reported once for each time it was written. Elsewhere it is known by its path without the numbers, commits and random ids in it, so the next version in `/opt/app-1.3` or `/srv/app/releases/a3f9c1e` is not reported again. A new Python virtual environment is reported once for each tool started from it | Linux |
| `proc.upload` | medium; low for `ssh`, `scp`, `sftp` and `rsync` | `curl`, `wget`, `nc`, `socat`, `telnet` or `openssl s_client` sends an archive, a database dump or a key, or what `tar`, `gzip`, `mysqldump` and the like write into a pipe. A file is told by its name or by its first bytes, so an archive called `notes.txt` counts. Reported once for each user, program and destination: backups and deployments do the same. Only transfers by these programs are found, not those a script makes itself | Linux |
| `proc.tunnel` | high (tools of intruders), medium (what administrators use as well) | A program was started that makes a tunnel through this host. High: chisel and ligolo-ng, whatever the program is called, and Neo-reGeorg, suo5 and yuze. Medium: `ssh -R`, `ssh -w`, `ssh -D` for others, `sshuttle`, `plink`, `socat`, cloudflared, frp, gost, bore, ngrok, localtunnel, rathole, SoftEther. Reported once for each user, program and destination. See [Tunnels](#tunnels) | all (macOS: never high) |
| `proc.campaign_name` | high if only root can have put the file there, medium otherwise | A program is called like something that the attack tool ARTEX leaves behind (`artx-...`, `.artex_id`, `artex-exec-...`), or prints one of its words. See [Names of an attack tool](#names-of-an-attack-tool) | all (Windows: medium) |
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
exports, password mails and scheduled jobs. The same holds for every application
that you name in `detect.service_names`.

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

### Applications that are their own server

Web servers and databases are known by their names. Applications in Node.js,
Python, Java or Go are not: they take connections themselves, and each is called
something else. `proc.app_shell` (extended profile, Linux) finds them by that.
An application is a program that takes TCP connections, that the system started
(a systemd unit, or a container that root started), and that is an interpreter,
runs in a container or is not from the distribution. Programs that are there to
hand out shells or to run jobs are left out: SSH, code-server and the server of
VS Code, Jupyter, web terminals, CI runners, monitoring agents, the management
of Proxmox VE and Kubernetes.

- For the first **7 days** the agent learns what the application runs and
  reports no new commands. Only days on which it ran count. After two weeks
  without it, learning starts again.
- After that, a command it has not run before is **medium**, once, and again
  only after 35 days without it. At most three such findings a day for each
  application; then one says that there were more.
- **High** is what hardly anybody but an intruder runs through an application:
  `id` alone, `/etc/shadow`, private SSH keys or a shell's history on the
  screen, `sudo -l`, a search for setuid programs, a shell without a command, a
  download that is run at once, a command written so that filters do not see it.
  Two smaller signs within ten minutes are high as well, such as `whoami` and
  then `cat /etc/passwd`. In the first 7 days these are reported as medium, and
  what was reported then counts as known: the same sign is not reported again
  until 35 days have passed without it. So read the alerts of the first week.
- A command that had ended before it could be read is never high. Neither is
  text that a visitor may have typed: a search for `/etc/shadow`, or an uploaded
  file called `.bash_history`. Nor is a wait until a port answers, here or on
  another machine.

An application is remembered by the name of its unit, or in a container by its
program, what that runs and its lowest port. Several that take connections in one
container count as one application, the one known longest. An update or a new
container of the same application does not start the learning again.

**False alarms.** Mostly there is nothing to do: the same command is not
reported again. These are to be expected:

- The first use of a terminal that the application offers in the browser, as
  many administration tools do, is high ("started a shell without a command").
  So is the first terminal that somebody opens with an editor attached to the
  application's container.
- What an application runs only when it starts is new at its first restart after
  the 7 days. That is one finding, medium unless it is on the list above.
- A command that keeps coming back because it runs less than once a month:
  name it in `[[allow.service_shells]]`. The alert shows the entry, unless the
  command has a password in it. **Add one only if you know that the application
  runs that command.**
- An application that runs whatever its users want: set
  `[rules."proc.app_shell"]` to `severity = "low"` on that host.

What it does not see:

- What an intruder does without starting a program: reading files or sending
  data from inside the application.
- A program that is only new and that the application starts directly, without a
  shell. Those are looked at for the signs of an intruder alone.
- What is started by a program in between, other than a shell, an interpreter or
  a launcher such as `timeout`, or by one that has cut itself loose from the
  application.
- A command that the application runs anyway, with other arguments. If it often
  runs `curl`, only a new host is reported, and after ten hosts none. If it
  often runs `cat`, a file with secrets counts only where the command names it.
- Applications that listen only on a Unix socket, that somebody started from a
  login, or that run under an ordinary account in a container without root or on
  a host without systemd.
- Servers from the distribution (on NixOS: all from the store) that are not
  Node.js, Python, Java or the like.
- Two containers with the same program, script and port are taken for one
  application. If there are more than 128 applications, the others share one
  memory, and nothing they do is high.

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

### Files with secrets that a service shows

An intruder who can run code in a web application reads its passwords first.
On Linux, `proc.service_program` is high when a network service starts

- any command on a file that only administrators need: `/etc/shadow`,
  `/etc/passwd`, `/etc/sudoers`, something in `/root`, `.ssh` or `.aws`;
- `cat`, `grep` or the like on one of these: the environment of a process
  (`/proc/1/environ`), a `.env`, a `wp-config.php`, a shell history, or a file
  with a login in somebody's home.

Each file is reported once, and again after 35 days without it.

**What a visitor may have typed is medium:** what `grep` is to look for, names
behind other text, and paths with `/../`. An application whose search box runs
`grep` gives it whatever people look for, also `/etc/passwd`.

For the second kind, a visitor may also have put the file there. So it does not
count:

- if there is no such file;
- if the file lies in an upload or temp directory;
- if it lies outside the web server's directories, in a place where the service
  can write.

It is medium in the first eight days after the installation or update, and if
the command gave only a relative name and the directory could not be seen any
more. Other names (`config.php`, `settings.py`) are medium, like any program that
is new. For each account there are at most ten findings of each severity a day.

### Programs in memory

`proc.fileless` compares a program in memory byte for byte with others that it
may be a copy of: the program of the processes that started it, the container
tools in the usual system directories, and what the same process ran before, if
only root can have put that there. If one of them is the same, there is no
finding. Otherwise it is one of two:

- **high**, "Fileless execution": it is a copy of none of these, or the program
  it is a copy of was removed while the copy runs. A program larger than 256 MB
  is never taken for a copy: no container tool is.
- **medium**, "Program in memory that could not be checked" (`compared: no` in
  the evidence): the agent looked again and still could not say. Comparing takes
  time, and the agent spends only a part of its own on that. (What root starts
  has a share that others cannot use up.) It does not look into file systems that
  may never answer. It is also medium if everything that saw the same files, such
  as the whole container, had ended by then. If the agent can compare later and
  it is no copy, a high finding follows. There is one such alert for each user
  within `alert.dedup_secs`.

After an alert, copy the program while it still runs:
`cp /proc/<pid>/exe <file>`.

**False alarms:** a security product that starts helpers from memory, and
container tools in a container that start themselves again in the same process
(`crun`). As medium: a container engine in an unprivileged container whose files
lie on an overlay, or in a container that ends within a second or two of the one
it started. `allow.process_names` or `allow.process_paths` (with the `exe` from
the evidence) silences a program you trust. Both go by the name alone, so
whatever else has the same one is not reported either: use them only on hosts
that need it.

**What it does not see:** that a genuine copy of an installed program does
something bad. All other rules judge it, like that program with those arguments.

### Tunnels

A firewall keeps connections from outside away from a host. A tunnel turns that
round: a program on the host connects to the outside, and whoever is there gets
in through that connection. `proc.tunnel` reads the arguments a program was
started with.

- **High** are chisel and ligolo-ng, under any name: nothing else has such
  arguments. Chisel that is called `nginx` is still chisel, and the finding says
  that the name is another one. Neo-reGeorg, suo5 and yuze are high as well, but
  only under their own names (yuze also as a library that `rundll32` runs). A
  tool under its own name that `proc.attack_tool` reports is not reported twice.
- **Medium** is what administrators use too: remote support, a home server, a
  database behind a jump host. Of ssh only what lets **others** in counts:
  `ssh -L` and `ssh -D 1080` serve this host alone and are not reported.
- Also **medium**: the arguments look like chisel's or ligolo-ng's, but that is
  not certain. This is so if the program had ended before its arguments were
  read, on macOS, which gives only the whole line, if there are words among them
  that the tool has no use for, and if there are more than the agent reads (256
  arguments, 16 KB).

Tunnels of the medium kind that run when the agent first looks are learned and
not reported. One of the high kind is reported once, as medium, with "already
running" in the text. On a host that has just started, this first look lasts
until the host has been up for ten minutes: some services start after the agent.

The same tunnel is reported once, and again when it was gone for more than 35
days. It is another one if it gets to the same host in another way (`HostName`,
`ProxyCommand` or `-J` of ssh, `--proxy` of chisel). For one user there are at
most ten findings of each severity a day; one more says that there were others.
All containers count as one user. Passwords and tokens in the arguments are
shown as `***`.

**False alarms.** Do nothing: a tunnel of yours is reported once. If its
destination changes all the time, put the path of the program into
`allow.process_paths` (one that only root can write to: whatever else is put
there is not reported either), or set `[rules."proc.tunnel"]` to
`severity = "low"`. A new container that runs chisel is high: only you know that
it is meant to be there. This rule reports it once. If the program is called
`chisel`, `proc.attack_tool` reports it instead, each time it or the agent
starts.

What it does not see:

- A tunnel that is set in a file (`RemoteForward` in `ssh_config`) or in the
  environment, or that is built into a program.
- A tool that was changed to take other arguments.
- frp, ngrok, localtunnel, rathole, `sshuttle` and `plink` under another name. On
  macOS that goes for every tool of the medium kind.
- A program with another name that ended before its arguments were read.
- The agent of ligolo-ng when it waits for connections (`-bind`).
- WireGuard, OpenVPN and Tailscale.

### Names of an attack tool

ARTEX is an attack tool that names what it leaves behind: programs, cron jobs,
units, accounts, web pages. Tripvex knows these names and uses them in three
ways:

- As evidence. A finding of any other rule about something with such a name has
  `campaign: ARTEX` and `campaign_name`, and says so in its text.
- As a reason for more. A medium finding about a new cron job, unit or other
  watched file, or about a new Windows service, becomes **high** if only root
  (an administrator) can have made it. Nothing becomes critical, and nothing is
  raised for a name that others can choose, such as that of a file in `/tmp`, of
  an upload or of a program that a user started.
- As a finding of its own, `proc.campaign_name`, when such a program starts, or
  when a command prints one of the words that the tool looks for in the answer.

A name proves little: anybody can use it, and the tool can be told to use
others. So that nothing is found means nothing. Text that only mentions a name
(`grep artx- /etc/cron.d/*`, a block list called `artex-ips`) is no finding.

**False alarm:** a job of your own with such a name: call it something else.
`[rules."proc.campaign_name"]` with `severity = "medium"` keeps the note in the
evidence and raises nothing, `enabled = false` removes the note as well.

### Short commands on Windows

The agent lists the processes every 5 seconds. On Windows it does not hear from
the kernel when a program starts, so a command that ends within these seconds
(`whoami`, `certutil`, `reg save`) is not in that list. Windows can write every
program start into its Security log, but normally does not. If it does, the
agent (extended profile) reads them there and judges each like a process it saw
itself, with up to three parents. What is known only from that log is high at
most, says so in `seen_in`, and is reported once for the same command, program
and parent, and again after 35 days without it.

The agent does not switch this on. `tripvex-agent check` says how it is set, and
what to type in an administrator's prompt:

```
auditpol /set "/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable
reg add HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
wevtutil sl Security /ms:134217728
```

The number stands for "Process Creation" in every language of Windows. The
second line adds the command lines (Windows 8.1 and later); without it the agent
sees only names, and most of these rules need the arguments. **Whoever can read
the Security log can then read them, also passwords that were given on a command
line.** The third gives the log 128 MB: the agent itself starts a few programs
in each pass, which fill about 100 MB a day. Don't give it much more. Windows
searches the whole log for new logins at every pass, and where that takes longer
than 10 seconds they are missed; the agent's log says so. In a domain, set the
first two in Group Policy, which overwrites local settings.

The agent then sees many commands for the first time, also those of your own
management tools and updaters: each that looks like an attack is reported once.
If this host contains itself at `high`, run `tripvex-agent disarm` before you
switch it on, and `tripvex-agent arm` a week or so later.

What the rules make of it:

- `proc.service_program` is high for what someone new on a machine starts first
  (`whoami`, `systeminfo`, `net user`, `certutil`, `reg save`, ...) and for a
  program in a folder where the service can put files (`C:\Windows\Temp`,
  `C:\Users\Public`, the temporary files of ASP.NET). It is medium if nothing
  shows that the system started the service, such as a web server on your own
  desktop. ASP.NET's compilers and Windows' error reports are not reported.
- `proc.service_shell` is high at most for a shell that had ended, and medium if
  nothing shows that the system started the web server. A shell that still runs is
  rated as [everywhere else](#which-programs-count-as-a-service).
- A program from a temp folder that has ended is not reported by
  `proc.suspicious_path`: installers and updates do that all day.

What it does not see:

- What was started while the agent was stopped, and before Windows recorded it.
- If more programs start than the agent can read (2,000 in a pass, or 8 MB of
  text), they are judged later, and the agent's log says so. It also says so if
  the Security log or Defender's cannot be read or takes too long.
- Windows itself may not record a program whose command line is near the limit of
  32,767 characters. A program can also hold up whoever asks for its command
  line; the agent goes on without it and names it in its log.
- Tomcat and other servers that run as `java.exe` do not count as a web service
  on Windows. Name them in `detect.service_names`.
- A program that asks Windows for passwords itself, without a command that
  `cred.dump` knows. That is what Defender is for.

**False alarms:** a backup or support tool that does what `cred.dump` reports is
reported once and then known. `allow.process_paths` goes by the program that
carries the command out. Never put Windows' own (`reg.exe`, `cmd.exe`,
`powershell.exe`, `rundll32.exe`) in there: intruders use the same ones, and
every rule for processes would leave them alone.

### Microsoft Defender

`malware.found` and the Windows part of `defense.tool_off` read the log "Windows
Defender/Operational". Only entries that the system itself wrote count, so
nobody else can invent one. Names in an archive and the address of a download
are text that whoever sent the file could choose: they are shown, but never make
a finding high. What was in the log before the agent was first started is not
reported; what came while it was stopped is.

- The same threat in the same file is reported once, and again after 35 days
  without it or if the outcome is worse. Several files with the same threat are one finding. There
  are at most ten findings of each severity a day, then a summary: somebody who
  uploads files all night cannot bury the rest.
- A part of Defender that is off is reported once, and again only after it was
  on. A new exclusion, a changed setting and a change that was refused are
  reported once, and again only after 35 days without them. If another antivirus
  product is installed, Windows switches Defender off: that is one finding.
- Other antivirus products are not read.

A finding that says "removed" still means that something brought the file here.
To stop reports about a folder with samples of your own, exclude it in Defender:
that is one last finding.

## Network

| Rule | Default | Fires when |
|---|---|---|
| `net.backdoor_port` | high | Something starts listening on a port popular with bind shells and bots: 1337, 4444, 4445, 5555, 6666, 6667, 6697, 9001, 12345, 31337, 54321 |
| `net.new_listener` | medium | Any new non-loopback TCP listener appears after the baseline. Exempt ports with `allow.listen_ports` |
| `net.firewall_off` | medium; low if only single ports were closed before and no command for it was seen, or if there was no firewall to switch off | There were rules that turn away incoming traffic, and none is left for 15 seconds (Linux). An accept for everybody in front of them counts as none left. If a command did it (`iptables -F`, `nft flush ruleset`, `ufw disable`, `systemctl stop firewalld`, a default policy set to accept), the finding names it and who gave it. The rules are read once a minute, and shortly after a program that changes them was started. Where they cannot be read, the command alone is reported. A ban of single addresses is not a firewall. A restart of the firewall, or a script that sets it up again, is not reported, nor are the rules of fail2ban, Docker and other programs that come and go |
| `net.dns_changed` | medium; low for a resolver or a module that came with a package | The host asks a DNS server it has not used before (`/etc/resolv.conf`, systemd-resolved, NetworkManager; Linux). Each server is reported once. A laptop that changes networks reports each network's servers the first time. A server on the host itself (127.0.0.1) is low if a known resolver such as dnsmasq, unbound or systemd-resolved answers there or was installed within the last hour (`resolver`), otherwise medium: look at what listens on port 53. A new module in the `hosts:` line of `/etc/nsswitch.conf` is reported as well (`module`, `file`), low if a package ships it |
| `net.drop_site` | medium | A program contacts a site where anybody can leave something for others, or look at what was sent to it: `webhook.site`, `interact.sh`, `transfer.sh`, `0x0.st`, `file.io` and others. Reported once for each user, program and site. See [Sites for leaving things](#sites-for-leaving-things) |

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

### Sites for leaving things

Developers use the sites of `net.drop_site` to test, and intruders use them to
take data out or to see whether a command ran. The rule reads the arguments of
programs such as `curl`, `wget`, `nc`, `openssl`, `dig`, `nslookup` and `ping`.
An address that is only part of a longer text in them, such as a header or a
message that is sent, can count too. It does not see a program that has the address
built in or reads it from a file (`curl -K`), a script that puts it together,
`getent`, or a site that is not on the list. Pastebins and large file services
are not on it: too many people use them. Where the agent hears of a start from
fanotify alone, as in some containers, `dig`, `ping` and `aria2c` have often
ended before their arguments are read.

A false alarm comes once, so you can leave it at that, or set
`[rules."net.drop_site"]` to `severity = "low"`.

## Logins and accounts

| Rule | Default | Fires when | Platforms |
|---|---|---|---|
| `auth.guessed_login` **HC** | high | Someone got in over SSH with a password, from an address that had been guessing. Either it failed with 3 or more accounts within a day, the one that got in among them, and was banned or reached `detect.bruteforce_threshold` failures in 10 minutes; or it was banned and had failed 20 times or more, all for that account or for 3 or more accounts together. A script that keeps failing as someone else behind the same address does not count against a colleague. See [below](#guessed-passwords-and-banned-addresses) | Linux (sshd) |
| `auth.login_from_banned` | medium | Someone got in over SSH with a password from an address that fail2ban or CrowdSec banned within the last day, and it does not look like guessing. Mostly the same person after a lockout | Linux (sshd) |
| `auth.bruteforce_success` | high | A successful login from a source with `detect.bruteforce_threshold` or more failures in the previous 10 minutes. On Linux only logins with a password, and not those reported as `auth.guessed_login` | Linux (sshd), Windows (RDP / network logon) |
| `auth.unknown_user` | high | `allow.users` is set and someone else logs in | all |
| `auth.unknown_source` | high | `allow.login_sources` is set and a remote login comes from elsewhere | all |
| `auth.root_remote_login` | medium | A remote login directly as root / Administrator | all |
| `auth.new_network` | medium | An account that has signed in for a while does so from a network it never used. Not in the first 14 days. See [Logins that are unusual for the account](#logins-that-are-unusual-for-the-account) | Linux (SSH, Proxmox VE), macOS (terminal sessions), Windows (remote desktop / network logon) |
| `auth.unused_account` | medium | An account signs in that has not done so for 60 days or more. See [below](#logins-that-are-unusual-for-the-account) | all |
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

### Logins that are unusual for the account

A stolen password or key works. What gives it away is where, or when, it is
used. In the extended profile the agent remembers for each account from which
networks it signed in, and on which day it last did. The first login from a new
network is reported; after that the network is known, until nobody has come from
there for 180 days.

A **network** is about what one home or one office floor has: the first three
numbers of an IPv4 address (`/24`), or a `/56` of IPv6. The addresses that
Tailscale gives out count as one network. When a second network of the same
provider turns up (the same `/16`, or `/32` of IPv6), the two become one: a home
line has an address that changes. This is not done for private addresses: there
the next network is another place.

`auth.new_network` reports an account only if all of this is true:

- it has been known for 14 days, and signed in on 5 of them or more;
- it signed in on at least three times as many days as it has networks;
- it had fewer than 3 new networks in the last 45 days. An account that changes
  all the time (a build job on cloud machines, somebody who travels) is left
  alone until it has been quiet for that long.

`auth.unused_account` looks at every account with a login shell in
`/etc/passwd`, and at every account that signed in before. The 60 days count
only while the agent runs: after a pause of more than two days they begin again.
A login at the machine itself, and a session that stays open, count as using the
account.

There is one alert for one login. If the login is reported anyway, by
`auth.root_remote_login` or `auth.unknown_source` for example, that finding has
the same in its evidence: `new_network`, `usual_networks`, `days_seen`,
`unused_days`. A host reports at most five of these findings in seven days, and
at most three of them about users of Proxmox VE. The last one says so; further
ones are only in the agent's log.

**Proxmox VE.** On a node, sign-ins to the web interface and the API count too
(evidence `via`), under their own names (`root@pam`). The address of a request
is only in `/var/log/pveproxy/access.log`, which belongs to the web server's
account. So before a user is reported, the agent looks in the journal whether
the Proxmox daemon, which runs as root, recorded a sign-in of this user within
the two hours before. If none is on record, nothing is reported. `confirmed` in
the evidence says what it found:

- a sign-in is on record: the user is certain, the address is what the web
  server wrote;
- it cannot be checked: API tokens are logged nowhere else, and neither are
  names with letters such as "ö";
- the journal did not answer.

A finding can come up to ten minutes after the sign-in. Failed sign-ins are not
counted: use fail2ban with Proxmox's own filter for those. Because the web
server's log is no proof, these users are never left alone for changing all the
time. One who has changed network on three days in 45 is reported every 30 days
at most. Expect that from a home line with another address every day, or from a
build job that uses an API token on changing cloud machines.

**Windows.** Remote desktop and network logons (file sharing, WMI) are read from
the Security log. Accounts are told apart by their number (SID), not by name.
The accounts of the system and those of the domain's computers are left out. A
login as Administrator by remote desktop from a new network can give two
findings, because Windows logs it twice.

**False alarms.** Mostly there is nothing to do: the network is known now. An
old account that is needed a few times a year gives one `auth.unused_account`
each time. Only where everybody logs in from fixed addresses, put these into
`allow.login_sources`. A listed address is never a new network. But an SSH or
remote desktop login from anywhere else is then `auth.unknown_source`, which is
**high**: a host that isolates itself at `high` goes offline when somebody logs
in while travelling.

What this does not see:

- An intruder in a network that the account uses: the same office, VPN or jump
  host, or, after a changing home line became one network, the same provider's
  `/16`.
- The first 14 days after the installation, after `tripvex-agent baseline`, and
  after the agent was away for more than 30 days. Logins while the agent does
  not run.
- Accounts that change all the time, and one for 45 days after its third change
  (Proxmox VE users: for up to 30 days after a finding).
- SSH through a tunnel that ends on the host: `sshd` logs 127.0.0.1. The same
  goes for Proxmox VE behind a proxy on the node itself, unless pveproxy is told
  the real address (`PROXY_REAL_IP_HEADER` in `/etc/default/pveproxy`).
- WinRM and PowerShell remoting from a new network: Windows logs these logons
  without an address. They do count for `auth.unused_account`.
- Proxmox VE: a stolen ticket that is used on another node than the one it is
  from, and what is done with `pvesh` on the node.
- Where logins are read from a syslog file and not from the journal, a local
  user can write made-up logins there, as for the other login rules. They cannot
  push out what was known for longer than a few days, but they can cost alerts.
- More than 500 accounts on one host.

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
| `honeytoken.touched` | high, medium | Linux: a decoy of `[[honeytokens.extra]]`, which other accounts than root can read. High if an account that is not root opened it, by whatever name. Medium if it is not known who it was, if it was root inside a container, if a web server has come to hand out that directory, and if the file was changed or deleted. Nothing if root read it, or ClamAV or Defender under the account that their package made. See [Decoys for other accounts](#decoys-for-other-accounts) |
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
| `cred.read` | high, medium, low | Linux: password hashes, private keys and the credentials of cloud and database clients are opened by a program that has no use for them. Watched are `/etc/shadow` and its copies, the SSH host keys, the TLS keys in `/etc/ssl/private`, `/etc/pki/tls/private` and `/etc/letsencrypt`, and in every home the credential files, the logins of AI tools (Claude Code, Codex, Gemini, Copilot, OpenCode, Cursor) and each private key in `~/.ssh`, whatever its name. High for a copy of the password hashes by name (`cp /etc/shadow`), every time, and for one program or script that reads three or more different kinds of credentials. Also high, once: three kinds that one login session, service or program shows or copies [one after the other](#several-kinds-one-after-the-other). Medium for other tools that show, copy or pack files, and for code on a command line, from a pipe or at a prompt (`python3 -c`, `perl -e`, `bash -c`) that reads one of them. Low, and once, for package managers, security checks (`lynis`, `rkhunter`, `chkrootkit`, `tiger`, `debsecan`), `dracut`, `git` over `/etc` and searches through whole directories for something else (`grep -r word /etc`). The programs these files are for (`sshd`, `sudo`, `ssh`, `aws`, `kubectl`, `nginx`, `certbot`, ...) are not reported if they lie in the system's directories. A backup is reported once, a tool once for each file and script that starts it (at a prompt: once in a session). A program that reads several kinds is reported once for each version of it if only root can change it, and otherwise every time. `tripvex-agent check` from a copy of the agent that is not the installed one is reported, too. Add programs of yours to `allow.process_names` or `allow.process_paths` |
| `cred.metadata` | high, medium | Linux: a command (`curl`, `wget`, `ffmpeg`, `python3 -c`, ...) asks for the cloud keys of this machine: the role's credentials at 169.254.169.254 or the like, of AWS, Google Cloud, Azure and Alibaba Cloud. High only if a network service or an application that the system started does it, the address is the real one, and the kernel says that this machine is in that cloud (medium in the first eight days after the installation or update). Otherwise medium: whoever can have a web application fetch an address can choose this one, also where there is nothing to be had. Reported once for each cloud and script, service or session. A request for something else there (`/latest/meta-data/instance-id`) is not reported. The provider's own libraries, command line tools and agents ask from inside their process and are not seen. If it is a script of yours, there is nothing to do; if not, end the role's sessions in the cloud console |
| `backup.destroyed` | high; medium if some are left, or if it could not be checked | Linux: snapshots or backups are deleted so that nothing is left to go back to, which is what ransomware does right before it encrypts. High if root deleted three or more snapshots of a ZFS dataset, or of the same thing in a directory of btrfs snapshots, and none is left while the data itself is still there; if the only dataset or pool named after backups was destroyed; if, on a Proxmox VE node, three or more guests that still exist (or two, if that was all) lost their last local backup and no other storage for backups is set up; or if a medium one comes within ten minutes of something else of this kind, such as guests that are stopped. Medium for five or more deletions within ten minutes with `zfs`, `btrfs`, `lvremove`, `snapper`, `timeshift`, `restic`, `borg` or the client of Proxmox Backup Server, for commands that delete a whole repository, and for five or more backups deleted in Proxmox. See [Backups and guests](#backups-and-guests) |
| `vm.mass_removed` | high; medium for guests that were only stopped, that were not in use, or if it rests on a log that others than root can write | On a Proxmox VE node, three or more guests are destroyed, or their disks deleted, within ten minutes: high if at least one of them had been in use for more than eight days, and until the day before. Three or more guests, and at least half of those that ran (or ten), are stopped within ten minutes: medium, high together with deleted snapshots or backups. It does not matter whether this was done in the web interface, over the API, with `qm`, `pct` or `zfs`, or by ending their processes. See [Backups and guests](#backups-and-guests) |
| `fim.launchd` | medium | LaunchDaemons / LaunchAgents (macOS) |
| `fim.scheduled_task` | medium | `System32\Tasks` (Windows) |
| `fim.hosts` | low | hosts file |

A new cron job, unit, boot script or other file that a medium rule of this table
watches, or a new line in one, is high if it carries a name of the attack tool
ARTEX and only root can have put it there. So is a new Windows service with such
a name. See [Names of an attack tool](#names-of-an-attack-tool).

### What the extended profile adds

The default profile knows what is almost never benign. The extended profile adds
what an intruder does before and after that, and what other people do as well:

- **An application or a web server does something new.** `proc.app_shell` and
  `proc.service_program` report the programs it starts, `web.script_written` the
  scripts it writes, `cred.metadata` its request for the machine's cloud keys.
- **Somebody collects passwords and keys**: `cred.read`, on Windows `cred.dump`,
  and `honeytoken.touched` for decoys that you put where an application finds
  them.
- **Somebody keeps a way in, or takes data out**: `proc.tunnel`,
  `net.drop_site`, `proc.upload`, `net.new_listener`, `fim.run_hook`, `fim.cron`
  and the like.
- **An account signs in from a new network, or after a long time**:
  `auth.new_network`, `auth.unused_account`.
- **Something that protects the host was switched off, or traces were removed**:
  `defense.tool_off`, `net.firewall_off`, `log.emptied`, `log.history_cleared`.
- **Backups, snapshots or the guests of a Proxmox VE node are deleted**, or
  files are encrypted: `backup.destroyed`, `vm.mass_removed`,
  `fs.mass_encryption`.
- **Programs that do not belong here**: `proc.new_program`,
  `fim.program_changed`, `proc.fileless`, `proc.attack_tool`,
  `proc.campaign_name`, and on Windows what Microsoft Defender found
  (`malware.found`).

These rules exist to be read, not to act by themselves. Five of those that only
the extended profile has can be critical and so contain a host at the default
`response.min_severity`: `proc.reverse_shell`, `proc.attack_tool`,
`proc.ransomware_prep`, `fim.ld_preload` and `kernel.module_hidden`. All others
are high at most.

**If you have set `response.min_severity = "high"`, the extended profile
contains hosts for everything that is rated high on this page.** Some of that is
everyday work:

- a new local account, or one that joins the group `docker`; an edit of
  `sshd_config`; a program replaced by hand in `/usr/bin`;
- in every profile, each package that is installed where etckeeper keeps `/etc`
  in git (`proc.hidden_exe`: its hook lies in `/etc/.git/hooks`), and a
  program that `go run` starts from `/tmp` (`proc.suspicious_path`);
- an update of a web application or an add-on whose scripts run what an
  administrator sends them (`web.script_written`, once for each script);
- a private key, a cloud login and a third file with a login shown or copied
  within ten minutes, as somebody does who moves a server file by file
  (`cred.read`);
- a terminal that an application offers in the browser, when it is first used
  (`proc.app_shell`);
- a chisel tunnel of your own, when it is new (`proc.tunnel`);
- a backup with an account of its own that reads a decoy of yours
  (`honeytoken.touched`), and on Windows a backup or support tool that copies
  LSASS's memory or `ntds.dit`, the first time (`cred.dump`);
- three or more long-used guests of a Proxmox VE node that are retired or built
  again, or all snapshots of a dataset deleted (`vm.mass_removed`,
  `backup.destroyed`): see [Backups and guests](#backups-and-guests).

So on such a host run `tripvex-agent disarm` before you switch the extended
profile on, and before an update that brings new rules. Leave it like that for
two weeks, because some rules are only high after what they learn below. Then
`tripvex-agent arm` lists what would have contained the host. Lower single rules
where it is right for this host: `[rules."proc.app_shell"]` with
`severity = "medium"` still alerts.

**What the agent learns first.** The rules find out what is normal on this host,
so they need no settings. Until then they say less. After an update the time
begins for the rules that are new in it.

| What it learns | How long | Until then |
|---|---|---|
| What was there before: programs, setuid programs, files that run something, tunnels | The first look | Not reported. Chisel and the like that already run are reported once, at medium; if the program is called `chisel`, `proc.attack_tool` reports it at every start of the agent, high |
| What protects the host (`defense.tool_off`) | 10 minutes at work | A tool that stops is not missed |
| What each application runs (`proc.app_shell`) | 7 days on which it runs | New commands are not reported, the signs of an intruder are medium |
| Who reads secrets: several kinds one after the other (`cred.read`), cloud keys (`cred.metadata`), files that a service shows (`proc.service_program`) | 8 days on which the agent runs | Medium in place of high. Only what somebody types at a prompt can be high from the start |
| Which guests are in use on a Proxmox VE node (`vm.mass_removed`) | 8 days from the start of the guest, also before the update | Medium if they are destroyed |
| Where each account signs in from (`auth.new_network`) | 14 days, and 5 days with a login | Not reported |
| Which accounts nobody uses (`auth.unused_account`) | 60 days | Not reported |

**One start is one finding.** Where several rules report the same process, the
most severe finding stays. Its evidence has the ids of the others in `also` and
their titles in `also_found`. Notifiers go by those ids too
([OPERATIONS.md](OPERATIONS.md#which-alerts-go-where)). What a shell starts is
another process, and can be a finding of its own.

**What was reported once** comes back after 35 days without it. Days on which the
agent did not run don't count. So what runs once a month is reported once, and a
host that was switched off for weeks does not report again what it has had all
along.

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
- What was there before the agent was first started is not reported. What
  changed while the agent was stopped is found at its next start for programs,
  setuid programs, files that run something, start-up files, name servers, the
  firewall, protection tools and the agent's own configuration. For the first
  three and for protection tools the finding says so in `noticed`. None of this
  contains the host, except that a firewall that is gone is reported about three
  minutes after the start like any other finding. **Web scripts, emptied logs,
  histories and uses of credentials from that time are not reported.** The
  server tells you that a host was silent: look at those yourself.
- Programs that a service starts (also on Windows), readers of credentials,
  destinations of uploads and tunnels are remembered, and reported once.
- Copies of the system (nightly backups, a chroot with dpkg or apk records of
  its own) are low and come as one finding. If you replace a program on purpose
  with `dpkg-divert`, the finding is medium and says so.

What it needs: `web.script_written`, `fs.mass_encryption`, `cred.read` and
`honeytoken.touched` hear of files from the kernel (fanotify, which needs
`CAP_SYS_ADMIN`), and `fim.setuid_added` does so as well. The agent's log says
at start what it has (`written files`, `credential reads`, `process starts`),
and `tripvex-agent check` says `decoy reads: fanotify available` where it works.
Where it does not:

| | `web.script_written` | `fs.mass_encryption` | `cred.read` | `fim.setuid_added` |
|---|---|---|---|---|
| CentOS and RHEL 6 and older | New, renamed and linked files in the web server's directories are found every `fim_interval_secs`; files changed in place are not | Only encryption programs that are started again and again | Only if a program that shows, copies or packs files was given the file by name | Only in the listed directories, and when it is started |
| Containers without the capability | The same, but not a file that is older than the last change of its new directory and does nothing suspicious | The same, if `process starts` in the log says that they come from the kernel | The same | The same, if process starts come from the kernel |
| CentOS and RHEL 7, other kernels before 4.20 | What services with `PrivateTmp` or another mount namespace of their own write is found like that, too | Not for such services | Reported | Not when such services write it, but in the listed directories |

Good to know when a finding is missing or late:

- What it costs, measured with 0.8.0 on one machine in percent of one processor
  core: 0.2 to 0.3 when nothing happens (0.1 to 0.2 without these rules), 7 to 8
  with 200 program starts a second (4 to 6), 2 with 100,000 files among the
  system's libraries (0.3), and 40 to 55 while 15,000 to 30,000 small files a
  second are unpacked (0.2). Memory: 5 to 20 MB (3 to 12). On CentOS 6 and 7
  with two cores: 0.5 to 0.6 when nothing happens (0.2 to 0.3), 6 to 8 with 270
  program starts a second (4 to 5). While files are unpacked, 56 on CentOS 7,
  where that then takes about twice as long, and 2 on CentOS 6, whose kernel can
  report less.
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
  not searched, so that one that does not answer does not stop the agent. (Before
  Linux 5.6 this does not hold for every check: watch the server for
  `agent.offline` there.) Web roots on one are named in the log once a day.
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
(Node.js, Python, Go) are watched by `proc.app_shell`, which is never critical
and so does not cut the host off with the default settings. If a shell under
such an application should do that, name its process or its program in
`detect.service_names`. `node` covers the Node.js programs that the system
started, also with Node.js 24, which calls its process `MainThread`. One that
gives itself a title, such as `next-server`, has to be named by that. The agent's
log names at its start the running programs that an entry covers only by the name
of their file. First allow the commands that the application is known to run
([Applications that run commands](#applications-that-run-commands)).

### Several kinds one after the other

`cat ~/.ssh/id_ed25519`, and a minute later `cat ~/.aws/credentials`: each is
medium by itself. `cred.read` also puts together what one login session, one
service or one program has shown or copied within ten minutes, one file at a
time.

| What came together | Rated |
|---|---|
| At a prompt, also over SSH: three kinds that the kernel named, one of them password hashes, a private key (not that of a TLS certificate), or a login for AWS, Google Cloud, Azure or Vault | high; medium in the first eight days if a script did any of it |
| At a prompt, one of the three known only by its name, or none that opens other machines: only containers, clusters, databases and the like | medium |
| By a service, a program, a shell without a terminal (many CI runners feed one), or commands given to `ssh` (`ssh host cat ...`): three kinds, one of them as in the first row. The third can be one that is known only by its name | high; medium in the first eight days |
| The same without one as in the first row | medium |

Files that only their name tells (`.env`, `wp-config.php`, `.bash_history`)
count as one kind together, and only from a command line. Scripts count at a
prompt, not in a job: cron, timers and CI runners that start a script are left
out. Whole directories (`tar`, `cp -r`), a `grep -r` for some other word,
backups, package managers, editors and the programs the files are for do not
count. A session is told once, a service or a program once until it was not seen
for 35 days.

**False alarm:** somebody who moves a server or sets up a new laptop file by
file does the same. Nothing has to be changed; the next session is judged anew.
A tool that does it all the time goes into `allow.process_paths`.

What it does not see:

- Whoever lets more than ten minutes pass between two files.
- Whoever packs or copies the directories as a whole. That is medium, as each
  file alone is.
- A program that somebody brought along and that opens the files itself. From
  three kinds on, `cred.read` reports that program.

### Backups and guests

`backup.destroyed` and `vm.mass_removed` go by what is left, not by who did it:
an intruder with a stolen password looks like an administrator. Of commands only
root's can be high: what other users or containers call `zfs` is medium at most.

**Before planned work, disarm the node for a while**:
`tripvex-agent disarm --for 2h`. It still alerts, and is not isolated. With
`response.min_severity = "high"` the node is taken off the network otherwise,
when:

- three or more guests that were in use are retired, or destroyed by a job
  (Terraform, Packer, Ansible) that builds them again;
- most guests are stopped for maintenance, and within the same ten minutes five
  or more snapshots or backups are deleted. Guests that are only stopped are
  medium.

**Snapshots.** When three or more of one place are deleted, the agent looks at
what is left: it runs `zfs list`, or counts the snapshots in the directory.
Clean-up jobs always leave some, so they stay silent or are reported once as
medium, and again only if they delete far more than before, or after 35 days
without it. A dataset that is destroyed as a whole counts as one, whatever was
in it. Medium, and once:

- a dataset with backups that is destroyed while others with such names are
  still beside it;
- the last snapshots of a dataset, if as many datasets were destroyed in the
  same minutes (copies of containers or test databases).

Not counted: `restic forget --keep-*`, `borg prune`, `snapper cleanup` and other
retention, dry runs, the snapshots that Proxmox makes for replication, migration
and backups, and Docker's own layers. A script that makes one btrfs snapshot of
each subvolume for a backup and deletes them afterwards is not high by itself:
with five or more subvolumes it is one medium finding.

**Guests.** On a Proxmox VE node the agent also reads the task log
(`/var/log/pve/tasks/index`), the list of storages, and the names of the files
in the backup directories on local disks. If others than root can write the task
log, it is not enough for a high finding: then the guests must also have run and
be gone. What happened while the agent was not running is medium: people stop it
for such work.

Guests that are not older than eight days are never high, and not reported at
all if they were created on the node. (Clones and restored guests are one medium
finding: Proxmox's log does not say which guest a clone became.)

Stopped guests are reported once for each Proxmox user and time of day, in blocks
of three hours. So a lab that is switched off every evening is one alert.
Virtual machines that the kernel ended for want of memory are not counted, nor
are guests that were moved to another node.

**False alarms.** Two everyday jobs are high once, if no other storage for
backups is set up in Proxmox:

- a script that deletes the old local backups before it makes new ones;
- a script that moves all backups off the node when they are older than a day.

Set up the other storage in Proxmox, or run the job once while the node is
disarmed: for the same guests it is not reported again.
`[rules."backup.destroyed"]` with `severity = "medium"` keeps the alert and never
isolates the node; the same goes for `[rules."vm.mass_removed"]` and a job that
destroys guests. `allow.process_names` and `allow.process_paths` are no good
here: with `zfs` in there, an intruder's `zfs` is not seen either.

What they do not see:

- `rm` of backups anywhere but in the backup directories of a Proxmox VE node on
  local disks. Backups on file servers and Proxmox Backup Server only when they
  are deleted through Proxmox or with its client on this host, not on the server
  itself.
- A local backup that has been there for less than a day, and nodes with only
  one or two guests. (Two guests that lose all backups there are on the node are
  seen.)
- Whoever takes their time: one snapshot or guest, and the next more than five
  minutes later.
- Snapshots of guests that are deleted through Proxmox (web interface, API,
  `qm delsnapshot`), and a backup that is restored over a guest that exists.
  Both need the right to do so in Proxmox.
- What is left in a repository of borg, restic or Proxmox Backup Server, or in a
  volume group: a command that deletes all of it is medium, with the hint to
  look yourself.
- A ZFS pool or thin pool with all guests in it that is destroyed with one
  command. It counts as one of the five datasets or volumes that make a medium
  finding.
- Snapshots deleted by a program that does not use these commands (snapper's own
  service, Docker, podman, machinectl) or by a copy of them under another name,
  and a dataset with backups that was given another name first. Root can do all
  of that, so these rules catch those who do not expect them.
- Short commands where the kernel does not report program starts.
- Guests that are stopped less than an hour after they were started.
- Whether the disks of stopped guests are encrypted.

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
| `defense.tool_off` | medium | Something that protects this host was at work and has been off for 90 seconds. Linux: auditd, the system log (rsyslog, syslog-ng, ...), systemd-journald, fail2ban, CrowdSec and its firewall bouncer, sshguard, Falco, Wazuh/OSSEC, osquery, Suricata, ClamAV, Sysmon, Auditbeat, Elastic Agent and Defend, CrowdStrike, Defender, SentinelOne, Sophos, Trend Micro, Carbon Black, Cortex XDR, ESET; or SELinux no longer enforces, AppArmor enforces none of the system's profiles any more, kernel audit was switched off, or all rules in it were removed. Windows: Microsoft Defender's real-time protection or its scanner was switched off, its service has been gone for a minute, something was excluded from its checks, a setting switched a part of it off, or its tamper protection refused that; or Windows no longer records program starts, and did before. See [Protection that was switched off](#protection-that-was-switched-off) |
| `log.history_cleared` | medium; low if only some commands are missing | Linux: the command history of root or a user (bash, zsh, ash, fish, MySQL, PostgreSQL, Python) was emptied, deleted, cut to almost nothing, or now leads to nowhere, such as `/dev/null`. Low: commands were taken out of the middle or the end of a shell's history. A shell that drops its oldest lines, or keeps each command only once, is not reported. Histories on a network or FUSE file system are not read |
| `kernel.module_hidden` | critical; medium while audit was interrupted | Linux, with kernel audit: the kernel reported a module load, but `/proc/modules` or `/sys/module` never listed it, or a module left one of those lists without being unloaded. A module that takes itself off the list is how kernel rootkits hide (Diamorphine and its many copies). Loads followed by unloads, parallel loads and audit losses are accounted for: the books are reset, not judged, after any loss. If auditd was stopped or restarted, or the agent's audit rules were missing, at about that time, an ordinary unload would not have been recorded either (a CentOS 6 shutdown stops auditd, then unloads the firewall's modules): that is reported at medium. Not in the high-certainty profile yet |
| `kernel.module_loaded` | low | A kernel module is loaded after the agent started (Linux). With kernel audit it is reported as it happens, names the process that loaded it (and its parent and login uid), and is reported even if the module was unloaded again before the list was read (on kernels before 4.x, which do not name the module in the audit record, as loaded and unloaded by its loader) |
| `agent.isolation_undone` **HC** | high (the isolation was gone), medium (another rule came before it) | Linux: an isolated host was, or may have been, reachable for a moment, and the agent has isolated it again. Something removed the firewall rules (a restart or reload of the firewall, or of the host) or, on a host without `nftables` or with a kernel before 4.18, put its own before them (Docker does, when it starts). The agent looks every 5 seconds. At most one alert an hour for each of the two; the next one says how often it happened. What the table in `nftables` still blocked is only logged. It never contains the host. See [RESPONSE.md](RESPONSE.md#an-isolated-host-stays-isolated) |
| `response.failed` **HC** | critical; high if it is not known | The agent announced that it would isolate the host, shut it down or lock an account, and could not, or not completely; or an isolation is gone and could not be put back. **The host is not contained**: act by hand. The alert says what failed and, if there is one, names the incident (`incident`). Notifiers are told of it like of a cut-off, whatever their `min_severity`. High: for a minute the firewall tool has not told whether the rules of an isolation are still there. That is an alert like any other high one |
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

### Protection that was switched off

`defense.tool_off` does not look for a command, because there are too many and
administrators type all of them. It looks every 30 seconds whether what was at
work here still is. So it does not matter how it was stopped: `systemctl stop`,
`kill`, an uninstall, or a reboot after which it did not come back. A process
that is only halted (`kill -STOP`) or frozen (`systemctl freeze`) counts as off.
If the agent saw a command that names the tool shortly before, `cmdline`, `user`
and `started_by` in the evidence say who gave it. If several go off at about the
same time, that is one finding.

(This is how it works on Linux. On Windows the rule goes by Defender's own log,
see [Microsoft Defender](#microsoft-defender).)

A tool has to be at work for ten minutes before it can be missed. What is no
finding:

- a restart, a crash that is repaired within 90 seconds, log rotation;
- an update: while a package manager is at work, or was in the last two minutes,
  the agent waits up to half an hour longer. A shutdown on systems without
  systemd is treated the same way;
- a tool that runs in a container, or as somebody who is neither root nor the
  tool's own account;
- a tool in whose place root runs another program of the same name, anywhere but
  in a temp folder. Somebody who is root can hide it like this.

A job that stops a tool at about the same time every day is reported the first
time. After that it is reported only if the tool stays off two hours longer than
when it was reported, or if the job had not run at that time for 30 days. The
same goes for a virus scanner that is only started for the scan of the night. No
tool is reported more than three times in 30 days; further times are only in the
agent's log.

**After a finding**, ask who switched it off and switch it on again. Then look a
few times whether it stays on: something may be switching it off again and
again, and the agent only misses it after ten more minutes at work. For your own
maintenance there is nothing else to do. If a tool is meant to come and go on a
host, put its process name in `allow.process_names`, or the directory of its
program in `allow.process_paths`: then it is not watched, and every other rule
about processes leaves it alone, too.

If something was switched off while the agent was stopped, or did not come up
after a boot, it is reported about five minutes after the agent's start, with
`noticed` in the evidence. Such a finding never contains the host.

What it does not see:

- A tool that still runs but was told to do nothing. Rules were taken out of its
  configuration, for example, or a sensor is in "bypass" mode, or single AppArmor
  profiles or SELinux domains are permissive.
- Kernel audit that still has a rule, but not those that were there: all but one
  were removed, or a rule says what not to record.
- What was off before the agent was first started, and interruptions shorter
  than 90 seconds, also if there are many.
- Someone with root who puts another program in the tool's place under the same
  name (`fim.program_changed` reports the file), or who stops this agent
  (`agent.stopped`, and the server notices the silence).
- Who did it, if it was `kill` typed at a prompt: that is part of the shell and
  no program.
- Kernel audit that is switched off where the agent does not use it
  (`detect.kernel_audit = "off"`, or the host does not allow it).

Where the agent does use kernel audit, it reports that somebody switched it off,
but does not switch it on again before its own next start.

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

### Decoys for other accounts

The three decoys lie in root's home. Whoever breaks into a web application has
the application's account and never gets there. In the extended profile (Linux)
you can have more, where that account finds them:

```toml
[[honeytokens.extra]]
path = "/var/backups/site-settings.env"
readable_by = "www-data"      # a group on this host, or "everyone"
```

The agent writes the file when it starts: made-up passwords for a database, or
AWS keys (`aws` or `credential` in the name), or a private key (`id_...`,
`.key`, `.pem`). It does so only if all of this holds, and says in its log what
is missing otherwise:

- the directory is there, on a local disk, without a link in its path, and only
  root can change it or one above it;
- the group is in `/etc/group` and can get there;
- no web server hands out what lies there, as far as the agent knows from the
  usual directories and the configuration of nginx and Apache. **Never put one
  into a document root**: every search engine would set it off;
- the kernel tells the agent who opens a file (fanotify). CentOS 6 and some
  containers do not have it.

It looks again at each start. A decoy where one of the first three does not hold
any more is taken away, and the log says why. A file of yours with the same name
is left as it is, and then there is no decoy. There can be up to 20.

`honeytoken.touched` reports who reads one. Root may, so a backup needs no
exception. One with an account of its own does: name its program in
`allow.process_paths`. A program that has ended before it could be looked at is
medium, and the finding says so. A clean-up job that deletes old files takes the
decoy with it (it looks three months old): medium, and it is planted again at
the next start.

An entry that you take out of the configuration is deleted at the next start,
and `uninstall` deletes all of them. If somebody has put a file of their own
there in the meantime, it stays. With the rule, `honeytokens` or the extended
profile off, the decoys stay where they are and nobody watches them: take the
entries out first, and start the agent once.

## How detection works, and its limits

Tripvex runs a pass every 5 seconds (`agent.interval_secs`). On Linux it
also listens to the kernel, with interfaces that exist from 2.6.13 to
current kernels and need no drivers, eBPF or kernel headers:

- **Process starts** come from the kernel's process-events connector (netlink).
  Each new program is captured the moment it starts, with its parents, so one
  that exits before the next pass is still judged by every process rule. A start
  that looks suspicious brings the next pass forward. On Linux 5.0 and later,
  fanotify also reports every file opened to be executed; it holds on to the
  file, so even a program that exits within a millisecond is known by its path.
  A shell is read as soon as either reports it. The connector names processes as
  the initial PID namespace sees them: an agent in another one (a WSL
  distribution, a container) checks this at start and, if so, captures starts
  from fanotify alone. So does one that gets no connector at all (a container
  with its own network, a kernel built without it). There, only the command
  lines of shells, `pkill` and `killall` are read at once, and in the extended
  profile those of programs whose arguments decide (`curl`, `ssh`, `tar`,
  `systemctl`, BusyBox and the like) and of what a service or an application
  starts. That of any other program (in the default profile that of BusyBox's
  `pkill`, too) is read only by the next pass, if it still runs. A program that
  lasts a millisecond or two can also be missed there right after a shell that
  replaced itself with another (`ssh host 'bash script.sh'`).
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
  syslog daemon writes them, and otherwise from the systemd journal (Debian 12
  and later, Fedora and Arch log only there). From the journal only entries that
  journald attributes to `sudo`, or to an `sshd` run by root, count, so a local
  user cannot forge logins. Repeated lines folded by syslog ("message repeated N
  times", "last message repeated N times") are counted N times, and failed
  `keyboard-interactive` logins count like failed passwords. With `UseDNS yes`,
  sshd can name a host instead of the address there: then only its later
  failures on one connection count. On a Proxmox VE node, with
  `auth.new_network` or `auth.unused_account` on, sign-ins are also read from
  the `access.log` of its web server ([Logins that are unusual for the
  account](#logins-that-are-unusual-for-the-account)).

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
- On Windows, the default profile reads command lines only for the interpreters
  and system tools the rules care about, the extended profile all but those of
  Java. Commands that end within a few seconds need Windows' own record of
  program starts ([Short commands on Windows](#short-commands-on-windows)).
- Where the kernel does not tell of opened files (CentOS 6), `cred.read` goes by
  the command line, and for a relative name (`cat credentials`) by the directory
  the command runs in.
- `cred.metadata` does not see `curl -K file`, an address that `curl` (`{a,b}`)
  or a script puts together, bash's `/dev/tcp`, and a command that had ended
  before its arguments could be read.
- An attacker who already has root/SYSTEM can stop or blind any host agent.
  The server-side `agent.offline` and `agent.quiet` alarms and the
  `agent.stopped` alert exist for that case; keep `offline_after_secs` tight.
- Everything present when the agent first runs becomes the baseline. Install
  on a host you believe is clean, and run `tripvex-agent baseline` after
  planned changes.
