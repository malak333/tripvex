# Platforms

## Agent builds

| Target | Covers | Built by CI |
|---|---|---|
| `x86_64-unknown-linux-musl` | 64-bit Linux, CentOS/RHEL 5 through current, Ubuntu LTS | yes |
| `i686-unknown-linux-musl` | 32-bit Linux, including 32-bit CentOS 5 | yes |
| `aarch64-unknown-linux-musl` | ARM64 Linux | yes |
| `aarch64-apple-darwin` | macOS on Apple silicon | yes |
| `x86_64-pc-windows-msvc` | Windows 10 / 11, Server 2016+ | yes |
| `x86_64-win7-windows-msvc` | 64-bit Windows 7 / 8 / 8.1, Server 2008 R2 / 2012 | yes |
| `i686-win7-windows-msvc` | 32-bit Windows 7 / 8 / 8.1 | yes |

The Linux binaries are fully static (musl): no glibc, no OpenSSL, nothing to
install. TLS uses rustls with its own root certificates, so HTTPS works on
systems whose own TLS stack is long obsolete. The Windows binaries have the C
runtime built in and need no Visual C++ redistributable.

The Windows 7 targets are Rust tier-3 targets. They are built on a nightly
toolchain with the standard library compiled from source
(`-Z build-std=std,panic_abort`), because stable Rust dropped Windows 7 in
1.78.

Tagging `vX.Y.Z` makes CI publish every binary with a `SHA256SUMS` file as a
GitHub release, and sign them: [how to verify a
release](../SECURITY.md#verifying-a-release). The server is built for Linux on
x86_64 and arm64 (also as a container image, from the same binaries) and for
macOS on Apple silicon.

**The Linux agent is stable. The macOS and Windows agents are alpha**: they
only alert by default (`response.action = "alert"`), and the
[compatibility promise](COMPATIBILITY.md) does not cover them.

## What has actually been exercised

Be clear-eyed about this table before relying on a platform. It is a history:
rows describe the version of their time, and later sections add to it. There
is no long-run measurement on real hosts yet; see [SOAK.md](SOAK.md).

| Platform | What was run | What was not |
|---|---|---|
| macOS (Apple silicon) | Live agent and server on a real machine: detection, honeytoken read detection, three-call delivery, notifications, dead-man switch, clean-stop alert. Response in dry-run. In a macOS 27.2 VM: `install` as a launch daemon and **real** isolation, see [below](#added-in-044-windows-11-and-macos-isolated-for-real) | Real shutdown, account lock, a restart while isolated; any version but 27.2 for isolation; Intel Macs (no build) |
| Ubuntu 24.04 LTS (arm64 container) | One-command `install`, SysV service start, single-instance lock, honeytokens, high-certainty filtering, admin-group detection, **real** network isolation (iptables), account lock, `release`, and a **real** shutdown that powered the container off | systemd unit start (no systemd in the container); nftables-only path; a real VM or bare-metal host |
| CentOS 5.11 userland, glibc 2.5 (x86_64 container) | Both the x86_64 and i686 static binaries: start-up, detection, file integrity, TLS to a public HTTPS site, alert-only logic | A real 2.6.18 kernel: since done in VMs, see "Added after 0.2.0" |
| Windows 10+ (`x86_64-pc-windows-msvc`) | Built, unit-tested and linted on Windows in CI; the binary ran `version` and a full `check` pass (process snapshot, listeners, sessions) on a Windows Server runner. In a Windows 11 VM: `install` (scheduled task) and **real** isolation, see [below](#added-in-044-windows-11-and-macos-isolated-for-real) | Windows 10 and Windows Server on a real machine or VM; event-log rules against real events other than [these](#not-released-yet-the-new-rules-of-the-extended-profile); shutdown, account lock, a restart while isolated |
| Windows 7 (`*-win7-windows-msvc`) | Built in CI; both binaries ran `version` and `check` on a modern Windows runner | Anything on an actual Windows 7 machine |

## Added in 0.2

| What | How it was exercised |
|---|---|
| Agent and server end to end (`scripts/e2e.sh`) | Real binaries on macOS, on Ubuntu 24.04 (arm64, static musl builds) and in CI on Linux, on SQLite and PostgreSQL 17: enrollment with a per-agent key, a tripped decoy, three calls, containment, a forged clean stop refused, a reported agent stop, audit chain verified |
| Real network isolation | Privileged containers: Ubuntu 24.04 with iptables 1.8.10 (nf_tables; IPv4 and IPv6 chains, neighbour discovery), Ubuntu 24.04 and Rocky Linux 9 with nftables only, and Ubuntu 24.04 with neither (interfaces taken down). The server stays reachable (except with interfaces down), renewal with the host's own DHCP server passes, everything else is cut, `release` restores it, including the default route. iptables and nftables also in CI. **Releases before this failed to isolate hosts with nftables only** |
| Packages | `.deb` installed, unit files checked with `systemd-analyze verify` and removed on Ubuntu 24.04 (systemd 255); `.rpm` the same on Rocky Linux 9 (systemd 252). Also in CI |
| Server scale | `tripvex-loadgen`: 100,000 enrolled simulated agents against one server on PostgreSQL over plain HTTP on one laptop, see [OPERATIONS.md](OPERATIONS.md) |
| systemd | Both packages installed in Ubuntu 24.04 booted with systemd 255 as PID 1: the server reached `active (running)` through `Type=notify` as the `tripvex` account; `systemd-analyze security` rates its unit 1.4 ("OK"); a frozen server (SIGSTOP) was killed by the watchdog and restarted; the agent ran with its memory and task caps, enrolled, and reported its stop |
| Fleet lockout (`scripts/fleet-e2e.sh`) | Three containers, real Linux accounts: a user given sudo on host A, host A really isolated, the user locked on A and on B (password and expiry), an unrelated user untouched, restore through the API, `release` on A. Also in CI |
| Active Directory (`scripts/ad-e2e.sh`) | Samba AD domain controller, LDAPS with a certificate from a private CA: account disabled (`userAccountControl` 512 to 514) and refused at sign-in, protected account untouched, unknown account failed without retries, restore re-enabled it. Also in CI |

## Added after 0.2.0: real old kernels, journald, kernel events

Run in QEMU virtual machines with their own kernels (not containers), each
agent installed with `tripvex-agent install` as a boot service and reporting
to a server. The x86 machines were emulated (TCG) on Apple silicon: real
kernels, emulated CPUs.

| Machine | Kernel | What was run |
|---|---|---|
| CentOS 5.11 x86_64 | 2.6.18-398 | Init-script install (`chkconfig`); process-events connector (exec events), inotify; decoys planted (**failed in 0.2.0**: `futimens` needs 2.6.22, now falls back to `utimes`); a sub-millisecond program from `/dev/shm` caught; a `/dev/tcp` reverse shell caught through its sockets (`/proc/net/tcp`, no per-process view on 2.6.18); sysklogd's "last message repeated 5 times" counted as 5 more failures; a real sshd brute force; **real** isolation with iptables 1.3.5 (internet cut, server and SSH kept), `release` |
| CentOS 5.11 i686 (32-bit) | 2.6.18-398 | The i686 binary: all of the above but brute force, plus a decoy read on `noatime` (inotify), a watched file change seen in about a second, and a **real** `shutdown` response that powered the kernel off, reported first (agent `contained`) |
| CentOS 6.10 x86_64 | 2.6.32-754 | Init-script install; connector and inotify (no fanotify in this kernel: inotify fallback for decoys); brute force through rsyslog 5; reverse shell; short-lived program; decoy read on `noatime`; watched file change seen at once; **real** isolation, internet cut and restored |
| Ubuntu 24.04 in WSL2 on an AMD Ryzen 9 7900X3D (real x86_64 hardware, Windows 11) | 5.15 (Microsoft) | The x86_64 binary as a systemd service: 20 of 20 sub-millisecond programs caught (fanotify exec events; WSL runs each distribution in its own PID namespace, which the agent detects and works around: before that, 0 of 20); brute force through Ubuntu's rsyslog with repeat folding on; `/dev/tcp` reverse shell reported once (its `.bashrc` helper shells, which inherit the connection, are not reported again); fanotify decoy read on `noatime` naming `cat`; isolation without iptables or nft (default route removed, interfaces down), `release` restored the route and the internet |
| Debian 12 arm64 (hvf) | 6.1 | No syslog daemon, no auth log: logins from the journal (brute force with 6 failures caught; `logger -t sshd` forgeries ignored); journal wipe (`--rotate --vacuum-time=1s`) caught, while rotations, journald restarts, flushes and size vacuums stayed quiet; fanotify decoy read on `noatime` naming `cat`; reverse shell with nothing in any command line caught and the host isolated; watched file change seen in 0.1 s |

Defects that surfaced and are fixed:

- **An `isolate_allow` host could reach every port of an isolated host.** In
  the Hyper-V lab a scanner run through the lab host (10.77.0.1, on the
  allow-list for management) kept hitting a vulnerable PHP page on web1 for
  half an hour after web1 was isolated. Allowed hosts now reach only the TCP
  ports in `response.isolate_allow_ports` (default `[22]`), with iptables,
  nftables, pf and the Windows firewall alike. Isolating an already isolated
  host also no longer adds another copy of the iptables jump each time.

- **Isolation with iptables let traffic through when the host's own address
  was inside an `isolate_allow` network** (for example `10.0.0.0/8` as a
  management range): the allow rules matched on source or destination in a
  chain shared by input and output, so every packet the host sent matched
  "source allowed". The rules now also require the packet to be addressed
  to, or sent from, this host (`-m addrtype`). nftables was not affected.
  On kernels before 2.6.39, ip6tables has no IPv6 `addrtype`; IPv6 allow
  entries then fall back to the old rule, with a warning in the log.
- **Decoys were never planted on 2.6.18** (see the table).
- **0.5.2 kept one processor busy on 2.6.18.** A thread that waits for a
  message needs `FUTEX_WAIT_BITSET` (2.6.25+) to sleep. `scripts/idle-e2e.sh`
  now runs the agent without that call on every change.
- **Under a PID namespace the process-events connector's ids are not the
  agent's** (WSL, containers without the host's PID namespace): process
  starts were looked up under the wrong ids. The agent now checks this at
  start and falls back to fanotify.

## Added after 0.2.0: kernel audit events

The x86_64 machines ran under KVM on real x86_64 hardware (an AMD Ryzen 9
7900X3D, in QEMU inside WSL2 on Windows 11), from the distributions' own cloud
images; CentOS 5 and Debian 12 arm64 in QEMU on Apple silicon. On every
machine: a listener on a backdoor port and one on a random port, each open
for 300 ms, reported with the program that opened them (a 64-bit and a 32-bit
one on x86_64); `modprobe` of a module reported as it loaded, naming
`modprobe` and its parent; `ptrace` attach to `sshd` reported (high), while
attaching to the tracer's own child stayed quiet; 50 load and unload cycles
(10 on the emulated machines), some in parallel, gave no `kernel.module_hidden`.

| Machine | Kernel | Mode | Also run |
|---|---|---|---|
| CentOS 5.11 x86_64 and i686 | 2.6.18 | as the audit daemon | i686: `socketcall` (no direct `bind` on 2.6.18 i386) |
| CentOS 6.10 | 2.6.32 | auditd's log | 32-bit listener through `socketcall`; `service auditd restart` deleted the agent's 12 rules, put back within 40 s with no alert |
| CentOS 7.9 | 3.10 | auditd's log | auditd restart as on CentOS 6; `audit_connect` |
| Ubuntu 14.04 | 3.13 | as the audit daemon (no auditd) | audit switched on by the agent; `kill -9` of the agent: only its own records reached the kernel log (11 lines for 3 listeners), and a restart took over again |
| AlmaLinux 8.4 and 8.8 | 4.18.0-305 and 4.18.0-477 | multicast, beside auditd (audit 3.0 and 3.0.7) | no `python3`, so the ptrace test ran from `platform-python`; `service auditd restart` (which runs `augenrules`) deleted the agent's 12 rules, put back within 40 s with no alert and a listener caught afterwards; clean stop left no rules and audit on; `audit_connect`: a program from `/tmp` reported with its address, 2,000 connections in 0.29–0.30 s against 0.22–0.23 s without, nothing lost |
| Rocky Linux 9 | 5.14 | multicast, beside auditd | clean stop left no rules; `audit_connect`: a program from `/tmp` reported with the address it connected to; 2,000 connections in 0.37 s against 0.23 s without, nothing lost |
| Ubuntu 24.04 | 6.8 | multicast (no auditd) | two test modules that unlink themselves at load: from `/proc/modules` only, and from both lists, each reported as `kernel.module_hidden` naming `insmod`; clean stop switched audit back off |
| Debian 12 arm64 | 6.1 | multicast | the aarch64 call table; a module loaded and unloaded before the list was read still reported |
| Debian 12 and 13, Arch Linux (Hyper-V lab) | 6.1, 6.12, 7.3 | multicast (no auditd) | the lab's listener, module and ptrace scenarios |
| Fedora 45 (Hyper-V lab) | 7.2 | none by default: auditd's `-a task,never` stops syscall auditing; multicast once that rule is removed | falls back to polling; ptrace reported once the rule was removed |
| Ubuntu 24.04 in WSL2 | 5.15 | none: refused outside the initial PID namespace | falls back to polling |

The multi-VM lab (`lab/labctl`) ran all 21 scenarios on the same Windows
machine, including the short-lived listener (07), the module loaded and
unloaded at once (10) and ptrace on `sshd` (19). It ran first in QEMU inside
WSL2, then as real Hyper-V VMs (`TVX_LAB_BACKEND=hyperv`). On Hyper-V, every
target ran the 14 on-host scenarios (32 checks) as well:

| Target | Passed | Skipped (not in that system) |
|---|---|---|
| Ubuntu 24.04 (web1, app1) | 32 each | |
| CentOS 7.9, AlmaLinux 8.4 and 8.8 | 32 each | |
| Ubuntu 14.04 | 30 | `memfd` (3.17+), a systemd unit |
| CentOS 5.11 | 30 | `memfd` (3.17+), a systemd unit |
| Debian 12 (6.1), Debian 13 (6.12), Arch Linux (7.3) | 32 each | |
| Fedora 45 (7.2) | 29 | ptrace, the 0.5 s listener and the module loaded and unloaded at once: Fedora's `-a task,never` audit rule (see below) |

Debian 12 and 13, Fedora 45 and Arch Linux (its image of December 2026) were
added in December 2026 with agent 0.4.2, reporting to the Google Cloud
server. None of them has a syslog daemon: logins, the brute force and the
log wipe (a journal vacuum) all came from the systemd journal. Isolation
used iptables (nf_tables) on Debian and nftables on Fedora and Arch, which
the lab installs (the cloud images of Fedora and Arch have neither). Three
things in these systems change what an attacker, or a test, sees:

- OpenSSH 9.8 and later (Debian 13, Fedora, Arch) refuses an address for a
  while after a few failed logins (`PerSourcePenalties`), and Arch locks an
  account after three (`pam_faillock`). The brute-force scenario turns both
  off on its target, or the right password never gets through.
- Fedora's default audit rules start with `-a task,never`, which stops
  syscall auditing for every new process. The agent sees its own test call
  never arrive and polls instead. With that rule removed, ptrace on `sshd`
  was reported (high) and the host isolated; with it, the lab skips the three
  checks only kernel audit can pass.

The same tests ran with the server on a Google Cloud VM (`deploy/gcp`: TLS
from a private CA, agents across the internet, a 180 s offline threshold),
using the build merged with #10. The lab suite passed 21 of 21; the on-host
scenarios passed 32 each on Ubuntu 24.04 (web1, app1), CentOS 7.9 and
AlmaLinux 8.4 and 8.8, and 30 plus the two skips on Ubuntu 14.04. CentOS
5.11 was not part of this run.

A stock AlmaLinux 8 cloud image has neither `iptables` nor `nft`. Isolation
there falls back to taking the network interfaces down, which also cuts off
the Tripvex server and remote `release`. With nftables installed (as
firewalld brings it), isolation keeps the allowed addresses reachable.

Defects that surfaced and are fixed (none shipped):

- Where audit was off, the agent's own test call never arrived: the kernel
  audits only processes started after audit is switched on. The test call is
  now made by a newly started copy of the agent.
- A module loaded and unloaded between two looks at the module lists was
  reported as hidden (74 false alarms in 50 cycles). Loads and unloads are
  now paired first.
- In auditd's log mode, a ptrace on a child that had already exited was
  reported (the parent could not be read): the parents of recent process
  starts are kept for this.
- On CentOS 5 (kernel 2.6.18), **a module loaded and unloaded before the
  list was read was not reported**: kernels before 4.x name no module in
  the audit record, and `init_module` gives no file. Such a load is now
  reported with its loader ("loaded and unloaded again by modprobe").
- **A program that deleted its own file after starting was not reported**
  (`proc.deleted_exe`, older than this work): a process was judged once,
  when first seen, and on fast hardware that was before the delete. Every
  running process is now checked on every pass, once each.

Not yet exercised: Okta and Microsoft Entra ID against real tenants (tested
against mocks of their APIs; needs test tenants and credentials), the Claude
API itself (tested against a mock, a failing and an unreachable endpoint;
needs an API key), and a real Windows Active Directory domain controller
(Samba implements the same LDAP and `userAccountControl` semantics).

## Added in 0.4.4: Windows 11 and macOS, isolated for real

Lab scenario 92 ([lab/scenarios/92-desktop-isolation.sh](../lab/scenarios/92-desktop-isolation.sh))
on two virtual machines, each with the agent put in place by
`tripvex-agent install`:

| Machine | What was run |
|---|---|
| Windows 11 (Hyper-V) | A canary file is changed: the host is isolated with the Windows Firewall, outbound traffic stops and the host still reports. A second canary while isolated: isolated again, without losing the saved firewall policy. `release` on the console: network back and the firewall rules as before. Isolated a third time and released from the server |
| macOS 27.2, Apple silicon (Tart) | The same with `pf`; also that the installed binary belongs to root |

**Still never run on a real system:** Windows 10, Windows Server, Windows 7 and
8; and on both Windows and macOS: shutdown, the account lock, and a restart
while isolated (on macOS isolation is known not to survive one).

That is why these agents only alert by default. Before you change that on a
host, run `tripvex-agent check` (as administrator), `test-alert` and a `dry_run = true` rehearsal
there, make sure you can reach its console without the network, and try an
isolation and a `release` while you sit at it.

## Added after 0.2.0: configuration management

A Puppet-managed CentOS 7.6 host running auditd showed the need. The weekly
`puppet-agent` run rewrote `/etc/sudoers.d/10_ops_supervisors` through a
temporary file next to it, then renamed it into place, and added a key to a
user's `authorized_keys`. That came in as two critical `fim.sudoers` incidents
and a high `fim.authorized_keys` one. Isolation armed at high would have cut
the host off on every run. `allow.config_management` (see RULES.md) now tells
such runs apart through kernel audit watch rules.

Exercised so far:

- Unit tests on macOS and on Linux (Debian 12, aarch64): matching Puppet,
  Chef, Salt and Ansible runs; the login uid rules; every reason a change is
  not excused; the watch rule layout; and write events parsed from PATH and
  CWD records. One test replays the observed case through the real integrity
  monitor and the response decision, armed at high: a Puppet-style rewrite
  of a sudoers drop-in alerts and does not contain. The same rewrite by
  `vim`, by Puppet's ruby running `-e`, or by `puppet apply` from a login
  isolates.
- A privileged container on Docker Desktop's Linux 7.0 kernel, the agent
  acting as the audit daemon, armed to isolate at high (dry run), with real
  `ruby` and `visudo` behind Puppet's paths:
  - a Puppet-style run (temporary file, `visudo -cf`, rename, plus a key
    appended to a user's `authorized_keys`) came in as one high incident
    with `response: alert`, both findings naming the run;
  - `sh -c 'echo ... > /etc/sudoers.d/zz'` and
    `/opt/puppetlabs/puppet/bin/ruby -e 'File.write(...)'` each isolated
    (critical);
  - a second Puppet run alerted again.

Not yet exercised: a real Puppet, Chef, Salt or Ansible run, auditd's log
mode (CentOS 6 and 7), and multicast mode. Old kernels are also untested:
directory watch rules need 2.6.25 or later, so on CentOS 5 the kernel refuses
them, the agent logs it, and changes under directories are not excused.

## Not released yet: the new rules of the extended profile

| What | What was run | What was not |
|---|---|---|
| `auth.new_network`, `auth.unused_account` on Windows, and the provider names in the queries for events | Tests with recorded event texts | A Windows machine |
| Program starts from Windows' Security log, with new accounts, new services and a cleared log | Windows Server 2025, on every change (`scripts/windows-e2e.ps1`): a command that ends at once is found in the next pass, also after 70 command lines of 32 KB and after the log was cleared | Windows 10 and 11, a log that is full, Windows in another language |
| `cred.dump`, `malware.found`, the Windows part of `defense.tool_off` | Tests with the texts of such events; whether Windows answers the questions for them, on Windows Server 2025 | The real commands, and a real Defender that finds something or is switched off |
| `auth.new_network` and `auth.unused_account` for the web interface and API of Proxmox VE | Ubuntu 24.04 with a stand-in for `pvedaemon` under systemd, and log lines in the format of pve-http-server | A Proxmox VE node |

## Not released yet: CrowdSec, Proxmox VE and NixOS

| What | What was run | What was not |
|---|---|---|
| Bans in [CrowdSec](CROWDSEC.md) | The server against CrowdSec 1.4.6 from Debian 13 and Ubuntu 24.04, in containers: signing in, bans, unbans, retries while it was stopped. In the lab, a decoy read over SSH on a NixOS host: isolated, the address banned and unbanned, and one on `never_ban` left alone | Newer versions and their allowlists (only a stand-in built from CrowdSec's source code); a firewall that blocks the address |
| [Proxmox VE](RESPONSE.md#proxmox-ve) nodes | Proxmox VE 9.3.1 (Debian 13, kernel 7.0) in a Hyper-V VM, as a cluster of one with an LXC container: the on-host lab scenarios with real isolation, one of them also with `contain_hypervisor = false` (alerts only), restarts of its services, a lost quorum, 160 commands run in the container. While the node was isolated, the bridged container stayed reachable | A cluster of two or more nodes, high availability, KVM guests, the Proxmox firewall, Proxmox VE 8 |
| NixOS | NixOS 26.11 (kernel 6.18) in a Hyper-V VM: the on-host lab scenarios, isolation through nftables | A long-running host, `nixos-rebuild` under the agent. There is no installer or module for it |

Both hosts are in the lab: `pve9` and `nixos` in
[lab/README.md](../lab/README.md).

## Platform notes

- **CentOS 5 / 6**: no systemd; `install` writes `/etc/init.d/tripvex-agent`
  and registers it with `chkconfig`.
- **Linux isolation** uses `iptables` + `ip6tables` in a dedicated
  `TRIPVEX_ISOLATE` chain and, on kernels from 4.18 on, the `nftables` table
  `inet tripvex_isolate` as well, where `nft` is installed. Without `iptables`
  it uses the table alone, and without either it takes the interfaces down.
  To undo it by hand, remove both.
- **macOS isolation** loads a `pf` ruleset; `release` reloads `/etc/pf.conf`.
- **Windows isolation** exports the firewall policy, disables existing rules,
  and sets block-in / block-out with an allow rule for the server; `release`
  re-imports the saved policy. Isolating an isolated host again keeps the first
  export. If `release` says the saved policy was itself the isolated one (a
  host isolated twice by 0.4.3 or older), import a backup of your own or run
  `netsh advfirewall reset`, which returns the firewall to Windows defaults.
- **Windows event-log rules** need the default Security auditing of logon
  events. Commands that end within a few seconds are seen only if the audit
  policy for process creation is on (extended profile; `tripvex-agent check`
  says how, and [Short commands on Windows](RULES.md#short-commands-on-windows)
  what it brings). Defender's log is read as it is. Account lock on Windows
  disables the account but does not log off an existing session; isolation cuts
  its network path.
- **Honeytoken read detection** on Linux comes from the kernel (fanotify,
  or inotify before 2.6.37) and works on `noatime` mounts. On macOS and
  Windows it needs access times: not available on `noatime` mounts or, by
  default, on Windows.
- **Kernel audit** (listeners, module loads, ptrace) needs the initial PID
  namespace: in a WSL distribution or a container the agent polls instead.
- **Who changed a file** (`writer` in the evidence) and
  **`allow.config_management`** need kernel audit (Linux). Without it an alert says
  what changed and when, but not who did it, and no change is excused as
  configuration management.
- **Tunnels and names of an attack tool** (`proc.tunnel`, `proc.campaign_name`):
  macOS gives only the whole command line, so `proc.tunnel` is never high there.
  On Windows the agent does not check who owns a file, so `proc.campaign_name`
  stays medium.
- **The server** is supported on Linux. It also runs on macOS, for trying
  things out.
