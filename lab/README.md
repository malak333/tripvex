# Tripvex breach-response test lab

A reproducible, **air-gapped multi-VM lab** for validating that Tripvex actually
detects and *responds* to real intrusions — not just hand-crafted signals. Each
scenario drives a live attacker VM against instrumented target VMs over a
host-only network and asserts, against the monitor's API, that the right rule
fired and the right response (`isolate`) executed.

It is built to be **extended over time**: adding a host or a scenario is a
one-line topology edit or a new self-contained script.

## Topology

```
   operator (your Mac) ── per-VM NAT SSH (10.0.2.x, host-only) ──┐
                                                                 │  (mgmt: operator access only,
                                                                 │   no VM-to-VM, no internet at test time)
   ┌─────────────────────────── shared segment 10.77.0.0/24 (QEMU socket hub) ───────────────────────────┐
   │                                                                                                      │
 monitor 10.77.0.5        web1 10.77.0.10            app1 10.77.0.20            attacker 10.77.0.30
 tripvex-server           agent + nginx/php-fpm      agent                       nmap / nc / sshpass
 (single incident view)   (vulnerable endpoint)      (pivot target)              (drives the scenarios)
```

The monitor also runs CrowdSec (the distribution's package), whose local API the
server sends its bans to. app1 has fail2ban and CrowdSec of its own, so that its
agent can tell who was banned there; d13 on Hyper-V has fail2ban. Neither
blocks anyone, and neither is registered with CrowdSec's Central API: nothing
leaves the lab. The attacker takes a few more addresses for the scenarios that
need them (`ATK_POOL` and `ATK_NEVERBAN` in `config/`).

- **One shared L2 segment** (a QEMU `socket` hub) is the "mgmt network" the
  agents report over *and* the path the attacker uses. QEMU user-net is per-VM
  NAT and carries no VM-to-VM traffic, so the segment — not the NAT NIC — is how
  hosts actually reach each other.
- At **test time every VM is air-gapped** (`restrict=on`): no internet. The
  monitor API is forwarded to the operator's `127.0.0.1:18443` so results can be
  collected without touching the segment.
- Each agent's `isolate_allow` keeps the **operator mgmt subnet and the monitor**
  reachable through containment, so an isolated host still reports while the
  attacker and the other target are cut off.

## Requirements

Either of:

- **macOS on Apple Silicon** with `qemu-system-aarch64` (+`qemu-img`),
  `vde_switch`, Docker (for the native-arm64 binary build), and the host EDK2
  firmware at `/opt/homebrew/share/qemu/`.
- **x86_64 Linux with KVM** (`/dev/kvm`), including a WSL2 distribution, with
  `qemu-system-x86_64` (+`qemu-img`, QEMU 7.2 or later), `cloud-localds`
  (cloud-image-utils), Python 3, ssh and curl. The guests are amd64 and boot
  with BIOS. The shared segment is `vm/seghub.py`, a small UDP hub on the
  loopback. Put x86_64 builds of `tripvex-server` and `tripvex-agent` in
  `$TVX_LAB_WORK/bin` first (for example `cargo zigbuild --release
  --target x86_64-unknown-linux-musl`); `build` stops and says so if they
  are missing. Run `labctl` as root, or as a user who can use `/dev/kvm`. On
  WSL2, keep the distribution running (for example with a `wsl -d <distro> --
  sleep` session), since WSL stops it when no session is open, and do not
  run a Tripvex agent in the WSL distribution itself: all WSL2 distributions
  share one network, and an isolation there cuts them all off.

No internet is needed on the guests at test time; provisioning installs
packages once, and the host downloads the Ubuntu cloud image.

## Usage

```bash
cd lab
./labctl all            # build + provision + boot air-gapped + run all scenarios
```

Or step by step:

```bash
./labctl build          # keys, Ubuntu image, aarch64 binaries, overlays + seeds
./labctl up provision   # boot with internet
./labctl provision      # install/configure everything, then power off
./labctl up             # boot air-gapped (test mode)
./labctl deploy          # start monitor + agents, verify enrollment
./labctl run all         # or: ./labctl run webserver   (substring match)
./labctl status
./labctl down            # or ./labctl clean / distclean
```

**`build` keeps binaries that are already in `$TVX_LAB_WORK/bin`**, however old.
It lists their date and checksum and warns when the source is newer. After a
code change, put new builds there. (With QEMU on macOS it is enough to delete
them: `build` then makes new ones.)

`TVX_LAB_HOSTS=web1,app1` limits every command to those hosts, the monitor and
the attacker, for example to leave hosts alone that report to a server outside
the lab. `down` and `clean` then also act on those only. `run` needs the hosts
its scenarios act on, web1 and app1 for `run all`.

`provision` can be run again. The monitor keeps its tokens and starts with an
empty database (the last one stays in `/opt/tvx/old-db`). `deploy` waits until
the server hears from each agent, and names those it doesn't.

Operational artifacts (disk overlays, seeds, keys, tokens, console logs) live in
`$TVX_LAB_WORK` (default `$TMPDIR/tvx-lab`), **never in the repo**. Set
`TVX_LAB_WORK` to a stable path to keep a lab across reboots.

## Hyper-V (real VMs on a Windows host, every supported distribution)

`TVX_LAB_BACKEND=hyperv` runs the lab as Hyper-V VMs on a Windows machine,
driven over ssh by `labctl` on another machine (macOS or Linux). The roster in
`config/topology-hyperv.env` adds a target per distribution next to the
Ubuntu 24.04 lab: `c5` (CentOS 5.11), `c6` (CentOS 6.10), `c7` (CentOS 7), `a84`/`a88`
(AlmaLinux 8.4/8.8), `u1404` (Ubuntu 14.04), `d12`/`d13` (Debian 12 and 13),
`f45` (Fedora 45), `arch` (Arch Linux, rolling: whatever was current when
its base was built), `nixos` (NixOS 26.11) and `pve9` (Proxmox VE 9). Debian 12
and later, Fedora, Arch and NixOS have no syslog daemon, so their logins and the
anti-forensics scenario go through the systemd journal.

- Windows needs Hyper-V and OpenSSH Server, and the ssh user must be an
  administrator. `lab/hyperv/hv.ps1` (copied over by `labctl build`) does the
  Windows side. It sets up the internal switch `tvx-lab` (10.77.0.0/24, the host
  is 10.77.0.1) and creates Generation 1 VMs named `tvx-<name>`, each on
  differencing disks over bases in `C:\tvx\hvlab\base`. It uses
  `New-NetNat` only while provisioning: tests run air-gapped. Nothing outside
  `C:\tvx\hvlab` and the `tvx-*` VMs is touched.
- The operator reaches the VMs with ssh jumps through the Windows host, and
  the monitor API is forwarded to `127.0.0.1:18443`.
- `labctl build` downloads and converts the cloud images (`IMG_URL_*`) on its
  own. Two bases need a Linux machine with root and `qemu-nbd`/KVM (a WSL2
  distribution on the same Windows host works):
  - **CentOS 5** has no cloud image: `sudo hyperv/centos5-image.sh out.qcow2
    c5 10.77.0.51 10.77.0.1 1.1.1.1 vmkey.pub` installs it from
    vault.centos.org by kickstart. Its initrd carries the Hyper-V drivers,
    since 5.11 hands IDE disks to `hv_storvsc`, and it uses the legacy (tulip)
    adapter. The address and key are baked in, so build it with the
    `$TVX_LAB_WORK/vmkey.pub` that `labctl build` made.
  - **CentOS 6**'s cloud-init (0.7.5) reads no network-config, and the
    segment has no DHCP: `sudo hyperv/centos6-image.sh
    CentOS-6-x86_64-GenericCloud.qcow2 centos6.qcow2 10.77.0.56 10.77.0.1
    1.1.1.1` bakes the address in (one disk per VM). Users and keys still
    come from the seed ISO.
  - **AlmaLinux 8.4**'s cloud image has a host-only initramfs that finds no
    disk on Hyper-V. Fix it with `sudo hyperv/hv-ready.sh alma84.qcow2`.

  Convert each with `qemu-img convert -O vhdx -o subformat=dynamic` and
  place it in `C:\tvx\hvlab\base\<image>.vhdx`.
- **NixOS** (`nixos`): the base is built from `lab/nixos`, with the address, the
  key and everything other hosts get in `/etc` already in it: NixOS keeps those
  files in its read-only store. There is no cloud image of it for
  Generation 1. Building takes an x86_64 Linux machine with Nix 2.18 or later
  and `/dev/kvm`; a WSL2 distribution on the Windows host works. Nix comes from
  the distribution (`nix-bin`) or from the installer at <https://nixos.org>,
  which changes that machine, so ask its owner first.

  ```bash
  ./labctl nixos-src ~/tvx-nixos      # flake, this lab's public key and addresses
  # copy that directory to the Linux machine, and there, in it:
  nix --extra-experimental-features 'nix-command flakes' build path:.#image -L
  cp --sparse=never result/nixos2611.vhdx /mnt/c/tvx/hvlab/base/nixos2611.vhdx
  ```

  Then run `labctl build` again. Keep the directory outside the repository: it
  holds the lab's key, and a flake inside a git tree sees only committed files.
  The image is pinned to one nixpkgs commit; change it in `flake.nix`, and
  `nixos2611` where the lab names it, to move to another release.
- **Proxmox VE** (`pve9`): starts from the Debian 13 base, and `labctl
  provision` turns it into a node with `provision/pve.sh`, which takes three
  stages and two restarts. It ends as a cluster of one with an Alpine container
  (101, 10.77.0.91) running nginx on the bridge `vmbr0`. Packages come from Proxmox's
  no-subscription repository. The VM is created with MAC address spoofing on,
  which the container needs to reach the network, and with nested
  virtualisation, which only a KVM guest would need. Both are set when the VM is
  created, so an older `pve9` has to be removed first. The scenarios isolate
  it like any other host. To see it only alert, add `contain_hypervisor = false`
  under `[response]` in `/opt/tvx/agent.toml`, restart the agent and run
  `labctl run-hosts pve9 shadow`: the incident must open with the response
  `alert`.
- **Windows 11** (`win11`, role `wintarget`): download Microsoft's evaluation ISO
  (<https://www.microsoft.com/evalcenter>) on the Windows host and run, as an
  administrator, `win-image.ps1 <iso> C:\tvx\hvlab\base\win11.vhdx`. It applies
  the image without an interactive setup; the answer file accepts the
  evaluation license, so read it first. Put the Windows agent in
  `$TVX_LAB_WORK/bin/tripvex-agent.exe`. The first boot needs the NAT on
  (`labctl up provision`): OpenSSH Server comes from Windows Update, which takes
  10 minutes or more. This is a clean Windows, without the Visual C++ runtime:
  an agent that needs `VCRUNTIME140.dll` (0.4.3 does) fails to install there.
  `hv.ps1 guest win11 C:\tvx\hvlab\seeds\win11 <script.ps1>` runs a script in
  the VM without a network, also while it is isolated. The evaluation stops
  after a while: remove the VM and its base, and build them from a new ISO.
- **macOS 27** (`mac27`, role `mactarget`) runs on the operator's Apple silicon
  Mac under [Tart](https://github.com/openai/tart), because macOS may only be
  virtualized on Apple hardware. Check a release's `tart.tar.gz` against its
  digest and unpack `tart.app` into `$TVX_LAB_WORK/mac/`, and put the macOS
  agent in `$TVX_LAB_WORK/bin/tripvex-agent-macos`. `labctl build` then clones
  the image pinned in `tools/macvm.sh` (30 GB; prebuilt by Cirrus Labs;
  using it accepts Apple's macOS license) and turns its public default
  password off for ssh. It has its own NAT network, so it cannot reach the
  monitor: it needs an outside server (`TVX_API_URL`). Without `tart.app`, or
  on Linux, the lab leaves it out.
- `hv.ps1 log <name> <seconds> [restart]` reads a VM's serial console (COM1),
  which is where these images print their boot.
- Provisioning evens out the old systems. It gives sudo a `secure_path`
  (CentOS 5 resets PATH to `/usr/bin:/bin`), turns off sshd's `UseDNS` (each
  login would wait on an unreachable resolver), and installs nftables on a
  target with neither `iptables` nor `nft` (the AlmaLinux 8, Debian, Fedora
  and Arch cloud images).
  Without one of those, isolation takes the network interfaces down, and the
  operator and the monitor are cut off too. `deploy` sets every clock from the
  operator: the segment has no NTP, and CentOS 5 reads Hyper-V's local-time
  clock as UTC, which breaks the timestamped enrollment.

```bash
export TVX_LAB_BACKEND=hyperv TVX_HV_HOST=user@windows-host
export TVX_HV_CTL=/tmp/tvxwin.sock   # optional: an ssh ControlMaster socket for that host
./labctl build && ./labctl up provision && ./labctl provision
./labctl up && ./labctl deploy
./labctl run all          # the web1/app1 suite
./labctl run-hosts        # the on-host scenarios on every target, in parallel
./labctl run-hosts c5,a84 rootkit   # some targets / one scenario (logs: $TVX_LAB_WORK/run-<host>.log)
```

`run-hosts` with a list only picks where scenarios run. To keep `build`, `up`,
`provision` and `deploy` away from the other VMs as well, set `TVX_LAB_HOSTS`:

```bash
export TVX_LAB_HOSTS=web1,app1,nixos,pve9
```

`up` then leaves the NAT as it is, because it is one for the whole segment and
the other VMs may need it. If it is on, these tests are not air-gapped. `up`
without `TVX_LAB_HOSTS` turns it off, and so does `hv.ps1 nat off` on the
Windows host.

The work directory defaults to `~/tvx-hvlab` for this backend. A scenario that
needs something an old system lacks, such as `memfd_create` on CentOS 5/7 or
systemd on CentOS 5 and Ubuntu 14.04, reports `[SKIP]` with the reason instead
of failing. On NixOS that is the systemd unit of 09 and the changed system
program of 10, both in its read-only store. The on-host scenarios run through
`lab/tools/tvxhelp`, a static helper built with `zig cc -target
x86_64-linux-musl -static`. They need no Python on the target, because CentOS
5 has only Python 2.4.

## Scenarios

The targets run the `extended` detection profile (every rule active), alert
from `low`, and contain from `high`, so the full rule catalogue is exercised —
`fim_interval_secs = 3` keeps file/account scans inside a scenario's assert
window. Each scenario reproduces the **post-exploitation signal** a real
compromise produces; it does not run an actual exploit or any autonomous/LLM
pentest framework. That is deliberate — Tripvex detects the signal, and the
signal is what must be validated.

**Initial access / lateral movement (01–04):**

| # | Scenario | Rule(s) | Host |
|---|----------|---------|------|
| 01 | Webserver compromised via CVE (php-fpm spawns a shell) | `proc.service_shell` + `proc.reverse_shell` | web1 |
| 02 | API tokens compromised & used (read AWS/DB decoys) | `honeytoken.tripped` | web1 |
| 03 | Keys compromised & used (SSH decoy + root `authorized_keys`) | `honeytoken.tripped` + `fim.authorized_keys` | app1 |
| 04 | Traversal to another server (pivot web1→app1, backdoor admin) | `account.admin_added` + `correlation.multi_host` | app1 |

**Tier 1 — on-host post-exploitation (05–14, 19, 22–25):**

| # | Scenario | Rule(s) |
|---|----------|---------|
| 05 | Suspicious execution | `proc.suspicious_path`, `proc.deleted_exe`, `proc.fileless` |
| 06 | LOLBin fetch + miner | `proc.lolbin`, `proc.attack_tool` |
| 07 | Backdoor listener, also one open for 0.5 s | `net.backdoor_port`, `net.new_listener` |
| 08 | Config-file persistence | `fim.sudoers`, `fim.pam`, `fim.sshd_config` |
| 09 | Scheduled/boot persistence | `fim.cron`, `fim.systemd_unit`, `fim.init`, `fim.shell_profile` |
| 10 | Rootkit, also a module loaded and unloaded at once | `fim.ld_preload`, `kernel.module_loaded`, `fim.system_binary` |
| 11 | Shadow admin | `account.uid0`, `account.root_group_added` |
| 12 | Anti-forensics (auth-log wipe) | `log.truncated` |
| 13 | Tripwires | `canary.tripped`, `fim.watched` |
| 14 | Blind the agent | `agent.offline` (dead-man), `agent.stopped` |
| 19 | ptrace attach to sshd | `proc.ptrace_attach` |
| 22 | Dropper: code from a pipe, rival miners killed, a hidden program, a program dropped by the web server (web1); first their look-alikes, which must stay quiet | `proc.piped_shell`, `proc.lolbin`, `proc.kills_rivals`, `proc.hidden_exe`, `proc.service_dropped_exe` |
| 23 | What an alert about a file says: the line that was added, a secret in it hidden, and on Linux the program, the login and the address of whoever did it. Also on Windows and macOS (`TVX_TARGET=win11`) | `fim.sudoers`, `fim.shell_profile`, `fim.hosts` |
| 24 | Planned work: `disarm --for 1m`, a critical finding meanwhile, and one after it. Also on Windows and macOS | `agent.disarmed`, `agent.armed`; alerts only, then isolates |
| 25 | The agent is stopped and does not come back; once more on a host that may be silent. Takes about 6 minutes; needs the lab's own server. Also on Windows and macOS | `agent.quiet`, after `quiet_after_secs` (90 in the lab) |

**Tier 2 — networked / policy / response (15–18, 20, 21):**

| # | Scenario | Rule(s) |
|---|----------|---------|
| 15 | SSH brute-force → success | `auth.bruteforce_success` |
| 16 | Policy-violating logins | `auth.root_remote_login`, `auth.unknown_user`, `auth.unknown_source` |
| 17 | Same indicator on two hosts | `correlation.multi_host` (via `/api/v1/groups`) |
| 18 | Response modes | `dry_run` (no enforce) + `action=shutdown` decision |
| 20 | Password guessed over several accounts, or from an address fail2ban or CrowdSec had banned; and one person locked out, colleagues behind one address, and a key login, which must not count as guessing (default host app1) | `auth.guessed_login`, `auth.login_from_banned` |
| 21 | Attacker's address banned in CrowdSec after an incident, unbanned on request, never banned when on `never_ban` (default host web1, only with the lab's own server) | `honeytoken.tripped` with `session_source` + the decision in CrowdSec |

**Cross-cutting (90–91):**

| # | Scenario | Checks |
|---|----------|--------|
| 90 | Benign activity; on Proxmox VE also restarts of its services, a lost quorum, and a repeated SSH key that Proxmox removes (adding it alerts first, on purpose) | **no** new incident (false-positive gate) |
| 91 | Threat present at agent start | alerts but does **not** isolate (startup suppression) |
| 92 | Windows and macOS: isolated twice, released on the console and from the server | the firewall is exactly as before, the network is back (`win11`, `mac27`) |

## Extending the lab

- **Add a host:** append a row to `config/topology.env` (unique name, segment
  IP, two MACs, a mgmt port) and give it a `role`. `target` hosts get an agent
  automatically; add role-specific setup in `provision/target.sh` if needed.
- **Add a scenario:** drop a `scenarios/NN-name.sh` that sources `../lib.sh`,
  snapshots incidents (`EX="$(snapshot_incidents)"`), performs the attack, and
  asserts — `assert_rule` (rule + response), `assert_fired` (rule opened an
  incident), `assert_summary`/`group_hosts` (server-raised findings/groups). Use
  a **unique id each run** (name, port, file) so a repeat is a genuinely new
  signal, and `agent_rebaseline <host>` after config/OS setup that would
  otherwise be the signal itself. `assert_quiet` checks that a look-alike raises
  nothing, and `assert_evidence` reads a value from the incident the last
  assertion found. It is picked up by `labctl run all` and is
  runnable on its own.
- **`honeytoken.used_elsewhere` (not yet wired):** this needs the canary DNS/HTTP
  sink — set `[canary] domain` + `dns_listen` in the monitor's `server.toml` (the
  server runs a built-in DNS responder), point the targets' resolver for that
  domain at the monitor, then have the attacker *use* a planted canary decoy
  (e.g. `ssh bastion-prod`). A worthwhile next addition.

## Known limitations

- `proc.reverse_shell` only matches when the reverse-shell indicator is in the
  process *argv*. A pure `bash -i >& /dev/tcp/...` redirection hides it from
  argv; `proc.socket_shell` (a shell whose stdio is an outgoing TCP
  connection) catches that form regardless.
- Scenario 21 stops at CrowdSec's decision: the lab has no bouncer, so it does not
  show that the address is then blocked. It runs the server with
  `enrollment = "approval"` for its duration, because the server bans nothing for
  hosts whose own key is less than a day old.
- On hosts without fail2ban, scenario 20 writes fail2ban's log line itself, and
  deletes that log at the end.
- Scenarios 15 and 20 leave their accounts behind, locked (`bruteuser`, `labann`,
  `labbob`, `labcat`), and an `sshd` that accepts passwords.
- `proc.suid_crash` has no scenario: it would take a setuid program that crashes.
- On NixOS, `nixos-rebuild switch` with a changed sudo rule or administrator
  raises `fim.sudoers` or `account.admin_added` like any other change to them,
  and isolates an armed host. No scenario runs one: it needs the internet.
- Honeytoken *read* detection also works on `noatime` mounts on Linux: the
  kernel reports the open (fanotify or inotify).
