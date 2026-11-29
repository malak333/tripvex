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

macOS on Apple Silicon with: `qemu-system-aarch64` (+`qemu-img`), Docker
(for the native-arm64 binary build), and the host EDK2 firmware at
`/opt/homebrew/share/qemu/`. No internet is needed on the guests; the host
downloads the Ubuntu cloud image and builds the binaries once.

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

Operational artifacts (disk overlays, seeds, keys, tokens, console logs) live in
`$TVX_LAB_WORK` (default `$TMPDIR/tvx-lab`), **never in the repo**. Set
`TVX_LAB_WORK` to a stable path to keep a lab across reboots.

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

**Tier 1 — on-host post-exploitation (05–14, 19):**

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

**Tier 2 — networked / policy / response (15–18):**

| # | Scenario | Rule(s) |
|---|----------|---------|
| 15 | SSH brute-force → success | `auth.bruteforce_success` |
| 16 | Policy-violating logins | `auth.root_remote_login`, `auth.unknown_user`, `auth.unknown_source` |
| 17 | Same indicator on two hosts | `correlation.multi_host` (via `/api/v1/groups`) |
| 18 | Response modes | `dry_run` (no enforce) + `action=shutdown` decision |

**Cross-cutting (90–91):**

| # | Scenario | Checks |
|---|----------|--------|
| 90 | Benign activity | **no** new incident (false-positive gate) |
| 91 | Threat present at agent start | alerts but does **not** isolate (startup suppression) |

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
  otherwise be the signal itself. It is picked up by `labctl run all` and is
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
- Honeytoken *read* detection also works on `noatime` mounts on Linux: the
  kernel reports the open (fanotify or inotify).
