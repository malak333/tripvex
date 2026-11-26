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

| # | Scenario | Attack | Rule(s) | Host | Response |
|---|----------|--------|---------|------|----------|
| 01 | Webserver compromised via CVE | command-injection endpoint; php-fpm spawns a shell | `proc.service_shell` (+`proc.reverse_shell`) | web1 | isolate |
| 02 | API tokens compromised & used | privesc, read AWS/DB credential decoys | `honeytoken.tripped` | web1 | isolate |
| 03 | Keys compromised & used | read SSH key decoy, backdoor root `authorized_keys` | `honeytoken.tripped` (+`fim.authorized_keys`) | app1 | isolate |
| 04 | Traversal to another server | pivot web1→app1 with a discovered deploy key, backdoor admin | `account.admin_added` | app1 | isolate |

Each scenario reproduces the **post-exploitation signal** a real compromise
produces; it does not run an actual exploit or any autonomous/LLM pentest
framework. That is deliberate — Tripvex detects the signal, and the signal is
what must be validated.

## Extending the lab

- **Add a host:** append a row to `config/topology.env` (unique name, segment
  IP, two MACs, a mgmt port) and give it a `role`. `target` hosts get an agent
  automatically; add role-specific setup in `provision/target.sh` if needed.
- **Add a scenario:** drop a `scenarios/NN-name.sh` that sources `../lib.sh`,
  snapshots incidents, performs the attack over the segment, and calls
  `assert_rule <label> <rule> <want_response> "$EX"`. It is picked up by
  `labctl run all` automatically and is runnable on its own.
- **Future detections worth wiring in:** `honeytoken.used_elsewhere` (decoy key
  used off-box via the canary DNS/HTTPS callback), `auth.bruteforce_success`
  (needs the `extended` profile and rsyslog line-dedup disabled),
  `correlation.multi_host` (same indicator across hosts).

## Known limitations

- `proc.reverse_shell` only matches when the reverse-shell indicator is in the
  process *argv*. A pure `bash -i >& /dev/tcp/...` redirection hides it from
  argv; scenario 01 uses a compound command so the indicator is visible, and in
  any case `proc.service_shell` is the reliable primary signal for web RCE.
- Honeytoken *read* detection relies on access-time updates; it needs a
  filesystem that records atime (the default ext4 cloud image does).
