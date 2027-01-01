<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/tripvex-mark-on-dark.svg">
  <img src="docs/brand/tripvex-mark-on-light.svg" alt="Tripvex logo: a wire snapped in two with a spark where it broke" width="120">
</picture>

# Tripvex

**The trip that stops attackers.**

Tripvex watches your servers for signs of a breach. When something trips it,<br />
the machine reports what happened and why and, once you arm it, cuts itself off the network.

[![CI](https://github.com/malak333/tripvex/actions/workflows/ci.yml/badge.svg)](https://github.com/malak333/tripvex/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-ea580c?style=flat-square)](#license)
[![Platforms](https://img.shields.io/badge/agent-Linux%20%28stable%29%20%C2%B7%20macOS%20%28alpha%29%20%C2%B7%20Windows%20%28alpha%29-141821?style=flat-square)](#supported-platforms)
[![Written in Rust](https://img.shields.io/badge/written%20in-Rust-141821?style=flat-square&logo=rust)](Cargo.toml)

<a href="#get-started"><img alt="Get started" src="https://img.shields.io/badge/Get%20started-ea580c?style=for-the-badge" height="40"></a> <a href="#documentation"><img alt="Read the docs" src="https://img.shields.io/badge/Read%20the%20docs-141821?style=for-the-badge" height="40"></a>

<br />

<img src="docs/assets/readme/incident.png" alt="The Tripvex dashboard showing a critical incident on web-02.prod.example.com: a decoy AWS credentials file was read by cat as root. The response is network isolated. The alert explains that no legitimate program touches the decoy, and lists three next steps: check the sessions in the evidence call, rotate the real credentials on the host, and check other hosts." width="1000" />

<sub>A real incident from a test container: <code>cat</code> read a decoy AWS key, the kernel reported it, and the agent isolated the host about a second later.</sub>

</div>

## What Tripvex does

Tripvex puts one small agent on each machine and one server in front of your
team. When the agent sees something that almost never happens on a healthy
machine (a decoy password file being read, a new administrator account, a web
server starting a shell), it:

1. **reports it** to the Tripvex server in three signed calls: what was found,
   a snapshot of the machine, and what it is doing about it;
2. **responds**: cuts the machine off the network (keeping it reachable from
   the Tripvex server), shuts it down, or only alerts;
3. **explains it** for someone who is not a security specialist: what
   happened, what was blocked, and what to check next.

The server logs every incident and forwards it to the tools your team already
watches: PagerDuty, Prometheus / Alertmanager, Slack and more.

<sub>*Tripvex* (TRIP-vex): *trip* + *vex*, "to trouble or harass" (from Latin *vexare*).</sub>

## Get started

**1. Install the server** on a Linux machine, as root:

```bash
curl -fsSL https://raw.githubusercontent.com/malak333/tripvex/main/install.sh | sh -s -- server
```

It installs the `.deb` or `.rpm` package. Before the server starts it needs a
certificate and its secrets:
[**your first deployment**](docs/GETTING-STARTED.md) goes through that step
by step, with a certificate of your own if you have none. The dashboard is
then at `https://<server>:8443/`.

**2. Install the agent** on each Linux machine you want to protect, as root:

```bash
curl -fsSL https://raw.githubusercontent.com/malak333/tripvex/main/install.sh \
  | TRIPVEX_TOKEN=<agent token> sh -s -- agent --server https://tripvex.example.com:8443 --ca-file ca.pem
```

(Without `--ca-file` if the server has a public certificate.) That downloads
the agent, checks it against the release's `SHA256SUMS` and, where the GitHub
CLI is installed, its [signed provenance](SECURITY.md#verifying-a-release), and
registers a boot service (systemd or SysV init). Running it again is the
upgrade, and keeps the machine's configuration.

**3. Let the agent in**, on the server: with `enrollment = "approval"`, a
machine that has the token still waits until you approve it.

```bash
sudo -u tripvex tripvex-server agent pending
sudo -u tripvex tripvex-server agent approve <agent id>
```

**4. Check the whole path**, on the protected machine:

```bash
sudo tripvex-agent test-alert
```

A test incident should appear in the dashboard and in your notifiers.

**5. Watch, then arm.** A new agent only alerts, however long you wait. Review
what it reports for at least 14 days, then let it act, machine by machine:

```bash
sudo tripvex-agent arm
```

It first lists what would have cut this machine off so far. On Windows and
macOS the agent is alpha and only alerts. The
[production guide](docs/OPERATIONS.md) covers PostgreSQL, backups and
upgrades, and the [installer](install.sh) also takes `--version` and
`--download-only`.

## What it catches

Out of the box Tripvex runs the **high-certainty** rule set: things that are
almost never benign, so there is nothing to tune and an alert means "look now".

- **Decoy credentials**: on first start the agent plants fake AWS keys, an
  SSH private key and database passwords. Nothing legitimate touches them; a
  read, change or deletion is a breach. You can add your own canary files too.
- **New administrator accounts**: a second uid-0 account, or an account added
  to `sudo` / `wheel` / `admin` / the Windows Administrators group.
- **Security logs being cleared** or truncated.
- **A web server launching a shell** (nginx, Apache, php-fpm, IIS, Tomcat, ...).
- **Changes to `sudoers` or `authorized_keys`.** (Root's keys can contain the
  host; other users change their own, so theirs only alert.)
- **The agent going quiet**: the server raises an alert when an agent stops
  reporting without a clean shutdown, and a critical one when nothing was heard from
  a host for 15 minutes, however its agent ended
  ([Hosts that go quiet](docs/OPERATIONS.md#hosts-that-go-quiet)).
- **A decoy used somewhere else**: canary hostnames and real, permissionless
  AWS keys catch stolen decoys being tried from outside
  ([decoy credentials](docs/HONEYTOKENS.md)).

`detect.profile = "extended"` adds broader heuristics: reverse shells, attack
tools and cryptominers, programs running from temp directories, web shells
written by the web server, programs a service or an application has no reason to
start, copies of password hashes and keys, mass encryption, destroyed backups,
replaced system programs, cleared logs, protection that was switched off, new
listening ports, tunnels, brute-forced logins, logins from a new network, new
accounts and persistence.
Every rule, with its severity, is in [docs/RULES.md](docs/RULES.md).

<img src="docs/assets/readme/incidents.png" alt="The dashboard's incident list with three critical incidents: a decoy AWS key read on web-02 (network isolated), a decoy password file read on web-01, and an account given administrator rights on db-01 (both isolated in dry run)." width="1000" />

## Showcases

Each of these is a real run of Tripvex 0.4.2: one server and seven agents in
containers, attacked the way the caption says. Nothing in the screenshots
was edited beyond cropping.

### Code run through a web app, contained in a second

An internal status page passes its `host` parameter to `ping`. The attacker
asks it to ping `127.0.0.1; id; uname -a`. Apache's CGI child starts `sh`,
the agent sees a web server launch a shell, and `web-01` is cut off the
network before `sleep 14` finishes. The full command line, the service and
the user are in the evidence.

<img src="docs/assets/readme/showcase/web-shell.png" alt="Incident on web-01: apache2 spawned a shell, sh, pid 106. Response: network isolated. The evidence shows the command line sh -c -- ping -c 1 -W 1 127.0.0.1; id; uname -a; sleep 14, the service /usr/sbin/apache2 -k start, and the user www-data, followed by three next steps." width="1000" />

### One account caught, locked on every host

`mallory` is added to `sudo` on `db-01`. The agent isolates `db-01` and locks
`mallory` there; the server's fleet directory then sends the lock to the
other six hosts. `db-02`, which also has a `mallory`, locks it within a
heartbeat; the five without one report "skipped". "Restore these accounts"
undoes it everywhere.

<img src="docs/assets/readme/showcase/fleet-lockout.png" alt="Incident on db-01: account mallory was given administrator rights (group sudo). Response: network isolated. Under Account lockouts: all-hosts: disable mallory, done, lock sent to 6 hosts. Fleet: lock_account done 1, skipped 5." width="1000" />

### The same backdoor on three hosts is one attack

A `sysupdate` account with `sudo` appears on `app-01`, then `app-02`, then
`app-03`. The server groups the incidents by rule and shared indicator, so
responders see one attack on 3 hosts. Each host still raises its own alert:
no host can keep another one's quiet.

<img src="docs/assets/readme/showcase/grouped.png" alt="Grouped attacks tab: one critical group of 3 hosts and 3 incidents, rule account.admin_added, shared indicator user=sysupdate. The group lists app-01, app-02 and app-03, each network isolated in dry run." width="1000" />

### A stolen decoy key, tried from the internet

Every host holds a different real, permissionless AWS key as a decoy. When
`build-01`'s key is used, CloudTrail records the refused call, and the event
reaches the server: the incident names the host the key was copied from,
the caller's address and its tools. (In this run the CloudTrail event was
posted by hand, as an EventBridge rule would post it.)

<img src="docs/assets/readme/showcase/aws-decoy.png" alt="Incident on build-01: honeytoken.used_elsewhere, a decoy AWS access key planted on build-01 was used from 203.0.113.45. Evidence: GetCallerIdentity on sts.amazonaws.com in us-east-1, decoy path /root/.aws/credentials.old, user agent aws-cli/2.17.30. Next steps: treat build-01 as compromised, rotate its real credentials, block the address." width="1000" />

### See the fleet, release a host

The Agents tab shows which hosts are breached and which are isolated right
now, and an isolated host keeps its connection to the server. After
investigating, "Release host" reconnects it: `web-01` dropped its isolation
rules about five seconds later and served pages again.

<img src="docs/assets/readme/showcase/agents.png" alt="Agents tab: 7 connected, 2 network isolated, 2 breached and isolated now. db-01 and web-01 show ISOLATED, only the Tripvex server is reachable, with Release host buttons. The app hosts show account.admin_added in dry run and build-01 shows honeytoken.used_elsewhere." width="1000" />

## Also in the box

- **One attack, one group.** Incidents across many machines are grouped into a
  single attack, with a summary each time it reaches more hosts (2, 5, 10,
  ...) on top of each host's own alert.
- **Lock the account everywhere.** The account behind a breach is locked in
  Okta, Entra ID or Active Directory, and as a local account on every other
  host, with protected accounts and an hourly cap
  ([account lockout](docs/DIRECTORY.md)).
- **Ban the attacker everywhere** (optional). When a host is contained, the
  address the attacker came from is banned in CrowdSec, for every host whose
  firewall reads it ([CrowdSec](docs/CROWDSEC.md)).
- **A second opinion from Claude** before a host is cut off. By default it is
  only recorded; if the API is unreachable, containment goes ahead
  ([AI review](docs/AI-REVIEW.md)).
- **Release from the dashboard.** An isolated host stays connected to the
  server, so a responder can reconnect it with one button, or run
  `tripvex-agent release` on its console ([response](docs/RESPONSE.md)).
- **Accountable by design**: a tamper-evident audit log, named API keys with
  roles, and a published false-alarm rate ([API](docs/API.md)).
- **Small to large fleets**: SQLite for small fleets, or PostgreSQL with
  several servers. Measured: 100,000 enrolled simulated agents on one server
  process.

Notifiers: `pagerduty` · `alertmanager` (Prometheus) · `slack` · `discord` ·
`teams` · `opsgenie` · `datadog` · `splunk_hec` · `telegram` · `ntfy` ·
`webhook`. Every option is in
[crates/server/server.example.toml](crates/server/server.example.toml).

## How it works

```
 monitored hosts                          Tripvex server                  your tools
┌──────────────────┐  1 detected   ┌──────────────────────┐   ┌────────────────────────┐
│  tripvex-agent   │ ────────────▶ │  verify + store      │ ─▶│ PagerDuty  Alertmanager│
│  (one static     │  2 evidence   │  (SQLite / Postgres) │   │ Slack  Teams  Discord  │
│   binary)        │ ────────────▶ │  fan out to notifiers│   │ Opsgenie  Datadog      │
│                  │  3 action     │  dead-man switch     │   │ Splunk  Telegram  ntfy │
│  then: alert /   │ ────────────▶ │  /metrics  dashboard │   │ generic webhook        │
│  isolate / off   │  heartbeats   └──────────────────────┘   └────────────────────────┘
└──────────────────┘
```

1. **The agent watches** files, accounts, processes and logs, using kernel
   events (inotify, fanotify, kernel audit) where the system has them.
2. **A finding trips it.** The three calls are written to disk first, so they
   arrive even if the machine loses power mid-incident.
3. **The agent responds**, within its safety rails: a host only alerts until
   you arm it, start-up findings never trigger containment, a cooldown stops
   boot loops, and `dry_run` only logs.
4. **The server verifies and fans out**: it checks each call's signature,
   groups related incidents, pages your team, and can lock the account
   elsewhere.

Everything is Rust. The agent is a single self-contained binary with no
runtime dependencies. Configuration and the safety rails are in
[docs/RESPONSE.md](docs/RESPONSE.md).

## Supported platforms

| Platform | Agent binary | Status |
|---|---|---|
| Linux x86_64 / i686 / aarch64 (CentOS/RHEL 5 through current, Ubuntu LTS, Debian 12 and 13, Fedora, Arch) | static musl | **Stable.** Exercised on real kernels from 2.6.18 (CentOS 5.11) to 7.3 (Arch Linux), in VMs: detection, kernel audit events, real isolation, release and shutdown |
| macOS, Apple silicon | native arm64 | **Alpha, alert only by default.** Installed, isolated twice and released (console and server) on a macOS 27.2 VM; otherwise run live with the response in dry-run |
| Windows 11 | `x86_64-pc-windows-msvc` | **Alpha, alert only by default.** Tested in CI; installed, isolated twice and released (console and server) on a Windows 11 VM |
| Windows 10, Server 2016+ | `x86_64-pc-windows-msvc` | **Alpha, alert only by default.** Built and tested in CI (Windows Server runner). Response actions never run there |
| Windows 7 / 8 / Server 2008 R2 | `x86_64-win7-windows-msvc`, `i686-win7-windows-msvc` | **Alpha, alert only by default.** Built and smoke-run in CI. Never run on a real Windows 7 machine |

The Linux agent is stable. The macOS and Windows agents are alpha: they only
alert unless you change that, and [what stays compatible](docs/COMPATIBILITY.md)
does not cover them. Try them on test machines, not on hosts you depend on.

### Known gaps

- **No long-run data yet:** how often Tripvex is wrong on real hosts over
  weeks has not been measured. [docs/SOAK.md](docs/SOAK.md) says how it will
  be, and how to do it on your own hosts before you arm them.
- **The Tripvex server's own machine** is never cut off by its agent, because
  every other host would lose its server. The agent can't recognise a separate
  database, load balancer or proxy that the server needs: set
  `action = "alert"` there.
- **Proxmox VE nodes** are cut off like any other host, which can take their
  guests and cluster with them.
  [Read this](docs/RESPONSE.md#proxmox-ve) before you arm one.
  Tested on one node, never on a cluster of several.
- **macOS:** network isolation is not restored after a reboot, so a
  contained host comes back online when it restarts. On Linux it is, before the
  network comes up, with [a few exceptions](docs/RESPONSE.md#an-isolated-host-stays-isolated).
- **Windows and macOS:** isolation and release were tested on one Windows 11
  and one macOS 27.2 VM only. Shutdown, the account lock and a restart while
  isolated have never run on either.
- **Windows 10 and Windows Server:** no response action has ever run there.
- **Windows 7 / 8:** the agent has never run on a real machine.
- **Windows installer:** it trusts an existing `C:\ProgramData\Tripvex`
  folder, and registers its scheduled task from a temporary file another
  local user could replace. Isolation is reported as applied when `netsh`
  exits successfully, without checking the firewall rules took effect.
- **Fedora:** its default audit rules (`-a task,never`) switch off the
  kernel events the agent uses, so ptrace attaches go unseen and very
  short-lived listeners and kernel modules can be missed. Remove that rule
  to get them; see [docs/RULES.md](docs/RULES.md).
- **Not tested against real systems:** Okta and Microsoft Entra ID (tested
  against mocks of their APIs), CrowdSec newer than 1.4.6 (against a
  stand-in), and real Puppet, Chef, Salt and Ansible runs (tested with
  simulated ones). See [docs/PLATFORMS.md](docs/PLATFORMS.md).
- **Not built yet:** single sign-on for the dashboard (people sign in with
  API keys today), credential rotation during recovery (recovery re-enables
  accounts but does not rotate passwords or keys), and multi-tenant hosting
  (each organisation runs its own server). See [docs/ROADMAP.md](docs/ROADMAP.md).

The server runs on Linux; on macOS it is for trying things out. Details and caveats:
[docs/PLATFORMS.md](docs/PLATFORMS.md).

## Security model

- Each agent signs every call with a key of its own (HMAC-SHA256 over a
  timestamp and the body), so one host cannot speak for another; stale,
  unsigned and replayed calls are refused.
- People use named API keys with roles (viewer, responder, auditor, admin),
  and every change, sign-in failure and recovery action is in a hash-chained
  audit log that `tripvex-server audit verify` checks.
- The server treats everything an agent sends as untrusted input.
- A host agent cannot stop an attacker who already holds root from disabling
  it. Tripvex's answer is speed (respond within one polling interval) and the
  server-side dead-man switch.

The design notes and hardening guidance are in [SECURITY.md](SECURITY.md).
Report vulnerabilities privately, as described there; it also says which
versions get fixes and how to verify a release.

## Documentation

- [Your first deployment](docs/GETTING-STARTED.md): a step-by-step guide for a first server and agent, with TLS from the start.
- [Production guide](docs/OPERATIONS.md): install, harden, size, back up, upgrade and monitor.
- [What stays compatible](docs/COMPATIBILITY.md): upgrading, going back, and what 1.0 promises.
- [The soak](docs/SOAK.md): measuring false alarms on real hosts before arming them.
- [Response](docs/RESPONSE.md): the three calls, isolation and shutdown, release, safety rails.
- [Detection rules](docs/RULES.md): every rule, its severity and profile, and the limits of detection.
- [Decoy credentials](docs/HONEYTOKENS.md): canary hostnames and decoy AWS keys.
- [Account lockout](docs/DIRECTORY.md): Okta, Entra ID, Active Directory and fleet-wide local accounts.
- [CrowdSec](docs/CROWDSEC.md): banning an attacker's address on every host.
- [AI review](docs/AI-REVIEW.md): a second opinion from Claude or ChatGPT.
- [Server API](docs/API.md): endpoints, API keys and roles.
- [Platforms](docs/PLATFORMS.md) and [roadmap](docs/ROADMAP.md): what is tested where, and what is planned.
- [FAQ](docs/FAQ.md): will it cut off production, what it sends, what if the server is down.
- [Example configurations](examples/): small fleet, PostgreSQL HA, alert-only rollout, Puppet and Ansible.
- [Changelog](CHANGELOG.md): what changed in each release.

## Contributing

Bug reports, detection ideas and pull requests are welcome.
[Open an issue](https://github.com/malak333/tripvex/issues/new/choose) to report
a bug or propose a rule, and see [CONTRIBUTING.md](CONTRIBUTING.md) for
development setup, the checks CI runs, and how to test response actions
safely. Coding agents: read [AGENTS.md](AGENTS.md) first. Before deploying,
read the [disclaimer](DISCLAIMER.md) on responsible use and Tripvex's limits.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option. The open-source crates Tripvex is built from, and their
licenses, are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
