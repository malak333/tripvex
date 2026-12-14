<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/tripvex-mark-on-dark.svg">
  <img src="docs/brand/tripvex-mark-on-light.svg" alt="Tripvex logo: a wire snapped in two with a spark where it broke" width="120">
</picture>

# Tripvex

**The trip that stops attackers.**

Tripvex watches your servers for signs of a breach. When something trips it,<br />
the machine reports what happened and why, then cuts itself off the network.

[![CI](https://github.com/malak333/tripvex/actions/workflows/ci.yml/badge.svg)](https://github.com/malak333/tripvex/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-ea580c?style=flat-square)](#license)
[![Platforms](https://img.shields.io/badge/agent-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-141821?style=flat-square)](#supported-platforms)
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

It installs the `.deb` or `.rpm` package and prints the commands that set the
server's secrets and start it. The dashboard is then at `https://<server>:8443/`.

**2. Install the agent** on each machine you want to protect, as root:

```bash
curl -fsSL https://raw.githubusercontent.com/malak333/tripvex/main/install.sh \
  | TRIPVEX_TOKEN=<agent token> sh -s -- agent --server https://tripvex.example.com:8443
```

That downloads the agent, checks it against the release's `SHA256SUMS`, and
registers a boot service (systemd, SysV init or launchd). On Windows, copy
`tripvex-agent.exe` from the [latest release](https://github.com/malak333/tripvex/releases/latest)
and run `tripvex-agent install --server <url> --token <token>` as Administrator.

**3. Check the whole path:**

```bash
tripvex-agent test-alert
```

A test incident should appear in the dashboard and in your notifiers.

For the first 14 days the agent only alerts, so you can see what it would
have done before anything is cut off. The [production guide](docs/OPERATIONS.md)
covers TLS, PostgreSQL, backups and upgrades, and the
[installer](install.sh) also takes `--version` and `--download-only`.

> [!NOTE]
> While the repository is private, the installer needs a GitHub token that can
> read it: fetch the script with
> `curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" <url>` and pass
> `GITHUB_TOKEN` to `sh` as well.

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
  reporting without a clean shutdown.
- **A decoy used somewhere else**: canary hostnames and real, permissionless
  AWS keys catch stolen decoys being tried from outside
  ([decoy credentials](docs/HONEYTOKENS.md)).

`detect.profile = "extended"` adds broader heuristics: reverse shells, attack
tools and cryptominers, programs running from temp directories, new listening
ports, brute-forced logins, new accounts and persistence. Every rule, with its
severity, is in [docs/RULES.md](docs/RULES.md).

<img src="docs/assets/readme/incidents.png" alt="The dashboard's incident list with three critical incidents: a decoy AWS key read on web-02 (network isolated), a decoy password file read on web-01, and an account given administrator rights on db-01 (both isolated in dry run)." width="1000" />

## Also in the box

- **One attack, one page.** Incidents across many machines are grouped into a
  single attack, so responders are paged once, not once per host.
- **Lock the account everywhere.** The account behind a breach is locked in
  Okta, Entra ID or Active Directory, and as a local account on every other
  host, with protected accounts and an hourly cap
  ([account lockout](docs/DIRECTORY.md)).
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
3. **The agent responds**, within its safety rails: start-up findings never
   trigger containment, a cooldown stops boot loops, and `dry_run` only logs.
4. **The server verifies and fans out**: it checks each call's signature,
   groups related incidents, pages your team, and can lock the account
   elsewhere.

Everything is Rust. The agent is a single self-contained binary with no
runtime dependencies. Configuration and the safety rails are in
[docs/RESPONSE.md](docs/RESPONSE.md).

## Supported platforms

| Platform | Agent binary | Status |
|---|---|---|
| Linux x86_64 / i686 / aarch64 (CentOS/RHEL 5 through current, Ubuntu LTS) | static musl | Exercised on real kernels from 2.6.18 (CentOS 5.11) to 6.8 (Ubuntu 24.04), in VMs and on a Puppet-managed CentOS 7.6 appliance: detection, kernel audit events, real isolation, release and shutdown |
| macOS, Apple silicon | native arm64 | Exercised live (response in dry-run) |
| Windows 10 / 11, Server 2016+ | `x86_64-pc-windows-msvc` | Built, tested and smoke-run in CI. Response actions not yet exercised on a live host |
| Windows 7 / 8 / Server 2008 R2 | `x86_64-win7-windows-msvc`, `i686-win7-windows-msvc` | Built and smoke-run in CI. Not yet run on a real Windows 7 machine |

The server runs on Linux and macOS. Details and caveats:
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
Report vulnerabilities privately, as described there.

## Documentation

- [Production guide](docs/OPERATIONS.md): install, harden, size, back up, upgrade and monitor.
- [Response](docs/RESPONSE.md): the three calls, isolation and shutdown, release, safety rails.
- [Detection rules](docs/RULES.md): every rule, its severity and profile, and the limits of detection.
- [Decoy credentials](docs/HONEYTOKENS.md): canary hostnames and decoy AWS keys.
- [Account lockout](docs/DIRECTORY.md): Okta, Entra ID, Active Directory and fleet-wide local accounts.
- [AI review](docs/AI-REVIEW.md): a second opinion from Claude or ChatGPT.
- [Server API](docs/API.md): endpoints, API keys and roles.
- [Platforms](docs/PLATFORMS.md) and [roadmap](docs/ROADMAP.md): what is tested where, and what is planned.
- [Changelog](CHANGELOG.md): what changed in each release.

## Contributing

Bug reports, detection ideas and pull requests are welcome.
[Open an issue](https://github.com/malak333/tripvex/issues/new/choose) to report
a bug or propose a rule, and see [CONTRIBUTING.md](CONTRIBUTING.md) for
development setup, the checks CI runs, and how to test response actions
safely.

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
