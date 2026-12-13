# Tripvex

*Tripvex* (TRIP-vex): *trip* + *vex*, "to trouble or harass" (from Latin
*vexare*). The trip that stops attackers.

Tripvex watches a computer for signs of a breach. When something trips it, the
agent on that machine makes **three API calls** to the Tripvex server saying
what happened and why, and then **responds**: alert only, cut the machine off
the network, or shut it down. The server logs every incident and forwards it
to the services your team already watches (PagerDuty, Prometheus /
Alertmanager, Slack, and more).

The server also:

- **groups one attack across many machines** into a single incident, so
  responders are paged once, not once per host;
- **locks the compromised account everywhere**: in Okta, Entra ID or Active
  Directory, and as a local account on every other host;
- catches **stolen decoy credentials being used elsewhere** (canary hostnames,
  real permissionless AWS keys);
- can ask **Claude for a second opinion** before a host is cut off, and keeps
  working when that API is unreachable;
- keeps a **tamper-evident audit log**, gives people **named API keys with
  roles**, and **publishes its false-alarm rate**;
- runs on SQLite for small fleets or **PostgreSQL with several servers** for
  large ones (measured: 100,000 enrolled simulated agents on one server process).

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

Everything is Rust. The agent is a single self-contained binary with no
runtime dependencies.

## What it detects

Out of the box Tripvex runs the **high-certainty** rule set: things that are
almost never benign, so there is nothing to tune and an alert means "look now".

- **Honeytokens**: on first start the agent plants decoy credentials (fake AWS
  keys, an SSH private key, database passwords). Nothing legitimate touches
  them; a read, change or deletion is a breach. You can add your own canary
  files too.
- **New administrator accounts**: a second uid-0 account, or an account added
  to `sudo` / `wheel` / `admin` / the Windows Administrators group.
- **Security logs being cleared** or truncated.
- **A web server launching a shell** (nginx, Apache, php-fpm, IIS, Tomcat, ...).
- **Changes to `sudoers` or `authorized_keys`.** (Root's keys can contain the
  host; other users change their own, so theirs only alert.)
- **The agent going quiet**: the server raises an alert when an agent stops
  reporting without a clean shutdown.
- **A decoy used somewhere else** (with a canary domain or decoy AWS keys on
  the server): see [docs/HONEYTOKENS.md](docs/HONEYTOKENS.md).

Setting `detect.profile = "extended"` adds the broader heuristics: reverse
shells, attack tools and cryptominers, programs running from temp directories,
new listening ports, brute-forced logins, new accounts, persistence locations
and more. The full list with severities is in [docs/RULES.md](docs/RULES.md).

Every alert is written for someone who is not a security specialist. It says
**what happened** (with the evidence), **what was blocked**, and **what to
check** next, as numbered steps.

## The three API calls

Each incident produces exactly three signed calls sharing one incident id:

| # | Phase | Contains |
|---|---|---|
| 1 | `detected` | The findings: rule, severity, explanation, and the evidence that triggered each one |
| 2 | `evidence` | A snapshot of the host: open sessions, running processes, listening sockets |
| 3 | `action` | What the agent is doing about it, and why (or why not) |

Calls are written to disk before they are sent. If the server is unreachable,
or the machine powers off mid-incident, they are delivered on the next start.

## Response: isolate, shut down, or alert only

Set in the agent config:

```toml
[response]
action = "isolate"        # "isolate" | "shutdown" | "alert"
min_severity = "critical" # findings at or above this trigger the action
alert_only_days = 14      # only alert for the first two weeks, then arm
lock_account = true       # also cut off the account involved
dry_run = false           # true = log what would happen, do nothing
```

| Action | What happens |
|---|---|
| `isolate` | **Default.** All network traffic is blocked except loopback and the Tripvex server. `isolate_allow` hosts can still connect to the TCP ports in `isolate_allow_ports` (default `[22]`, SSH) and nothing else. The agent keeps reporting. |
| `shutdown` | The machine powers off (`shutdown_mode = "poweroff"` is immediate; `"graceful"` runs a normal OS shutdown) |
| `alert` | Alerts only, never contains |

**Alert-only period.** For the first `alert_only_days` (default 14) after the
agent first runs on a machine it only alerts, whatever `action` says. That
gives you two weeks of real alerts to look at before anything is cut off. The
alert states the date containment arms. Set it to `0` to arm immediately.

**Account cut-off.** When containment fires and the finding names an account
(for example the account that was just given admin rights), that account is
locked on the machine and its sessions are ended. Root and Administrator are
never locked. The server can extend this to Okta, Entra ID, Active Directory
and the same local account on every other host, with protected accounts and
an hourly cap: see [docs/DIRECTORY.md](docs/DIRECTORY.md).

**Second opinion.** Before isolating or shutting down, the agent asks the
server, which can ask Claude. By default the assessment is only recorded; with
`gate = "veto"` a confident "benign" holds the containment. If the API or the
server cannot be reached, containment proceeds. See
[docs/AI-REVIEW.md](docs/AI-REVIEW.md).

**Recovery.** On the machine's console:

```bash
tripvex-agent release
```

reconnects the network and unlocks the accounts the agent locked, and prints
what it did (`--keep-accounts` leaves them locked; removing the package does
the same).

The same is a **Release host** button in the dashboard's incident view and
on the Agents tab (with a "keep accounts locked" option). The Agents tab shows,
for each host, whether its agent is still connected to the server, whether
the host is network isolated, and its latest breach with the rules that fired. The server stays reachable while a host is
isolated, so the agent picks up the release in its next heartbeat answer,
signed with its own key, and its report (what was reconnected and unlocked,
or what could not be) is shown with the incident. Hosts on the shared token
without a key of their own, and hosts whose isolation took their network
interfaces down, have to be released on the console. `response.remote_release
= false` on a host turns the button off for it.

Safety rails that apply to `isolate` and `shutdown`:

1. Findings from the scan the agent runs at start-up never trigger them.
2. After one fires, it will not fire again for `cooldown_secs` (default 15
   minutes).
3. `dry_run = true` (or `tripvex-agent run --dry-run`) logs the decision only.

Rails 1 and 2 exist so a finding that survives a reboot cannot boot-loop a
machine.

## Quick start

### 1. Server

Install the `.deb` / `.rpm` package (or the container image), then:

```bash
tripvex-server gen-token        # agent token, audit key, agent key secret
sudoedit /etc/tripvex/server.toml   # tokens, TLS, storage, notifiers
tripvex-server check-config --config /etc/tripvex/server.toml
tripvex-server test-notify  --config /etc/tripvex/server.toml
tripvex-server api-key create --name alice --role admin --config /etc/tripvex/server.toml
sudo systemctl enable --now tripvex-server
```

The package ships a hardened systemd unit
([packaging/tripvex-server.service](packaging/tripvex-server.service)). The
dashboard is served at `/` (sign in with an API key), Prometheus metrics at
`/metrics`. Production guide: [docs/OPERATIONS.md](docs/OPERATIONS.md). API and
roles: [docs/API.md](docs/API.md).

Notifiers are `[[notifier]]` blocks in the server config; every type and
option is documented in
[crates/server/server.example.toml](crates/server/server.example.toml):

`pagerduty` · `alertmanager` (Prometheus) · `slack` · `discord` · `teams` ·
`opsgenie` · `datadog` · `splunk_hec` · `telegram` · `ntfy` · `webhook`

### 2. Agent

Install the package (Linux), or copy the one binary to the machine and run one
command as root / an elevated Administrator:

```bash
tripvex-agent install --server https://tripvex.example.com:8443 --token <agent token>
```

That installs the binary, writes the config, registers a boot-time service
(systemd, SysV init, launchd, or a SYSTEM scheduled task) and starts it. The
token can also be passed in the `TRIPVEX_TOKEN` environment variable to keep
it out of the shell history. Verify the whole path with:

```bash
tripvex-agent test-alert
```

The config lives at `/etc/tripvex/agent.toml` (or
`C:\ProgramData\Tripvex\agent.toml`). Other commands: `check` (one local
scan, sends nothing), `baseline` (re-learn after planned changes), `release`
(undo containment), `uninstall` (also removes the decoys), `default-config`.

## Supported platforms

| Platform | Agent binary | Status |
|---|---|---|
| Linux x86_64 / i686 / aarch64 (CentOS/RHEL 5 through current, Ubuntu LTS) | static musl | Exercised on real kernels from 2.6.18 (CentOS 5.11) to 6.8 (Ubuntu 24.04), in VMs and on a Puppet-managed CentOS 7.6 appliance: detection, kernel audit events, real isolation, release and shutdown |
| macOS, Apple silicon | native arm64 | Exercised live (response in dry-run) |
| Windows 10 / 11, Server 2016+ | `x86_64-pc-windows-msvc` | Built, tested and smoke-run in CI. Response actions not yet exercised on a live host |
| Windows 7 / 8 / Server 2008 R2 | `x86_64-win7-windows-msvc`, `i686-win7-windows-msvc` | Built and smoke-run in CI. Not yet run on a real Windows 7 machine |

Details and caveats: [docs/PLATFORMS.md](docs/PLATFORMS.md).

The server runs on Linux and macOS.

## Security model

- Each agent enrolls once with a shared token and then signs every call with
  a key of its own (HMAC-SHA256 over a timestamp and the body). The server
  takes the agent's identity from that key, so one host cannot speak for
  another; it rejects stale or unsigned calls and de-duplicates replays.
- People use named API keys with roles (viewer, responder, auditor, admin);
  every change, sign-in failure and recovery action is in a hash-chained
  audit log that `tripvex-server audit verify` checks.
- Use HTTPS (built-in TLS or a reverse proxy). The agent trusts public CAs
  plus an optional `ca_file`.
- Config files hold secrets and are created owner-only; the agent warns when
  its config is readable by others.
- The server treats everything an agent sends as untrusted input.
- A host agent cannot stop an attacker who already holds root from disabling
  it. Tripvex's answer is speed (respond within one polling interval) and the
  server-side dead-man switch. See the limits section of
  [docs/RULES.md](docs/RULES.md).

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Development

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
TRIPVEX_TEST_POSTGRES_URL=postgres://... cargo test -p tripvex-server   # same tests on PostgreSQL
cargo build -p tripvex-server -p tripvex-agent && scripts/e2e.sh          # real agent + server
```

What is built and what is planned: [docs/ROADMAP.md](docs/ROADMAP.md).

Layout: `crates/common` (wire protocol, signing, minimal HTTP client),
`crates/agent`, `crates/server`, `crates/loadgen` (load generator, not
shipped), `packaging/` (systemd units, .deb/.rpm definitions), `Dockerfile`.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
