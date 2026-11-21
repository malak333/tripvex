# Excubitor

*Excubitor* (Latin, ex-KOO-bih-tor): a watchman, one who keeps guard through
the night. The Excubitores were the imperial guard of the Byzantine emperors.

Excubitor watches a computer for signs of a breach. When something trips it, the
agent on that machine makes **three API calls** to the Excubitor server saying
what happened and why, and then **responds**: alert only, cut the machine off
the network, or shut it down. The server logs every incident and forwards it
to the services your team already watches (PagerDuty, Prometheus /
Alertmanager, Slack, and more).

```
 monitored hosts                         Excubitor server                 your tools
┌──────────────────┐  1 detected   ┌──────────────────────┐   ┌────────────────────────┐
│  excubitor-agent    │ ────────────▶ │  verify + store      │ ─▶│ PagerDuty  Alertmanager│
│  (one static     │  2 evidence   │  (SQLite)            │   │ Slack  Teams  Discord  │
│   binary)        │ ────────────▶ │  fan out to notifiers│   │ Opsgenie  Datadog      │
│                  │  3 action     │  dead-man switch     │   │ Splunk  Telegram  ntfy │
│  then: alert /   │ ────────────▶ │  /metrics  dashboard │   │ generic webhook        │
│  isolate / off   │  heartbeats   └──────────────────────┘   └────────────────────────┘
└──────────────────┘
```

Everything is Rust. The agent is a single self-contained binary with no
runtime dependencies.

## What it detects

Out of the box Excubitor runs the **high-certainty** rule set: things that are
almost never benign, so there is nothing to tune and an alert means "look now".

- **Honeytokens**: on first start the agent plants decoy credentials (fake AWS
  keys, an SSH private key, database passwords). Nothing legitimate touches
  them; a read, change or deletion is a breach. You can add your own canary
  files too.
- **New administrator accounts**: a second uid-0 account, or an account added
  to `sudo` / `wheel` / `admin` / the Windows Administrators group.
- **Security logs being cleared** or truncated.
- **A web server launching a shell** (nginx, Apache, php-fpm, IIS, Tomcat, ...).
- **Changes to `sudoers` or `authorized_keys`.**
- **The agent going quiet**: the server raises an alert when an agent stops
  reporting without a clean shutdown.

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
| `isolate` | **Default.** All network traffic is blocked except loopback, the Excubitor server, and `isolate_allow`. The agent keeps reporting. |
| `shutdown` | The machine powers off (`shutdown_mode = "poweroff"` is immediate; `"graceful"` runs a normal OS shutdown) |
| `alert` | Alerts only, never contains |

**Alert-only period.** For the first `alert_only_days` (default 14) after the
agent first runs on a machine it only alerts, whatever `action` says. That
gives you two weeks of real alerts to look at before anything is cut off. The
alert states the date containment arms. Set it to `0` to arm immediately.

**Account cut-off.** When containment fires and the finding names an account
(for example the account that was just given admin rights), that account is
locked on the machine and its sessions are ended. Root and Administrator are
never locked.

**Recovery.** On the machine's console:

```bash
excubitor-agent release
```

reconnects the network and unlocks the accounts the agent locked, and prints
what it did.

Safety rails that apply to `isolate` and `shutdown`:

1. Findings from the scan the agent runs at start-up never trigger them.
2. After one fires, it will not fire again for `cooldown_secs` (default 15
   minutes).
3. `dry_run = true` (or `excubitor-agent run --dry-run`) logs the decision only.

Rails 1 and 2 exist so a finding that survives a reboot cannot boot-loop a
machine.

## Quick start

### 1. Server

```bash
excubitor-server gen-token        # run twice: one agent token, one admin token
sudo install -m 600 crates/server/server.example.toml /etc/excubitor/server.toml
sudoedit /etc/excubitor/server.toml   # tokens, TLS, notifiers
excubitor-server check-config --config /etc/excubitor/server.toml
excubitor-server test-notify  --config /etc/excubitor/server.toml
excubitor-server run          --config /etc/excubitor/server.toml
```

A hardened systemd unit is in
[packaging/excubitor-server.service](packaging/excubitor-server.service). The
dashboard is served at `/`, Prometheus metrics at `/metrics`.

Notifiers are `[[notifier]]` blocks in the server config; every type and
option is documented in
[crates/server/server.example.toml](crates/server/server.example.toml):

`pagerduty` · `alertmanager` (Prometheus) · `slack` · `discord` · `teams` ·
`opsgenie` · `datadog` · `splunk_hec` · `telegram` · `ntfy` · `webhook`

### 2. Agent

Copy the one binary to the machine and run one command as root / an elevated
Administrator:

```bash
excubitor-agent install --server https://excubitor.example.com:8443 --token <agent token>
```

That installs the binary, writes the config, registers a boot-time service
(systemd, SysV init, launchd, or a SYSTEM scheduled task) and starts it. The
token can also be passed in the `EXCUBITOR_TOKEN` environment variable to keep
it out of the shell history. Verify the whole path with:

```bash
excubitor-agent test-alert
```

The config lives at `/etc/excubitor/agent.toml` (or
`C:\ProgramData\Excubitor\agent.toml`). Other commands: `check` (one local
scan, sends nothing), `baseline` (re-learn after planned changes), `release`
(undo containment), `uninstall` (also removes the decoys), `default-config`.

## Supported platforms

| Platform | Agent binary | Status |
|---|---|---|
| Linux x86_64 / i686 / aarch64 (CentOS/RHEL 5 through current, Ubuntu LTS) | static musl | Exercised in Ubuntu 24.04 and CentOS 5.11 containers, including real isolation and shutdown. Not yet run on a real 2.6.18 kernel |
| macOS, Apple silicon | native arm64 | Exercised live (response in dry-run) |
| Windows 10 / 11, Server 2016+ | `x86_64-pc-windows-msvc` | Built, tested and smoke-run in CI. Response actions not yet exercised on a live host |
| Windows 7 / 8 / Server 2008 R2 | `x86_64-win7-windows-msvc`, `i686-win7-windows-msvc` | Built and smoke-run in CI. Not yet run on a real Windows 7 machine |

Details and caveats: [docs/PLATFORMS.md](docs/PLATFORMS.md).

The server runs on Linux and macOS.

## Security model

- Agent-to-server calls carry a bearer token and an HMAC-SHA256 signature over
  a timestamp and the body; the server rejects stale or unsigned calls and
  de-duplicates replays.
- Use HTTPS (built-in TLS or a reverse proxy). The agent trusts public CAs
  plus an optional `ca_file`.
- Config files hold secrets and are created owner-only; the agent warns when
  its config is readable by others.
- The server treats everything an agent sends as untrusted input.
- A host agent cannot stop an attacker who already holds root from disabling
  it. Excubitor's answer is speed (respond within one polling interval) and the
  server-side dead-man switch. See the limits section of
  [docs/RULES.md](docs/RULES.md).

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Development

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

What is built and what is planned: [docs/ROADMAP.md](docs/ROADMAP.md).

Layout: `crates/common` (wire protocol, signing, minimal HTTP client),
`crates/agent`, `crates/server`.
