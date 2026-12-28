# Roadmap

Where the product plan stands against what is in this repository.

## Built

| Plan item | Status |
|---|---|
| Configurable response: network cut-off by default, shutdown as an option, alert-only until an administrator arms the host | Built. `response.action`, `tripvex-agent arm`, `response.arming` |
| High-certainty detections only | Built as the default `detect.profile = "high_certainty"`; the wider rule set is opt-in |
| Honeytokens planted automatically | Built: local decoys (read / change / delete) |
| Honeytokens that alert when used elsewhere | Built: canary hostnames (DNS and HTTPS callbacks) and real permissionless AWS keys reported through CloudTrail. [HONEYTOKENS.md](HONEYTOKENS.md) |
| Steps in every alert: what happened, what was blocked, what to check | Built into every notifier |
| Account cut-off | Built: on the host; in Okta, Entra ID and Active Directory; and the same local account on every other host (`fleet`), with protected accounts, an hourly cap and one-call restore. [DIRECTORY.md](DIRECTORY.md) |
| Attacker cut-off | Built: the attacker's address banned for all hosts through CrowdSec, with refused addresses, an hourly cap and one-click undo. [CROWDSEC.md](CROWDSEC.md) |
| One command per machine | Built: `tripvex-agent install --server <url> --token <token>`, plus `.deb` / `.rpm` packages |
| Recovery | Built: `tripvex-agent release` on the host, or "Release host" in the dashboard; `restore-accounts` for directories and the fleet |
| Audit-ready server | Built: hash-chained (HMAC) audit log of every change, sign-in failure, recovery and automatic action; verification and export; retention; named API keys with four roles. [API.md](API.md) |
| Published false-alarm rate | Built: verdicts per incident, per-rule rates with 95% Wilson intervals and review coverage, in the API, dashboard and Prometheus, and optionally public |
| Scale beyond a few thousand agents | Built: PostgreSQL with any number of servers, durable notification queue, coalesced heartbeats. Measured 100,000 enrolled simulated agents on one server process. [OPERATIONS.md](OPERATIONS.md) |
| Grouped incidents | Built: one group per rule and indicator across hosts; every host still pages, plus summaries at 2, 5, 10, ... hosts |
| Per-host credentials | Built: per-agent keys; one host cannot speak for another |
| Approval of new agents before they may enroll | Built: `enrollment = "approval"`; each key is tied to the installation an administrator approved. [API.md](API.md#agent-endpoints) |
| Admin API off the internet | Built: `admin_networks` keeps the dashboard, admin API and metrics to named networks while agents connect from anywhere |
| AI second opinion | Built: Claude review of incidents and an optional veto before containment, with proxy support and fail-open behaviour. [AI-REVIEW.md](AI-REVIEW.md) |
| Linux production packaging | Built: static binaries, `.deb` / `.rpm`, hardened systemd units (notify + watchdog), container image |
| Linux kernel-level telemetry | Built: process starts (process-events connector), watched-file changes (inotify) and decoy opens (fanotify); new listeners, kernel module loads and unloads, ptrace and direct memory access, and optionally outbound connections, from the kernel audit subsystem, all back to 2.6.18. Self-hiding kernel modules are detected. eBPF was not used: it needs 4.x+ kernels (5.x with BTF in practice) and a large loader, and would still leave CentOS 5 to 7 on polling. [RULES.md](RULES.md) |
| Logins on hosts without syslog | Built: the systemd journal is read when no syslog daemon writes an auth log (Debian 12+, Fedora, Arch), and journal wipes are detected. [RULES.md](RULES.md) |

## Not built yet

| Plan item | What it needs |
|---|---|
| Hosted, multi-tenant service with self-serve sign-up | Tenancy in the data model, sign-up, per-customer tokens and billing. Today each organisation runs its own server |
| One-click recovery including credential rotation | Directory connectors that rotate passwords and keys, not only re-enable accounts |
| A detection for decoy *database* passwords used elsewhere | A decoy database endpoint (the canary database URL catches the connection attempt by name lookup; the password itself is not checked) |
| Single sign-on for the dashboard | OIDC / SAML sign-in mapped to the roles; today people use API keys |
