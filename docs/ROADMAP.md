# Roadmap

Where the product plan stands against what is in this repository.

## Built

| Plan item | Status |
|---|---|
| Configurable response: network cut-off by default, shutdown as an option, alert-only for the first weeks | Built. `response.action`, `response.alert_only_days` (default 14) |
| High-certainty detections only | Built as the default `detect.profile = "high_certainty"`; the wider rule set is opt-in |
| Honeytokens planted automatically (fake AWS keys, SSH keys, database passwords) | Built for local detection (read / change / delete). Detecting use of a stolen key elsewhere needs the hosted service, below |
| Steps in every alert: what happened, what was blocked, what to check | Built into every notifier |
| Account cut-off on the machine | Built: the account named in the finding is locked and its sessions ended (`response.lock_account`) |
| One command per machine | Built: `excubitor-agent install --server <url> --token <token>` |
| Recovery: reconnect the machine, unlock the account | Built as a console command, `excubitor-agent release`, which logs what it restored |

## Not built yet

These need a hosted service, third-party integrations, or data that does not
exist yet. None of them is stubbed in the code.

| Plan item | What it needs |
|---|---|
| Hosted server, five-minute onboarding | Multi-tenant hosting, sign-up, per-customer tokens. Today the server is self-hosted |
| Audit-ready hosted server | Tamper-evident audit log of every admin and recovery action, retention controls, access roles, export |
| Published false-alarm rate | Real deployments and a feedback loop: a way to mark an incident as a false alarm, and aggregate reporting |
| Scale to 100,000+ agents | The server uses a single SQLite database, sized for hundreds to low thousands of agents. Needs a horizontally scalable store and ingest tier, and load testing |
| Grouped incidents with duplicate removal | Server-side correlation so one attack across many machines becomes one page listing the hosts. Today each host opens its own incident (PagerDuty calls for one incident already share a dedup key) |
| Honeytokens that alert when used elsewhere | Decoy keys registered with the hosted service so a login attempt with one is reported from outside the machine |
| Identity-provider integration (Active Directory, Entra ID, Okta, Google Workspace) | Connectors on the server that suspend the account at the directory, so the cut-off applies everywhere, not just on one machine |
| One-click recovery from the dashboard, with credential rotation | A signed server-to-agent command channel (agents only push today), directory connectors for unlock and rotation, and the audit log above |
