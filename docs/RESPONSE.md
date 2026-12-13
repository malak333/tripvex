# Response: isolate, shut down, or alert only

What the agent does when a finding trips it, how to undo it, and the safety
rails that stop a response from doing harm. Detection rules are in
[RULES.md](RULES.md); the server side of account lockout is in
[DIRECTORY.md](DIRECTORY.md).

## The three API calls

Each incident produces exactly three signed calls sharing one incident id:

| # | Phase | Contains |
|---|---|---|
| 1 | `detected` | The findings: rule, severity, explanation, and the evidence that triggered each one |
| 2 | `evidence` | A snapshot of the host: open sessions, running processes, listening sockets |
| 3 | `action` | What the agent is doing about it, and why (or why not) |

Calls are written to disk before they are sent. If the server is unreachable,
or the machine powers off mid-incident, they are delivered on the next start.

## Configuration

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

## Alert-only period

For the first `alert_only_days` (default 14) after the
agent first runs on a machine it only alerts, whatever `action` says. That
gives you two weeks of real alerts to look at before anything is cut off. The
alert states the date containment arms. Set it to `0` to arm immediately.

## Account cut-off

When containment fires and the finding names an account
(for example the account that was just given admin rights), that account is
locked on the machine and its sessions are ended. Root and Administrator are
never locked. The server can extend this to Okta, Entra ID, Active Directory
and the same local account on every other host, with protected accounts and
an hourly cap: see [DIRECTORY.md](DIRECTORY.md).

## Second opinion

Before isolating or shutting down, the agent asks the
server, which can ask Claude. By default the assessment is only recorded; with
`gate = "veto"` a confident "benign" holds the containment. If the API or the
server cannot be reached, containment proceeds. See
[AI-REVIEW.md](AI-REVIEW.md).

## Recovery

On the machine's console:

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

## Safety rails

Safety rails that apply to `isolate` and `shutdown`:

1. Findings from the scan the agent runs at start-up never trigger them.
2. After one fires, it will not fire again for `cooldown_secs` (default 15
   minutes).
3. `dry_run = true` (or `tripvex-agent run --dry-run`) logs the decision only.

Rails 1 and 2 exist so a finding that survives a reboot cannot boot-loop a
machine.
