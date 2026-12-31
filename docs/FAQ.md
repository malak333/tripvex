# Frequently asked questions

## Will it cut off my production servers?

Not until you arm it. A new agent only alerts, however long it runs: review
what it reported, then run `tripvex-agent arm` on the host. (With
`response.arming = "auto"` it arms itself when `response.alert_only_days` are
over, whether or not anyone looked at the alerts.) To rehearse, set
`response.dry_run = true` and arm the host: the dashboard shows "network
isolated (dry run)" and nothing happens. See the
[alert-only rollout example](../examples/alert-only-rollout/agent.toml).

Once armed, it can. Containment only follows findings at or above
`response.min_severity` (critical by default), and the default rules are things
that are rarely benign, but these ordinary ones trigger it too:

- **A web application that runs commands through a shell** (PHP's `exec()`,
  image conversion, PDF export). To the agent this looks like a web shell. PHP's
  `mail()` with its default command is recognised; name every other command in
  `allow.service_shells`. See
  [Applications that run commands](RULES.md#applications-that-run-commands).
- **Planned administration**: a change to sudoers, a new administrator, a new
  key for root. Disarm the host, make the change, arm it again. See
  [Planned changes on an armed host](RULES.md#planned-changes-on-an-armed-host).
  A change pushed to every armed host at once can isolate all of them.
- **Backup, search and antivirus tools that read the decoys.** A backup job
  that reads root's home directory reads the decoy credentials in it. Exclude
  the decoys from the job, or name the tool in `allow.process_names` or
  `allow.process_paths`.

All of these show up as critical incidents while the agent only alerts. Before
arming, leave it running long enough to see a backup, a deployment and your
periodic jobs, and deal with every critical incident: if it was harmless, mark
it a false positive in the dashboard and add the allow entry. Don't arm while
one is unexplained.

Other safety rails:

- Findings from the scan at start-up never trigger a response, and after one
  response the agent waits `cooldown_secs` before another, so a persistent
  finding can't boot-loop a host.
- Changes made by Puppet, Chef, Salt or Ansible can be reported without
  being contained (`allow.config_management`).
- With [AI review](AI-REVIEW.md) in `veto` mode, the server can hold
  containment when Claude judges the activity benign.

## What does "isolate" actually do?

It changes the host firewall (iptables or nftables on Linux, `pf` on macOS,
Windows Firewall on Windows) to block all traffic except loopback and the
Tripvex server.
Hosts in `response.isolate_allow` can still reach the TCP ports in
`isolate_allow_ports` (SSH by default) and nothing else. Other connections,
including the attacker's, stop working. The host keeps reporting, so you can
watch it and release it from the dashboard or with `tripvex-agent release` on
its console. On Linux it lasts through a restart, and through other programs that
change the firewall. Details are in
[RESPONSE.md](RESPONSE.md#an-isolated-host-stays-isolated).

## What does the agent send to the server?

Three signed calls per incident (detected, evidence, action) and a heartbeat.
Each finding carries the evidence for its rule, such as a command line, a
file path or a log line. The evidence call adds a snapshot of the host at
that moment: running processes, listening ports and logged-in sessions,
with the host's name and OS. Everything goes only to the servers in
`server.urls`; with [AI review](AI-REVIEW.md) turned on, the server also
sends incident data to Claude or ChatGPT ([what is sent](AI-REVIEW.md#what-is-sent)).
The exact formats are in [API.md](API.md#agent-endpoints).

## What happens if the server is down or unreachable?

The agent keeps detecting and responding on its own: containment is decided
on the host, not by the server. Incidents are written to a spool in
`agent.state_dir` and delivered when a server answers again. An agent can
list several servers and fails over in order; one that doesn't answer holds up
containment by about 2 seconds. If the agent can't ask for a
second opinion, `response.review_unreachable = "proceed"` (the default)
contains anyway, so blocking the server can't be used to stop containment.

## Can an attacker with root just turn it off?

They can, and a host agent can't prevent that. What Tripvex does instead is
make it loud: stopping the agent sends an `agent.stopped` alert on its way
out, a host that vanishes without a clean stop or an announced containment
raises `agent.offline` on the server, and one that has been quiet for 15
minutes raises a critical `agent.quiet`, however its agent ended. Decoys copied off the host
keep working after the agent is gone: a decoy AWS key or canary hostname used
from anywhere is reported by the server. See [DISCLAIMER.md](../DISCLAIMER.md)
for the limits.

## Does it need eBPF, a kernel module or kernel headers?

No. On Linux it uses interfaces that exist from 2.6.13 onward: the process
events connector, fanotify, inotify and kernel audit. It runs as one static
binary on everything from CentOS 5 to current kernels. See
[PLATFORMS.md](PLATFORMS.md).

## How many hosts can one server handle?

One server on SQLite suits up to a few thousand agents. For more, or for high
availability, run several servers on PostgreSQL behind a load balancer. See
[the sizing guide](OPERATIONS.md#4-choosing-storage-and-sizing) and the
[PostgreSQL HA example](../examples/postgres-ha/).

## Where do alerts go?

To the dashboard, and to any of PagerDuty, Alertmanager, Slack, Discord,
Teams, Opsgenie, Datadog, Splunk HEC, Telegram, ntfy or a generic webhook
(`[[notifier]]` in the server config). Check them with
`tripvex-server test-notify` and, end to end, `tripvex-agent test-alert`.

A notifier sends the alerts at or above its `min_severity`. When Tripvex
isolates a host or shuts it down, it sends that whatever the severity, unless its
`phases` leave out `"action"`.

## It flagged something legitimate. Now what?

Mark the incident "false positive" or "benign" in the dashboard, then add an
allow-list entry (`[allow]` in the agent config: users, login sources,
process names or paths, commands your web application runs, listening ports)
and restart the agent. The "False alarms" tab shows the
rate per rule, so you can see which ones to tune before arming.

## Is it a replacement for EDR or antivirus?

No. Tripvex is a tripwire: it looks for a small set of signs that a host is
already compromised and stops it from being used further. It doesn't scan
files for malware, block exploits or keep a full telemetry history. It works
well alongside those tools, and on hosts they don't support (old kernels,
machines you can't install an EDR on, minimal containers).
