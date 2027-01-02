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
or the machine powers off mid-incident, they are delivered later: every
minute the agent tries again, also after a restart.

Waiting calls go out by severity, critical incidents first, and within an
incident in order. When the server refuses calls because this host sends too
many ([limits](API.md#limits-per-agent)):

- the agent waits as long as the server says (`Retry-After`), at most an
  hour, with the refused incident and with new ones of that severity or below;
- more severe incidents, and the remaining calls of an incident that the
  server already has, are still sent. A new critical or high incident is
  always tried at once.

At most 500 calls wait. Beyond that the agent drops whole incidents, the least
severe first and of those the oldest, so a critical one goes only when nothing
less severe is left. As soon as a server takes calls again it is told
how many were lost, once for all of them and at most once an hour
(`agent.alerts_dropped`, high). `agent.log` on the host still names every
finding.

## Configuration

Set in the agent config:

```toml
[response]
action = "isolate"        # "isolate" | "shutdown" | "alert" (default on Windows and macOS)
min_severity = "critical" # findings at or above this trigger the action
arming = "manual"         # only alert until `tripvex-agent arm` | "auto": arm after the days below
alert_only_days = 14      # time to review the alerts first; 0 = armed from the start
lock_account = true       # also cut off the account involved
dry_run = false           # true = log what would happen, do nothing
```

| Action | What happens |
|---|---|
| `isolate` | **Default on Linux.** All network traffic is blocked except loopback and the Tripvex server. `isolate_allow` hosts can still connect to the TCP ports in `isolate_allow_ports` (default `[22]`, SSH) and nothing else. The agent keeps reporting. |
| `shutdown` | The machine powers off (`shutdown_mode = "poweroff"` is immediate; `"graceful"` runs a normal OS shutdown) |
| `alert` | Alerts only, never contains. **Default on Windows and macOS**, whose agents are alpha: a config that says `isolate` or `shutdown` is still followed there, but try it, and `tripvex-agent release`, on a test machine first |

## Arming

A new host only alerts, whatever `action` says, until someone has looked at
its alerts and armed it:

```bash
sudo tripvex-agent arm
```

This first lists what would have isolated or shut down the host so far (at
most 50 different findings, with how often and when), how isolation would be
done on this host, and which accounts are never locked. If the list is not
empty it asks before going on; `--yes` skips the question, for scripts. If a
listed finding is normal on that host, answer no, and either allow it
(`[allow]`) or keep its alert without the containment:

```toml
[rules."fim.sudoers"]
severity = "high"
```

then restart the agent. (`min_severity` is `critical`, so `high` only alerts.)

`sudo tripvex-agent disarm` makes the host alert only again. **It wins over
every setting**, also over `arming = "auto"` and `alert_only_days = 0`, until
the next `arm`. It does not reconnect an isolated host: that is `release`.

For planned work, say how long it takes, and nobody has to remember `arm`:

```bash
sudo tripvex-agent disarm --for 2h     # also 30m, 1h30m, 1d; 1 minute to 7 days
```

The host only alerts until then and is armed again afterwards, by itself. Ten minutes
before the end the agent tells root and whoever ran the command, on the terminals where
they are logged in, so that they can run it again for more time. (For work of less than
20 minutes it is two minutes before, and below 5 minutes nobody is told. On Windows the
message is only in the agent's log.) Other users are not told: they could be the
intruder. `arm` ends it early. When the time is up, the agent
first looks at everything once more: what changed during the work still only alerts,
and what changes after it contains the host. The report at the end (`agent.armed`)
lists what would have contained the host in between. If there was anything, it comes
as medium, so that somebody checks that it was the work: an intruder's program that
was found during the work and still runs is not judged again. On a host that is not
armed the command changes nothing, and says so.

Both take effect within seconds and need no restart. Both are reported to the
server with the name of whoever ran them: `agent.disarmed` (medium), and
`agent.armed` (low, so it is on record but notifies only those who ask for
low). `sudo tripvex-agent check` ends with whether the host is armed, and if
not, why.

| Setting | A new host is armed |
|---|---|
| `arming = "manual"` (default) | When someone runs `tripvex-agent arm`. Once `alert_only_days` (default 14) are over and nobody has, the agent says so in its log every day. |
| `arming = "auto"` | By itself, `alert_only_days` after the agent first ran, reviewed or not |
| `alert_only_days = 0` | From the start |

Think twice about `"auto"`. The days pass on every host at about the same
time, and from then on one harmless change that reaches every host at once (a
new sudoers file, say) can isolate all of them. It suits hosts whose alerts
you have already reviewed elsewhere, such as new machines of a known kind.

Good to know:

- **Upgrading from 0.4 or earlier:** a host whose alert-only period was over
  stays armed. One still inside it, and one set to `action = "alert"`, now
  waits for `arm`. Only findings from after the upgrade are listed; look at
  the dashboard for older ones.
- Arming is kept in the agent's state directory, not in the config. It
  survives upgrades, reinstalls, reboots and `baseline`. A host whose state
  directory is deleted is a new host. If only the state file is gone, or
  cannot be read, the host is not armed, and the server is told
  (`agent.disarmed`). With `alert_only_days = 0` or, once the days are over
  again, `arming = "auto"` such a host arms as its config says: if you had
  disarmed it, disarm it again.
- Planned work goes on across a restart of the agent or of the host, and ends at the
  time you were told. If the agent is stopped at that moment, it ends at the next
  start. An agent older than this setting (after a downgrade) takes it for a plain
  `disarm`.
- `disarm` also counts for an incident being handled at that moment, up to
  the point where the agent begins to isolate.
- On a machine whose clock is wrong after a start (no battery, no time server
  yet), an upgrade from 0.4 decides whether the host was armed only once the
  clock is right. Until then the host only alerts.
- **Going back to 0.4:** first take `arming`, `contain_server_host` and
  `contain_hypervisor` out of `agent.toml` (0.4 refuses to start on settings
  it does not know). It arms by the calendar again, also a host you disarmed
  or a Proxmox VE node with `contain_hypervisor = false`: set
  `action = "alert"` on those before going back.
- `dry_run = true` still only logs, armed or not.
- Until it is armed, a host also refuses account locks that the server sends
  for incidents elsewhere.

## The machine that runs the Tripvex server

Isolating it, or shutting it down, takes the server away from every other
host: no alerts, no releases. So an agent there only alerts, whatever its
settings, and each alert says why. **Look at those alerts at once**: nothing
else will be done about them. To have it contained anyway, set
`response.contain_server_host = true`.

The agent takes a machine for the server's when any of these holds:

- `server.urls` gives a loopback address or an address of one of the
  machine's own interfaces;
- a `tripvex-server` that root installed is running as root, as the account
  `tripvex`, or as the system service `tripvex-server` (Linux; not one in a
  container);
- `server.urls` gives a name, and this machine answers under it, with a valid
  certificate (`https://` only).

It is remembered for an hour, so a server that restarts stays recognised, and
for 7 days while no server in `server.urls` has answered from elsewhere: after
a longer time switched off, the agent can be up before the server. (The 7 days
need `https://` or an IP address in every entry of `server.urls`. With a name
over plain `http://` it is one hour: set `response.action = "alert"` there.)

A name that merely resolves to this machine does not count, nor does a
process that merely has the right name, or a server program that some user
started. And a name or address (other than loopback) that has answered from
another machine within the last 7 days does not count either: whoever controls
DNS or DHCP on the network could have moved it here. None of these may be
enough to switch containment off. The agent says at start-up, and in `check`,
what it found.

Three cases to set by hand:

- **Machines the server depends on**: a reverse proxy, a load balancer, the
  PostgreSQL host. The agent cannot recognise them, and isolating one cuts
  off the fleet just the same. Set `response.action = "alert"` there. The
  same goes for a server in a container when the agent reaches it through a
  load balancer elsewhere.
- **A server in a container that you move to a machine which already has an
  agent, or whose address moves between machines** (a shared or virtual IP):
  for 7 days the agent there takes the server to be where it was. Set
  `response.action = "alert"` there before the move.
- **A host that reaches the server through a tunnel or proxy on itself**
  (`https://127.0.0.1:...`) looks like the server's machine and is not
  contained. Set `contain_server_host = true` there if it should be; once
  isolated it reports only if that tunnel still works.

## Proxmox VE

An agent on a Proxmox VE node contains it like any other host, once it is
[armed](#arming). That does more harm than on an ordinary host, so decide for
each node before you arm it:

- Isolation cuts the node off from its cluster. With active HA services, its
  watchdog resets it after about a minute, which ends its guests.
- The nodes that are left can lose quorum too, in a cluster of two or three.
- What happens to the guests depends on the network. Guests that are routed or
  behind NAT on the node are cut off. Bridged ones stay online, a compromised
  one included, unless the Proxmox firewall has been switched on in its
  iptables mode: then all of them are cut off.
- `shutdown` with `shutdown_mode = "poweroff"` is a power cut for every guest.

To have the agent only alert there, set this under `[response]` in the node's
`agent.toml` and restart the agent:

```toml
contain_hypervisor = false
```

It then doesn't isolate the node, shut it down, or lock the account named in the
finding, armed or not. Each alert says why. **Look at those alerts at once**:
nothing else will be done about them.

**One changed SSH key isolates the whole cluster.** Root's
`authorized_keys` is one file for all nodes, and a change to it is critical: an
`ssh-copy-id root@node`, or an attacker who adds a key, makes every armed node
cut itself off within about 30 seconds. The fleet brake steps in only from the
sixth host. So either run `tripvex-agent disarm` on every node before you change
keys, and `arm` afterwards, or let that rule only alert on the nodes (as long as
`response.min_severity` there is `critical`, the default):

```toml
[rules."fim.authorized_keys"]
severity = "high"
```

A machine counts as a node when `/usr/bin/pmxcfs` and
`/var/lib/pve-cluster/config.db` are there, and only root can have put them
there. This stays so while the Proxmox services are stopped. With
`contain_hypervisor = false` the agent says at start-up, and in `check` run as
root, that it only alerts. An account lock that the server sends for an incident
on another host is still carried out on an armed node, because it cuts nobody
else off.

Good to know on a node:

- `/root/.ssh/authorized_keys` is a link to a file that all nodes share, in
  `/etc/pve`, and so is `/etc/cron.d/vzdump`. The agent ignores that they become
  read-only and writable again with the quorum, and that they are out of reach
  while `/etc/pve` is not mounted. When its web service (`pveproxy`) starts,
  Proxmox removes keys that are in the file twice; the agent ignores that too.
  A changed key is critical as anywhere, and is reported by every node.
- Creating a cluster, or joining a node to one, rewrites that file. Expect a
  `fim.authorized_keys` alert from each node, which isolates it if it is armed.
  So run `tripvex-agent disarm` on every node first and `arm` afterwards.
- The file is read every `detect.fim_interval_secs` (30 seconds). A key added
  on another node is not noticed sooner.
- Moving local disks to another node with `migration: type=insecure` looks like
  a reverse shell (`proc.socket_shell`, critical). The default, `secure`,
  doesn't.
- An alert about a process can come from a container: its processes are
  the node's as well, and are judged like the node's own.

## Account cut-off

When containment fires and the finding names an account
(for example the account that was just given admin rights), that account is
locked on the machine and its sessions are ended. Root and Administrator are
never locked. The server can extend this to Okta, Entra ID, Active Directory
and the same local account on every other host, with protected accounts and
an hourly cap: see [DIRECTORY.md](DIRECTORY.md).

The server can also have the address the attacker came from banned on all your
hosts, through CrowdSec: see [CROWDSEC.md](CROWDSEC.md).

## Second opinion

Before isolating or shutting down, the agent asks the
server, which can ask Claude. By default the assessment is only recorded; with
`gate = "veto"` a confident "benign" holds the containment. If the API or the
server cannot be reached, containment proceeds. See
[AI-REVIEW.md](AI-REVIEW.md).

The same question goes to the server's [fleet brake](API.md#fleet-brake): when a
routine kind of change (a new administrator, a sudoers file, an SSH key) has
already cut off several hosts within the hour, the server holds the next ones.
They alert but stay connected, and one critical `fleet.containment_held` alarm
lists them. With `response.ai_review = false` the agent asks neither, so the
brake doesn't cover that host.

The server judges the incident as it was reported to it, so what matters is
what became of the first call:

| The first call | What the agent does |
|---|---|
| Delivered | Asks for the review, also if the evidence call did not get through |
| Refused, because this host is over its hourly limit | Contains without asking: the server stored nothing it could review. This also holds with `review_unreachable = "hold"`, so that a host cannot escape containment by reporting too much. The fleet brake is not asked either. The action call and the log say so |
| Not delivered (also when a proxy in front answers 503) | Follows `review_unreachable`: `proceed` (default) contains, `hold` only alerts |

## An isolated host stays isolated

On Linux the agent blocks traffic with `iptables` and `ip6tables`, and on kernels
from 4.18 on with a table of its own in `nftables` as well, where that is
installed. What the table blocks stays blocked, whatever other firewall rules
allow.

Every 5 seconds the agent looks whether the isolation still holds, and puts it back
if not. When the host can have been reachable meanwhile, for a few seconds, it says
so (`agent.isolation_undone`):

- something removed all rules, such as `nft flush ruleset` or a restart of the
  host's `nftables` service;
- on a host without the table in `nftables`, something put its own rules first, as
  Docker does when it starts, or removed those in `iptables`.

An agent that starts and finds that the last one ended while it was isolating the
host finishes that, on every system, and says so in the same way.

If the firewall fails three times in a row, the agent takes the network interfaces down,
as it does where there is no firewall. The Tripvex server can't reach the host then, and
raises `agent.quiet` after 15 minutes. The agent keeps trying, and once the firewall cuts
the host off again, IPv6 included, it brings the interfaces back up. The log names an
interface or a default route that did not come back.

If nothing works, the agent raises `response.failed` (critical), and the
dashboard shows the host as connected, not as contained, until it is isolated again.
If the firewall tool gives no answer for a minute, it raises `response.failed` (high)
and changes nothing: what was in force stays in force. If another incident is to isolate the
host while the tool is no longer installed, the agent takes the network interfaces down.

**After a restart** the rules are gone until something puts them back. On Linux
with systemd the service `tripvex-agent-boot` does that before the network comes
up; on CentOS and RHEL 6 and older an init script of that name does. The agent's
own service starts it, so there is nothing to enable. It does nothing on a host
that is not isolated.

While the host starts, it can reach its Tripvex server, DHCP and, on a machine with
cloud-init, the metadata service of the cloud (`169.254.169.254`, TCP port 80), until the
agent closes that when it runs. Without an answer from there cloud-init waits for
minutes, then takes the host for a new machine and gives it new SSH host keys. That can
still happen to an isolated host that is restarted where cloud-init looks up the service
by name (Google Cloud, if `metadata.google.internal` is not in `/etc/hosts`) or at another
address (Alibaba Cloud). There, set `manual_cache_clean: true` in a file in
`/etc/cloud/cloud.cfg.d` before you arm the host.

An isolated host is still online for a moment after a restart, until the agent
has started:

- on macOS (where isolation is not restored at all), and on Linux without systemd
  other than CentOS and RHEL, such as Ubuntu 14.04 or Alpine;
- where only the `tripvex-agent` program was replaced by hand, and not its
  services: run `tripvex-agent install` again, or install the package (an agent that you
  start yourself has no service: `tripvex-agent install --config <its agent.toml>`, then
  stop the one you started);
- where neither `iptables` nor `nft` is installed, so that the agent took the
  network interfaces down;
- when the network is up before systemd starts its services: a machine whose
  root disk is on the network, whose initial RAM disk sets the network up, or where
  `cloud-init-local` brings it up for a moment to ask who it is;
- where the agent has to decide first: the Tripvex server runs on this machine, or did in
  the last 7 days, it is a Proxmox VE node, or its release was asked for. The log says so.

If you gave `tripvex-agent.service` another `--config` or `--dry-run` with a drop-in, give
`tripvex-agent-boot.service` the same. (`dry_run = true` in `agent.toml` holds for both.)

It can also be online for the last seconds of a shutdown, where the host has a
firewall service that removes the rules when it stops: `nftables` does, and
`firewalld` on a host without the table in `nftables`. (Half a second on Rocky
Linux 9, 5 seconds on a slow machine with CentOS 7.)

Whoever is root on the host can undo all of this. For a host that may be under
someone's control, also cut the connection outside it: at the switch, in the
hypervisor or in the cloud's firewall.

## Installing again

`tripvex-agent install` (and the one-line installer) keeps an `agent.toml`
that is already there: running the same command again is the way to upgrade.
It says so, and warns when the server, token or CA on the command line differ
from the config's. `--replace-config` writes a new config instead, with every
other setting back at its default; the old file stays beside it as
`agent.toml.bak-<unix time>`, readable by root only. `--config <file>` installs
that file, with the same backup when it differs. The
service reads only its own copy (`/etc/tripvex/agent.toml` on Linux): later
changes to `<file>` do nothing until you install it again.

The packages keep your `agent.toml` too, and ask nothing. The new example is in
`/usr/share/tripvex-agent` (deb) or beside your file as `agent.toml.rpmnew`
(rpm). Only going back to a `.deb` from before 0.5 makes `dpkg` ask about the
file; without a terminal, answer in advance:

```bash
apt-get install -y --allow-downgrades -o Dpkg::Options::=--force-confold ./tripvex-agent_<old version>_amd64.deb
```

For a server with a certificate of your own making, add `--ca-file <pem>`: it
is copied to `server-ca.pem` beside the config. A new config for a server on
plain `http://` is refused, because the token would travel readable;
`--allow-http` accepts that, for a test.

## Recovery

On the machine's console:

```bash
tripvex-agent release
```

reconnects the network and unlocks the accounts the agent locked, and prints
what it did (`--keep-accounts` leaves them locked; removing the package does
the same).

It releases everything that holds the host, also an isolation that came after
the one you looked into. So it first lists the incidents, the newest last, and
the accounts, and asks:

```
This will be released:
  The network isolation of this host, for 2 incidents:
    2026-03-02T09:14:05Z (2 hours ago): incident 4be1c07f2a9d5e6b8c3f1a20
        Decoy credentials were read
    2026-03-02T12:02:41Z (4 minutes ago), the newest: incident 91d3a5c8e7f60b2d4a1c9e35
        Reverse shell: bash connected to 203.0.113.9:4444
  The lock on account 'deploy': incident 4be1c07f2a9d5e6b8c3f1a20
Look into each incident first. Release all of this? [y/N]
```

If something could not be undone, the command says what, gives the commands to do
it by hand, and exits with an error. Run it again, or use those commands. The host
shows as contained in the dashboard until the rules are gone; on Linux the agent sees
that by itself.

If the agent hangs, the command releases the host by itself after a minute. That
also holds if the agent was just isolating the host: once it goes on, it follows
the release. What the command did not list is a new incident and can isolate the
host again, also if it happened before the release and the agent only gets to it
afterwards.

If the host isolates itself again before you answer, nothing is released: the
command lists what there is now and asks again. Without a terminal, in a script
for example, it lists the same, releases nothing and fails. `--yes` releases
everything there is without asking.

The same is a **Release host** button in the dashboard's incident view and
on the Agents tab (with a "keep accounts locked" option). The Agents tab shows,
for each host, whether its agent is still connected to the server, whether
the host is network isolated, and its latest breach with the rules that fired. The server stays reachable while a host is
isolated, so the agent picks up the release in its next heartbeat answer,
signed with its own key, and its report (what was reconnected and unlocked,
or what could not be) is shown with the incident. A release waits an hour for a
host that does not report, because it is switched off for example. Then it is
given up, and the dashboard says so: if the host is still isolated when it is
back, release it again. (So `heartbeat_secs` in `agent.toml` should be 1800 or
less.) Until the host answers a release that it was sent, the
release is sent again for 90 seconds. If there is still no answer, the
dashboard says so: check whether the host is still isolated, then release it
again. (An agent up to 0.5.0 acts only after its next pass, so with a long
`agent.interval_secs` it can answer later than that.) If the host isolates
itself for another incident before it gets the release, the release isn't
carried out, and the dashboard names that incident: look at it first, then
release the host again. Hosts on the
shared token without a key of their own, and hosts whose isolation took their
network interfaces down (as long as they are), have to be released on the console. `response.remote_release
= false` on a host turns the button off for it.

## Safety rails

Safety rails that apply to `isolate` and `shutdown`:

1. Findings from the scan the agent runs at start-up never trigger them.
2. After one fires, it will not fire again for `cooldown_secs` (default 15
   minutes).
3. `dry_run = true` (or `tripvex-agent run --dry-run`) logs the decision only.
4. A host acts only once it is [armed](#arming).
5. [The server's own machine](#the-machine-that-runs-the-tripvex-server) is
   never contained unless you allow it.
6. Nor is [a Proxmox VE node](#proxmox-ve) with `contain_hypervisor = false`.

Rail 4 exists so one false alarm raised on every host cannot isolate every
host before anyone has looked. Rails 1 and 2 exist so a finding that survives a reboot cannot boot-loop a
machine.
