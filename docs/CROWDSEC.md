# Banning attackers with CrowdSec

When one host is broken into, the address the attacker came from should not
get a try at the others. With a `[crowdsec]` section the Tripvex server asks
[CrowdSec](https://www.crowdsec.net/)'s local API (LAPI) to ban that address,
and every firewall that reads this LAPI drops it within seconds.

This needs CrowdSec 1.4 or later with a bouncer on each host that is to be
protected, all reading **one** LAPI. Hosts without a bouncer get nothing from
it.

Signing in, bans, unbans and retries were tested with a real CrowdSec 1.4.6
(the version in Debian 13 and Ubuntu 24.04). Newer versions, and the allowlists
they have, were tested only against a stand-in built from CrowdSec's source
code. Not tested: that a firewall then blocks the address. Start with
`dry_run = true`, then try it once with an address you control.

## What is banned

Only addresses that an agent reported in one of these ways:

| Finding | Address |
|---|---|
| `proc.socket_shell` | where the shell was connected to |
| `auth.guessed_login`, `auth.bruteforce_success` | where the login came from |
| any finding whose process belongs to an SSH login (`session_source`) | where that login came from |

**A guessed login alone bans no one by default, on an armed host either.** The
two login rules are high, and a host is contained only for critical findings
unless you changed that. To ban for them too, see
[below](#incidents-that-did-not-contain-the-host).

Other addresses in an incident are never used: they may be your DNS server,
or made up. Changes marked as expected (configuration management) don't count,
and a host name is shown but never looked up, because its owner chooses the
answer.

And only when all of this is true:

- The host was contained: response `isolate` or `shutdown`, not a dry run, not
  a test. For other incidents, see
  [below](#incidents-that-did-not-contain-the-host).
- The agent uses a key of its own that an administrator approved, or that is a
  day old. `agent_auth = "shared"` cannot be combined with `[crowdsec]`.
- The address is not on the list of those that are never banned.
- The incident is not older than a ban lasts. (A host that was powered off may
  report days later.)

## Setting it up

On the CrowdSec machine, make an account for Tripvex:

```bash
sudo sh -c 'umask 077; cscli machines add tripvex --auto -f /root/tripvex-lapi.yaml'
```

**Don't leave out `-f`**: without it the command wants to write to the file
that holds CrowdSec's own credentials. The new file has the login and password,
and the `umask` keeps other users from reading it. The account can add and
remove any ban, so treat it like a root password. The name `tripvex` may be
sent to CrowdSec (see [Privacy](#privacy)): don't use one that tells something
about you.

CrowdSec's own account can lift bans too. Some packages (Ubuntu 24.04's, for
one) leave its password readable by every user of that machine. Close it:

```bash
sudo chmod 600 /etc/crowdsec/local_api_credentials.yaml
```

Put the password into `/etc/tripvex/crowdsec-password` on the Tripvex server,
readable by its account only, and delete `/root/tripvex-lapi.yaml`. Then add to
`/etc/tripvex/server.toml` (`public_url` belongs in the `[server]` section that
is there already):

```toml
[server]
public_url = "https://tripvex.example.com:8443"

[crowdsec]
enabled = true
dry_run = true
url = "http://127.0.0.1:8080"
machine_id = "tripvex"
password = "file:/etc/tripvex/crowdsec-password"
never_ban = ["198.51.100.0/24"]
```

`public_url` is required here: it tells the server its own address, which must
never be banned, or no agent could report any more. If your agents use another
address than the one in it, or there are several Tripvex servers, put those
addresses into `never_ban`.

Then check the connection. This signs in and reads an allowlist, and bans
nothing:

```bash
sudo tripvex-server test-crowdsec --config /etc/tripvex/server.toml
```

Restart the server. With `dry_run` on, incidents show what would have been
banned under **Address bans**. When that looks right, take `dry_run` out.

To see Tripvex's bans on the CrowdSec machine:

```bash
sudo cscli decisions list --origin tripvex
```

(CrowdSec 1.4 leaves them out of the plain `cscli decisions list`.)

If your bouncers have an `origins` list in their configuration, add `tripvex`
to it, or they ignore these bans without a word.

### CrowdSec on another machine

The LAPI listens on `127.0.0.1:8080` only. To reach it from elsewhere, set
`api.server.listen_uri` and a certificate (`api.server.tls`) in CrowdSec's
`config.yaml`, and use an `https://` URL here. For a certificate of your own
set `ca_file`. Tripvex refuses `http://` to another machine, because the
password would cross the network readable. It cannot use a client certificate
or a unix socket.

A Tripvex server in a container does not reach the machine's `127.0.0.1`: give
the LAPI an address the container can use, with TLS.

With several Tripvex servers, `url` must lead to the same LAPI on each.

## Settings

| Setting | Default | |
|---|---|---|
| `enabled` | `false` | |
| `url` | `http://127.0.0.1:8080` | The LAPI |
| `machine_id`, `password` | | The machine account |
| `ca_file` | | Extra CA certificate (PEM) for `https://` |
| `duration` | `"4h"` | How long a ban lasts, from `"1m"` to `"167h"`. There are no permanent bans |
| `never_ban` | `[]` | Addresses and networks |
| `ban_private` | `false` | Also ban private addresses (RFC 1918, 100.64.0.0/10, fc00::/7) |
| `max_per_hour` | `10` | Different addresses per hour; one host can cause half of them |
| `ban_without_containment` | `false` | [Incidents that did not contain the host](#incidents-that-did-not-contain-the-host) |
| `min_severity` | `"critical"` | Which findings count when the host was not contained |
| `dry_run` | `false` | Record, but don't tell CrowdSec |

## What is never banned

Someone who has a foothold on one host can make it report any address: even an
ordinary user can connect a shell to your DNS server. So these are refused when
the incident arrives, and again just before the ban is sent:

- your `never_ban` list, `server.admin_networks` and `server.trusted_proxies`,
- every address an operator signed in to Tripvex from, or a trusted agent
  reported from, in the last 30 days (counted from when you enable this),
- private addresses, unless `ban_private` is on; loopback, link-local and
  multicast always, and IPv4 addresses seen through NAT64 (`64:ff9b::`).

And these only just before the ban is sent, so **a dry run may list one of them
as if it would have been banned**:

- the addresses that `public_url`, the LAPI, the PostgreSQL server, and your
  notifiers and directories have at that moment (a large service has more
  than one, and changes them),
- what is on a CrowdSec allowlist (CrowdSec 1.6.6 or later). If CrowdSec cannot
  answer that question, Tripvex asks again later and does not ban meanwhile.

**Put into `never_ban`:** your office and VPN addresses, the public addresses
of your hosts (IPv4 and IPv6), jump hosts, DNS servers, gateways, load
balancers, monitoring and backup servers. A real
attack that comes through your own office or a mobile provider's shared
address would otherwise lock out everyone behind it for as long as the ban
lasts.

The other side of this: whoever has taken over a trusted host can use its
agent's key from their own address, which is then not banned either. The
incident says so (`never banned: agent web-01 connects from there`). If you
don't know that address, block the agent and ban the address by hand.

Leave `ban_private` off unless attacks from inside your network are what you
are after: with it, a forged report can cut your hosts off from each other.

## What a ban does, and what it doesn't

- The firewall bouncer asks for new bans about every 10 seconds and then drops
  packets **from** the address. Connections to it stop working too, as the
  replies are dropped.
- A program the attacker left running keeps running. Containing the host is
  what stops that.
- Ports published by Docker are not covered by the iptables bouncer's default
  settings (add `DOCKER-USER` to its chains).
- An address that Tripvex already banned, with at least three quarters of the
  time left, is not banned again for another incident.
- One IPv6 address is banned, not its network. An attacker who has a /64 has
  others.
- The nftables bouncer does not extend a ban it already has: if the address was
  banned before, that ban's end counts.
- CrowdSec versions before 1.8 clean up alerts together with their bans when
  there are more than 5,000, or after 7 days. Such a ban can end early.
- Adding an address to a CrowdSec allowlist ends its ban.
- CrowdSec's own notifications, if you set them up, are sent for these bans too.

## Incidents that did not contain the host

By default an incident bans no one when the agent only alerted, which happens
also on armed hosts:

- The finding is below the agent's `response.min_severity` (`critical` by
  default). `auth.guessed_login` and `auth.bruteforce_success` are high.
- The host has `response.action = "alert"`, or is not armed.
- It is the Tripvex server's own machine, which only alerts unless you allow
  more, or a Proxmox VE node with `contain_hypervisor = false`.
- The agent found it in its scan at start-up, or within `cooldown_secs` of the
  last response.
- Containment was **held**, by the fleet brake or by an AI review that called
  the activity benign.

`ban_without_containment = true` bans in all of these cases, because the server
cannot tell them apart. Findings at or above `min_severity` then count, and
`auth.guessed_login` at any severity. For `auth.bruteforce_success` also set
`min_severity = "high"`. Tests and dry runs still never count.

## Undoing a ban

Open the incident in the dashboard and press **Unban** under *Address bans*, or
use `POST /api/v1/incidents/{id}/unban-addresses` (role `responder`). It takes
back every ban of that incident. An address that another incident also had
banned stays banned until you press **Unban** there too, whatever that
incident's verdict is. The note beside the address names it.

Only bans made by Tripvex are removed. If the address stays blocked, someone
else has banned it. On the CrowdSec machine,
`sudo cscli decisions list -a --ip <address>` shows who (without `-a` it leaves
out block lists, and in CrowdSec 1.4 also Tripvex's bans), and
`sudo cscli decisions delete --ip <address>` removes them all.

Releasing a host or marking an incident a false positive does **not** end its
bans.

If you locked yourself out: the ban ends by itself after `duration`. From any
other address, run the `cscli decisions delete` command above on the CrowdSec
machine.

## Turning it off

First end the bans you don't want to keep, with **Unban**, and wait until the
incident says that CrowdSec ended them. Then set `enabled = false` and restart
the server. From then on Tripvex does not talk to CrowdSec:

- Bans in force run out by themselves. **Unban** answers with an error; use
  `cscli decisions delete --ip <address>` on the CrowdSec machine.
- Bans and unbans that were still waiting are not carried out, and
  `tripvex_crowdsec_actions_pending` no longer counts them. If you turn it on
  again they are: a ban only while it is younger than `duration`, and after
  that a `crowdsec.ban_failed` alarm says that it was given up.

Do the same before you go back to a version without `[crowdsec]`: it does not
know these bans.

## When something goes wrong

Bans are queued with the incident and tried again with growing pauses while
CrowdSec cannot be reached. After ten attempts (about nine minutes), when
CrowdSec refuses, or when a limit kept an address from being banned, a
`crowdsec.ban_failed` alarm (high) says so: ban the address by hand if it
matters. For a limit there is one
alarm per incident, not one per hour, because each may be about another
address. So a host that has used up its share causes two incidents for every
new address. If it is making them up, block its agent.

A `ca_file` that is missing or cannot be used is an error in the configuration:
the server does not start, and `tripvex-server check-config` says why.

| The incident says | What to do |
|---|---|
| refused the sign-in | Check `machine_id` and `password`, and that `cscli machines list` shows the machine as validated. CrowdSec can also delete accounts that were idle for long (`db_config.flush.agents_autodelete`) |
| nothing was stored | CrowdSec accepted the request and made no ban. Look at its log |
| HTTP 404 | `url` does not lead to the LAPI |
| limit | More addresses than `max_per_hour`, or than five in one incident (the alarm names them). Look at the incidents: is it one host making them up? |
| not trusted yet | The agent joined less than a day ago; use `enrollment = "approval"` |

Everything asked for and done is in the audit log (`crowdsec.ban.requested`,
`crowdsec.ban`, `crowdsec.unban.requested`, `crowdsec.unban`).

## Privacy

If your CrowdSec is registered with its Central API, it shares the bans it
gets from Tripvex with CrowdSec, as it does with its own. That includes the
banned address, the times, the rule's name (`tripvex/proc.socket_shell`) and
the machine account's name. Tripvex puts nothing about your hosts, users or
incidents into it.

To keep these bans to yourself, on the CrowdSec machine:

```bash
sudo cscli console disable custom
sudo systemctl restart crowdsec
```

That stops sharing for all custom scenarios. From CrowdSec 1.6.4 on,
`api.server.online_client.sharing: false` in its `config.yaml` stops all
sharing.

On the Tripvex server, the addresses that operators and agents connect from
are kept for 30 days while `[crowdsec]` is enabled.
