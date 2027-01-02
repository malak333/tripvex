# Running Tripvex in production (Linux)

This is the operator's guide: install, harden, size, back up, upgrade and
monitor a Tripvex deployment on Linux. Everything here has a matching test in
CI unless it says otherwise.

## 1. Install

### Packages (recommended)

Each release publishes `.deb` and `.rpm` packages for x86_64 and arm64, plus
static binaries and a `SHA256SUMS` file. Verify the checksum, then:

```bash
sudo apt install ./tripvex-server_<version>_amd64.deb      # Debian / Ubuntu
```

```bash
sudo dnf install ./tripvex-server-<version>-1.x86_64.rpm   # RHEL / Rocky / Alma / Fedora
```

The server package creates a `tripvex` system account and installs
`/usr/bin/tripvex-server`, a hardened systemd unit and
`/etc/tripvex/server.toml` (owned `root:tripvex`, mode 0640, kept on upgrade). It does not start
until you have set the tokens:

```bash
tripvex-server gen-token            # run once for every REPLACE-WITH in the file
sudoedit /etc/tripvex/server.toml
sudo tripvex-server check-config --config /etc/tripvex/server.toml
sudo systemctl enable --now tripvex-server
```

`check-config` refuses the file until every `REPLACE-WITH` is gone. New agents
then wait until you approve them: see [Enrollment](#enrollment).

The agent package installs `/usr/sbin/tripvex-agent`, its unit and
`/etc/tripvex/agent.toml`. Set `server.urls` and `server.token`, then
`systemctl enable --now tripvex-agent` (the package starts it itself once the
token is set). Upgrades restart the service; removal stops it, reports a clean
stop to the server and takes the planted decoy files back out.

### Container image (server)

`ghcr.io/malak333/tripvex-server` is one static binary on an empty base image,
running as uid 65532, for amd64 and arm64. Each release is tagged with and
without the `v`: `v0.5.0` and `0.5.0` are the same image. Name a version, not
`latest`, so that a restart is never an upgrade.

Mount the config at `/etc/tripvex/server.toml` and, for SQLite, a volume at
`/var/lib/tripvex-server` that uid 65532 can write to. Probe `GET /healthz` for
liveness and `GET /readyz` for readiness. Don't use `/readyz` for liveness: it
fails while the database is away or its disk is full, and restarting the
server cures neither. The other commands work the same way:

```bash
docker exec <container> /usr/bin/tripvex-server agent pending
```

### Without a package

`tripvex-agent install --server https://tripvex.example.com:8443 --token <t>`
installs the agent with its unit on any Linux, including SysV-init systems.

Pick one way per host, the package or this installer, and stay with it. They
put the program and its unit in different places, and a host with both runs
whichever unit wins.

## 2. What the systemd units do

**Server** (`packaging/tripvex-server.service`):

- `Type=notify` with `WatchdogSec=60`: the server reports ready once its
  database is open and it listens. It pings the watchdog as long as its database
  checks come to an end, so a server that hangs is
  restarted after two to three minutes. One that finds the
  disk full or the database away is **not**: a restart cures neither, and would
  lose the heartbeats held in memory. `/readyz` answers 503 then, and the log
  says why.
- While it copies and migrates a large database at start, it asks systemd for
  more time.
- `ExecStartPre` runs `check-config`, so a broken config fails fast with a
  clear message instead of a crash loop.
- Runs as the unprivileged `tripvex` account, which can read the config
  (group-readable, 0640) but not change it, inside a full sandbox
  (`ProtectSystem=strict`, `PrivateDevices`, syscall filter
  `@system-service` minus `@privileged`, no capabilities,
  `MemoryDenyWriteExecute`, ...). It works from systemd 239 (RHEL 8) on;
  newer systemd applies the newer hardening options, older ones skip them.
- `TimeoutStopSec=30`; the server drains requests for at most 10 seconds, then
  writes buffered heartbeats and stops.

**Agent** (`packaging/tripvex-agent.service`): runs as root by design (it reads
every process, changes the firewall, locks accounts, can power off). It is
restarted forever (`StartLimitIntervalSec=0`), protected from the OOM killer
(`OOMScoreAdjust=-900`) and capped so it can never starve the host it
protects (`MemoryMax=512M`, `TasksMax=256`, lower CPU and IO weight). It starts
`tripvex-agent-boot.service`, which puts the isolation of a host that is cut off
back in place before the network comes up, and otherwise does nothing.

Check the units on a target system with
`systemd-analyze verify /usr/lib/systemd/system/tripvex-*.service` (CI does
this on Ubuntu 24.04 and Rocky Linux 9).

## 3. Secrets

The packaged `server.toml` asks for each of these. Any secret in `server.toml` can be `"file:/path"` or `"env:NAME"` instead of
the value. A secret file must be readable by the `tripvex` account
(`root:tripvex`, 0640). On systemd 247+ you can use credentials instead:

```ini
# systemctl edit tripvex-server
[Service]
LoadCredential=audit.key:/etc/tripvex/audit.key
```

```toml
audit_key = "file:/run/credentials/tripvex-server.service/audit.key"
```

Set these three, each from `tripvex-server gen-token`:

| Setting | Why |
|---|---|
| `agent_tokens` | Agents enroll with it. Rotate by listing old and new. |
| `audit_key` | Keys the audit log's hash chain: database access alone cannot forge or edit entries. It can still delete entries from either end *together with* the log's records in `settings`; export the log regularly to notice that. After a key change the old entries no longer verify, and entries that do not verify are never pruned. During a rolling upgrade from an older release, an old server may prune after a new one has recorded where the log starts; `audit verify` then says that the first entries are missing. If that is the reason, `tripvex-server audit accept-start` accepts it, and says so in the log. |
| `agent_key_secret` | Per-agent keys are derived from it. Without it the secret is generated and kept in the database. If it is lost or changed, every agent has to join again. |

To move a secret the server generated into the database out of it (an
existing server, `agent_key_secret`): copy the value of the
`agent_key_secret` row of the `settings` table into the config, restart
every server, then delete the row. Keys derived from it keep working.

Leave `admin_token` empty in production and give people named API keys
(`tripvex-server api-key create --name alice --role responder`). See
[API.md](API.md) for the roles.

## 4. Choosing storage and sizing

| Fleet | Storage | Servers |
|---|---|---|
| up to ~5,000 agents | SQLite (default) | one |
| more, or you need the server to survive a host failure | PostgreSQL 13+ | two or more behind a load balancer |

**Connection poolers.** The server works through PgBouncer in transaction mode
(its whole test suite passes through PgBouncer 1.25). It needs 1.21 or later,
with `max_prepared_statements` above 0. Poolers refuse the session options the
server sets on direct connections, so set them for the role instead:
`ALTER ROLE tripvex SET lock_timeout = '20s'` and
`ALTER ROLE tripvex SET idle_in_transaction_session_timeout = '60s'`.

Measured with `tripvex-loadgen` (in this repository) on one laptop (Apple
M1 Pro, 10 cores) running the load generator, one release-build server and
PostgreSQL 17 in Docker together, over plain HTTP with a new TCP connection
per request, plus a stream of three-call incidents.

**Whole fleets, per-agent keys (the default mode).** Every agent enrolled
first, then heartbeat every 60 s for 130 s, so each was contacted at least
twice:

| Enrolled agents | Storage | Requests/s | Errors | p50 / p99 / max latency |
|---|---|---|---|---|
| 20,000 | PostgreSQL | 348 | 0 | 18 / 42 / 166 ms |
| 100,000 | PostgreSQL | 1,685 | 0 | 2 / 11 / 115 ms |

The last row was measured with the server and the load generator in a Linux
container on the same laptop (an earlier run on macOS lost 3.7% of its requests
in the load generator, which had run out of local ports). Earlier builds showed
maxima of 4.8 to 7.9 seconds: heartbeats were written in one long transaction,
and an incident from any agent in it waited for that. They are now written 100
at a time.

Enrolling ran at 400 to 1,700 agents a second. The server used about 44 MB.

**Request rate only.** Shorter runs (15-20 s) with the shared token. They show
a rate, not a fleet of that size: only part of it was contacted.

| Rate equivalent to | Storage | Requests/s | Errors | p50 / p99 / max latency |
|---|---|---|---|---|
| 30,000 agents | SQLite | 517 | 0 | 8 / 21 / 36 ms |
| 100,000 agents | SQLite | 1,696 | 76 (0.2%) | 16 / 42 / 55 ms |
| 300,000 agents | PostgreSQL | 5,058 | 0 | 12 / 47 / 2,947 ms |

The 76 errors were connection read errors seen by the load generator with
nothing in the server log; the cause was not established. The multi-second
maximum in this table predates that change. TLS, a network between the parts, longer
runs, SQLite with per-agent keys and fleets above 100,000 have **not** been
measured. Re-run the measurement on your own hardware before relying on it:

```bash
cargo build --release -p tripvex-loadgen
target/release/tripvex-loadgen --url https://tripvex:8443 --token <agent token> \
    --per-agent 1 --agents 100000 --heartbeat-secs 60 --incidents 10 --secs 130
```

On a server set up for this test only, turn the hourly limits off first
(`incidents_per_hour`, `bytes_per_hour` and `new_hosts_incidents_per_hour` in
`[limits]` at 0), or it refuses what the load generator sends.

What makes this scale:

- Heartbeats are coalesced in memory and written in one transaction every
  `heartbeat_flush_ms` (2 s); a clean stop is written at once.
- Notifications go through a durable queue written in the same transaction as
  the incident (no page is lost on a crash) and are delivered by leased
  workers; on PostgreSQL every server shares the queue (`SKIP LOCKED`).
- Grouping, the dead-man switch, threshold notifications and the audit chain
  use single atomic statements or advisory locks, so any number of servers can
  run every background loop at once (tested: two servers, one database, the
  same attack hitting both).
- Counters are sharded; lists are paged with cursors; `/metrics` drops
  per-agent series above `metrics_agent_series_limit`.
- Agents add jitter to their heartbeats.

### PostgreSQL

```toml
database_url = "env:TRIPVEX_DATABASE_URL"   # postgres://tripvex:...@db:5432/tripvex?sslmode=require
db_pool_size = 16                           # per server process
# db_ca_file = "/etc/tripvex/tls/db-ca.pem"  # private CA for the database
```

The schema is created and migrated automatically (`tripvex-server migrate`
does it ahead of a deploy). A server refuses to start on a schema newer than
it knows, so a rollback never misreads data. Give the database user
ownership of its database and nothing else.

To see whether the disk has room, each server has PostgreSQL write a temporary
file of 1.1 MB. It does so about every 30 seconds, every ten seconds if
something asks for `/readyz` that often, and up to every second while there is
no room. Two things follow from that:

- **It shows in PostgreSQL's log** if `log_temp_files` is on, and in the
  temporary-file numbers of `pg_stat_database`. To keep it out of the log, run
  this as a superuser, with the server's own database user:
  `ALTER ROLE tripvex SET log_temp_files = '2MB'`.
- **It asks only the disk that has the temporary files.** Watch the others
  yourself, if you have any: one with the write-ahead log, another tablespace,
  or the tables if temporary files are kept elsewhere (as on Amazon Aurora).
  Only when PostgreSQL cannot write that file, or `temp_file_limit` is below
  2 MB, does the server ask with a table, which it takes back at once.

### High availability

Run two or more servers with the same config and one PostgreSQL database behind
a TCP or HTTP load balancer health-checked on `/readyz`. Agents also accept
several `server.urls` and fail over in order.

An example without a load balancer, with the servers and the database in two
regions, is in [deploy/gcp-ha](../deploy/gcp-ha/README.md). It is made for
rehearsals; its guide names the main things that are missing for keeping it.

- **The balancer needs fixed addresses.** An isolated host has no DNS: it can
  reach only the addresses it knew when it was isolated. If the balancer's
  addresses change after that, the host stays cut off and cannot be released
  from the dashboard. Use a reserved static address, not a balancer that
  changes its own.
- **All servers write to one primary.** Point `database_url` at the address
  that follows the primary. `/readyz` fails on a server whose database takes no
  writes, and after a failover the server replaces connections that ended up on
  a read-only standby by itself.
- **Replicate synchronously.** With an asynchronous standby, incidents the old
  primary had stored but not yet passed on are lost when it dies, although the
  agents were told that they arrived. With `synchronous_standby_names` set, none
  is lost.
- When a server dies, the notifications it was just sending go out up to two
  minutes later, from another one.
- **List each server on its own in `server.urls`**, not one name that has the
  addresses of both: an agent turns to the next entry when a server takes
  connections but does not answer, not to the next address. A server that does
  not answer costs a call 2 seconds and is then asked last for ten minutes, or
  until it takes a call again. If only a heartbeat went unanswered, the next one
  it answers ends that sooner.
- Set `trusted_proxies` to the balancer's addresses, if it is an HTTP balancer:
  audit entries, sign-in throttling, `admin_networks` and the limits on
  enrollments then see real client addresses, and the balancer is exempt from
  the limit on connections per address. The server keeps connections from
  trusted proxies open for 650 seconds without a request, longer than most
  balancers do, so that they never send a request into a closing connection.
- A TCP balancer that hides client addresses makes the whole fleet look like
  one address. Prefer one that passes them through; otherwise raise
  `max_connections_per_address`.
- Two servers cannot share a SQLite file.

#### Clocks

Servers on PostgreSQL go by the database's clock, not by their own, so it does
no harm when the machines' clocks differ. Still keep the time service on
everywhere, on the standby's machine as well: when the standby takes over, its
clock is the one that counts.

The server's log says when the two are 30 seconds or more apart, at once and then
every hour, and `tripvex_clock_difference_seconds` in `/metrics` has the
difference (negative: the database's clock is behind). It cannot tell which one
is wrong: run `timedatectl` on both machines. While they are more than 10 minutes
apart, no old incidents or audit entries are deleted.

If it was the database's clock, and it was months behind, set `retention_days`
and `audit_retention_days` to 0 on every server before you put it right. What was
stored meanwhile keeps its wrong date, looks that old, and is deleted within the
hour otherwise. Leave them at 0 for as long as you need those incidents and
entries, or export them first.

When the database's clock jumps ahead (another machine took over, or it was
set), the server waits for `offline_after_secs` before it reports silent hosts
again, so that they can report first. When it jumps back, notifications and
account lockouts that are waiting go out by the new time. The log names both. A
notification that is being sent just when the clock jumps may arrive twice.

The log lines themselves, and the timestamps in signed webhooks, are by the
server's own clock.

## 5. Backups and restore

Back up `/etc/tripvex` (config and secrets) as well, separately and encrypted.
A database without its `agent_key_secret` and `audit_key` means that every agent
joins again and the audit log no longer verifies.

Agents keep unsent calls on disk, so nothing is lost while the server is down;
they are delivered when it is back.

### SQLite

```bash
sudo tripvex-server backup --to /var/backups/tripvex-$(date +%F).db
```

This takes a consistent copy while the server runs, changes nothing in the
database, and makes a file only its owner can read. Run it from a timer, and
send the file to another machine. Don't copy `tripvex.db` with `cp`: the newest
data is in `tripvex.db-wal`.

To restore:

```bash
sudo systemctl stop tripvex-server
sudo tripvex-server restore --from /var/backups/tripvex-2026-01-31.db
sudo systemctl start tripvex-server
curl https://tripvex.example.com:8443/readyz
```

`restore` refuses while a server or another `tripvex-server` command has the
database open. It checks the backup (undamaged, a Tripvex database, not from a
newer release) before it touches anything. Then it moves the present database
aside as `tripvex.db.replaced-<time>`, with its `-wal` file, and puts the backup
in its place with the same owner. Delete the old one when you are sure; until
then it takes up space, and you can restore it the same way. A compressed
backup has to be unpacked first (`gunzip -k`).

If `restore` is interrupted (a power cut, a closed terminal), nothing is lost:
the database is then either the one from before, complete, or the backup. Run it
again. A server that is started instead goes on with the one from before and
says so in its log.

**Never copy a backup over `tripvex.db` by hand.** After a crash, SQLite's
leftover `tripvex.db-wal` is applied to whatever file is there: the restore
then does nothing, or the database is damaged.

What happened after the backup is forgotten. So after a restore:

- Do again what was done since then: **revoked API keys, reset agent keys and
  blocked agents.** Until you do, those keys work again.
- Allow again what you had allowed since then with `tripvex-server agent quiet`
  (or "If it goes quiet..." in the dashboard). Until you do, such a host raises
  an alarm when it is off.
- Hosts that joined since then, or got a new key, are refused. New ones ask
  again and wait in `tripvex-server agent pending`, as do hosts whose key had been
  reset but not approved when the backup was made. For one that got a new key,
  run `tripvex-server agent-key reset <agent id>` and approve it.
- Incidents since then are gone from the server; agents do not send again what
  was delivered.
- Releases of hosts that were waiting when the backup was made are given up,
  because the hosts may have been released since. `restore` says how many there
  were. If a host is still isolated, release it again.
- Whatever else was waiting then happens now, a second time: notifications,
  account lockouts and address bans. Check that no account is locked that you
  had restored since. Bans that were taken back since the backup show as in
  force; if CrowdSec bans an address again, end it with **Unban** in the
  incident.

In a container, run `restore` with the same mounts while the server's
container is stopped:

```bash
docker run --rm -v tripvex-data:/var/lib/tripvex-server \
    -v /etc/tripvex/server.toml:/etc/tripvex/server.toml:ro \
    -v /var/backups:/backup:ro \
    ghcr.io/malak333/tripvex-server:<version> restore --from /backup/<file>.db
```

The backup must be readable by uid 65532 there.

### PostgreSQL

Use `pg_dump` and `pg_restore`, or your provider's snapshots, with every
`tripvex-server` stopped during a restore. The list above of what to do
afterwards applies as well, with one difference: a release that was waiting goes
out if it was asked for less than an hour ago. If the host had carried it out
before and is isolated again, an agent up to 0.8.0 only says that it is done. So
look whether the host is `online` a minute later, and release it again if it is
still `contained`.

### On a new machine

When the server's machine is lost, the agents come back by themselves, with the
keys they have, if the new one has all of these:

- the name or address in the agents' `urls`. Keep the IP address too if you can:
  a host that is cut off has no DNS and reaches only the address it knew. With
  another address it stays away, and has to be released on the host itself
  (`tripvex-agent release`);
- the old certificate, or a new one that the agents trust (with a private CA:
  from the same CA);
- the old config and secrets: `agent_key_secret`, `agent_tokens` and `audit_key`;
- the database from the backup.

Keep the agents away until the last one is in place, for example by leaving the
port closed in the firewall: a server with an empty database knows none of them.
They keep their calls meanwhile.

1. Install the server first, with the port closed: the package makes the
   `tripvex` account. Then put back `/etc/tripvex` and the certificate. That
   account must be able to read them (`root:tripvex`, mode 0640).
2. Stop the server if it runs, and restore the backup as above.
3. Start it with `sudo systemctl enable --now tripvex-server`: a new package does
   not start it at boot by itself. Check it on the machine, as the port is
   closed. (With a private CA, add `--cacert <your ca.pem>` to `curl`.)
   `audit verify` must say `"ok": true`, and `entries` must not be just a few: an
   empty database verifies as well.

   ```bash
   curl --resolve tripvex.example.com:8443:127.0.0.1 https://tripvex.example.com:8443/readyz
   sudo tripvex-server audit verify
   ```

   From this start on, a clock runs: half a minute after
   `server.offline_after_secs` (180), the server reports every agent it has not
   heard from, and those that have been silent for longer than
   `server.quiet_after_secs` as critical. If you need longer until step 5, restart
   it before three minutes are over, and again every three minutes: each start
   counts anew.
4. While the port is closed, do again what was changed since the backup:
   - `tripvex-server api-key revoke` for API keys that were revoked;
   - `tripvex-server agent-key reset` for agents whose key was reset or that were
     blocked: once is enough (with a server up to 0.8.0, once for each time). An
     agent that you had blocked stays out as long as you do not approve it when it
     asks for a new key. If the command says
     `no enrolled agent`, that agent joined after the backup: set
     `enrollment = "approval"`, so that it has to wait for you as well;
   - `tripvex-server agent quiet` for hosts that may be quiet, and for those whose
     key you have just reset.
5. Restart the server and open the port right after that, within two minutes:
   agents try only once per `heartbeat_secs` (60).
6. See in the dashboard that every host is back. One that is cut off shows as
   `contained`, also if that happened after the backup. Release it as usual, and
   look again a minute later that it is `online`. Then go through the rest of the
   list above.

In a container, publish the port only on the machine itself until step 5
(`-p 127.0.0.1:8443:8443`), and then make the container again with the port open:
Docker passes published ports by the host's own firewall. Where the steps say
`systemctl` and `sudo tripvex-server`, use `docker start` and
`docker exec <container> /usr/bin/tripvex-server`.

### Try it before you need it

Restore a backup on a spare machine now and then. It holds the real keys and
everything the server knows, so:

- take the `[[notifier]]`, `[[directory]]` and `[crowdsec]` sections out of its
  config, or it sends what was waiting in the backup, locks accounts and bans
  addresses for real, and reports every host as silent;
- leave its backup job off: its copies must not end up among the real ones;
- put it where the agents cannot reach it, and block its way out;
- delete the machine and its disk afterwards.

## 6. Upgrades

### The server

1. Read the release's upgrade notes.
2. Take a backup (above). On PostgreSQL this is the only way back, so don't
   skip it: the server only reminds you.
3. Install the new package and restart. With several servers, restart them one
   soon after the other, never two at once.
4. Check that `/readyz` answers 200.

**From 0.6.1 or older with several servers:** first compare the clocks of the
servers and of the database's machine (`date`, and `SELECT now()`). Up to 0.6.1
each server goes by its own clock, later ones by the database's. More than a
minute apart, the two kinds do not go together: healthy hosts are reported as
silent, over and over, until the last server is upgraded. Put the clocks right
first, or stop all servers for the upgrade. (Stop a server of 0.6.1 or older
while you set its machine's clock ahead: it reports hosts as silent otherwise.)

The first new server that starts changes the database's layout if the release
needs it (`tripvex-server migrate` does it ahead of time). On SQLite it first
writes a copy next to the database,
`tripvex.db.before-v<old schema>-<time>`, and keeps the last three. If there is
no room for the copy and 16 MB more, it does not start and changes nothing: free
some space, or set `copy_before_migration = false` if you have a backup elsewhere.

### Rolling back

A server refuses to start on a database that is newer than it knows, so an old
version never misreads data. If the release did not change the layout (no new
`before-v` file; no "database schema migrated" in the log), install the old
version and start it.

In either case, first take the settings the old version does not know out of
`server.toml` (`[crowdsec]`, for example): it refuses to start with them. Going
back to a version without `[crowdsec]` also takes the **Unban** button away.
Bans in force end by themselves; to end one sooner, run
`cscli decisions delete --ip <address>` on the CrowdSec machine.

If it did change the layout:

```bash
sudo systemctl stop tripvex-server
ls /var/lib/tripvex-server/tripvex.db.before-v*
sudo tripvex-server restore --from <that file>     # with the NEW version still installed
sudo apt install --allow-downgrades -o Dpkg::Options::=--force-confold ./tripvex-server_<old version>_amd64.deb
# take [crowdsec] and other settings the old version does not know out of server.toml
sudo systemctl start tripvex-server
```

`restore` does not change the copy's layout, so the old version can open it. Run
it before you put the old version back: releases before 0.5 do not have the
command. Everything since the upgrade is lost, as with any restore; go through
the list in section 5. On PostgreSQL, restore the dump instead.

### Agents

Upgrade servers first, then agents. Upgrade each host the way it was
installed: with the package, or by running the one-line installer again. Both
keep the host's config, its key and whether it is armed. Don't mix the two on
one host.

An upgrade is a clean stop and start, reported as such. Each host raises its
own medium `agent.stopped` incident, and since 0.4.3 each one is notified: with
the default notifier settings that is two messages per host, plus the group
summaries. Before upgrading many hosts, warn whoever is on call, or set
`min_severity = "high"` on notifiers that page. Start with a few hosts of each
kind and wait a day. An agent that is back within 15 minutes raises no
`agent.quiet` alarm.

## 7. Alerts and monitoring

### Which alerts go where

Each `[[notifier]]` gets the alerts of its `min_severity` and higher. Settings by rule
and by host change that:

| Setting | Meaning |
|---|---|
| `also_rules` | These rules too, whatever their severity |
| `only_rules` | Only these rules, at `min_severity` or higher |
| `except_rules` | Never these rules, also if they are critical |
| `only_hosts` | Only these hosts, by host name or agent id |
| `except_hosts` | Never these hosts |

`*` stands for any text, and [RULES.md](RULES.md) lists the rules. For example, the
phone rings for what is critical and for guessed SSH passwords, and the database
team gets what concerns its hosts:

```toml
[[notifier]]
type = "ntfy"
name = "phone"
min_severity = "critical"
also_rules = ["auth.guessed_login"]
url = "https://ntfy.sh/<a long random topic>"

[[notifier]]
type = "slack"
name = "databases"
min_severity = "medium"
only_hosts = ["db-*"]
except_rules = ["agent.stopped"]
url = "https://hooks.slack.com/services/..."
```

`tripvex-server check-config` prints in words who is told of what. It points out a
rule name that does not exist, and says so when no single notifier is told of every
critical alert: then make sure that together they cover all hosts and rules. These
things hold whatever you set:

- That Tripvex isolated a host or shut it down goes to every notifier that covers the
  host, whatever the rule. So does that it tried and failed (`response.failed`, critical). If no
  notifier covers the host, it goes to all of them. (Only to those whose `phases`
  include `"action"`, which is the default.)
- An alarm about several hosts goes to every notifier that covers one of them. One
  that may concern any host, such as `fleet.containment_held`, goes to all whose rules
  let it through.
- The summary that a rule fired on several hosts (`correlation.multi_host`) goes by the
  settings for that rule: a notifier with `except_rules` for it does not get the
  summary either.

The dashboard always has everything.

### Hosts that go quiet

A host whose agent does not run is not watched. The server raises `agent.quiet`,
critical, when it has not heard from a host for `server.quiet_after_secs` (900, that
is 15 minutes; 0 switches it off), however the agent ended. That is more than an
upgrade or a restart takes. A host that vanishes without a clean stop also raises
the high `agent.offline` before that, after `offline_after_secs`.

It is one alarm per host and silence, and one for all hosts that go quiet at about the
same time (up to 1,000; the alarm names the first 50). A host that falls silent at the
moment Tripvex shuts it down or isolates it raises none. One that still reported after
that, and goes silent later, does.

Some hosts are meant to be silent. Say so for each of them, on the dashboard (Agents,
"If it goes quiet...") or on the server:

```bash
sudo tripvex-server agent quiet laptop-7 --allow always   # not always on, or retired
sudo tripvex-server agent quiet db-3 --allow 4h           # longer work on it
sudo tripvex-server agent quiet db-3 --allow no           # raise the alarm again
```

If the host is still silent when the time you gave is over, the alarm comes then. An
agent whose key you reset because it was blocked gets an hour by itself, so that you
can enroll it again.

This is on the audit record. Only the `admin` role can do it: whoever can switch the
alarm off can blind you. `disarm --for` on the host does not switch it off either.

### Metrics

Scrape `/metrics` (set `metrics_token`). Alert on:

| Metric | Meaning |
|---|---|
| `tripvex_agents{status="offline"}` rising | hosts going dark (each also raises an incident) |
| `tripvex_outbox_pending` growing for minutes | notifications not getting out |
| `tripvex_clock_difference_seconds` beyond 30 or -30 | the server's clock or the database's is wrong ([Clocks](#clocks)) |
| `tripvex_notifications_total{status="failed"}` | a notifier is misconfigured or down |
| `tripvex_directory_actions_total{status="failed"}` rising | lockouts that did not happen (each also raises a `directory.lockout_failed` alarm) |
| `tripvex_directory_actions_pending` | account lockouts waiting on an identity provider |
| `tripvex_crowdsec_actions_total{status="failed"}` rising | addresses that were not banned, or not freed (each also raises a `crowdsec.ban_failed` alarm) |
| `tripvex_crowdsec_actions_pending` above 0 for minutes | CrowdSec cannot be reached, or refuses the sign-in (always 0 while `[crowdsec]` is off) |
| `tripvex_enrollments_pending` above 0 for minutes | a host waits for your approval: `tripvex-server agent pending` |
| `tripvex_enrollments_refused_total{reason="taken"}` rising | a host asks for an id that has a key: it was rebuilt, or something else uses its name. The log names the host and the commands |
| `tripvex_enrollments_refused_total{reason="full"}` rising | one address, or the whole list, has too many enrollments waiting |
| `tripvex_connections_refused_total` rising | connections over a [limit](#connection-limits) |
| `tripvex_connections_open` near `tripvex_connections_max` | the same, soon |
| `tripvex_false_alarm_ratio{rule="all"}` | detection quality (see [API.md](API.md)) |

The connection and refused-enrollment numbers count since that server started,
for that server alone.

**Watch the server from outside too.** A server that is down cannot tell you.
Let something on another machine or network, which does not depend on Tripvex,
do these and page you:

- Ask for `https://<server>:8443/readyz` every minute and expect 200. It answers
  503 when the database is away, read-only or its disk has less than 1 MB left:
  incidents then cannot be stored (agents keep them and send them later). The
  log says why. Meanwhile the server reports no agent as silent, because a load
  balancer sends it none. By then the disk is full, so watch the disk as well
  and leave room for a copy of the database.
- Check **when the certificate expires**, and be told a month ahead. When it
  has, every agent refuses the server: no alerts, no heartbeats, no releases.
  The server reloads `tls_cert` and `tls_key` every hour. If you use a private
  CA (`ca_file` on the agents), its expiry matters just as much, and replacing
  it means touching every host:

  ```bash
  openssl s_client -connect tripvex.example.com:8443 </dev/null 2>/dev/null | openssl x509 -noout -enddate
  ```

- Check that the newest backup is recent.
- Send a test alert now and then (`tripvex-agent test-alert` on one host) and
  see that it reaches a person.

Logs go to stderr; set `log_format = "json"` for log pipelines. Every hour the
server logs the audit chain head (`audit chain head: seq N hash H`); keep those
lines in your log store as independent anchors, then `tripvex-server audit
verify` proves nothing before them was changed.

## 8. Network

- Agents need outbound HTTPS to the server only. During isolation only the
  server stays reachable, plus inbound connections from
  `response.isolate_allow` hosts to the local TCP ports in
  `response.isolate_allow_ports` (default `[22]`). A jump host gets SSH, not
  the host's web apps: an attacker who reaches the host through it cannot
  keep using the hole they came in by.
- The server needs outbound HTTPS to the notifiers, identity providers, and
  the Claude API if `[ai]` is on (or an HTTP proxy: `ai.proxy`). With
  `[crowdsec]` on, it also needs CrowdSec's local API (`crowdsec.url`, usually
  port 8080).
- The canary DNS responder needs UDP/53 inbound and the
  `CAP_NET_BIND_SERVICE` lines in the unit; see [HONEYTOKENS.md](HONEYTOKENS.md).
- Terminate TLS on the server (`tls_cert`, reloaded hourly) or on a reverse
  proxy.

### Connection limits

Anyone who can reach the port can open connections, so the server limits them:

| Setting | Default | |
|---|---|---|
| `max_connections` | 32768 | Open at once, in all. Lowered by itself when the process may open fewer files (`LimitNOFILE`, 65536 in the unit), so that the database and notifiers keep theirs |
| `max_connections_per_address` | 4096 | Open at once from one address (IPv6: one /64). `trusted_proxies` are exempt |
| `header_timeout_secs` | 15 | A new connection has to finish its TLS handshake and send a request's headers by then |
| `idle_timeout_secs` | 75 | A connection without a request for this long is closed (`trusted_proxies`: 650 at least, for both) |

A connection over a limit is closed at once, counted in
`tripvex_connections_refused_total`, and logged at most once a minute.

An open TLS connection takes about 30 KB of memory, so 32,768 of them take
about 1 GB: lower `max_connections` on a small machine. One request header may
have 64 KB, and one HTTP/2 connection 16 requests at once.

If the process may open too few files for `max_connections`, one address gets at
most half of what is left. Raise `LimitNOFILE` (or `ulimit -n`, or the
container's `nofile` limit) rather than run like that.

List only the proxies themselves in `trusted_proxies`, not a network that other
hosts are in: whoever is in it can say it speaks for any address, and may open
connections up to `max_connections`.

Agents open a connection for each call and close it, so the limit per address
suits several thousand agents behind one NAT address. Raise it if
`tripvex_connections_refused_total{reason="address"}` rises for an address that
is yours. These limits stop one machine, or a few, from taking the server away
from the fleet. A flood from very many addresses is for your firewall or
provider: if your agents come from known networks, let only those in.

### Enrollment

With `enrollment = "approval"`, which the packaged `server.toml` sets, the
agent token only lets a machine *ask* to join:

```bash
sudo tripvex-server agent pending
sudo tripvex-server agent approve web-01
```

Approve a host only if you were expecting it and its name and address are
right. If several machines ask for the same id, `agent pending` shows them all;
name the right one with `--request <request id>`. The agent picks its key up
within ten minutes and delivers what it kept meanwhile.

**Leaving `enrollment` out means `"open"`**: the first machine that asks for an
id gets its key. Configs written before the setting existed keep working that
way, and the server warns about it at every start. To change an existing
server, set `enrollment = "approval"` and restart; agents that have a key notice
nothing.

**A host was rebuilt, lost its key, or was compromised and cleaned:**

```bash
sudo tripvex-server agent-key reset web-01     # its old key stops working within 30 seconds
sudo tripvex-server agent pending              # within ten minutes the host asks for a new one
sudo tripvex-server agent approve web-01
```

After a reset the id waits for approval in every mode, `"open"` too. Until the
reset, the server refuses other machines that ask for the id, and logs which
commands to run.

At most 1,000 requests from one address and 10,000 in all wait at once. When
the list is full, the address with the most requests on it makes room for the
others. If the list fills with names you do not know, someone has the token:
change `agent_tokens`, then `tripvex-server agent reject <id>` what is left.

### Who may administer

- `admin_networks = ["203.0.113.0/24"]` answers the dashboard, the admin API
  and `/metrics` only from those networks, so the agent port can face the
  internet. Add `127.0.0.1` if a local collector scrapes `/metrics`. The
  client address is the connection's, or `X-Forwarded-For` from
  `trusted_proxies`; behind a load balancer that hides addresses, set
  `trusted_proxies` or restrict at the balancer instead.

## 9. Rehearse, then arm

A newly installed agent only alerts until you arm it. Before you do:

1. `sudo tripvex-agent check` and `sudo tripvex-agent test-alert` on each kind of host.
2. Leave the agents alerting for a few weeks of normal work: deployments,
   backups, patch days, a month's end. With `response.dry_run = true` an armed
   agent also reports what it would have done.
3. Record a verdict on every incident of that time. The false-alarm report
   shows which rules need tuning before they may cut hosts off.
4. Run `scripts/e2e.sh` against a staging server: it drives a real agent and
   server through enrollment, a tripped decoy, dry-run containment, a forged
   request and a clean stop.

Then arm host by host, or group by group, starting with those you can best do
without:

```bash
sudo tripvex-agent arm        # shows what the host would have acted on, then asks
sudo tripvex-agent disarm     # only alert again
sudo tripvex-agent disarm --for 2h   # for planned work: arms itself again
```

Hosts that were armed before an upgrade stay armed. See
[RESPONSE.md](RESPONSE.md) for what an armed host does and how to release one.

**An agent on the machine the server runs on** only alerts, armed or not, unless
its config says otherwise (`contain_server_host`). Leave it that way: isolating
that machine cuts the whole fleet off from its server.

**A Proxmox VE node** is contained like any other host once it is armed, which
can take its guests and cluster with it. Read
[what that means](RESPONSE.md#proxmox-ve) before you arm one;
`contain_hypervisor = false` makes it only alert.
