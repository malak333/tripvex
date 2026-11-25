# Running Tripvex in production (Linux)

This is the operator's guide: install, harden, size, back up, upgrade and
monitor a Tripvex deployment on Linux. Everything here has a matching test in
CI unless it says otherwise.

## 1. Install

### Packages (recommended)

Each release publishes `.deb` and `.rpm` packages for x86_64 and arm64, plus
static binaries and a `SHA256SUMS` file. Verify the checksum, then:

```bash
sudo apt install ./tripvex-server_0.2.0_amd64.deb      # Debian / Ubuntu
```

```bash
sudo dnf install ./tripvex-server-0.2.0-1.x86_64.rpm   # RHEL / Rocky / Alma / Fedora
```

The server package creates a `tripvex` system account and installs
`/usr/bin/tripvex-server`, a hardened systemd unit and
`/etc/tripvex/server.toml` (owned `root:tripvex`, mode 0640, kept on upgrade). It does not start
until you have set the tokens:

```bash
tripvex-server gen-token            # run three times: agent token, audit key, agent key secret
sudoedit /etc/tripvex/server.toml
sudo tripvex-server check-config --config /etc/tripvex/server.toml
sudo systemctl enable --now tripvex-server
```

The agent package installs `/usr/sbin/tripvex-agent`, its unit and
`/etc/tripvex/agent.toml`. Set `server.urls` and `server.token`, then
`systemctl enable --now tripvex-agent` (the package starts it itself once the
token is set). Upgrades restart the service; removal stops it, reports a clean
stop to the server and takes the planted decoy files back out.

### Container image (server)

`ghcr.io/<owner>/tripvex-server:<version>` is one static binary on an empty
base image, running as uid 65532. Mount the config at
`/etc/tripvex/server.toml` and, for SQLite, a volume at
`/var/lib/tripvex-server`. Probe `GET /healthz` for liveness and
`GET /readyz` (database reachable) for readiness.

### Without a package

`tripvex-agent install --server https://tripvex.example.com:8443 --token <t>`
installs the agent with its unit on any Linux, including SysV-init systems.

## 2. What the systemd units do

**Server** (`packaging/tripvex-server.service`):

- `Type=notify` with `WatchdogSec=60`: the server reports ready only once the
  database answers, and keeps pinging the watchdog only while it does, so a
  wedged process or a lost database connection is restarted.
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
protects (`MemoryMax=512M`, `TasksMax=256`, lower CPU and IO weight).

Check both units on a target system with
`systemd-analyze verify /usr/lib/systemd/system/tripvex-*.service` (CI does
this on Ubuntu 24.04 and Rocky Linux 9).

## 3. Secrets

Any secret in `server.toml` can be `"file:/path"` or `"env:NAME"` instead of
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
| `audit_key` | Keys the audit log's hash chain: database access alone cannot forge it. |
| `agent_key_secret` | Per-agent keys are derived from it. Without it the secret is generated and kept in the database. |

Leave `admin_token` empty in production and give people named API keys
(`tripvex-server api-key create --name alice --role responder`). See
[API.md](API.md) for the roles.

## 4. Choosing storage and sizing

| Fleet | Storage | Servers |
|---|---|---|
| up to ~5,000 agents | SQLite (default) | one |
| more, or you need the server to survive a host failure | PostgreSQL 13+ | two or more behind a load balancer |

Measured with `tripvex-loadgen` (in this repository) on one laptop (Apple
M1 Pro, 10 cores) running the load generator, one release-build server and
PostgreSQL 17 in Docker, plain HTTP, a new TCP connection per request as real
agents use, 60-second heartbeats, plus a stream of three-call incidents:

| Simulated agents | Storage | Requests/s | Errors | p50 / p99 latency |
|---|---|---|---|---|
| 30,000 | SQLite | 517 | 0 | 7.6 / 21 ms |
| 100,000 | SQLite | 1,696 | 0.2% (client side) | 16 / 42 ms |
| 100,000 | PostgreSQL | 1,697 | 0 | 13 / 30 ms |
| 300,000 | PostgreSQL | 5,058 | 0 | 12 / 47 ms |

One server process on PostgreSQL handled 300,000 agents with headroom; the
limit in that test was the shared laptop. The 0.2% errors in the SQLite run
were read errors on the load generator's side with nothing logged by the
server. Re-run the measurement on your own hardware before relying on it:

```bash
cargo build --release -p tripvex-loadgen
target/release/tripvex-loadgen --url https://tripvex:8443 --token <agent token> \
    --agents 100000 --heartbeat-secs 60 --incidents 10 --secs 60
```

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

### High availability

Run two or more servers with the same config behind a TCP or HTTP load
balancer health-checked on `/readyz`. Set `trusted_proxies` to the balancer's
addresses so audit entries and sign-in throttling see real client addresses.
Agents also accept several `server.urls` and fail over in order.

## 5. Backups and restore

- **SQLite:** `tripvex-server backup --to /backup/tripvex-$(date +%F).db`
  takes a consistent online copy (`VACUUM INTO`). Restore by stopping the
  server and putting the file back at `db_path`.
- **PostgreSQL:** `pg_dump` or your provider's snapshots.
- Also back up `/etc/tripvex` (config and secrets) separately and encrypted.
- Agents spool unsent calls on disk, so a server outage loses nothing; they
  are delivered when the server is back.

## 6. Upgrades

1. `tripvex-server migrate --config ...` with the new binary (or let the
   first server that starts do it; migrations are serialised and run once).
2. Restart servers one at a time behind the load balancer.
3. Roll agents with the package manager; an upgrade is a clean stop and
   start, reported as such.

Rolling back is safe as long as the database schema version did not change;
otherwise restore the backup taken before the upgrade.

## 7. Monitoring

Scrape `/metrics` (set `metrics_token`). Alert on:

| Metric | Meaning |
|---|---|
| `tripvex_agents{status="offline"}` rising | hosts going dark (each also raises an incident) |
| `tripvex_outbox_pending` growing for minutes | notifications not getting out |
| `tripvex_notifications_total{status="failed"}` | a notifier is misconfigured or down |
| `tripvex_directory_actions_pending` | account lockouts waiting on an identity provider |
| `tripvex_false_alarm_ratio{rule="all"}` | detection quality (see [API.md](API.md)) |

Logs go to stderr; set `log_format = "json"` for log pipelines. Every hour the
server logs the audit chain head (`audit chain head: seq N hash H`); keep those
lines in your log store as independent anchors, then `tripvex-server audit
verify` proves nothing before them was changed.

## 8. Network

- Agents need outbound HTTPS to the server only. During isolation only the
  server (and `response.isolate_allow`) stays reachable.
- The server needs outbound HTTPS to the notifiers, identity providers, and
  the Claude API if `[ai]` is on (or an HTTP proxy: `ai.proxy`).
- The canary DNS responder needs UDP/53 inbound and the
  `CAP_NET_BIND_SERVICE` lines in the unit; see [HONEYTOKENS.md](HONEYTOKENS.md).
- Terminate TLS on the server (`tls_cert`, reloaded hourly) or on a reverse
  proxy; header-read timeouts against slow clients are best enforced there.

## 9. Rehearse before arming

Agents only alert for their first 14 days (`alert_only_days`). Before arming
containment on a fleet:

1. `tripvex-agent check` and `tripvex-agent test-alert` on each kind of host.
2. Run with `response.dry_run = true` and review what would have happened.
3. Record verdicts on the incidents of that period; the false-alarm report
   shows which rules need tuning before they are allowed to cut hosts off.
4. Run `scripts/e2e.sh` against a staging server: it drives a real agent and
   server through enrollment, a tripped decoy, dry-run containment, a forged
   request and a clean stop.
