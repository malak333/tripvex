# Two servers in two regions

Two Tripvex servers on Google Cloud, each in a region of its own, on one
PostgreSQL database that is copied synchronously to the other region. Losing
either server, or a whole region, stops neither alerts nor notifications.

It is made to be created for a rehearsal and deleted afterwards. It gets a
project of its own and shares nothing with [the single server](../gcp/README.md):
no network, secret, certificate or service account.

**Not to be kept as it is.** Read it as an example if you plan such a setup for
good. As the scripts make it,

- all three machines stop after `HOURS` (72);
- the certificates end after 60 days and their CA after 90, and there are no
  steps here to renew them;
- notifications go to a test receiver on the third machine, which only writes
  them to a file (see [Create](#create) for your own);
- nothing tells you that a server, the standby or a dump has failed: look at
  `pc list` yourself, or set up monitoring as [the single server](../gcp/README.md)
  has it;
- there are no steps to replace a machine that is gone for good (its etcd member
  has to be removed and added again), and nothing deletes old dumps from the
  bucket;
- one agent may send 5000 incidents an hour, for the tests, instead of 300;
- `cases.py` may cut the power of every machine in the project.

```
        agents (each knows both servers, half of them b first)
             |                                |
   a: us-east4 (Virginia)          b: us-east5 (Ohio)
   tripvex-server  :8443           tripvex-server  :8443
   PostgreSQL + Patroni  <------>  PostgreSQL + Patroni
   etcd                            etcd
              \                    /
               w: us-central1 (Iowa)
               etcd: a third vote
```

| | |
| --- | --- |
| Failover of the servers | The agents': `server.urls` lists both. No load balancer |
| Failover of the database | Patroni. A commit is acknowledged when both regions have it. When the primary's region is lost, the other takes over by itself, about 30 to 45 seconds later |
| The third machine | Votes: without it, neither side could tell a lost region from a cut line. It holds no database and none of Tripvex's secrets, but its etcd key can change the database cluster's configuration: protect it like the other two. The test receiver runs there too, and gets every notification unencrypted |
| Database address | Both hosts are in the servers' URL, `target_session_attrs=read-write`. Each server asks its own machine first |
| Notifications, silent-agent checks | Both servers do both; the database sees to it that each is done once |
| Backups | A dump every six hours by whichever node is primary, in a bucket that spans several regions. The machines can add dumps, not read or delete them |

What it does not do:

- **It does not survive two losses in a row without you.** Once a region is
  lost, the other goes on with one copy of the data. If that one fails too
  before the first is back, nothing takes over by itself:
  see [Both lost](#both-lost).
- Writes wait for the other region: about 10 ms each.
- When the standby disappears, writes stop for 15 to 45 seconds, until the
  primary has given it up. Agents keep their alerts and send them again.
- **It does not correct a wrong clock.** Both servers go by the clock of the
  primary's machine, so a wrong one on the standby does no harm until the
  standby takes over. The server there says so in its log and in `/metrics`, but
  nobody is notified ([Clocks](../../docs/OPERATIONS.md#clocks)). Google's time
  service keeps them within milliseconds: leave it on.

## Cost

About **$4.50 a day** with the default machines (two e2-standard-2, one
e2-small, three disks, two addresses), or about $135 a month if it is left
running. `TYPE=e2-medium` halves that. The machines stop by themselves after
`HOURS` (72). A budget alert is set at 25 in the billing account's currency, if
you may manage its budgets. Stopped machines still cost their disks and
addresses, so run `teardown.sh`.

## Create

You need `gcloud`, signed in as somebody who may create projects and link the
billing account; `openssl`; and Python 3. Everything that belongs to this one
pair goes to `PAIR_DIR` (`~/tvx-rehearsal`), outside the repository: keep it
private, it has every key.

`LAB_CIDRS` says who may reach port 8443; the binary is the one for x86_64 Linux:

```bash
LAB_CIDRS=198.51.100.7/32 deploy/gcp-ha/create.sh
deploy/gcp-ha/install.sh path/to/tripvex-server
```

- `create.sh` says which billing account pays: the one of `gcloud`'s default
  project, unless you set `BILLING=<account id>`. If you belong to several
  organizations, it asks for `ORG=<id>` (or `ORG=none`).
- Everyone in `LAB_CIDRS` also reaches the dashboard and the admin API, which
  then ask for the admin token (`PAIR_DIR/secrets/admin.token`). To limit that to yourself, add a line to
  `PAIR_DIR/pair.env` before `install.sh`: `ADMIN_NETWORKS='"198.51.100.7/32"'`.
- To be notified yourself, put your `[[notifier]]` sections into
  `PAIR_DIR/notifiers.toml` before `install.sh`. Don't edit
  `/etc/tripvex/server.toml` on the machines: every `install.sh` writes it anew.

Then in each agent's `agent.toml` (half of the hosts with the two the other way
round), with `PAIR_DIR/ca.pem` as `ca_file` and the token in
`PAIR_DIR/secrets/agent.token`:

```toml
[server]
urls = ["https://192.0.2.10:8443", "https://198.51.100.20:8443"]
ca_file = "/etc/tripvex/ca.pem"
```

New agents wait for approval, on either server's dashboard.

The same on this machine, in containers, with the distances between the regions
simulated: `deploy/gcp-ha/local.sh up path/to/tripvex-server`. Failure tests for
both: [TESTPLAN.md](TESTPLAN.md).

## Run

A root shell on a node (`b` is in `us-east5-a`, `w` in `us-central1-c`):

```bash
gcloud compute ssh tvx-ha-a --zone us-east4-c --tunnel-through-iap --project "$(. ~/tvx-rehearsal/pair.env; echo "$P")"
sudo -i
```

Then, on `a` or `b`:

```bash
pc() { (cd / && runuser -u postgres -- patronictl -c /etc/patroni/config.yml "$@"); }
```

| Question or task | |
| --- | --- |
| Who is primary, is the copy up to date | `pc list`: one `Leader`, one `Sync Standby`, lag 0 |
| Are the servers all right | `https://<server>:8443/readyz`: 200 when it can write to the database and that has room on its disk |
| Move the primary (before maintenance) | `pc switchover tripvex --candidate tvx-ha-b`. A few seconds without writes |
| Restart a machine | The standby first; when `pc list` shows it in sync again, move the primary, then the other |
| Upgrade Tripvex | `install.sh <new binary> server`: b, then a, with a dump before. An older server does not start again on the newer database |
| A node does not come back by itself | `pc reinit tripvex tvx-ha-b`: copies the database anew |
| No automatic failover for a while | `pc pause`, and `pc resume` afterwards |

A lost machine that starts again rejoins by itself, as the standby.

### Both lost

If the standby was lost, and later the primary: start the **old primary** (the
one that was `Leader` last). It leads again and nothing is missing. The other
one will not take over by itself, because it misses the latest writes.

If the old primary is gone for good, the rest is a choice to lose what was
written after its standby was lost. Keep a snapshot of its disk if there is one,
note when the standby was lost, then on the node that is left:
`pc failover tripvex --candidate tvx-ha-b`.

### Restore a dump

The dumps are in `/var/backups/tripvex` on the machine that was primary at the
time (the last 3), and all of them in the bucket `tvx-ha-backups-<project>`. The
machines can't read the bucket: fetch a dump from there with your own account.

1. On both machines: `systemctl stop tripvex-server`.
2. On the primary, as root. The standby receives it by itself.

   ```bash
   cd /
   runuser -u postgres -- createdb -O tripvex tripvex_new
   runuser -u postgres -- pg_restore --no-owner --role=tripvex --single-transaction -d tripvex_new < /var/backups/tripvex/<dump>
   runuser -u postgres -- psql -d postgres -c 'ALTER DATABASE tripvex RENAME TO tripvex_old' -c 'ALTER DATABASE tripvex_new RENAME TO tripvex'
   ```
3. Start one server and look at `/api/v1/audit/verify` (or run
   `tripvex-server audit verify`), then start the other. Then the list "After a
   restore" in [OPERATIONS.md](../../docs/OPERATIONS.md).

### Never

- set `statement_timeout`, or use `pg_cancel_backend`, for the database role
  `tripvex`: a commit cancelled while it waits for the other region counts as
  done although only one region has it;
- run an agent that isolates on these machines: isolating one cuts it off from
  the other;
- remove `/etc/sysctl.d/90-tripvex-pair.conf`: without it a standby can wait for
  a primary whose machine was reset, and there is no copy meanwhile. In a test
  that took nearly 13 minutes; with it, the copy was in order at once.

## Delete

Bring the agents back to their own server first, and remove the tests' own hosts
with `deploy/gcp-ha/cases.py unhost`. `teardown.sh` lists what there is; with
`--delete` it asks, then deletes the project and everything in it:

```bash
deploy/gcp-ha/teardown.sh
deploy/gcp-ha/teardown.sh --delete
```

It refuses any project that `create.sh` did not make.
