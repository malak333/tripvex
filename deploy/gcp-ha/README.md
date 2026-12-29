# Two servers in two regions

Two Tripvex servers on Google Cloud, each in a region of its own, on one
PostgreSQL database that is copied synchronously to the other region. Losing
either server, or a whole region, stops neither alerts nor notifications.

The setup is made to be created when it is needed and deleted afterwards: for a
rehearsal, or before moving production to it. It gets a project of its own and
shares nothing with [the single server](../gcp/README.md): no network, secret,
certificate or service account.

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
| The third machine | Only votes. Without it, neither side could tell a lost region from a cut line. It holds no data and no secret |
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
- **The clocks have to agree.** One minute apart does no harm. If one server's
  clock is about four minutes ahead of the other's, it reports every agent as
  silent. Google's time service keeps them within milliseconds: leave it on.

## Cost

About **$4.50 a day** with the default machines (two e2-standard-2, one
e2-small, three disks, two addresses), or about $135 a month if it is left
running. `TYPE=e2-medium` halves that. The machines stop by themselves after
`HOURS` (72), and a budget alert is set at $25; stopped machines still cost
their disks and addresses, so run `teardown.sh`.

## Create

You need `gcloud`, signed in as somebody who may create projects and link the
billing account; `openssl`; and Python 3. Everything that belongs to this one
pair goes to `PAIR_DIR` (`~/tvx-rehearsal`), outside the repository: keep it
private, it has every key.

```bash
LAB_CIDRS=198.51.100.7/32 deploy/gcp-ha/create.sh      # who may reach port 8443
deploy/gcp-ha/install.sh path/to/tripvex-server        # x86_64 Linux
```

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

A root shell on a node: `gcloud compute ssh tvx-ha-a --project "$P" --zone us-east4-c --tunnel-through-iap`,
then `sudo -i`. On `a` or `b`:

```bash
pc() { (cd / && runuser -u postgres -- patronictl -c /etc/patroni/config.yml "$@"); }
```

| Question or task | |
| --- | --- |
| Who is primary, is the copy up to date | `pc list`: one `Leader`, one `Sync Standby`, lag 0 |
| Are the servers all right | `https://<server>:8443/readyz`: 200 when it can write to the database |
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

1. Stop `tripvex-server` on both machines.
2. On the primary: `createdb -O tripvex tripvex_new`, then
   `pg_restore --no-owner --role=tripvex --single-transaction -d tripvex_new <file>`
   (as `postgres`). The standby receives it by itself.
3. Rename `tripvex` to `tripvex_old` and `tripvex_new` to `tripvex`.
4. Start one server, run `tripvex-server audit verify`, start the other. Then
   the list "After a restore" in [OPERATIONS.md](../../docs/OPERATIONS.md).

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

Bring the agents back to their own server first. Then:

```bash
deploy/gcp-ha/teardown.sh            # lists what there is
deploy/gcp-ha/teardown.sh --delete   # asks, then deletes the project and everything in it
```

It refuses any project that `create.sh` did not make.
