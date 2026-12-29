# Test plan for the two-region pair

`cases.py` runs these tests against the pair in the cloud and against the local
one in containers. Numbers are the names of the cases. `AGENT` is a
`tripvex-agent` for this machine's Docker, where the tests' own hosts run, and
`BIN` the `tripvex-server` that case 22 installs (for the cloud: x86_64). For the
pair in the cloud:

```bash
export AGENT=path/to/tripvex-agent BIN=path/to/new/tripvex-server
deploy/gcp-ha/cases.py hosts
deploy/gcp-ha/cases.py run 7 11
```

For the containers of `local.sh`, set `PAIR_DIR=~/tvx-rehearsal-local` as well.
`cases.py unhost` removes the tests' own hosts.

## What is measured all the time

- Two hosts that only alert change a watched file every eight seconds. One knows
  server a first, the other server b.
- Each data node tries to write one row a second to a database of its own and
  notes which rows were acknowledged. This is what would show two primaries at
  once, or a write that was confirmed and then lost.
- `/readyz` of both servers is asked every second.
- A receiver on the third machine notes every notification.

## After every case: the standard check

1. One primary and one synchronous standby within 5 minutes, without help.
2. Both servers ready.
3. Every change made on the hosts is stored, with its three calls; nothing is
   left in the agents' spools.
4. Every call that an agent was told is stored is in the database.
5. Every notification arrived at least once.
6. No false alarm about an agent that went silent.
7. The audit log verifies, and still has the entry noted before the case.
8. Every acknowledged row is there, and the two nodes never wrote at the same
   time.

If 4, 7 or 8 fails, the run stops and everything is left as it is.

## Cases

| | What is done | Must hold | Local |
| --- | --- | --- | --- |
| 1 | 10 changes at once on each host, with the primary on a, then on b | stored within 5 s | yes |
| 3 | Server a killed while it delivers notifications, then kept down; the same with b | next incidents stored through the other within 30 s | yes |
| 4 | Server a frozen | incidents through b within 40 s; systemd restarts a within 90 s | yes |
| 5 | A new host enrolls, is approved and has its key reset while a is down | works through b; a knows about it when it is back | yes |
| 6 | Server a swallows the agents' packets while a host is attacked | the host isolates itself within 20 s with `ai_review = false` (12 s with `timeout_secs = 2` as well), within 40 s as it is by default, can reach only the servers, and is released through b | yes |
| 7 | Planned switchover and back | never more than 30 s without writes, no server restarts | yes |
| 8 | PostgreSQL killed on the primary | writes again within 90 s | yes |
| 9 | PostgreSQL frozen on the primary | both servers say "not ready" within 20 s; writes again within 90 s without help, on either node (in the cloud the watchdog resets the machine) | yes |
| 10 | Patroni frozen on the primary | the watchdog resets the machine; b writes within 90 s | cloud |
| 11 | **The primary's region is lost** while a host is isolated | b writes within 45 s, ready within 90 s; the host stays isolated and is released through b; a new host can join; a comes back as standby without help | yes |
| 13 | **The standby's region is lost** during 20 changes and a release | a writes again within 45 s; the release arrives within 30 s after that | yes |
| 14 | A node's database is copied anew | in sync within 10 minutes | yes |
| 15 | The third machine is lost | no gap in writing over 10 s, same primary | yes |
| 16 | etcd loses its majority | the primary goes on writing, the standby is not promoted | yes |
| 17 | The primary is cut off from the other two, but not from the agents | b writes within 60 s; **a acknowledges nothing after the cut** | yes |
| 18 | Only the line between a and b is cut | a goes on within 45 s, b is not promoted, agents use a | yes |
| 19 | The primary is suspended and woken | b takes over; a acknowledges nothing when it wakes | yes |
| 20 | An agent is killed | exactly one alarm, within 240 s | yes |
| 21 | The receiver is down while a server dies | everything arrives later, nothing is given up | yes |
| 22 | Rolling upgrade, b then a | one server is ready all the time; the dump was made before the first new server started | yes |
| 24 | New server certificate, new database password | one server is ready all the time | yes |
| 26 | b's clock is 60 s, then 240 s ahead | no false alarm. **Known to fail at 240 s**: b then reports every agent as silent | cloud |
| 27 | The standby is lost, then the primary, then only the standby returns | it does **not** take over; when the old primary returns, nothing is missing | yes |
| 29 | All three machines off, then on, with an isolated host that restarts meanwhile | writes again within 5 minutes without help; the host is still isolated | yes |
| 30 | Backup, and a restore next to the live database | one dump, from the primary; the audit log in the copy verifies | yes |

By hand: a full restore (README.md); a restart of each machine for updates; the
servers starting while Secret Manager refuses them; a full disk on the primary.

## In the cloud, with the lab

1. `create.sh`, `install.sh`, `cases.py hosts`, `cases.py check`. Check the
   guard: `teardown.sh` without `--delete` lists this project and no other.
2. The lab's hosts must reach the internet (Hyper-V: `hv.ps1 nat on`), and the
   address they come from must be in `LAB_CIDRS`.
   `lab/pair/move-all.sh check`, then `out` for **one** host. Approve it on
   the pair's dashboard, wait until it is online on both servers' lists, bring it `back`, and check that it is online
   at its old server again. Then reset its key on the pair (dashboard, or
   `POST /api/v1/agents/<host>/reset-key`): `back` deleted the host's copy, and
   without the reset it is refused the second time (and it has to be approved
   once more). Only then the others.
3. The lab's attack scenarios. The lab knows one address, so a small proxy gives
   it whichever server answers:

   ```bash
   (. ~/tvx-rehearsal/pair.env; PAIR="https://$PUB_a:8443 https://$PUB_b:8443" PAIR_CA=~/tvx-rehearsal/ca.pem exec lab/pair/pair-proxy.py) &
   export TVX_API_URL=http://127.0.0.1:18500 TVX_ADMIN_TOKEN_FILE=~/tvx-rehearsal/secrets/admin.token
   ```

   Then `lab/labctl run` as usual, but not `labctl deploy`: it would set the
   agents to one address.
4. Cases 1 to 22, with the scenarios once more during cases 11 and 13: the
   attacks go on while a region is lost.
5. Cases 24, 26, 27, 29, 30.
6. `move-all.sh back`. Every host is online at its old server, and none is
   isolated.
7. Copy off `PAIR_DIR/results`, report, `cases.py unhost`, and only then
   `teardown.sh --delete`.

What only the cloud can show: real distances, packets that are dropped rather
than refused, the watchdog, suspended machines, clocks, Secret Manager, and the
lab's many operating systems.

Scenario 14 of the lab kills the agent, so the server rightly reports it as
silent: after the scenarios the standard check counts one such alarm for each
host that ran it.

Not covered: AI analysis by a provider, directory lockout, CrowdSec, canary DNS,
thousands of agents, and an outage of Google itself.
