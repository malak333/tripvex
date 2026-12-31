# Server API

All endpoints are under the server's base URL. Responses are JSON. Errors are
`{"ok": false, "error": "..."}` with a matching HTTP status.

## People and tools: API keys and roles

Admin endpoints take `Authorization: Bearer <key>`. Create keys with the CLI
(the first one has to be made this way) or, as an admin, through the API:

```bash
tripvex-server api-key create --name alice --role responder --expires-days 365
tripvex-server api-key list
tripvex-server api-key revoke <id>
```

Keys look like `tvx_<id>_<secret>`. Only a hash of the secret is stored, the
token is shown once, and revocation takes effect immediately.

| Role | read | respond | audit | manage |
|---|---|---|---|---|
| `viewer` | yes | | | |
| `responder` | yes | yes | | |
| `auditor` | yes | | yes | |
| `admin` | yes | yes | yes | yes |

- **read**: incidents, groups, agents, decoys, statistics.
- **respond**: record verdicts, restore accounts an incident disabled, end its address bans.
- **audit**: read, export and verify the audit log.
- **manage**: API keys, agent key resets, which hosts may go quiet.

`server.admin_token`, if set, is a break-glass admin credential; each use is
audited. After 20 failed sign-ins in a minute an address gets HTTP 429 until
the minute is over. Failed sign-ins and refused actions are audited.

## Admin endpoints

| Method and path | Permission | What |
|---|---|---|
| `GET /api/v1/whoami` | read | Your identity, role and permissions |
| `GET /api/v1/incidents` | read | Paged, newest first by default. Filters, sorting and paging: see [Listing incidents](#listing-incidents) |
| `GET /api/v1/incidents/{id}` | read | Calls, notifications, AI reviews, directory and fleet lockouts, address bans (`address_bans`), group |
| `POST /api/v1/incidents/{id}/verdict` | respond | `{"verdict": "true_positive" \| "benign" \| "false_positive" \| "undetermined", "note": "...", "apply_to_group": false}` |
| `POST /api/v1/incidents/{id}/restore-accounts` | respond | Re-enable every account this incident disabled (directories and fleet) |
| `POST /api/v1/incidents/{id}/unban-addresses` | respond | End every CrowdSec ban this incident brought about. Answers with the addresses in `queued` (CrowdSec is asked), `cancelled` (never sent) and `kept` (still banned for another incident). 409 if `[crowdsec]` is not enabled. See [CROWDSEC.md](CROWDSEC.md) |
| `POST /api/v1/incidents/{id}/release-host` | respond | Undo the isolation of this incident's host, as `tripvex-agent release` on it would: `{"keep_accounts": false}` (`true`: as `--keep-accounts`). Delivered in the host's next heartbeat answer; its report is in the incident's `host_releases`. Until the host answers it is sent again for 90 seconds. After that its status is `unanswered`, and you can ask again. If the host isolates itself for another incident before it gets the release, the release is not carried out: its status is `skipped`, and `result` names that incident. If the release was sent before that and the host did not answer, it is not sent again: `unanswered`, and `result` names the incident too. A release waits an hour for a host that does not report. `expires_ts` says until when (`null` once it was sent), and after that its status is `skipped`. 409 if one is already on its way, or if the host cannot take commands (no key of its own, or blocked) |
| `POST /api/v1/incidents/{id}/analyze` | respond | Analyze this incident with the AI provider now (any severity; again if it was already analyzed). Answers 202 at once; the result appears in the incident's `ai_reviews` (`purpose` `advisory`). 409 if AI analysis is not set up or one is already running, 429 after 30 an hour per person. See [AI-REVIEW.md](AI-REVIEW.md) |
| `GET /api/v1/ai` | read | Whether AI analysis is on, the provider and model. With *manage*, also where the settings come from and the key's last four characters (never the key) |
| `PUT /api/v1/ai` | manage | Save `{"provider": "anthropic"\|"openai", "api_key": "...", "model": "", "enabled": true}`; overrides the configuration file's `[ai]` provider, key and model on every server within 10 s. An absent `api_key` keeps the one in force for that provider |
| `DELETE /api/v1/ai` | manage | Forget the saved settings: the configuration file's `[ai]` applies again |
| `POST /api/v1/ai/test` | manage | Send a made-up incident with the given settings (same body as `PUT`, or those in force): `{"ok", "status", "error", "model", "latency_ms"}` |
| `GET /api/v1/groups` | read | Attacks seen on several hosts (`min_hosts`, default 2) |
| `GET /api/v1/groups/{id}` | read | Hosts and incidents of one group |
| `GET /api/v1/agents` | read | Paged (`limit`, `after`, `status`), with counts per status. Each agent has `connected` (still reporting to this server; an isolated host stays connected), `armed` (`true`: a critical finding contains the host; `false`: it only alerts, until someone runs `tripvex-agent arm` on it; `null`: the agent does not say, or has not reported yet), `partly_watched` (watched paths with more entries than the agent looks at: `limit`, up to ten `paths`, and how many `more` there are; no `paths` if everything is watched in full, `null` if the agent does not say; see [RULES.md](RULES.md#directories-with-very-many-entries)), `work_until` (when planned work, `disarm --for`, ends; `null` if there is none), `quiet_allowed` (whether it may be silent without an `agent.quiet` alarm: `"no"`, `"always"` or until this time), `last_incident` (newest non-test incident: severity, summary, response, verdict, `rules` that fired) and `release`: the newest release's `status` (`pending`, `sent`, `done`, `failed`, `skipped` or `unanswered`), `done_ts`, `result` and, while it is `pending`, `expires_ts`. It is `null` if there was none, or if the host has isolated itself again since and the release had nothing to do with that |
| `POST /api/v1/agents/{id}/release` | respond | As `POST /api/v1/incidents/{id}/release-host`, for this host: filed under the newest incident that isolated it. 404 for an unknown agent |
| `POST /api/v1/agents/{id}/quiet` | manage | Whether this host may be silent without an `agent.quiet` alarm: `{"allow": "always"}`, `"no"`, or for how long from now, such as `"4h"` (up to 366 days) |
| `POST /api/v1/agents/{id}/block` | manage | Shut a compromised agent out until its key is reset. Rotate `agent_tokens` too: the shared token can still enroll new ids |
| `POST /api/v1/agents/{id}/reset-key` | manage | Invalidate an agent's key. The next enrollment of that id waits for approval, whatever `enrollment` says |
| `GET /api/v1/enrollments` | read | Enrollments waiting for approval: agent id, request id, hostname, OS, address, first and last request, and whether the id already has a key |
| `POST /api/v1/enrollments/{id}/approve` | manage | Approve the waiting enrollment of agent `{id}`. When several installations ask for the same id, name one: `{"request": "<request id>"}`. The installation receives its key the next time it asks (within ten minutes) |
| `POST /api/v1/enrollments/{id}/reject` | manage | Remove waiting enrollments of `{id}` (all, or `{"request": "..."}`); they may ask again |
| `GET /api/v1/decoys` | read | Planted canary decoys and how often each was used |
| `GET /api/v1/stats/false-alarms` | read | False-alarm report (`days`, default 90) |
| `GET /api/v1/audit` | audit | Entries oldest first: `after` (seq), `limit`, `since`, `action` (exact or prefix like `directory`), `actor`, `newest=true` (the last `limit` entries), `format=ndjson` |
| `GET /api/v1/audit/verify` | audit | Re-computes the hash chain |
| `GET /api/v1/keys` | manage | API keys (never the secrets) |
| `POST /api/v1/keys` | manage | `{"name": "...", "role": "...", "expires_days": 0}`; the answer holds the token, once |
| `DELETE /api/v1/keys/{id}` | manage | Revoke |

Reading the audit log is itself audited. With `server.audit_reads = true`,
viewing an incident's details is audited too.

## Listing incidents

`GET /api/v1/incidents` filters and sorts on the server, so a filter or an
order covers every stored incident, not just the page in hand. All query
parameters are optional and combine (AND); a list parameter is
comma-separated and matches any of its values.

| Parameter | Meaning |
|---|---|
| `severity` | List of `critical`, `high`, `medium`, `low`, `info` |
| `min_severity` | This severity or higher |
| `host` | Host name or agent id contains this text (case ignored, at most 200 characters) |
| `agent` | Exactly this agent id |
| `summary` | Summary contains this text (case ignored, at most 200 characters; `%` and `_` are plain characters) |
| `response` | List of `pending` (no action reported yet), `alert`, `isolate`, `shutdown`, `alert_dry_run`, `isolate_dry_run`, `shutdown_dry_run`. `isolate` matches only a real isolation; add `isolate_dry_run` for the dry runs too |
| `verdict` | List of `unreviewed`, `true_positive`, `benign`, `false_positive`, `undetermined` |
| `group` | Incidents of this group |
| `since`, `until` | First seen at or after / at or before this time (Unix seconds) |
| `sort` | `time` (default), `severity`, `host`, `summary`, `response` or `verdict` |
| `order` | `desc` (default) or `asc` |
| `limit` | Page size, 1 to 1000 (default 100) |
| `before` | The `next` cursor of the previous page, with the same `sort` and filters |
| `count` | `true` adds `total`, the number of incidents that match (all pages) |

Sort orders: severity by rank (info < low < medium < high < critical);
`host` (the agent id when the host name is empty) and `summary`
alphabetically by character code, case ignored; `response` by strength
(pending < alert < isolate < shutdown, each dry run just below the real
action); `verdict` as not reviewed < true positive < undetermined < benign <
false positive. Incidents with the same value are listed newest first.

```json
GET /api/v1/incidents?severity=critical,high&response=isolate,isolate_dry_run&verdict=unreviewed&sort=severity&count=true
{"incidents": [...], "next": "severity:1764772320:4:inc-...", "total": 37}
```

`next` is `null` on the last page. A cursor only fits the `sort` it was made
for; with another one the request is refused (400), as is any unknown value.

## False-alarm rate

`GET /api/v1/stats/false-alarms?days=90` returns overall and per-rule counts:

```json
{"overall": {"incidents": 412, "reviewed": 398, "coverage": 0.966,
             "true_positive": 51, "benign": 330, "false_positive": 12, "undetermined": 5,
             "false_alarm_rate": 0.0302, "ci95": [0.0174, 0.0519]},
 "rules": [{"rule": "proc.web_shell", ...}], "definition": "..."}
```

- `false_alarm_rate` = false positives / reviewed incidents. **Benign** (the
  rule was right, the activity was authorised: an admin really did add that
  account) is not a false alarm.
- `ci95` is the 95% Wilson score interval, so a rate measured on a handful of
  incidents is shown as uncertain rather than as a precise number.
- `coverage` is the share of incidents with a verdict. A rate is only as good
  as its coverage.
- Test alerts are excluded.
- At most 200 rules are listed, those with the most verdicts first. `overall`
  always counts every incident.

**Publishing it.** With `publish_false_alarm_rate = true` the same aggregate
is served without authentication at `GET /api/v1/public/false-alarm-rate`
(window at least 7 days, cached for 5 minutes, no host names or incident
details), for a status or trust page. Prometheus gets
`tripvex_false_alarm_ratio{rule=...}` and `tripvex_review_coverage_ratio`
over the last 30 days.

## Agent endpoints

Agents sign every request: HMAC-SHA256 over `"<unix time>.<body>"` in
`X-Tripvex-Signature`, with the time in `X-Tripvex-Timestamp` (up to 10 minutes
from the server's clock or the database's). The key is either:

- the agent's **own key** (header `X-Tripvex-Agent: <agent id>`), or
- a **shared token** from `agent_tokens` (header `Authorization: Bearer`),
  used to enroll.

| Method and path | What |
|---|---|
| `POST /api/v1/enroll` | Shared token. `{"agent": {...}, "proof": "..."}` returns `{"agent_id", "key"}` once per agent id; 409 if the id already has a key. With `enrollment = "approval"`: 202 `{"pending": true, "request": "..."}` until an administrator approves |
| `POST /api/v1/events` | One of the three calls of an incident. 429 with `Retry-After` (seconds) over the hourly limit: keep the call and send it again ([limits](#limits-per-agent)) |
| `POST /api/v1/heartbeat` | Liveness; the answer may carry signed `commands` (fleet lockout) |
| `POST /api/v1/review` | Ask before containment. The answer has `proceed`, `reason` and `status`: `fleet_brake` when the [fleet brake](#fleet-brake) holds it, otherwise that of the AI double-check |
| `POST /api/v1/commands/result` | Report the outcome of a command |
| `POST /api/v1/decoys` | Register planted canaries; the answer says which kinds the server supports |

**Identity binding.** The server takes the agent's identity from its key. A
body naming another agent is refused (403), the shared token cannot speak for
an agent that has its own key (401), and an agent id that has a key cannot be
enrolled again until an admin resets it. So root on one host cannot forge a
clean stop, an incident, a review request or a command result for another.
`server.agent_auth`:

- `mixed` (default): enrolled agents must use their key; agents that have not
  enrolled yet (older versions) still work on the shared token.
- `per_agent`: the shared token only enrolls.
- `shared`: no per-agent keys (not recommended).

**Enrollment approval.** With `server.enrollment = "approval"` (what the
packaged `server.toml` sets), nobody gets a key until an administrator approves
it. Without the setting (`"open"`), the first installation to enroll a new
agent id gets its key at once; an id whose key was reset waits for approval
there too:

1. The agent asks with the shared token and a random proof of its own
   installation. The server records the request (`agent.enroll_requested` in
   the audit log, a warning in the server log, `tripvex_enrollments_pending`
   in /metrics) and answers 202. Meanwhile the shared token speaks for no
   agent: the agent keeps its alerts spooled.
2. An administrator checks the request (`tripvex-server agent pending`, or
   `GET /api/v1/enrollments`) and approves it (`tripvex-server agent approve
   <id>`, or the API). The key is tied to that installation's proof.
3. The agent asks again (every minute without a key, every ten minutes with
   a refused one), receives its key and delivers what it spooled.

An id that has a key is refused (409) to any other installation until its key is
reset; the server log then names the two commands to run, and
`tripvex_enrollments_refused_total{reason="taken"}` counts it. At most 1,000
requests per address (IPv6: per /64) and 10,000 in all wait at once; beyond
that the answer is 503 and the agent asks again later. Agents older than 0.3.0 log "unreadable enrollment
answer" while they wait, and then enroll normally.

### Limits per agent

One compromised or broken host must not fill the database or bury everyone
else's alerts. Each agent has an hourly budget, set in `[limits]` (0 = no
limit):

| Setting | Default | What |
|---|---|---|
| `incidents_per_hour` | 300 | New incidents, per agent |
| `bytes_per_hour` | 100000000 | Stored bytes, per agent |
| `new_hosts_incidents_per_hour` | 3000 | New incidents of all hosts together that share a source address and are on the shared token, or enrolled less than a day ago without an administrator's approval. Together they may also store ten times `bytes_per_hour` |

- Low, medium and info incidents may use half of a budget, high ones three
  quarters, critical ones all of it. Noise cannot keep a critical incident
  out.
- The evidence and action calls of an incident the server has are never
  refused for the number of incidents, and a repeated call costs nothing.
- A refused call is answered 429 with `Retry-After` and stored nowhere. The
  agent keeps it and sends it again, critical calls first. It keeps at most
  500 calls; beyond that it drops the least severe, oldest first, and reports
  how many (`agent.alerts_dropped`).
- For agents on the shared token the budget is per agent and source address:
  whoever holds the token can use any name, and must not use up the budget of
  the real host.
- The first refusal in an hour raises one `agent.flooding` incident (high)
  that names the host, or the address when the shared budget is used up.
- Behind a load balancer, set `trusted_proxies`. Otherwise every new host
  seems to have the balancer's address, and they all share one budget.

**Notifications take turns.** Each host's notifications wait in a line of
their own, and the lines take turns: while a notifier is too slow for all of
them, each host gets about one place every five minutes, so a host with a
thousand waiting delays the alerts of others by a few places, not by a
thousand. Alarms of the server itself go first. Nothing is dropped or merged,
and nothing waits for ever. A provider that answers 429 (or 503 with
`Retry-After`) is left alone for as long as it asks, at most 15 minutes at a
time, and this uses up none of the 15 attempts. Other notifiers carry on. If a
provider keeps refusing for a whole day, notifications older than a day are
given up and recorded as failed deliveries.

**Sizes.** Longer text is cut and ends in "…", and extra entries are left out.
A call is not refused for this. What is stored, shown and passed on is the cut
version.

| Field | Limit |
|---|---|
| Host name, OS, OS version, architecture, agent version | 255, 64, 128, 32, 64 characters |
| Summary | 500 characters |
| Findings | 200, the most severe first |
| Rule name | 64 of letters, digits, `.`, `_`, `-`; anything else is stored as `other` |
| Finding title, detail, key | 500, 4000, 1000 characters |
| Evidence | 40 entries; names 64, values 4000 characters |
| Next steps | 20 of 1000 characters |
| Sessions, processes, listeners | 200, 1000, 1000 |
| Command line, program path | 1000 characters |
| Partly watched paths in a heartbeat | 10 of 205 characters |
| Action: reason, blocked items, accounts | 2000 characters, 50, 100 (a longer account name than 255 bytes is left out) |

### Fleet brake

A sudoers change rolled out to every host looks the same on each of them as a
break-in. Without a brake, every armed host would cut itself off. So before
containing, an agent asks the server, and the server says no when both are
true:

- everything that calls for containment is a routine admin change, by the
  rules in `fleet_brake.rules` (default `account.admin_added`, `fim.sudoers`,
  `fim.authorized_keys`), and
- `max_hosts` (5) other hosts were already let through for such a change in
  the last `window_minutes` (60).

A held host still alerts, and stays connected. One critical incident per
window, `fleet.containment_held`, lists the held hosts and says what to do. It
is sent again as the list grows (at 2, 5, 10, 25, ... hosts), and each decision
is in the audit log as `fleet.brake`.

**Held hosts are not contained.** When this alarm comes, ask at once whether
someone made the change on purpose. If nobody did, it is an attack that is
spreading: cut the held hosts off yourself.

- An incident with any other critical finding is never held. Rules that show
  an attack (decoys, shells and other `proc.` rules, uid 0 accounts, cleared
  logs) cannot be put on the list.
- The rules are read from the incident as stored, not from the question.
- Only hosts that have had their own key for at least a day count towards
  `max_hosts`, each once. On a server where all agents use the shared token
  the brake therefore never holds anything.
- With `enrollment = "open"`, whoever has the shared token can enroll hosts
  that do not exist, and after a day these count too. Set
  `enrollment = "approval"`, and look through the Agents tab for hosts you do
  not know.
- It works without an AI provider, and is asked before one.
- It cannot help when the agent does not ask: with `response.ai_review =
  false`, or while the server cannot be reached.

## Other endpoints

| Path | What |
|---|---|
| `GET /healthz` | Process is up |
| `GET /readyz` | Database answers, takes writes and has room on its disk (503 otherwise); use for load balancers |
| `GET /metrics` | Prometheus; bearer `metrics_token` if set, otherwise an API key (any role) or the admin token. With `admin_networks` set and no `metrics_token`, those networks need no credential |

With `server.admin_networks` set, only those networks reach the dashboard,
the admin API and `/metrics` (anyone else gets 404). The agent endpoints,
`/healthz`, `/readyz`, `/api/v1/canary/aws` and the public false-alarm rate
answer every network.
| `GET /` | Dashboard |
| `POST /api/v1/canary/aws` | CloudTrail events for decoy AWS keys ([HONEYTOKENS.md](HONEYTOKENS.md)) |
| `GET /api/v1/public/false-alarm-rate` | Only with `publish_false_alarm_rate = true` |
