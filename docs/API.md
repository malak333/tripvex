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
- **respond**: record verdicts, restore accounts an incident disabled.
- **audit**: read, export and verify the audit log.
- **manage**: API keys, agent key resets.

`server.admin_token`, if set, is a break-glass admin credential; each use is
audited. After 20 failed sign-ins in a minute an address gets HTTP 429 until
the minute is over. Failed sign-ins and refused actions are audited.

## Admin endpoints

| Method and path | Permission | What |
|---|---|---|
| `GET /api/v1/whoami` | read | Your identity, role and permissions |
| `GET /api/v1/incidents` | read | Newest first. Query: `limit`, `agent`, `min_severity`, `group`, `verdict` (`unreviewed` or a verdict), `before` (the `next` cursor of the previous page) |
| `GET /api/v1/incidents/{id}` | read | Calls, notifications, AI reviews, directory and fleet lockouts, group |
| `POST /api/v1/incidents/{id}/verdict` | respond | `{"verdict": "true_positive" \| "benign" \| "false_positive" \| "undetermined", "note": "...", "apply_to_group": false}` |
| `POST /api/v1/incidents/{id}/restore-accounts` | respond | Re-enable every account this incident disabled (directories and fleet) |
| `GET /api/v1/groups` | read | Attacks seen on several hosts (`min_hosts`, default 2) |
| `GET /api/v1/groups/{id}` | read | Hosts and incidents of one group |
| `GET /api/v1/agents` | read | Paged (`limit`, `after`, `status`), with counts per status |
| `POST /api/v1/agents/{id}/block` | manage | Shut a compromised agent out until its key is reset. Rotate `agent_tokens` too: the shared token can still enroll new ids |
| `POST /api/v1/agents/{id}/reset-key` | manage | Invalidate an agent's key so it enrolls again |
| `GET /api/v1/decoys` | read | Planted canary decoys and how often each was used |
| `GET /api/v1/stats/false-alarms` | read | False-alarm report (`days`, default 90) |
| `GET /api/v1/audit` | audit | Entries oldest first: `after` (seq), `limit`, `since`, `action` (exact or prefix like `directory`), `actor`, `newest=true` (the last `limit` entries), `format=ndjson` |
| `GET /api/v1/audit/verify` | audit | Re-computes the hash chain |
| `GET /api/v1/keys` | manage | API keys (never the secrets) |
| `POST /api/v1/keys` | manage | `{"name": "...", "role": "...", "expires_days": 0}`; the answer holds the token, once |
| `DELETE /api/v1/keys/{id}` | manage | Revoke |

Reading the audit log is itself audited. With `server.audit_reads = true`,
viewing an incident's details is audited too.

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

**Publishing it.** With `publish_false_alarm_rate = true` the same aggregate
is served without authentication at `GET /api/v1/public/false-alarm-rate`
(window at least 7 days, cached for 5 minutes, no host names or incident
details), for a status or trust page. Prometheus gets
`tripvex_false_alarm_ratio{rule=...}` and `tripvex_review_coverage_ratio`
over the last 30 days.

## Agent endpoints

Agents sign every request: HMAC-SHA256 over `"<unix time>.<body>"` in
`X-Tripvex-Signature`, with the time in `X-Tripvex-Timestamp` (10 minutes of
clock skew allowed). The key is either:

- the agent's **own key** (header `X-Tripvex-Agent: <agent id>`), or
- a **shared token** from `agent_tokens` (header `Authorization: Bearer`),
  used to enroll.

| Method and path | What |
|---|---|
| `POST /api/v1/enroll` | Shared token. `{"agent": {...}}` returns `{"agent_id", "key"}` once per agent id; 409 if the id already has a key |
| `POST /api/v1/events` | One of the three calls of an incident |
| `POST /api/v1/heartbeat` | Liveness; the answer may carry signed `commands` (fleet lockout) |
| `POST /api/v1/review` | Ask for the AI double-check before containment |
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

## Other endpoints

| Path | What |
|---|---|
| `GET /healthz` | Process is up |
| `GET /readyz` | Database answers (503 otherwise); use for load balancers |
| `GET /metrics` | Prometheus; `metrics_token` if set |
| `GET /` | Dashboard |
| `POST /api/v1/canary/aws` | CloudTrail events for decoy AWS keys ([HONEYTOKENS.md](HONEYTOKENS.md)) |
| `GET /api/v1/public/false-alarm-rate` | Only with `publish_false_alarm_rate = true` |
