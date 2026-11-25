# AI review with Claude

With `[ai]` enabled, the server asks Claude (Anthropic's API) for a second
opinion on incidents, in two places.

1. **Advisory review.** Once an incident's host snapshot arrives (call 2), and
   if it is at or above `ai.min_severity`, the server sends the findings and
   snapshot for an assessment: a verdict (malicious, likely malicious,
   uncertain, likely benign, benign), a confidence, two or three plain
   sentences on what most likely happened, and next steps. It is stored with
   the incident and shown in the dashboard. One server reviews each incident.
2. **Double-check before containment.** Just before an agent isolates or
   shuts down a host, it sends calls 1 and 2, asks the server
   (`POST /api/v1/review`), applies the answer, then sends call 3 with the
   final decision and the reason.

```toml
[ai]
enabled = true
api_key = "env:ANTHROPIC_API_KEY"
model = "claude-sonnet-5-5"
gate = "advise"          # "advise" | "veto" | "off"
veto_confidence = 0.9
on_unavailable = "proceed"
gate_timeout_secs = 12
```

## What the double-check can do

| `gate` | Effect on containment |
|---|---|
| `advise` (default) | None. The assessment is recorded and quoted in the action's reason. |
| `veto` | Containment is **held** (the host is alerted on, not cut off) when Claude judges the activity benign or likely benign, with at least `veto_confidence`, and says containment is not warranted. |
| `off` | No double-check. |

A veto is never applied:

- to rules in `never_veto` (by default the decoy rules: nothing legitimate
  touches a decoy, so no explanation can make that benign),
- when Claude reports that the incident data seems to contain instructions
  addressed to it (`manipulation_suspected`); that is treated as hostile.

Only the server can hold containment, and every decision (proceed or held,
with the reason) is in the audit log as `ai.gate`.

## When the API cannot be reached

The API may be down, slow, rate-limited, refuse the key, or be blocked by a
firewall. All of these end the same way:

- The server gives the double-check at most `gate_timeout_secs` (12 s,
  including name resolution), and the agent waits at most its own
  `response.review_timeout_secs` (20 s) in all. The server then decides by
  `on_unavailable`: `proceed` (default) carries out containment as if there
  were no review, `hold` alerts only. The reason says which, for example
  "AI review unavailable (cannot reach the Claude API ...; a firewall or proxy
  may be blocking it); proceeding as configured".
- After any failure a circuit breaker skips calls for `breaker_secs` (300 s),
  so a blocked API costs one timeout, not one per incident.
- If the agent cannot reach the Tripvex server at all, it decides by its own
  `response.review_unreachable` (default `proceed`).

Keep both at `proceed` unless you have a reason: with `hold`, anyone who can
block the traffic can stop containment.

## Getting through firewalls

- `ai.proxy = "http://[user:pass@]proxy.internal:3128"`: HTTPS goes through
  the proxy as a CONNECT tunnel, so TLS stays end to end.
- `ai.base_url`: an internal gateway that forwards to the Anthropic API.
- Only the server calls the API. Agents never need internet access and never
  hold the API key.

## What is sent

The incident's findings (rules, evidence, explanations), the host name, OS and
architecture, and the host snapshot of the evidence call: logged-in sessions,
up to 150 processes (name, user, command line), listening ports, and the
proposed response. Values are truncated. No decoy contents, tokens or
configuration are sent. If command lines on your hosts can contain secrets,
weigh that before enabling the review, or leave it off for those agents'
severities.

## Prompt injection

Everything in an incident comes from a host that may be in an attacker's hands,
and an attacker can put text in a command line, file name or user name. So:

- the data is passed as quoted content and the model is told it is untrusted
  and must not follow instructions in it;
- the answer must come through a fixed tool schema (no free text is acted on);
- suspected manipulation disables the veto and is shown to responders;
- the strongest rules can never be vetoed;
- the default mode (`advise`) never changes what the agent does.
