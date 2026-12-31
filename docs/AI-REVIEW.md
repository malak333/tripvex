# AI review with Claude or ChatGPT

With AI analysis on, the server asks Claude (Anthropic's API) or ChatGPT
(OpenAI's API) for a second opinion on incidents, in two places (and a third
on request).

1. **Advisory review.** Once an incident's host snapshot arrives (call 2), and
   if it is at or above `ai.min_severity`, the server sends the findings and
   snapshot for an assessment: a verdict (malicious, likely malicious,
   uncertain, likely benign, benign), a confidence, two or three plain
   sentences on what most likely happened, the MITRE ATT&CK techniques it
   matches, what else may be affected, and next steps. When the incident is
   part of a cross-host group (the same activity on several hosts), the
   group's hosts are included so the model judges the wider attack. It is
   stored with the incident and shown in the dashboard. One server reviews
   each incident.
2. **Double-check before containment.** Just before an agent isolates or
   shuts down a host, it sends calls 1 and 2, asks the server
   (`POST /api/v1/review`), applies the answer, then sends call 3 with the
   final decision and the reason.

3. **Analysis on request.** A responder (or admin) can press *Analyze with
   …* in an incident's detail view, or call
   `POST /api/v1/incidents/{id}/analyze`, to analyze any incident (whatever
   its severity) or analyze it again. At most 30 per person per hour.

## Turning it on from the dashboard

An administrator opens the **AI analysis** tab, picks *Claude (Anthropic)*
or *ChatGPT (OpenAI)*, pastes an API key, optionally names a model (blank:
`claude-sonnet-5-5` or `gpt-5`), and presses *Save*. *Test connection* sends
a made-up incident to check the key and model. Every server picks the change
up within 10 seconds; no restart is needed.

- The key is stored in the database (`settings` table) and never sent back:
  the dashboard and API show only its last four characters. Anyone who can
  read the database can read it, as with the other secrets kept there.
- Saved settings override `enabled`, `provider`, `api_key` and `model` from
  the configuration file. Everything else in `[ai]` (`min_severity`, `gate`,
  `proxy`, timeouts, ...) still comes from the file. *Remove saved settings*
  goes back to the file.
- Changes, tests and analyses on request are in the audit log
  (`ai.settings.update`, `ai.settings.remove`, `ai.settings.test`,
  `ai.analyze`); the key is not.

## Or in the configuration file

```toml
[ai]
enabled = true
provider = "anthropic"   # or "openai"
api_key = "env:ANTHROPIC_API_KEY"   # or "env:OPENAI_API_KEY"
model = "claude-sonnet-5-5"         # blank: the provider's default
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
- With several servers in `server.urls`, one that is not there gets 2 seconds,
  then the next one is asked, all within `review_timeout_secs`. One that stops
  answering in the middle of the review can use up that time.
- If the agent cannot reach the Tripvex server at all, it decides by its own
  `response.review_unreachable` (default `proceed`).

Keep both at `proceed` unless you have a reason: with `hold`, anyone who can
block the traffic can stop containment.

## Getting through firewalls

- `ai.proxy = "http://[user:pass@]proxy.internal:3128"`: HTTPS goes through
  the proxy as a CONNECT tunnel, so TLS stays end to end.
- `ai.base_url`: an internal gateway that forwards to the provider's API
  (Anthropic `/v1/messages`, or OpenAI `/v1/chat/completions`). It is used
  for the provider set in the file; a key saved from the dashboard for the
  other provider goes to that provider's public API.
- Only the server calls the API. Agents never need internet access and never
  hold the API key.

## What is sent

The incident's findings (rules, evidence, explanations), the host name, OS and
architecture, and the host snapshot of the evidence call: logged-in sessions,
up to 150 processes (name, user, command line), listening ports, and the
proposed response; for a grouped attack, the other hosts' names, severities,
responses and verdicts. Values are truncated. No decoy contents, tokens or
configuration are sent. Of a changed file the provider gets what changed in words
(the number of lines, which SSH key, whose password), not the lines themselves,
unless you set `send_file_lines = true` under `[ai]`: they say more about whether a
change is harmless, and more about your hosts. If command lines on your hosts can contain secrets,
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
