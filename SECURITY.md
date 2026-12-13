# Security policy

Tripvex is security software that runs with full privileges on the machines it
protects. Please treat suspected vulnerabilities accordingly.

## Reporting

Do not open a public issue. Use GitHub's private vulnerability reporting on
this repository (Security tab, "Report a vulnerability"), or contact the
repository owner directly. Include the affected version, platform, and steps
to reproduce.

## Scope of particular interest

- Anything that lets an unauthenticated party, or one host, make an agent
  isolate or shut down a host, lock an account, or suppress an alert (for
  example by speaking for another agent).
- Bypasses of request authentication, per-agent identity binding, replay
  protection, API key roles or the sign-in throttle.
- Forging or silently editing the audit log so that `audit verify` passes.
- Injection through agent-supplied data into the dashboard, notifications,
  firewall commands, LDAP filters or the AI reviewer's decisions.
- Making the canary DNS responder useful for amplification or making the
  server raise decoy incidents for decoys that were not used.
- Disclosure of tokens, keys, notifier or identity-provider credentials.

## Design notes

- **Agents** enroll with a shared token and then use their own key, derived
  from `agent_key_secret`. With `enrollment = "approval"` the key is only
  issued to the installation (identified by a random proof it keeps) that
  an administrator approved. The server takes the agent's identity from the key;
  a body naming another agent is refused, and an enrolled id cannot be claimed
  again without an admin reset. Commands to agents (fleet lockout) are signed
  with the agent's key and only sent to agents that use one.
- **People** use API keys (`tvx_<id>_<secret>`, only a SHA-256 hash stored)
  with a role. `admin_token` is break-glass; every use is audited.
- **Audit log**: each entry carries the HMAC (`audit_key`) of the previous
  entry's hash and its own content. Keep `audit_key` outside the database so
  database access alone cannot rewrite history; keep the hourly
  `audit chain head` log lines in an external log store as anchors.
- **Directory and fleet lockouts** are limited by `protect`, `max_per_hour`,
  the agents' own `never_lock` lists and, never, root / uid 0 / Administrator.
- **Release from the dashboard** needs the `respond` permission, is audited
  (`host.release.requested`, then the host's `host.release` report), reaches
  only the incident's own host, signed with that host's key, and can be
  turned off per host with `response.remote_release = false`.
- **AI review**: incident data is untrusted and given to the model as data;
  answers come through a fixed schema; a veto never applies to decoy rules or
  when the model suspects manipulation; the default mode never changes what
  agents do; an unreachable API never blocks containment unless configured.

## Operational guidance

- Use per-agent keys (`agent_auth = "mixed"` or `"per_agent"`), set
  `agent_key_secret` and `audit_key`, leave `admin_token` empty and give
  people named API keys with the smallest role that works.
- Set `enrollment = "approval"` so no host gets an agent id's key without
  an administrator's approval, and `admin_networks` so only your own
  networks reach the dashboard and admin API.
- Rotate the enrollment token by listing old and new in `agent_tokens`,
  rolling the agents, then removing the old one. Reset an agent's key
  (`tripvex-server agent-key reset <id>`) if its host may have leaked it.
- Keep `/etc/tripvex` (or `C:\ProgramData\Tripvex`) readable by
  administrators only; the packages create it with mode 0700 and the configs
  with 0600. Prefer `file:` / `env:` secrets and systemd credentials.
- Put the server behind TLS and restrict who can reach the admin API. Run
  `tripvex-server audit verify` regularly.
