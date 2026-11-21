# Security policy

Excubitor is security software that runs with full privileges on the machines it
protects. Please treat suspected vulnerabilities accordingly.

## Reporting

Do not open a public issue. Use GitHub's private vulnerability reporting on
this repository (Security tab, "Report a vulnerability"), or contact the
repository owner directly. Include the affected version, platform, and steps
to reproduce.

## Scope of particular interest

- Anything that lets an unauthenticated party make an agent isolate or shut
  down a host, or suppress an alert.
- Bypasses of request authentication or replay protection on the server.
- Injection through agent-supplied data into the dashboard, notifications or
  firewall commands.
- Disclosure of tokens or notifier credentials.

## Operational guidance

- Rotate tokens by listing both old and new in `agent_tokens`, rolling the
  agents, then removing the old one.
- Keep `/etc/excubitor` (or `C:\ProgramData\Excubitor`) readable by administrators
  only.
- Put the server behind TLS and restrict who can reach the admin API.
