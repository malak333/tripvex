# Security policy

Tripvex is security software that runs with full privileges on the machines it
protects. Please treat suspected vulnerabilities accordingly.

## Supported versions

| Version | Security fixes |
|---|---|
| The latest release | Yes |
| Anything older | No: upgrade. After 1.0, the last release of the previous minor version also gets fixes for critical problems, for three months after the next minor version came out |

Fixes come as a new release and are described in the
[changelog](CHANGELOG.md) under "Security" and in a GitHub security advisory.
"Watch" this repository (Custom, then Releases and Security alerts) to hear of
them. How to upgrade, and how versions fit together:
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

The Linux agent and the server are what production support means here. The
macOS and Windows agents are alpha; reports about them are welcome and fixed
with lower priority.

## Reporting

Do not open a public issue. Use GitHub's private vulnerability reporting on
this repository (Security tab, "Report a vulnerability"), or contact the
repository owner directly. Include the affected version, platform, and steps
to reproduce.

One person maintains Tripvex, in their own time. What you can expect:

| | Within |
|---|---|
| An answer that your report arrived | 7 days |
| A first judgement: confirmed or not, how serious | 14 days |
| A fix or a way to protect yourself, for a critical problem | 30 days, as the goal |
| The same for anything else | 90 days, as the goal |

If two weeks go by without an answer, write again: it was missed, not ignored.
Please keep the details to yourself until a fix is out, or for 90 days,
whichever comes first; if it needs longer, that will be agreed with you. You
are credited in the advisory unless you would rather not be. There is no paid
bounty.

## Verifying a release

Every file of a release from v0.5.0 on, and the server's container image, has
a signed statement of where it was built (a [GitHub artifact
attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations)):
that this repository's `ci.yml` workflow made exactly this file from exactly
this tag. There is no signing key that could be stolen: GitHub's identity for
the workflow run is what is signed with, and each signature is in a public log.

With the [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify tripvex-server_0.5.0_amd64.deb --repo malak333/tripvex \
  --signer-workflow malak333/tripvex/.github/workflows/ci.yml \
  --source-ref refs/tags/v0.5.0
```

`--source-ref` matters: without it, a genuine but old file passes for a new
one. It works the same for an installed `/usr/local/sbin/tripvex-agent`, which
is the released file unchanged, and for the image:

```bash
gh attestation verify oci://ghcr.io/malak333/tripvex-server:0.5.0 --repo malak333/tripvex \
  --source-ref refs/tags/v0.5.0
```

Without signing in to GitHub, download `tripvex-provenance.sigstore.json` from
the release too and add `--bundle tripvex-provenance.sigstore.json`. For a
machine without internet access, also fetch the trusted keys on one that has
it (`gh attestation trusted-root > trusted_root.jsonl`) and add
`--custom-trusted-root trusted_root.jsonl`.

`SHA256SUMS` alone shows only that a download is intact: it comes from the same
place as the files. `install.sh` checks both when `gh` is installed, and says
so when it could only check the checksum; `TRIPVEX_REQUIRE_ATTESTATION=1` makes
it refuse anything it cannot verify. The script itself comes from the `main`
branch over HTTPS and is not signed: to rely on nothing but the signature,
download the package, verify it as above and install it with `apt` or `dnf`.

From v0.5.0 on, published files and image tags are never replaced. If a checksum ever changes
for a version you already have, treat it as an attack and report it.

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
- **Address bans** (CrowdSec) use only the evidence that names an attacker's
  address, from agents with their own key that an administrator approved or
  that is a day old. Even an unprivileged user on a host can make its agent
  name an innocent address, so `never_ban`, private ranges, and the addresses
  operators and agents connect from are refused, `max_per_hour` caps the rest
  (half of it for one host), and every ban ends by itself. For the same reason
  a stolen agent key keeps the address it is used from off the ban list.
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
- Keep the configs in `/etc/tripvex` (or `C:\ProgramData\Tripvex`) readable
  by administrators only: `agent.toml` is created with mode 0600, and
  `server.toml` with 0640 for root and the server's own account. Prefer
  `file:` / `env:` secrets and systemd credentials.
- Use TLS between agents and the server, always
  ([GETTING-STARTED.md](docs/GETTING-STARTED.md) sets it up), and restrict
  who can reach the admin API. Run `tripvex-server audit verify` regularly.
