# Decoy credentials

Every agent plants decoy credentials on its host: fake AWS keys, an SSH private
key and database passwords, under names no tool loads by itself. Nothing
legitimate touches them, so reading, changing or deleting one is a critical
`honeytoken.tripped` incident on that host.

That only catches someone on the host. An attacker who copies the files and
uses them later, from somewhere else, is caught by **canaries**: decoys whose
use reports itself, wherever it happens. Each use raises a critical
`honeytoken.used_elsewhere` incident on the host the decoy was taken from,
with where it was used from.

## Canary hostnames

With `[canary] domain` set, agents also plant (once, never overwriting a real
file):

| File (Linux) | Contents | Used when the attacker... |
|---|---|---|
| `~root/.ssh/config.bak` | a `bastion-prod` host at `<token>.<domain>` | runs `ssh bastion-prod` |
| `~root/.git-credentials.bak` | `https://deploy-bot:<password>@<token>.<domain>` | clones or pushes |
| `~root/.config/prod-db.env.bak` | `DATABASE_URL=postgres://app_admin:<password>@<token>.<domain>:5432/production` | connects to the "database" |

Each `<token>` is 20 random characters, unique per file and host, and
registered with the server. Using the decoy makes the attacker's tools look the
name up and connect to it:

- **DNS:** delegate the domain to the Tripvex server's built-in DNS responder
  and the lookup alone raises the alarm, even if the attacker's network blocks
  the connection that follows.
- **HTTPS:** point a wildcard record for the domain at the server and the
  connection raises it, with the attacker's address, HTTP method, path and
  user agent. Canary hostnames never reach the API or the dashboard; they get a
  plain 404.

Pick a domain that does not look like Tripvex (an attacker who sees
`canary.tripvex-security.com` will not use it). Setup:

```toml
[canary]
domain = "cdn-assets.example.net"
dns_listen = "0.0.0.0:53"        # optional: authoritative DNS for the domain
dns_answer_ip = "203.0.113.10"   # this server's public address, so HTTPS follows
```

At your DNS provider, for the parent zone `example.net`:

```text
cdn-assets.example.net.     NS   ns1.cdn-assets.example.net.
ns1.cdn-assets.example.net. A    203.0.113.10
```

(or, HTTPS only: `*.cdn-assets.example.net. A 203.0.113.10`). Port 53 needs
`CAP_NET_BIND_SERVICE`: uncomment the two lines in the systemd unit. The
responder answers only for its own zone (REFUSED otherwise), sends small
answers (no amplification) and limits each source address to 200 queries a
minute. The address in a DNS hit is the recursive resolver that asked, not
necessarily the attacker.

## Decoy AWS keys

A fake AWS key cannot be detected when used: AWS rejects unknown keys before
logging anything. So use real keys with no permissions:

```bash
aws iam create-user --user-name svc-backup-prod
aws iam put-user-policy --user-name svc-backup-prod --policy-name deny-all \
  --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}'
aws iam create-access-key --user-name svc-backup-prod      # up to two keys per user
```

List them in the server config. Each agent is given one (the same agent always
gets the same key) and plants it in `~root/.aws/credentials.old`:

```toml
[canary]
aws_ingest_token = "file:/etc/tripvex/aws-ingest-token"
[[canary.aws_key]]
access_key_id = "AKIA..."
secret_access_key = "file:/etc/tripvex/aws-decoy-1"
```

Every call made with the key, even a refused one, is in CloudTrail. Forward
those events to `POST /api/v1/canary/aws` with the header
`Authorization: Bearer <aws_ingest_token>` (or `X-Tripvex-Canary-Token`), for
example with an EventBridge rule on `userIdentity.userName = svc-backup-prod`
and an API destination. The endpoint accepts an EventBridge event, a CloudTrail
log file (`{"Records": [...]}`) or a single record. Keys are shared by hosts
when there are more hosts than keys; the incident then names every host that
held the key. Create more users and keys for exact attribution.

## Watching the decoys

`GET /api/v1/decoys` lists every canary, where it is planted and how often it
was used. DNS tokens are shown shortened so the list cannot be used to forge
hits. `tripvex-agent uninstall` and package removal take every decoy back out.

Decoys of `[[honeytokens.extra]]` (Linux, extended profile) are reported by a
rule of their own, `honeytoken.touched`: root may read them, other accounts may
not. See [Decoys for other accounts](RULES.md#decoys-for-other-accounts).
