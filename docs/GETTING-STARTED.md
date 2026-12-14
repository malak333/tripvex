# Your first Tripvex deployment

This guide takes you from nothing to one server and one protected machine,
and shows you a real alert. It assumes you can use a Linux shell and `sudo`,
not that you know security tooling. Allow about 30 minutes.

You'll need:

- A Linux machine for the **server** (a small VM is enough: 1 CPU, 1 GB of
  memory), reachable from your other machines on TCP port 8443.
- One or more machines to **protect** (Linux, macOS or Windows). Start with
  one that isn't critical.

## 1. Install the server

On the server machine, as root:

```bash
curl -fsSL https://raw.githubusercontent.com/malak333/tripvex/main/install.sh | sh -s -- server
```

The installer downloads the latest release, checks it against the
published checksums, and installs the `.deb` or `.rpm` package. The server
doesn't start yet: it needs secrets first.

## 2. Give the server its secrets

Run this four times and keep each output somewhere safe (a password manager):

```bash
tripvex-server gen-token
```

Open the config with `sudoedit /etc/tripvex/server.toml` and set:

| Setting | Value | What it's for |
| --- | --- | --- |
| `agent_tokens` | `["<token 1>"]` | Agents use it to join. |
| `admin_token` | `"<token 2>"` | Your sign-in to the dashboard, for now. |
| `audit_key` | `"<token 3>"` | Protects the audit log from tampering. |
| `agent_key_secret` | `"<token 4>"` | Each agent's own key is derived from it. |

Check the file, then start the server:

```bash
sudo tripvex-server check-config --config /etc/tripvex/server.toml
sudo systemctl enable --now tripvex-server
```

Open `http://<server>:8443/` (or `https://` once you've set up TLS, see
below) and sign in with the admin token. The dashboard is empty: no agents
yet.

> For anything beyond a trial, turn on TLS (`tls_cert` and `tls_key`, or a
> reverse proxy) and replace the admin token with named API keys. The
> [production guide](OPERATIONS.md) walks through both, and
> [examples/small-fleet](../examples/small-fleet/) is a complete config.

## 3. Protect a machine

On the machine to protect, as root, with token 1 from step 2:

```bash
curl -fsSL https://raw.githubusercontent.com/malak333/tripvex/main/install.sh \
  | TRIPVEX_TOKEN=<token 1> sh -s -- agent --server http://<server>:8443
```

On Windows, download `tripvex-agent-x86_64-pc-windows-msvc.exe` from the
[latest release](https://github.com/malak333/tripvex/releases/latest), and in
an Administrator prompt run
`tripvex-agent install --server http://<server>:8443 --token <token 1>`.

Within a minute the machine appears in the dashboard's **Agents** tab as
"connected".

## 4. Send a test alert

On the protected machine:

```bash
sudo tripvex-agent test-alert
```

A test incident appears in the **Incidents** tab. It's labelled as a test,
and nothing on the machine changes.

## 5. Trip a real wire

When the agent started, it planted decoy credentials: files that look like
an AWS key, an SSH key and a database password list, which nothing
legitimate ever reads. Reading one is exactly what an attacker looking for
secrets does. Try it:

```bash
sudo cat /root/.aws/credentials.bak
```

Within seconds a **critical** incident appears: which decoy was read, by
which program and user, the processes and sessions on the machine at that
moment, and what to do next. (That path is for Linux; the server's
`GET /api/v1/decoys` lists every decoy and where it was planted.)

The incident says the response was **alert only**: for its first 14 days an
agent never cuts anything off, so you can see what it reports first. Mark
this one "true positive" in the dashboard, since you did it.

## 6. Decide what happens on a breach

After the alert-only period, a critical finding **isolates** the machine:
it can reach only the Tripvex server until someone releases it. That's the
point of Tripvex, but take it in steps:

1. **Weeks 1-2: watch.** Review every incident. Mark legitimate activity
   "benign" or "false positive", and allow-list it in
   `/etc/tripvex/agent.toml` (`[allow]`).
2. **Rehearse.** Set `dry_run = true` under `[response]`. The dashboard then
   shows "network isolated (dry run)" where it would have acted.
3. **Arm.** Set `dry_run = false`. If a machine is ever isolated, investigate
   from its console, then press **Release host** in the dashboard (or run
   `tripvex-agent release` on it).

If cutting a machine off is never acceptable, set `action = "alert"` and
Tripvex only alerts. [RESPONSE.md](RESPONSE.md) covers every option, and
[examples/alert-only-rollout](../examples/alert-only-rollout/agent.toml)
is this plan as a config file.

## 7. Get alerts where you'll see them

Add a notifier to the server config, for example Slack:

```toml
[[notifier]]
type = "slack"
min_severity = "high"
url = "https://hooks.slack.com/services/..."
```

Restart the server and check it with
`sudo tripvex-server test-notify --config /etc/tripvex/server.toml`.
PagerDuty, Teams, Discord, Opsgenie, webhooks and more are listed in
[server.example.toml](../crates/server/server.example.toml).

## Next steps

- Install the agent on the rest of your machines, by hand or with
  [Puppet](../examples/puppet/) or [Ansible](../examples/ansible/).
- Read the [FAQ](FAQ.md), especially "Will it cut off my production
  servers?".
- Before going to production, work through the
  [production guide](OPERATIONS.md): TLS, API keys, backups and monitoring.
