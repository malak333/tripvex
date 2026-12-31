# Your first Tripvex deployment

This guide takes you from nothing to one server and one protected machine,
and shows you a real alert. It assumes you can use a Linux shell and `sudo`,
not that you know security tooling. Allow about 45 minutes, and then two
weeks of looking at alerts before anything is ever cut off.

You'll need:

- A Linux machine for the **server** (a small VM is enough: 1 CPU, 1 GB of
  memory), reachable from your other machines on TCP port 8443. Use it for
  nothing else: whoever controls it controls every agent.
- One or more Linux machines to **protect**. Start with one that isn't
  critical. The Windows and macOS agents are alpha and only alert; try them
  later, on test machines.

Everything goes over HTTPS from the first step. The agent token and the
alerts would otherwise be readable by anyone on the network between the
machines.

## 1. Install the server

On the server machine:

```bash
curl -fsSL https://raw.githubusercontent.com/malak333/tripvex/main/install.sh | sudo sh -s -- server
```

The installer downloads the latest release, checks it against the published
checksums, and installs the `.deb` or `.rpm` package. If the GitHub CLI
(`gh`) is there, it also checks the signature that says who built the file;
[SECURITY.md](../SECURITY.md#verifying-a-release) shows how to do that
yourself. The server doesn't start yet: it needs a certificate and secrets.

## 2. Make a certificate

The server proves who it is with a certificate. If you already have one for
its name (from your company, or from Let's Encrypt), put the full chain and
the key where step 3 expects them and skip the rest of this step. Agents
trust public certificates without `--ca-file`.

Otherwise make your own small certificate authority (CA). It signs the
server's certificate, and the agents are told to trust it. Needs OpenSSL 1.1
or later. On the server machine, in a root shell (`sudo -i`):

```bash
# The name and the address your other machines use for this server.
NAME=tripvex.example.com
IP=192.0.2.10
```

Set both to your own values; if the server has no name in DNS, leave `NAME`
as it is and use the address in every URL below. Then:

```bash
umask 077
mkdir -p /root/tripvex-ca && cd /root/tripvex-ca

# The CA: a key, and a certificate that is good for ten years.
cat > ca.cnf <<EOF
[req]
prompt = no
distinguished_name = name
x509_extensions = ca
[name]
CN = Tripvex CA
[ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 3650 -config ca.cnf -out ca.pem

# The server's certificate, signed by the CA.
cat > server.ext <<EOF
subjectAltName = DNS:$NAME,IP:$IP,DNS:localhost,IP:127.0.0.1
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
EOF
openssl ecparam -name prime256v1 -genkey -noout -out server.key
openssl req -new -key server.key -subj "/CN=$NAME" -out server.csr
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -days 800 -sha256 -extfile server.ext -out server.pem
openssl verify -CAfile ca.pem server.pem
```

The last line must say `server.pem: OK`. Put the certificate where the
server can read it:

```bash
install -d -o root -g tripvex -m 0750 /etc/tripvex/tls
install -o root -g tripvex -m 0640 server.pem server.key /etc/tripvex/tls/
```

You now have two files that matter:

- **`ca.pem`** is not secret. Every agent gets a copy.
- **`ca.key`** is. Whoever has it can pretend to be your server. Move it off
  this machine, to your password manager for example, and delete it here:
  you need it again only to renew the certificate.

**Put the renewal in your calendar now**: the certificate runs out in 800
days, and then no agent can report. To renew it, bring `ca.key` back into
this folder, run the `openssl x509 -req ...` command and the second `install`
line above again, and take `ca.key` away. The server picks the new one up
within an hour; the agents need nothing. This shows the date:
`openssl x509 -enddate -noout -in /etc/tripvex/tls/server.pem`.

## 3. Give the server its secrets

Run this three times and keep each output in your password manager:

```bash
tripvex-server gen-token
```

Open the config with `sudoedit /etc/tripvex/server.toml`. Under `[server]`,
set these. Some are in the file already, some behind a `#` that you remove:

```toml
tls_cert = "/etc/tripvex/tls/server.pem"
tls_key = "/etc/tripvex/tls/server.key"

agent_tokens = ["<token 1>"]
agent_key_secret = "<token 2>"
audit_key = "<token 3>"
admin_token = ""

enrollment = "approval"
```

| Setting | What it's for |
| --- | --- |
| `agent_tokens` | A new agent shows it to ask to join. |
| `agent_key_secret` | Each agent's own key is derived from it. If you lose it, every agent has to join again. |
| `audit_key` | Protects the audit log from tampering. |
| `admin_token` | An emergency password. Empty: nobody has one; you make a named key below. |
| `enrollment` | `"approval"`: a machine that has the token still has to be let in by you. Without it, anyone who learns the token can add machines, or take the name of one of yours that has not joined yet. |

Check the file, then start the server:

```bash
sudo tripvex-server check-config --config /etc/tripvex/server.toml
sudo systemctl enable --now tripvex-server
curl --cacert /root/tripvex-ca/ca.pem https://localhost:8443/readyz
```

(The last one needs the root shell from step 2; without a CA of your own,
leave `--cacert` out and use the server's name.) If the server doesn't start,
`journalctl -u tripvex-server -n 30` says why.

Make a key to sign in with. Do this once the server runs, and as the
server's own account:

```bash
sudo -u tripvex tripvex-server api-key create --name "<your name>" --role admin
```

It is shown once: keep it in your password manager.

## 4. Open the dashboard

Your browser doesn't know your CA yet. Copy `ca.pem` to your own computer
and trust it there, or it warns you on every visit:

- **macOS:** `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.pem`
- **Windows**, as Administrator: `certutil -addstore Root ca.pem`
- **Linux:** in the browser's settings, under Certificates, Authorities, Import.
- **Firefox**, anywhere: Settings, Certificates, View Certificates,
  Authorities, Import.

Open `https://tripvex.example.com:8443/` (your name or address) and sign in
with the key. The dashboard is empty: no agents yet.

## 5. Protect a machine

Copy `ca.pem` to the machine to protect, for example with `scp`. There, in
the folder with `ca.pem` and in a root shell (`sudo -i`):

```bash
read -rs TRIPVEX_TOKEN && export TRIPVEX_TOKEN
```

It waits: paste token 1 and press Enter. Nothing is shown, and the token
doesn't end up in your shell history. Then:

```bash
curl -fsSL https://raw.githubusercontent.com/malak333/tripvex/main/install.sh \
  | sh -s -- agent --server https://tripvex.example.com:8443 --ca-file ca.pem
unset TRIPVEX_TOKEN
```

The agent now asks to join, and waits. **Let it in**, on the server:

```bash
sudo -u tripvex tripvex-server agent pending
sudo -u tripvex tripvex-server agent approve <agent id>
```

`pending` shows the machine's name, the address it asks from, and a request
number, which is also in the agent's own log
(`journalctl -u tripvex-agent | grep request`). Approve only what you just
installed yourself; anything else means that somebody has your token
(`agent reject <agent id>`, then change `agent_tokens`). The agent picks up its
key within a minute or two and appears in the dashboard's **Agents** tab as
"connected". What it saw before that is not lost: it is delivered then.

Running the same install command again later is the **upgrade**: it puts the
latest version in place and keeps `/etc/tripvex/agent.toml` as it is.

> **Windows and macOS** (alpha, alert only; test machines): on a Mac the same
> commands work. On Windows, download
> `tripvex-agent-x86_64-pc-windows-msvc.exe` from the
> [latest release](https://github.com/malak333/tripvex/releases/latest) and
> run it as Administrator with
> `install --server https://tripvex.example.com:8443 --ca-file ca.pem`, with
> the token in the environment variable `TRIPVEX_TOKEN`. What has been
> tested there: [PLATFORMS.md](PLATFORMS.md).

## 6. Send a test alert

On the protected machine:

```bash
sudo tripvex-agent test-alert
```

A test incident appears in the **Incidents** tab. It's labelled as a test,
and nothing on the machine changes.

## 7. Trip a real wire

When the agent started, it planted decoy credentials: files that look like
an AWS key, an SSH key and a database password list, which nothing
legitimate ever reads. Reading one is exactly what an attacker looking for
secrets does. Try it on the machine you just set up (not on one that is
armed: there it would be cut off):

```bash
sudo cat /root/.aws/credentials.bak
```

Within seconds a **critical** incident appears: which decoy was read, by
which program and user, the processes and sessions on the machine at that
moment, and what to do next. (That path is for Linux;
[RULES.md](RULES.md) lists the decoys and where they are.)

The incident says the response was **alert only**: a new machine is never cut
off, however bad the alert, until you arm it. Mark this one "true positive" in
the dashboard, since you did it.

## 8. Get alerts where you'll see them

Do this now, not after the first real one. Add a notifier to the server
config, for example Slack:

```toml
[[notifier]]
type = "slack"
min_severity = "high"
url = "https://hooks.slack.com/services/..."
```

Restart the server (`sudo systemctl restart tripvex-server`) and check it with
`sudo tripvex-server test-notify --config /etc/tripvex/server.toml`.
PagerDuty, Teams, Discord, Opsgenie, webhooks and more are listed in
[server.example.toml](../crates/server/server.example.toml).

Alerts below `min_severity` show only on the dashboard, with one exception: when
Tripvex isolates a host or shuts it down, you get a message whatever the
severity, as soon as the host's report reaches the server. You can also choose by
rule and by host: see
[Which alerts go where](OPERATIONS.md#which-alerts-go-where).

You also get a critical alert when a host has been silent for 15 minutes. If some
machines are not always on, such as laptops, [say so](OPERATIONS.md#hosts-that-go-quiet).

## 9. Watch for at least 14 days

An armed machine **isolates** itself on a critical finding: it can reach only
the Tripvex server until someone releases it. That's the point of Tripvex,
and it's why you first find out what your own work looks like to it.

For two weeks or more, including at least one round of system updates, one
restart and whatever runs once a week:

- Look at every incident and give it a verdict: "true positive" (an attack,
  or your own test), "benign" (allowed, and correctly reported) or "false
  positive".
- For the benign ones, add an exception in `/etc/tripvex/agent.toml`
  (`[allow]`) and restart the agent (`sudo systemctl restart tripvex-agent`).
  [RULES.md](RULES.md) lists every rule and what can be allowed.
- Pay most attention to the **critical** ones. Each would have cut the
  machine off.

[SOAK.md](SOAK.md) is the same thing done thoroughly, with a script that
adds it all up.

## 10. Arm it

When a machine had no critical alert that you can't explain, arm it, on that
machine:

```bash
sudo tripvex-agent arm
```

It first lists what would have cut this machine off so far, and asks. Nothing
arms by itself, however long you wait. Arm one machine, then a few, then the
rest; `sudo tripvex-agent disarm` goes back to alerts, for example before
unusual maintenance. If you want a rehearsal first, set `dry_run = true` under
`[response]`, restart the agent, then arm it: the dashboard shows "network
isolated (dry run)" where it would have acted. Set `dry_run = false` and
restart to act for real.

If a machine is ever isolated, investigate from its console, then press
**Release host** in the dashboard (or run `sudo tripvex-agent release` on it,
which lists what it will undo and asks).
Make sure today that you can get to its console without the network.

If cutting a machine off is never acceptable, set `action = "alert"` under
`[response]` and Tripvex only alerts. [RESPONSE.md](RESPONSE.md) covers every
option.

### The Tripvex server's own machine

You can run an agent there too, and should: it's worth attacking. But if that
machine cut itself off, every other machine would lose its server. An agent
that finds the Tripvex server on its own machine therefore only alerts, even
when armed. It can't recognise the other machines your server needs, such as
a separate database, load balancer or proxy: set `action = "alert"` there
yourself.

## Next steps

- **Back up** the server: the database (`tripvex-server backup --to <file>`),
  `/etc/tripvex` and your secrets. Do it before every upgrade too.
- Install the agent on the rest of your machines, by hand or with
  [Puppet](../examples/puppet/) or [Ansible](../examples/ansible/), and
  approve each one.
- Work through the [production guide](OPERATIONS.md): who can reach the
  dashboard (`admin_networks`), backups and monitoring.
- Read the [FAQ](FAQ.md), especially "Will it cut off my production
  servers?", and [what stays compatible](COMPATIBILITY.md) between versions.
