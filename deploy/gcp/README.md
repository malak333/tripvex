# Tripvex server on Google Cloud (one VM, SQLite)

One small Compute Engine VM runs `tripvex-server` under the packaged systemd
unit, with SQLite on its disk, built-in TLS and a reserved static IP. This is
the "one server, up to ~5,000 agents" row of
[docs/OPERATIONS.md](../../docs/OPERATIONS.md#4-choosing-storage-and-sizing).
Moving to Cloud SQL and several servers later is a config change
(`database_url`) plus a load balancer.

Why a VM rather than Cloud Run: the server works between requests (dead-man
switch, heartbeat flushes, notification delivery), isolated hosts keep only the
server's resolved IPs reachable, so its address must not change, and the
canary DNS responder needs UDP/53.

## What runs where

| Piece | Value |
|---|---|
| Project | `my-gcp-project` (billing: "My Billing Account 1") |
| Region / zone | `us-east4` / `us-east4-a` |
| Network | `tvx-net`, subnet `tvx-subnet` 10.90.0.0/24, nothing else on it |
| VM | `tvx-server`, e2-small, Debian 12, 20 GB pd-balanced, Shielded VM, no service account, OS Login |
| Address | static `tvx-server-ip` = 203.0.113.10 |
| Firewall | `tvx-allow-8443-home`: tcp/8443 from the operator's public IP only; `tvx-allow-ssh-iap`: tcp/22 from IAP (35.235.240.0/20) only |
| TLS | a private CA (`ca.pem`); server certificate for the IP, 397 days |
| Backups | `tripvex-backup.timer`: daily online copy to `/var/backups/tripvex`, 14 kept; snapshot schedule `tvx-daily`: the disk, daily, 7 kept |

Secrets stay off the repository: the CA key, the server key, the admin and agent
tokens and the rendered `server.toml` are kept on the operator's machine
(`~/tvx-gcp`, mode 0700) and in `/etc/tripvex` on the VM (root:tripvex, 0640).

## Build it

```bash
P=my-gcp-project; R=us-east4; Z=us-east4-a; HOME_IP=$(curl -s https://api.ipify.org)
gcloud projects create $P --name=Tripvex
gcloud billing projects link $P --billing-account=<account id>
gcloud services enable compute.googleapis.com iap.googleapis.com --project $P

gcloud compute networks create tvx-net --project $P --subnet-mode=custom
gcloud compute networks subnets create tvx-subnet --project $P --network tvx-net --region $R --range 10.90.0.0/24
gcloud compute firewall-rules create tvx-allow-8443-home --project $P --network tvx-net \
    --allow tcp:8443 --source-ranges $HOME_IP/32 --target-tags tvx-server
gcloud compute firewall-rules create tvx-allow-ssh-iap --project $P --network tvx-net \
    --allow tcp:22 --source-ranges 35.235.240.0/20 --target-tags tvx-server
gcloud compute addresses create tvx-server-ip --project $P --region $R
IP=$(gcloud compute addresses describe tvx-server-ip --project $P --region $R --format='value(address)')

gcloud compute instances create tvx-server --project $P --zone $Z --machine-type e2-small \
    --subnet tvx-subnet --address $IP --tags tvx-server --labels app=tripvex \
    --image-family debian-12 --image-project debian-cloud --boot-disk-size 20GB --boot-disk-type pd-balanced \
    --shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring \
    --no-service-account --no-scopes --metadata enable-oslogin=TRUE

gcloud compute resource-policies create snapshot-schedule tvx-daily --project $P --region $R \
    --daily-schedule --start-time 08:00 --max-retention-days 7 --on-source-disk-delete keep-auto-snapshots
gcloud compute disks add-resource-policies tvx-server --project $P --zone $Z --resource-policies tvx-daily
```

Certificates and tokens (on the operator's machine):

```bash
mkdir -p ~/tvx-gcp && chmod 700 ~/tvx-gcp && cd ~/tvx-gcp && umask 077
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 3650 -subj "/CN=Tripvex CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.pem
openssl ecparam -name prime256v1 -genkey -noout -out server.key
openssl req -new -key server.key -subj "/CN=$IP" -out server.csr
# Key identifiers too: Python 3.13+ (the lab's checks) rejects a certificate without them.
printf 'subjectAltName=IP:%s,IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n' "$IP" > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 397 -sha256 -extfile server.ext -out server.pem
openssl rand -hex 32 > admin.token; openssl rand -hex 32 > agent.token
```

`server.toml` (validate with `tripvex-server check-config` before uploading):

```toml
[server]
listen = "0.0.0.0:8443"
db_path = "/var/lib/tripvex-server/tripvex.db"
agent_tokens = ["<agent.token>"]
admin_token = "<admin.token>"
tls_cert = "/etc/tripvex/tls/server.pem"
tls_key = "/etc/tripvex/tls/server.key"
public_url = "https://<IP>:8443"
log_format = "json"
```

Install, and later upgrade, with the same two steps. Build an x86_64 musl
`tripvex-server` first (`docker build --target binaries --output dist .`):

```bash
G=(--project $P --zone $Z --tunnel-through-iap)
gcloud compute ssh tvx-server "${G[@]}" --command 'rm -rf ~/tvxup && mkdir ~/tvxup'
gcloud compute scp "${G[@]}" dist/tripvex-server ~/tvx-gcp/{server.toml,server.pem,server.key} \
    packaging/tripvex-server.{service,sysusers} deploy/gcp/{tripvex-backup.service,tripvex-backup.timer,install-server.sh} \
    tvx-server:tvxup/
gcloud compute ssh tvx-server "${G[@]}" --command \
    'sudo rm -rf /tmp/tvx && sudo mv ~/tvxup /tmp/tvx && sudo chown -R root:root /tmp/tvx && sudo sh /tmp/tvx/install-server.sh'
```

`install-server.sh` installs the account, config, certificate, binary (keeping
the previous one as `tripvex-server.prev`), unit and backup timer, runs
`migrate`, restarts the server and waits for `/readyz`.

## Agents

```toml
[server]
urls = ["https://<IP>:8443"]
token = "<agent.token>"
ca_file = "/etc/tripvex/ca.pem"   # the private CA
```

Every agent's public address must be allowed on tcp/8443
(`gcloud compute firewall-rules update tvx-allow-8443-home --source-ranges ...`).
The dashboard is on the same port, so the firewall is also what keeps it off
the open internet; before opening 8443 more widely, put the dashboard behind
IAP or a VPN and turn off `admin_token` in favour of named API keys.

To check from the operator's machine:

```bash
curl --cacert ~/tvx-gcp/ca.pem https://$IP:8443/readyz
curl --cacert ~/tvx-gcp/ca.pem -H "Authorization: Bearer $(cat ~/tvx-gcp/admin.token)" https://$IP:8443/api/v1/agents
```

A browser will warn about the private CA. Trust `ca.pem` on the operator's
machine, or use a domain name with a public certificate (Let's Encrypt) and
drop `ca_file` from the agents.

## Restore

- From the daily copy: `systemctl stop tripvex-server`, copy
  `/var/backups/tripvex/tripvex-<date>.db` to `/var/lib/tripvex-server/tripvex.db`
  (owner tripvex, mode 0600), start the server.
- From a snapshot: create a disk from it and a VM from that disk with the same
  static IP, or attach it to the running VM and copy the database out.
- Rolling back a binary: `install -m 0755 /usr/bin/tripvex-server.prev /usr/bin/tripvex-server`
  and restart, as long as the schema version did not change
  ([OPERATIONS.md, upgrades](../../docs/OPERATIONS.md#6-upgrades)).
