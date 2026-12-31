# Tripvex server on Google Cloud (one VM, SQLite)

One small Compute Engine VM runs `tripvex-server` under the packaged systemd
unit, with SQLite on its disk, built-in TLS and a reserved static IP. This is
the "one server, up to ~5,000 agents" row of
[docs/OPERATIONS.md](../../docs/OPERATIONS.md#4-choosing-storage-and-sizing):
about $17 a month. The production hardening is all here: secrets in Secret
Manager, a keyed audit log with external anchors, enrollment approval, the
admin API limited to the operator's networks, metrics and alerts.

What it does not have is a second server. If the VM or its zone fails, agents
spool their calls until it is rebuilt (it keeps nothing a backup does not),
and up to six hours of incidents and audit entries may be lost with the disk.
For more, move to PostgreSQL and two servers behind a load balancer (see
[Growing](#growing)).

Why a VM rather than Cloud Run: the server works between requests (dead-man
switch, heartbeat flushes, notification delivery), and isolated hosts keep
only the server's resolved IPs reachable, so its address must not change.

## What runs where

| Piece | Value |
|---|---|
| Project | `my-gcp-project` (billing: "My Billing Account 1") |
| Region / zone | `us-east4` / `us-east4-a` |
| Network | `tvx-net`, subnet `tvx-subnet` 10.90.0.0/24, nothing else on it |
| VM | `tvx-server-a`: e2-small, Debian 12, 20 GB pd-balanced, Shielded VM, OS Login, service account `tvx-server@` (log writer, metric writer, accessor of the `tvx-*` secrets, creator of backup objects). It cannot be deleted before its deletion protection is off, and its disk stays if it is deleted |
| Address | static `tvx-server-ip` = 203.0.113.10 on the VM |
| Firewall | `tvx-allow-8443-agents`: tcp/8443 from anywhere (agents); `tvx-allow-ssh-iap`: tcp/22 from IAP only |
| Admin access | `admin_networks` in `server.toml`: the dashboard, admin API and `/metrics` answer only those addresses (and 127.0.0.1); everyone else gets 404 |
| Enrollment | `enrollment = "approval"`: a new agent, a key reset or a second host claiming an id waits for an administrator |
| Secrets | Secret Manager `tvx-agent-token`, `tvx-admin-token`, `tvx-audit-key`, `tvx-agent-key-secret`, `tvx-metrics-token`, `tvx-tls-key`. `tripvex-secrets.service` copies them to `/etc/tripvex/secrets` (root, 0600) at boot; the server unit loads them as systemd credentials. `server.toml` holds none |
| TLS | a private CA (`ca.pem`); server certificate for the IP and 127.0.0.1, 397 days (to 2028-01-04). Only TLS 1.2 and 1.3 |
| Backups | `tripvex-backup.timer`: every six hours an online copy, gzipped, on the disk and in the bucket `tvx-backups-my-gcp-project`. Both keep the latest 3 and one a day for the 7 days before those, 10 at most. The VM can add objects to the bucket but not read, replace or delete them: the workflow `tvx-prune-backups` thins it out after each backup, with its own service account. What it deletes can be brought back for 7 days (soft delete), and nothing stays longer than 30 days. Snapshot schedule `tvx-daily`: the disk, daily, 7 kept |
| Monitoring | Ops Agent: the journal to Cloud Logging, `/metrics` (with the metrics token) to Managed Service for Prometheus. Alert policies from `alerts/`. Two uptime checks from several regions, every minute: "Tripvex agent endpoint" (`/healthz`: does it answer) and "Tripvex server ready" (`/readyz`: can it store alerts). The hourly `audit chain head` lines also go to the log bucket `tvx-audit-anchors` (400 days) |

The CA key, the server certificate and a copy of each secret stay on the
operator's machine (`~/tvx-gcp`, mode 0700; secrets in `~/tvx-gcp/prod`).

## Build it

```bash
P=my-gcp-project; R=us-east4; Z=us-east4-a
gcloud services enable compute.googleapis.com iap.googleapis.com secretmanager.googleapis.com \
    monitoring.googleapis.com logging.googleapis.com cloudresourcemanager.googleapis.com --project $P

gcloud compute networks create tvx-net --project $P --subnet-mode custom
gcloud compute networks subnets create tvx-subnet --project $P --network tvx-net --region $R --range 10.90.0.0/24
gcloud compute firewall-rules create tvx-allow-8443-agents --project $P --network tvx-net \
    --allow tcp:8443 --source-ranges 0.0.0.0/0 --target-tags tvx-server
gcloud compute firewall-rules create tvx-allow-ssh-iap --project $P --network tvx-net \
    --allow tcp:22 --source-ranges 35.235.240.0/20 --target-tags tvx-server
gcloud compute addresses create tvx-server-ip --project $P --region $R
IP=$(gcloud compute addresses describe tvx-server-ip --project $P --region $R --format 'value(address)')

SA=tvx-server@$P.iam.gserviceaccount.com
gcloud iam service-accounts create tvx-server --project $P --display-name "Tripvex server VMs"
for r in roles/logging.logWriter roles/monitoring.metricWriter; do
  gcloud projects add-iam-policy-binding $P --member serviceAccount:$SA --role $r --condition None
done

B=tvx-backups-$P
gcloud storage buckets create gs://$B --project $P --location $R --uniform-bucket-level-access --public-access-prevention
echo '{"rule":[{"action":{"type":"Delete"},"condition":{"age":30}}]}' > /tmp/lc.json
gcloud storage buckets update gs://$B --lifecycle-file /tmp/lc.json
gcloud storage buckets add-iam-policy-binding gs://$B --member serviceAccount:$SA --role roles/storage.objectCreator
P=$P R=$R deploy/gcp/backup-retention.sh --run    # at most 10 backups are kept; see below

gcloud compute instances create tvx-server-a --project $P --zone $Z --machine-type e2-small \
    --subnet tvx-subnet --address $IP --tags tvx-server --labels app=tripvex,role=server \
    --image-family debian-12 --image-project debian-cloud --boot-disk-size 20GB --boot-disk-type pd-balanced \
    --shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring \
    --deletion-protection --no-boot-disk-auto-delete \
    --service-account $SA --scopes cloud-platform --metadata enable-oslogin=TRUE
gcloud compute ssh tvx-server-a --project $P --zone $Z --tunnel-through-iap --command \
    'curl -sSO https://dl.google.com/cloudagents/add-google-cloud-ops-agent-repo.sh && sudo bash add-google-cloud-ops-agent-repo.sh --also-install'
gcloud compute resource-policies create snapshot-schedule tvx-daily --project $P --region $R \
    --daily-schedule --start-time 08:00 --max-retention-days 7 --on-source-disk-delete keep-auto-snapshots
gcloud compute disks add-resource-policies tvx-server-a --project $P --zone $Z --resource-policies tvx-daily
```

A VM that was made without the two deletion settings gets them while it runs:

```bash
gcloud compute instances update tvx-server-a --project $P --zone $Z --deletion-protection
gcloud compute instances set-disk-auto-delete tvx-server-a --project $P --zone $Z --disk tvx-server-a --no-auto-delete
```

To delete it on purpose, turn the first one off (`--no-deletion-protection`).
The disk then stays, with the database on it, until you delete it as well
(`gcloud compute disks delete`). The settings do not stop anyone from stopping
the VM, or from deleting the whole project.

Certificates (on the operator's machine; `server.ext` must keep the key
identifiers, which Python 3.13+ requires):

```bash
mkdir -p ~/tvx-gcp && chmod 700 ~/tvx-gcp && cd ~/tvx-gcp && umask 077
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 3650 -subj "/CN=Tripvex CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.pem
openssl ecparam -name prime256v1 -genkey -noout -out server.key
openssl req -new -key server.key -subj "/CN=$IP" -out server.csr
printf 'subjectAltName=IP:%s,IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n' "$IP" > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 397 -sha256 -extfile server.ext -out server.pem
```

Secrets (each from `openssl rand -hex 32`, except the agent token the agents
already use and the server's TLS key):

```bash
mkdir -p ~/tvx-gcp/prod && cd ~/tvx-gcp/prod && umask 077 && cp ../server.key tls.key
for pair in tvx-agent-token:agent.token tvx-admin-token:admin.token tvx-audit-key:audit.key \
    tvx-agent-key-secret:agent-key.secret tvx-metrics-token:metrics.token tvx-tls-key:tls.key; do
  gcloud secrets create ${pair%%:*} --project $P --replication-policy user-managed --locations $R --data-file ${pair#*:}
  gcloud secrets add-iam-policy-binding ${pair%%:*} --project $P --member serviceAccount:$SA \
      --role roles/secretmanager.secretAccessor
done
```

## Install and upgrade

Install from a release: download `tripvex-server-x86_64-unknown-linux-musl`
and `SHA256SUMS` from the GitHub release and check the hash. Then:

```bash
P=my-gcp-project PUBLIC_IP=203.0.113.10 ADMIN_NETWORKS='"203.0.113.7/32"' \
    deploy/gcp/deploy.sh ./tripvex-server-x86_64-unknown-linux-musl
```

`deploy.sh` renders `server.toml` and runs `install-server.sh` on the VM. On an
upgrade that first checks the new settings, then copies the database to
`/var/backups/tripvex` (owner-only, the last three are kept). If either fails it
stops, and the server keeps running as it was. Then it installs the config, certificate, secrets service, binary (keeping the
previous one as `tripvex-server.prev`), backup timer and Ops Agent config,
restarts the server (which migrates the schema) and waits for `/readyz`.
Agents spool their calls for the few seconds it is down.

Where alerts go: `deploy.sh` adds `~/tvx-gcp/notifiers.toml` (or the file in
`NOTIFIERS`) to `server.toml`, so that an upgrade keeps your notifiers. Without
it nobody is told about an attack; `deploy.sh` says so. For example, for the
phone app ntfy:

```toml
[[notifier]]
type = "ntfy"
min_severity = "critical"
also_rules = ["auth.guessed_login"]
url = "https://ntfy.sh/<a long random topic>"
```

(`also_rules` adds guessed SSH passwords to what is critical; see
[Which alerts go where](../../docs/OPERATIONS.md#which-alerts-go-where).)

Keep the file to yourself (`chmod 600`): it holds the notifiers' keys, and with
ntfy whoever knows the topic can read the alerts. Every type is listed in
[server.example.toml](../../crates/server/server.example.toml). After a deploy,
check it on the VM:

```bash
sudo tripvex-server test-notify --config /etc/tripvex/server.toml
```

Which backups the bucket keeps (idempotent). Without `--run` it sets up the
workflow and its service account and lists what it would delete, but deletes
and schedules nothing:

```bash
P=my-gcp-project deploy/gcp/backup-retention.sh
P=my-gcp-project deploy/gcp/backup-retention.sh --run
```

The bucket holds an eleventh backup for the 25 minutes between a backup and the
clean-up, and after a backup made by hand until the next clean-up. If the
clean-up stops working, backups pile up until the bucket's 30 days are over;
none is lost. `gcloud workflows executions list tvx-prune-backups` shows its
runs.

Monitoring (idempotent; run it again once notifiers or directories are
configured, as Cloud Monitoring refuses policies on metrics it has never
received). On a new server, make the first backup before that
(`sudo systemctl start tripvex-backup` on the VM), or you are told that one is
missing:

```bash
P=my-gcp-project PUBLIC_IP=203.0.113.10 ALERT_EMAIL=ops@example.com deploy/gcp/monitoring.sh
```

It ends by asking whether both uptime checks pass, and fails if they don't: a
check that fails while all is well cannot warn you. If you set this up with
0.8.0 or older, run it once more: until then the check of the agent endpoint
always failed, so nobody was told when agents could not reach a server that ran.
Run it again too when the VM was built anew or the bucket is another one. A
policy that exists keeps its query: the script says which ones to delete first.

What you are mailed about, besides agents that go offline, enrollments that wait
and notifications that do not get out:

| Mail | When | What to look at |
|---|---|---|
| the server cannot store alerts | `/readyz` fails for 2 minutes in two regions or more: the server is down, or its database takes no writes (disk full, read-only, hanging) | `journalctl -u tripvex-server`, `df -h /` |
| agent endpoint unreachable, the server is down | it does not answer from outside, or its metrics stop | the VM and its network |
| the server's disk is 80% full | less than 20% is free for 10 minutes, or no reading comes for an hour | `df -h /`, the Ops Agent |
| no new backup for 12 hours | nothing arrived in the bucket for 12 hours, whatever the reason | `journalctl -u tripvex-backup` |
| database backup failed | a backup run failed (at once) | the same |
| notification deliveries failed | the server gave up on an alert to a notifier (phone, Slack), usually after more than an hour of trying. It does not send that alert again: read it in the dashboard | `journalctl -u tripvex-server` (names the notifier and the incident), `sudo tripvex-server test-notify --config /etc/tripvex/server.toml` |

The first, third and fourth are mailed again every day while they last. The
backup warning looks at what arrives in the bucket, so it also comes when the VM
is gone. But it takes any upload for a backup: keep other files out of that
bucket, and do not run `tripvex-backup.timer` on a second server with the same
one.

## Agents

```toml
[server]
urls = ["https://203.0.113.10:8443"]
token = "<agent token>"
ca_file = "/etc/tripvex/ca.pem"   # the private CA
```

A new agent waits for approval (an alert policy says when one does). On the
VM:

```bash
sudo tripvex-server agent pending --config /etc/tripvex/server.toml
sudo tripvex-server agent approve <agent id> --config /etc/tripvex/server.toml
```

or `GET /api/v1/enrollments` and `POST /api/v1/enrollments/<id>/approve`
from an address in `admin_networks`. Agents pick their key up within ten
minutes and deliver what they spooled meanwhile.

From the operator's machine:

```bash
curl --cacert ~/tvx-gcp/ca.pem https://203.0.113.10:8443/readyz
curl --cacert ~/tvx-gcp/ca.pem -H "Authorization: Bearer $(cat ~/tvx-gcp/admin.token)" https://203.0.113.10:8443/api/v1/agents
```

A browser warns about the private CA: trust `ca.pem` on the operator's
machine, or use a domain name with a public certificate.

## Secrets

Rotate one by adding a version in Secret Manager, then on the VM:
`sudo systemctl restart tripvex-secrets tripvex-server`.

- `tvx-agent-token`: add the new token as a second entry first (agents
  accept a list in `agent_tokens`), roll the agents, then drop the old one.
- `tvx-audit-key`: entries written under the old key no longer verify (see
  OPERATIONS.md). Export the log first.
- `tvx-agent-key-secret`: every agent's key changes; with
  `enrollment = "approval"` each one has to be approved again.
- `tvx-tls-key` and `server.pem`: reissue before 2028-01-04.

## Restore

`tripvex-server restore` refuses while the server runs, checks the backup, and
keeps the database that was there under another name
([OPERATIONS.md, backups and restore](../../docs/OPERATIONS.md#5-backups-and-restore)).
Never copy a file over `tripvex.db` by hand: SQLite's leftover `-wal` file can
undo that or damage the database.

**From a backup.** The newest ones are on the VM in `/var/backups/tripvex`
(`tripvex-<time>.db.gz` every six hours, `before-upgrade-<time>.db`). For
when the VM or its disk is lost, the bucket has the six-hourly ones too, but
not the `before-upgrade` copies: before an upgrade,
`sudo systemctl start tripvex-backup.service` puts a current backup there. One
deleted from the bucket in the last 7 days can be brought back with
`gcloud storage restore`. Fetch one with operator credentials and copy it to
the VM:

```bash
gcloud storage cp gs://tvx-backups-my-gcp-project/tvx-server-a/<name>.db.gz .
gcloud compute scp <name>.db.gz tvx-server-a: --project $P --zone $Z --tunnel-through-iap
```

Then on the VM:

```bash
gunzip -k <name>.db.gz
sudo systemctl stop tripvex-backup.timer tripvex-server
sudo tripvex-server restore --from <name>.db --config /etc/tripvex/server.toml
sudo systemctl start tripvex-server tripvex-backup.timer
curl --cacert /etc/tripvex/tls/ca.pem https://127.0.0.1:8443/readyz
rm <name>.db <name>.db.gz    # the copies in your home directory hold everything the server knows
```

The audit key lives in systemd credentials, which are gone while the server is
stopped, so the restore says that the audit log does not record it. Note it in
your own log.

**From a snapshot.** Create a disk from it and a VM from that disk with the same
static IP, or attach it to the running VM, copy `tripvex.db` **and**
`tripvex.db-wal` (if it is there) into one directory, and restore from that
copy as above.

**A lost VM.** Its disk is still there, unless somebody deleted that too
(`gcloud compute disks list --project $P`). Create the VM on it, with everything
that was there:

```bash
P=my-gcp-project; R=us-east4; Z=us-east4-a
SA=tvx-server@$P.iam.gserviceaccount.com
IP=$(gcloud compute addresses describe tvx-server-ip --project $P --region $R --format 'value(address)')
gcloud compute instances create tvx-server-a --project $P --zone $Z --machine-type e2-small \
    --subnet tvx-subnet --address $IP --tags tvx-server --labels app=tripvex,role=server \
    --shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring --deletion-protection \
    --disk name=tvx-server-a,boot=yes,auto-delete=no \
    --service-account $SA --scopes cloud-platform --metadata enable-oslogin=TRUE
```

Then run `monitoring.sh` again: the disk warning goes by the VM's id, and a new
VM has a new one.

**A lost or damaged disk.**

1. Choose the backup to restore, and note its name:
   `gcloud storage ls -l gs://tvx-backups-$P/tvx-server-a/`. Not simply the newest
   one later on: the new server makes backups too, of its empty database.
2. If the damaged disk is still there, keep a copy:
   `gcloud compute disks snapshot tvx-server-a --project $P --zone $Z`. It may
   hold more than the last backup.
3. Delete the VM, if it is still there, and the disk. The new ones get their
   names:

   ```bash
   gcloud compute instances update tvx-server-a --project $P --zone $Z --no-deletion-protection
   gcloud compute instances delete tvx-server-a --project $P --zone $Z
   gcloud compute disks delete tvx-server-a --project $P --zone $Z
   ```

4. Build a new VM as [above](#build-it) (same name, same static IP), run
   `deploy.sh`, restore the backup you chose, and run `monitoring.sh` again.

**Somebody broke into the VM.** Whoever was root there could read every secret,
and could add backups to the bucket. So do the steps above with two changes:

- Before `deploy.sh`, replace every secret (see [Secrets](#secrets)) and the
  server's key and certificate. Every agent then has to be approved again.
- Restore a backup from before the break-in, and look through the API keys in it
  (`sudo tripvex-server api-key list --config /etc/tripvex/server.toml`).

**Rolling back an upgrade.** If the schema did not change (no new
`tripvex.db.before-v*` file in `/var/lib/tripvex-server`), only the binary goes
back:

```bash
sudo install -m 0755 /usr/bin/tripvex-server.prev /usr/bin/tripvex-server
sudo systemctl restart tripvex-server
```

If it did change, put the old database back first, with the new binary; what
happened since the upgrade is lost
([OPERATIONS.md, rolling back](../../docs/OPERATIONS.md#rolling-back)):

```bash
sudo systemctl stop tripvex-backup.timer tripvex-server
sudo sh -c 'ls /var/lib/tripvex-server/tripvex.db.before-v*'
sudo tripvex-server restore --from <that file> --config /etc/tripvex/server.toml
sudo install -m 0755 /usr/bin/tripvex-server.prev /usr/bin/tripvex-server
sudo systemctl start tripvex-server tripvex-backup.timer
```

If you added settings to `server.toml` that the old release does not know, take
them out first, or it refuses to start.

## Growing

For two servers in two regions, on a database that is in both, see
[deploy/gcp-ha](../gcp-ha/README.md): scripts that create such a setup for a
rehearsal, in a project of its own, run failure tests against it and delete it
again. Its guide names the main things that are missing for keeping it.

Within one region:

The server needs no change for more: set `database_url` to a PostgreSQL
database (Cloud SQL, or self-managed with a standby), run a second VM with
the same config in another zone, and put a regional passthrough load balancer
holding the static IP in front of both (health check: HTTPS `/readyz`). Keep
it a passthrough balancer, so `admin_networks` sees client addresses. That
layout ran here briefly in December 2026 at about $160 a month, most of it
for a Cloud SQL instance with a standby. With Cloud SQL, connect through the
Cloud SQL Auth Proxy: its server certificates name a DNS name ending in a
dot, which the server's TLS library does not accept.

## History

- Until 2026-12-03: one VM, `tvx-server`, on SQLite, with the admin port open
  to the operator's address only and the secrets in its config. Deleted.
- 2026-12-03 to 12-04: two servers, Cloud SQL with a standby, a load
  balancer. Replaced by this layout to save cost; its audit log (38 entries,
  verified) is archived on the operator's machine. Agents re-enrolled through
  approval each time.
