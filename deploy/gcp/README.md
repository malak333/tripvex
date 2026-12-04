# Tripvex server on Google Cloud (two servers, Cloud SQL, load balancer)

Two Compute Engine VMs in different zones run `tripvex-server` under the
packaged systemd unit. They sit behind a regional passthrough load balancer on
one static IP and share a Cloud SQL PostgreSQL database with a standby in a
second zone. Secrets live in Secret Manager, logs and metrics go to Cloud
Logging and Cloud Monitoring, and the alert policies in `alerts/` watch the
service. This is the "several servers, one PostgreSQL" row of
[docs/OPERATIONS.md](../../docs/OPERATIONS.md#4-choosing-storage-and-sizing).

Why VMs rather than Cloud Run: the servers work between requests (dead-man
switch, heartbeat flushes, notification delivery), and isolated hosts keep
only the server's resolved IPs reachable, so the address must never change.

## What runs where

| Piece | Value |
|---|---|
| Project | `my-gcp-project` (billing: "My Billing Account 1") |
| Region | `us-east4` |
| Network | `tvx-net`, subnet `tvx-subnet` 10.90.0.0/24 (Private Google Access), Cloud NAT `tvx-nat` for outbound (notifiers, identity providers, packages) |
| Servers | `tvx-server-a` (us-east4-a), `tvx-server-b` (us-east4-b): e2-small, Debian 12, Shielded VM, OS Login, no external IP, service account `tvx-server@` (log writer, metric writer, Cloud SQL client, accessor of the `tvx-*` secrets only) |
| Load balancer | forwarding rule `tvx-agents`: static `tvx-server-ip` = 203.0.113.10, tcp/8443 → backend service `tvx-servers` (instance groups `tvx-servers-a`, `tvx-servers-b`), health check `tvx-readyz` (HTTPS `/readyz`). Passthrough: the servers see client addresses, which `admin_networks` needs |
| Database | Cloud SQL `tvx-db`, PostgreSQL 17, `db-custom-1-3840`, REGIONAL (standby in another zone), private IP only, encrypted connections only, daily backups (14) and point-in-time recovery. Each server reaches it through the Cloud SQL Auth Proxy on 127.0.0.1:5432 (mutual TLS, IAM) |
| Secrets | Secret Manager `tvx-agent-token`, `tvx-admin-token`, `tvx-audit-key`, `tvx-agent-key-secret`, `tvx-metrics-token`, `tvx-db-url`, `tvx-tls-key`. `tripvex-secrets.service` copies them to `/etc/tripvex/secrets` (root, 0600) at boot; the server unit loads them as systemd credentials |
| Firewall | `tvx-allow-8443-agents`: tcp/8443 from anywhere (agents); `tvx-allow-8443-healthcheck`: the load balancer's checkers; `tvx-allow-ssh-iap`: tcp/22 from IAP only |
| Admin access | `admin_networks` in `server.toml`: the dashboard, admin API and `/metrics` answer only those addresses (and 127.0.0.1); everyone else gets 404 |
| Enrollment | `enrollment = "approval"`: a new agent, a key reset or a second host claiming an id waits for an administrator |
| TLS | a private CA (`ca.pem`); server certificate for the static IP and 127.0.0.1, 397 days |
| Monitoring | Ops Agent on each server: the journal to Cloud Logging, `/metrics` (with the metrics token) to Managed Service for Prometheus. Alert policies from `alerts/`, uptime check "Tripvex agent endpoint" from several regions. The hourly `audit chain head` lines are routed to the log bucket `tvx-audit-anchors` (400 days) |

The CA key, the server certificate and a copy of each secret stay on the
operator's machine (`~/tvx-gcp`, mode 0700; secrets in `~/tvx-gcp/prod`).

## Build it

```bash
P=my-gcp-project; R=us-east4
gcloud services enable compute.googleapis.com iap.googleapis.com sqladmin.googleapis.com \
    servicenetworking.googleapis.com secretmanager.googleapis.com monitoring.googleapis.com \
    logging.googleapis.com cloudresourcemanager.googleapis.com --project $P

# Network (tvx-net and tvx-subnet as before), NAT, private access to Cloud SQL.
gcloud compute networks subnets update tvx-subnet --project $P --region $R --enable-private-ip-google-access
gcloud compute routers create tvx-router --project $P --network tvx-net --region $R
gcloud compute routers nats create tvx-nat --project $P --router tvx-router --region $R \
    --auto-allocate-nat-external-ips --nat-all-subnet-ip-ranges
gcloud compute addresses create tvx-sql-range --project $P --global --purpose VPC_PEERING \
    --prefix-length 20 --addresses 10.91.0.0 --network tvx-net
gcloud services vpc-peerings connect --project $P --service servicenetworking.googleapis.com \
    --ranges tvx-sql-range --network tvx-net

# Database.
gcloud sql instances create tvx-db --project $P --database-version POSTGRES_17 --edition ENTERPRISE \
    --tier db-custom-1-3840 --region $R --availability-type REGIONAL \
    --network projects/$P/global/networks/tvx-net --no-assign-ip --ssl-mode ENCRYPTED_ONLY \
    --storage-type SSD --storage-size 10GB --storage-auto-increase --backup-start-time 07:00 \
    --enable-point-in-time-recovery --retained-backups-count 14 --deletion-protection \
    --maintenance-window-day SUN --maintenance-window-hour 8
gcloud sql databases create tripvex --instance tvx-db --project $P
gcloud sql users create tripvex --instance tvx-db --project $P --password "$(cat ~/tvx-gcp/prod/db.password)"

# Service account for the servers.
SA=tvx-server@$P.iam.gserviceaccount.com
gcloud iam service-accounts create tvx-server --project $P --display-name "Tripvex server VMs"
for r in roles/logging.logWriter roles/monitoring.metricWriter roles/cloudsql.client; do
  gcloud projects add-iam-policy-binding $P --member serviceAccount:$SA --role $r --condition None
done
```

Secrets (on the operator's machine; each from `openssl rand -hex 32`, except
the agent token the agents already use and the server's TLS key):

```bash
cd ~/tvx-gcp/prod && umask 077
printf 'postgres://tripvex:%s@127.0.0.1:5432/tripvex?sslmode=disable' "$(cat db.password)" > db.url
for pair in tvx-agent-token:agent.token tvx-admin-token:admin.token tvx-audit-key:audit.key \
    tvx-agent-key-secret:agent-key.secret tvx-metrics-token:metrics.token tvx-db-url:db.url tvx-tls-key:tls.key; do
  gcloud secrets create ${pair%%:*} --project $P --replication-policy user-managed --locations $R --data-file ${pair#*:}
  gcloud secrets add-iam-policy-binding ${pair%%:*} --project $P --member serviceAccount:$SA \
      --role roles/secretmanager.secretAccessor
done
```

Servers and load balancer:

```bash
for z in a b; do
  gcloud compute instances create tvx-server-$z --project $P --zone $R-$z --machine-type e2-small \
      --subnet tvx-subnet --no-address --tags tvx-server --labels app=tripvex,role=server \
      --image-family debian-12 --image-project debian-cloud --boot-disk-size 20GB --boot-disk-type pd-balanced \
      --shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring \
      --service-account $SA --scopes cloud-platform --metadata enable-oslogin=TRUE
  gcloud compute ssh tvx-server-$z --project $P --zone $R-$z --tunnel-through-iap --command \
      'curl -sSO https://dl.google.com/cloudagents/add-google-cloud-ops-agent-repo.sh && sudo bash add-google-cloud-ops-agent-repo.sh --also-install'
  gcloud compute instance-groups unmanaged create tvx-servers-$z --project $P --zone $R-$z
  gcloud compute instance-groups unmanaged add-instances tvx-servers-$z --project $P --zone $R-$z --instances tvx-server-$z
done
gcloud compute firewall-rules create tvx-allow-8443-agents --project $P --network tvx-net \
    --allow tcp:8443 --source-ranges 0.0.0.0/0 --target-tags tvx-server
gcloud compute firewall-rules create tvx-allow-8443-healthcheck --project $P --network tvx-net \
    --allow tcp:8443 --source-ranges 35.191.0.0/16,209.85.152.0/22,209.85.204.0/22 --target-tags tvx-server
gcloud compute health-checks create https tvx-readyz --project $P --region $R --port 8443 \
    --request-path /readyz --check-interval 5s --timeout 4s --healthy-threshold 2 --unhealthy-threshold 3
gcloud compute backend-services create tvx-servers --project $P --region $R --load-balancing-scheme EXTERNAL \
    --protocol TCP --health-checks tvx-readyz --health-checks-region $R
for z in a b; do
  gcloud compute backend-services add-backend tvx-servers --project $P --region $R \
      --instance-group tvx-servers-$z --instance-group-zone $R-$z
done
gcloud compute forwarding-rules create tvx-agents --project $P --region $R --load-balancing-scheme EXTERNAL \
    --address tvx-server-ip --ip-protocol TCP --ports 8443 --backend-service tvx-servers --backend-service-region $R
```

## Install and upgrade

Install from a release: download `tripvex-server-x86_64-unknown-linux-musl`
and `SHA256SUMS` from the GitHub release and check the hash. Then:

```bash
P=my-gcp-project PUBLIC_IP=203.0.113.10 INSTANCE=my-gcp-project:us-east4:tvx-db \
ADMIN_NETWORKS='"203.0.113.7/32"' deploy/gcp/deploy.sh ./tripvex-server-x86_64-unknown-linux-musl
```

`deploy.sh` renders `server.toml` and upgrades the servers one at a time. On
each, `install-server.sh` installs the config, certificate, secrets service,
Cloud SQL Auth Proxy (a pinned release, hash-checked), binary (keeping the
previous one as `tripvex-server.prev`) and Ops Agent config, restarts the
server and waits for `/readyz`. The first server to start on a new release
migrates the schema. Meanwhile the load balancer sends agents to the other.

Monitoring (idempotent; run it again once notifiers or directories are
configured, as Cloud Monitoring refuses policies on metrics it has never
received):

```bash
P=my-gcp-project PUBLIC_IP=203.0.113.10 ALERT_EMAIL=ops@example.com deploy/gcp/monitoring.sh
```

## Agents

```toml
[server]
urls = ["https://203.0.113.10:8443"]
token = "<agent token>"
ca_file = "/etc/tripvex/ca.pem"   # the private CA
```

A new agent waits for approval (an alert policy says when one does). On a
server VM:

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

## Secrets

Rotate one by adding a version in Secret Manager, then on each server in
turn: `sudo systemctl restart tripvex-secrets tripvex-server`.

- `tvx-agent-token`: add the new token as a second entry first (agents
  accept a list in `agent_tokens`), roll the agents, then drop the old one.
- `tvx-audit-key`: entries written under the old key no longer verify (see
  OPERATIONS.md). Export the log first.
- `tvx-agent-key-secret`: every agent's key changes; with
  `enrollment = "approval"` each one has to be approved again.

## Restore

- Database: Cloud SQL backups or point-in-time recovery to a new instance,
  then point `tvx-db-url` at it (or the proxy's `INSTANCE`) and restart the
  servers.
- A server: it holds no state. Recreate the VM, add it to its instance group
  and run `deploy.sh` for it.
- Rolling back a binary: `install -m 0755 /usr/bin/tripvex-server.prev /usr/bin/tripvex-server`
  and restart, as long as the schema version did not change
  ([OPERATIONS.md, upgrades](../../docs/OPERATIONS.md#6-upgrades)).

## Before December 2026

Until 2026-12-03 a single VM, `tvx-server`, ran the server on SQLite with the
admin port open to the operator's address only. It is stopped, not deleted;
its disk is in the snapshot `tvx-server-sqlite-final-20261203`. The new
database started empty: agents re-enrolled through approval.
