#!/bin/sh
# Install or upgrade tripvex-server on one of the Debian 12 server VMs (run as
# root on the VM). deploy.sh uploads these to /tmp/tvx first:
#   tripvex-server  server.toml  server.pem  ca.pem
#   tripvex-server.service  tripvex-server.sysusers  tripvex-server-gcp.conf
#   tripvex-secrets.service  fetch-secrets.sh  ops-agent.yaml  cloud-sql-proxy.service
# Idempotent: re-running it with a new binary is an upgrade. The first server
# to start on a new release migrates the schema (serialised, once).
set -eu
S=/tmp/tvx
cd "$S"

install -m 0644 tripvex-server.sysusers /usr/lib/sysusers.d/tripvex-server.conf
systemd-sysusers
install -d -m 0750 -o root -g tripvex /etc/tripvex /etc/tripvex/tls
install -m 0640 -o root -g tripvex server.toml /etc/tripvex/server.toml
install -m 0644 -o root -g tripvex server.pem  /etc/tripvex/tls/server.pem
install -m 0644 -o root -g tripvex ca.pem      /etc/tripvex/tls/ca.pem
rm -f /etc/tripvex/tls/server.key

# Cloud SQL Auth Proxy: a pinned release, checked against its published hash.
PROXY_VERSION=v2.28.2
PROXY_SHA256=e7270ee200aa080fe75f435bc2ccea45b018b5a68c9540f4e8c4b312e767cf48
if ! echo "$PROXY_SHA256  /usr/local/bin/cloud-sql-proxy" | sha256sum -c --status 2>/dev/null; then
  curl -fsSL -o /tmp/cloud-sql-proxy \
    "https://storage.googleapis.com/cloud-sql-connectors/cloud-sql-proxy/$PROXY_VERSION/cloud-sql-proxy.linux.amd64"
  echo "$PROXY_SHA256  /tmp/cloud-sql-proxy" | sha256sum -c -
  install -m 0755 /tmp/cloud-sql-proxy /usr/local/bin/cloud-sql-proxy
  rm -f /tmp/cloud-sql-proxy
fi
install -m 0644 cloud-sql-proxy.service /etc/systemd/system/cloud-sql-proxy.service

# Secrets: from Secret Manager, before the server starts.
install -m 0755 fetch-secrets.sh /usr/local/sbin/tripvex-fetch-secrets
install -m 0644 tripvex-secrets.service /etc/systemd/system/tripvex-secrets.service
install -m 0644 tripvex-server.service /etc/systemd/system/tripvex-server.service
install -d -m 0755 /etc/systemd/system/tripvex-server.service.d
install -m 0644 tripvex-server-gcp.conf /etc/systemd/system/tripvex-server.service.d/gcp.conf
systemctl daemon-reload
systemctl enable tripvex-secrets.service cloud-sql-proxy.service
systemctl restart tripvex-secrets.service cloud-sql-proxy.service
for i in $(seq 1 30); do curl -fs -m 2 http://127.0.0.1:9090/readiness >/dev/null && break; sleep 1; done

# Binary: keep the previous one for a rollback.
[ -f /usr/bin/tripvex-server ] && cp -p /usr/bin/tripvex-server /usr/bin/tripvex-server.prev
install -m 0755 tripvex-server /usr/bin/tripvex-server.new
mv /usr/bin/tripvex-server.new /usr/bin/tripvex-server
/usr/bin/tripvex-server version

systemctl enable tripvex-server
systemctl restart tripvex-server
for i in $(seq 1 60); do
  systemctl is-active -q tripvex-server && curl -fs --cacert /etc/tripvex/tls/ca.pem -m 3 https://127.0.0.1:8443/readyz >/dev/null && break
  sleep 1
done
systemctl is-active tripvex-server
curl -fs --cacert /etc/tripvex/tls/ca.pem -m 3 https://127.0.0.1:8443/readyz && echo

# Ops Agent (installed once by deploy.sh): logs and metrics.
if [ -d /etc/google-cloud-ops-agent ]; then
  install -m 0644 ops-agent.yaml /etc/google-cloud-ops-agent/config.yaml
  systemctl restart google-cloud-ops-agent
fi
rm -rf "$S"
