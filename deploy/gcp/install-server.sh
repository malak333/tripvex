#!/bin/sh
# Install or upgrade tripvex-server on the server VM (Debian 12; run as root on
# the VM). deploy.sh uploads these to /tmp/tvx first:
#   tripvex-server  server.toml  server.pem  ca.pem  backup.env
#   tripvex-server.service  tripvex-server.sysusers  tripvex-server-gcp.conf
#   tripvex-secrets.service  fetch-secrets.sh  ops-agent.yaml
#   tripvex-backup.service  tripvex-backup.timer  tripvex-backup.sh
# Idempotent: re-running it with a new binary is an upgrade (migrate, restart).
set -eu
S=/tmp/tvx
cd "$S"

install -m 0644 tripvex-server.sysusers /usr/lib/sysusers.d/tripvex-server.conf
systemd-sysusers
install -d -m 0750 -o root -g tripvex /etc/tripvex /etc/tripvex/tls
install -m 0640 -o root -g tripvex server.toml /etc/tripvex/server.toml
install -m 0644 -o root -g tripvex server.pem  /etc/tripvex/tls/server.pem
install -m 0644 -o root -g tripvex ca.pem      /etc/tripvex/tls/ca.pem
install -m 0600 backup.env /etc/tripvex/backup.env
rm -f /etc/tripvex/tls/server.key /etc/tripvex/tls/db-ca.pem

# Secrets: from Secret Manager, before the server starts.
install -m 0755 fetch-secrets.sh /usr/local/sbin/tripvex-fetch-secrets
install -m 0755 tripvex-backup.sh /usr/local/sbin/tripvex-backup
install -m 0644 tripvex-secrets.service tripvex-server.service tripvex-backup.service tripvex-backup.timer /etc/systemd/system/
install -d -m 0755 /etc/systemd/system/tripvex-server.service.d
install -m 0644 tripvex-server-gcp.conf /etc/systemd/system/tripvex-server.service.d/gcp.conf
# Left over from the Cloud SQL layout.
if [ -f /etc/systemd/system/cloud-sql-proxy.service ]; then
  systemctl disable --now cloud-sql-proxy.service || true
  rm -f /etc/systemd/system/cloud-sql-proxy.service /usr/local/bin/cloud-sql-proxy /etc/tripvex/secrets/db.url
fi
systemctl daemon-reload
systemctl enable tripvex-secrets.service
systemctl restart tripvex-secrets.service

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
systemctl enable --now tripvex-backup.timer

# Ops Agent (installed once, see README): logs and metrics.
if [ -d /etc/google-cloud-ops-agent ]; then
  install -m 0644 ops-agent.yaml /etc/google-cloud-ops-agent/config.yaml
  systemctl restart google-cloud-ops-agent
fi
rm -rf "$S"
