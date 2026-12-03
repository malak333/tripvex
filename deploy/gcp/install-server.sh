#!/bin/sh
# Install or upgrade tripvex-server on a Debian 12 VM (run as root on the VM).
# deploy/gcp/deploy.sh uploads these to /tmp/tvx first:
#   tripvex-server  server.toml  server.pem  server.key
#   tripvex-server.service  tripvex-server.sysusers  tripvex-backup.service  tripvex-backup.timer
# Idempotent: re-running it with a new binary is an upgrade (migrate, restart).
set -eu
S=/tmp/tvx
cd "$S"

# Service account and directories (the package's sysusers file and unit).
install -m 0644 tripvex-server.sysusers /usr/lib/sysusers.d/tripvex-server.conf
systemd-sysusers
install -d -m 0750 -o root -g tripvex /etc/tripvex /etc/tripvex/tls
install -m 0640 -o root -g tripvex server.toml /etc/tripvex/server.toml
install -m 0644 -o root -g tripvex server.pem  /etc/tripvex/tls/server.pem
install -m 0640 -o root -g tripvex server.key  /etc/tripvex/tls/server.key

# Binary: keep the previous one for a rollback.
[ -f /usr/bin/tripvex-server ] && cp -p /usr/bin/tripvex-server /usr/bin/tripvex-server.prev
install -m 0755 tripvex-server /usr/bin/tripvex-server.new
mv /usr/bin/tripvex-server.new /usr/bin/tripvex-server
/usr/bin/tripvex-server version

install -m 0644 tripvex-server.service /etc/systemd/system/tripvex-server.service
install -m 0644 tripvex-backup.service /etc/systemd/system/tripvex-backup.service
install -m 0644 tripvex-backup.timer   /etc/systemd/system/tripvex-backup.timer
install -d -m 0700 -o tripvex -g tripvex /var/backups/tripvex
systemctl daemon-reload

# Schema first (a no-op when current), then (re)start.
install -d -m 0700 -o tripvex -g tripvex /var/lib/tripvex-server
runuser -u tripvex -- /usr/bin/tripvex-server migrate --config /etc/tripvex/server.toml
systemctl enable --now tripvex-backup.timer
systemctl enable tripvex-server
systemctl restart tripvex-server
for i in $(seq 1 30); do
  systemctl is-active -q tripvex-server && curl -fsk -m 3 https://127.0.0.1:8443/readyz >/dev/null && break
  sleep 1
done
systemctl is-active tripvex-server
curl -fsk -m 3 https://127.0.0.1:8443/readyz && echo
rm -rf "$S"
