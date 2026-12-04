#!/bin/sh
# Copy the server's secrets from Secret Manager to /etc/tripvex/secrets
# (root only). tripvex-server.service loads them as systemd credentials.
# Run at boot by tripvex-secrets.service; run it again (and restart the
# server) after rotating a secret.
set -eu
P=$(curl -fsS -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/project/project-id)
D=/etc/tripvex/secrets
umask 077
install -d -m 0700 -o root -g root "$D"
for pair in agent.token:tvx-agent-token admin.token:tvx-admin-token audit.key:tvx-audit-key \
    agent-key.secret:tvx-agent-key-secret metrics.token:tvx-metrics-token db.url:tvx-db-url \
    tls.key:tvx-tls-key; do
  file=${pair%%:*}; secret=${pair#*:}
  gcloud secrets versions access latest --project "$P" --secret "$secret" --quiet > "$D/$file.new"
  [ -s "$D/$file.new" ] || { echo "secret $secret is empty" >&2; exit 1; }
  mv "$D/$file.new" "$D/$file"
done
