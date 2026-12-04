#!/bin/sh
# Install or upgrade tripvex-server on the server VM.
#   deploy/gcp/deploy.sh <tripvex-server binary>
# Env: P (project), Z (zone), VM, PUBLIC_IP (its static address),
#      ADMIN_NETWORKS ('"203.0.113.7/32", ...'), BUCKET (backups),
#      CERTS (dir holding server.pem and ca.pem; default ~/tvx-gcp).
set -eu
BIN=$1
P=${P:-my-gcp-project}
Z=${Z:-us-east4-a}
VM=${VM:-tvx-server-a}
BUCKET=${BUCKET:-tvx-backups-$P}
CERTS=${CERTS:-$HOME/tvx-gcp}
: "${PUBLIC_IP:?}" "${ADMIN_NETWORKS:?}"
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
file "$BIN" | grep -q 'x86-64' || { echo "$BIN is not an x86_64 binary" >&2; exit 1; }

STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT
cp "$BIN" "$STAGE/tripvex-server"
sed -e "s|@PUBLIC_IP@|$PUBLIC_IP|" -e "s|@ADMIN_NETWORKS@|$ADMIN_NETWORKS|" "$HERE/server.toml" > "$STAGE/server.toml"
echo "BUCKET=$BUCKET" > "$STAGE/backup.env"
cp "$CERTS/server.pem" "$CERTS/ca.pem" "$STAGE/"
cp "$ROOT/packaging/tripvex-server.service" "$ROOT/packaging/tripvex-server.sysusers" "$STAGE/"
cp "$HERE/tripvex-server-gcp.conf" "$HERE/tripvex-secrets.service" "$HERE/fetch-secrets.sh" \
   "$HERE/ops-agent.yaml" "$HERE/install-server.sh" "$HERE/tripvex-backup.service" \
   "$HERE/tripvex-backup.timer" "$HERE/tripvex-backup.sh" "$STAGE/"

G="--project $P --zone $Z --tunnel-through-iap"
gcloud compute ssh "$VM" $G --command 'rm -rf ~/tvxup && mkdir ~/tvxup'
gcloud compute scp $G "$STAGE"/* "$VM":tvxup/
gcloud compute ssh "$VM" $G --command \
  'sudo rm -rf /tmp/tvx && sudo mv ~/tvxup /tmp/tvx && sudo chown -R root:root /tmp/tvx && sudo sh /tmp/tvx/install-server.sh'
