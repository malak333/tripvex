#!/bin/sh
# Install or upgrade tripvex-server on the server VMs, one at a time (the load
# balancer keeps sending agents to the other).
#   deploy/gcp/deploy.sh <tripvex-server binary> [vm ...]
# Env: P (project), PUBLIC_IP (the load balancer's address),
#      ADMIN_NETWORKS ('"203.0.113.7/32", ...'), CERTS (dir holding server.pem
#      and ca.pem; default ~/tvx-gcp), INSTANCE (Cloud SQL connection name).
set -eu
BIN=$1; shift
P=${P:-my-gcp-project}
CERTS=${CERTS:-$HOME/tvx-gcp}
: "${PUBLIC_IP:?}" "${ADMIN_NETWORKS:?}" "${INSTANCE:?}"
VMS=${*:-tvx-server-a:us-east4-a tvx-server-b:us-east4-b}
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
"$BIN" version >/dev/null 2>&1 || file "$BIN" | grep -q 'x86-64' || { echo "$BIN is not an x86_64 binary" >&2; exit 1; }

STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT
cp "$BIN" "$STAGE/tripvex-server"
sed -e "s|@PUBLIC_IP@|$PUBLIC_IP|" -e "s|@ADMIN_NETWORKS@|$ADMIN_NETWORKS|" "$HERE/server.toml" > "$STAGE/server.toml"
sed -e "s|@INSTANCE@|$INSTANCE|" "$HERE/cloud-sql-proxy.service" > "$STAGE/cloud-sql-proxy.service"
cp "$CERTS/server.pem" "$CERTS/ca.pem" "$STAGE/"
cp "$ROOT/packaging/tripvex-server.service" "$ROOT/packaging/tripvex-server.sysusers" "$STAGE/"
cp "$HERE/tripvex-server-gcp.conf" "$HERE/tripvex-secrets.service" "$HERE/fetch-secrets.sh" \
   "$HERE/ops-agent.yaml" "$HERE/install-server.sh" "$STAGE/"

for vm in $VMS; do
  name=${vm%%:*}; zone=${vm#*:}
  echo "== $name ($zone)"
  G="--project $P --zone $zone --tunnel-through-iap"
  gcloud compute ssh "$name" $G --command 'rm -rf ~/tvxup && mkdir ~/tvxup'
  gcloud compute scp $G "$STAGE"/* "$name":tvxup/
  gcloud compute ssh "$name" $G --command \
    'sudo rm -rf /tmp/tvx && sudo mv ~/tvxup /tmp/tvx && sudo chown -R root:root /tmp/tvx && sudo sh /tmp/tvx/install-server.sh'
done
