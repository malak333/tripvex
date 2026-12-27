#!/usr/bin/env bash
# The server image starts, refuses a missing config, runs without root and
# can write its data folder. Usage: image-smoke.sh <image>
set -euo pipefail
image="$1"

docker run --rm "$image" version
if docker run --rm "$image" check-config --config /nope.toml; then
  echo "::error::$image accepted a config file that does not exist"; exit 1
fi
[ "$(docker image inspect -f '{{.Config.User}}' "$image")" = 65532:65532 ] || {
  echo "::error::$image does not run as 65532:65532"; exit 1; }

work="$(mktemp -d)"
container=""
trap 'rm -rf "$work"; [ -z "$container" ] || docker rm -fv "$container" >/dev/null' EXIT
mkdir "$work/tripvex"
cat > "$work/tripvex/server.toml" <<EOF
[server]
listen = "127.0.0.1:8443"
db_path = "/var/lib/tripvex-server/tripvex.db"
agent_tokens = ["image-smoke-test-only-$(date +%s)-0123456789"]
EOF
chmod 755 "$work/tripvex"; chmod 644 "$work/tripvex/server.toml"
# Opens the database in the image's own volume, as the image's own user.
container="$(docker create "$image" migrate --config /etc/tripvex/server.toml)"
docker cp -q "$work/tripvex" "$container:/etc/"
docker start -a "$container"
echo "image ok: $image"
