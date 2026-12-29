#!/usr/bin/env bash
# Writes PAIR_DIR/nodes/{a,b,w}: everything node/install.sh needs on each
# machine. Env: BIN (tripvex-server for Linux), ADMIN_NETWORKS (default: LAB_CIDRS;
# a line in pair.env keeps it for every later run),
# LIMITS=off (for a server before 0.5.0, which does not know that section).
# PAIR_DIR/notifiers.toml, if there is one, is added to both servers' configuration.
set -euo pipefail
# shellcheck source-path=SCRIPTDIR
. "$(dirname "$0")/lib.sh"
: "${BIN:?the tripvex-server binary}" "${PUB_a:?}" "${PUB_b:?}"
case "${ADMIN_NETWORKS:-$LAB_CIDRS}" in *0.0.0.0/0*) die "the admin API would answer everyone: set ADMIN_NETWORKS (README.md, Create)" ;; esac
ADMIN_NETWORKS="${ADMIN_NETWORKS:-$(sed 's/[^,][^,]*/"&"/g; s/,/, /g' <<<"${LAB_CIDRS:?}")}"
if [ "$BACKEND" = docker ]; then WATCHDOG=off; else WATCHDOG="${WATCHDOG:-automatic}"; fi
umask 077; S="$PAIR_DIR/secrets"
fill() { # fill <node> <file>: the values go to sed on a file descriptor, not as arguments
  local v="PUB_$1"
  sed -f <(
    printf 's|@API_PW@|%s|\ns|@REPL_PW@|%s|\ns|@REWIND_PW@|%s|\n' "$(cat "$S/patroni-api.password")" "$(cat "$S/replication.password")" "$(cat "$S/rewind.password")"
    printf 's|@NODE@|%s|\ns|@IP@|%s|\ns|@IP_A@|%s|\ns|@IP_B@|%s|\ns|@IP_W@|%s|\n' "$1" "$(ip_of "$1")" "$IP_a" "$IP_b" "$IP_w"
    printf 's|@WATCHDOG@|%s|\ns|@PUBLIC_IP@|%s|\ns|@ADMIN_NETWORKS@|%s|\n' "$WATCHDOG" "${!v:-}" "$ADMIN_NETWORKS"
  ) "$HERE/node/$2" > "$PAIR_DIR/nodes/$1/$2"
  ! grep -v '^ *#' "$PAIR_DIR/nodes/$1/$2" | grep '@[A-Z_]*@' || die "$2: something was not filled in"
}
rm -rf "${PAIR_DIR:?}/nodes"
for n in $NODES; do
  D="$PAIR_DIR/nodes/$n"; mkdir -p "$D"
  cp "$HERE"/node/{install.sh,fault.sh,etcd.conf} "$D/"; fill "$n" etcd.env
  cp "$PAIR_DIR/node-$n.pem" "$D/node.pem"; cp "$PAIR_DIR/node-$n.key" "$D/node.key"; cp "$PAIR_DIR/nodes-ca.pem" "$D/ca.pem"
  if [ "$n" = w ]; then cp "$HERE"/node/{receiver.py,tvx-receiver.service} "$D/"; continue; fi
  cp "$HERE"/node/{fetch-secrets.sh,secrets.list,tripvex-pgdump.sh,tripvex-pgdump.service,tripvex-pgdump.timer,tripvex-secrets.service,tripvex-server.conf} "$D/"
  for f in patroni.yml patroni.conf server.toml; do fill "$n" $f; done
  if [ "${LIMITS:-on}" = off ]; then
    sed '/^# The tests raise more/,/^$/d' "$D/server.toml" > "$D/server.toml.old"; mv "$D/server.toml.old" "$D/server.toml"
  fi
  [ ! -f "$PAIR_DIR/notifiers.toml" ] || { echo; cat "$PAIR_DIR/notifiers.toml"; } >> "$D/server.toml"
  cp "$BIN" "$D/tripvex-server"; chmod 755 "$D/tripvex-server"
  cp "$ROOT/packaging/tripvex-server.service" "$ROOT/packaging/tripvex-server.sysusers" "$D/"
  cp "$PAIR_DIR/server.pem" "$D/server.pem"; cp "$PAIR_DIR/ca.pem" "$D/agents-ca.pem"; cp "$S/db.password" "$D/db.password"
  echo "BUCKET=${BUCKET:-}" > "$D/backup.env"
  if [ "$BACKEND" = docker ]; then # no Secret Manager: the files themselves
    mkdir "$D/secrets"; while IFS=: read -r f _; do cp "$S/$f" "$D/secrets/$f"; done < "$HERE/node/secrets.list"
    cp "$S/db-url.$n" "$D/secrets/db.url"; : > "$D/secrets.list"
  else
    echo "db.url:tvx-db-url-$n" >> "$D/secrets.list"
  fi
done
