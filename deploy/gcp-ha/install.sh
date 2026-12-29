#!/usr/bin/env bash
# Installs the pair on the three machines that create.sh (or local.sh) made:
# etcd on all three, PostgreSQL under Patroni on a and b, then tripvex-server.
#   deploy/gcp-ha/install.sh <tripvex-server for Linux>
#   deploy/gcp-ha/install.sh <new tripvex-server> server     only the servers, b before a: a rolling upgrade
# shellcheck disable=SC2154  # PUB_a, PUB_b: from pair.env
set -euo pipefail
# shellcheck source-path=SCRIPTDIR
. "$(dirname "$0")/lib.sh"
export BIN="${1:?usage: install.sh <tripvex-server binary> [server]}"
case "${2:-all}" in all|server) ;; *) die "not understood: '$2'. usage: install.sh <tripvex-server binary> [server]" ;; esac
[ "$BACKEND" != gcp ] || { guard; [[ "$(file "$BIN")" = *x86-64* ]] || die "$BIN is not an x86_64 binary"; }
T=/root/tvx-node
"$HERE/render.sh"
for n in $NODES; do
  [ "$BACKEND" = docker ] || wait_for 180 "ssh on $n" on "$n" true
  put "$n" "$PAIR_DIR/nodes/$n" $T
done
ready() { on "$1" "curl -fs -o /dev/null -m 3 --cacert /etc/tripvex/tls/ca.pem https://127.0.0.1:8443/readyz"; }

if [ "${2:-all}" = all ]; then
  if [ "$BACKEND" = gcp ]; then
    say "packages"; jobs=""
    for n in $NODES; do on "$n" "bash $T/install.sh packages $n" </dev/null & jobs="$jobs $!"; done
    for j in $jobs; do wait "$j" || die "packages: see above"; done
  fi
  say "etcd on three machines"
  for n in $NODES; do on "$n" "bash $T/install.sh etcd"; done
  wait_for 90 "etcd to elect a leader" on a ". /etc/profile.d/tvx-etcdctl.sh; etcdctl endpoint health"
  say "PostgreSQL on a, then its standby on b"
  on a "bash $T/install.sh database"
  has_leader() { [ -n "$(leader)" ]; }
  wait_for 180 "a primary" has_leader
  on b "bash $T/install.sh database"
  wait_for 240 "the synchronous standby" in_sync
  on "$(leader)" "bash $T/install.sh roles"
  on w "bash $T/install.sh receiver"
fi
# An upgrade: the dump comes first, on the primary. The first new server that
# starts migrates the database, and a dump made after that is no way back.
L="$(leader)"; [ -n "$L" ] || die "no primary: no server was changed"
on "$L" "[ ! -x /usr/bin/tripvex-server ] || cmp -s $T/tripvex-server /usr/bin/tripvex-server || /usr/local/sbin/tripvex-pgdump"
# One at a time, so that one of them is always there.
for n in b a; do
  say "tripvex-server on $n"; on "$n" "bash $T/install.sh server"
  wait_for 60 "server $n ready" ready "$n"
done
for n in $NODES; do on "$n" "rm -rf /root/tvx-node"; done
rm -rf "${PAIR_DIR:?}/nodes"
patroni_list a
say "ready: https://$PUB_a:8443 and https://$PUB_b:8443 (ca_file: $PAIR_DIR/ca.pem)"
