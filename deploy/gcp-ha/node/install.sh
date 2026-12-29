#!/bin/bash
# Runs as root on one of the three machines (Debian 13), from the directory
# that render.sh filled for it.
#   install.sh packages <a|b|w>   what the distribution has (needs the internet)
#   install.sh etcd               configure and start etcd (it waits for the others)
#   install.sh database           Patroni and PostgreSQL (a, b)
#   install.sh roles              on the primary, once: the role and the database
#   install.sh server             tripvex-server (a, b); again with a new binary: an upgrade
#   install.sh receiver           the test's webhook receiver (w)
set -euo pipefail
cd "$(dirname "$0")"
export DEBIAN_FRONTEND=noninteractive
psql_() { (cd / && runuser -u postgres -- psql -v ON_ERROR_STOP=1 -Atq "$@"); }

case "${1:?}" in
packages)
  # Without this, Debian starts an empty cluster and an etcd of its own.
  mkdir -p /etc/postgresql-common; echo 'create_main_cluster = false' > /etc/postgresql-common/createcluster.conf
  printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod 755 /usr/sbin/policy-rc.d
  trap 'rm -f /usr/sbin/policy-rc.d' EXIT
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 etcd-server etcd-client nftables curl ca-certificates python3 procps >/dev/null
  [ "${2:?}" = w ] || apt-get install -y -qq --no-install-recommends -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 postgresql-17 patroni python3-etcd >/dev/null
  dpkg-query -W -f '${Package} ${Version}\n' etcd-server patroni postgresql-17 2>/dev/null || true ;;
etcd)
  install -d -m 0750 -o root -g etcd /etc/etcd /etc/etcd/tls
  install -m 0640 -o root -g etcd node.pem node.key ca.pem /etc/etcd/tls/
  install -m 0644 etcd.env /etc/default/etcd
  install -d /etc/systemd/system/etcd.service.d; install -m 0644 etcd.conf /etc/systemd/system/etcd.service.d/tripvex.conf
  install -m 0755 fault.sh /usr/local/sbin/tvx-fault
  cat > /etc/profile.d/tvx-etcdctl.sh <<'E'
export ETCDCTL_ENDPOINTS=https://127.0.0.1:2379 ETCDCTL_CACERT=/etc/etcd/tls/ca.pem ETCDCTL_CERT=/etc/etcd/tls/node.pem ETCDCTL_KEY=/etc/etcd/tls/node.key
E
  systemctl daemon-reload; systemctl enable etcd >/dev/null 2>&1
  systemctl restart --no-block etcd ;;
database)
  # A standby that asks a frozen primary for the replication, whose machine is then reset, waits for the
  # answer on a connection that is gone. PostgreSQL has no timeout there; Linux would look after two hours.
  printf 'net.ipv4.tcp_keepalive_%s\n' 'time = 20' 'intvl = 5' 'probes = 3' > /etc/sysctl.d/90-tripvex-pair.conf
  sysctl -q -p /etc/sysctl.d/90-tripvex-pair.conf
  install -d -m 0750 -o root -g postgres /etc/patroni /etc/patroni/tls
  install -m 0640 -o root -g postgres node.pem ca.pem /etc/patroni/tls/
  install -m 0600 -o postgres -g postgres node.key /etc/patroni/tls/node.key   # libpq and PostgreSQL insist
  install -m 0640 -o root -g postgres patroni.yml /etc/patroni/config.yml
  install -d /etc/systemd/system/patroni.service.d; install -m 0644 patroni.conf /etc/systemd/system/patroni.service.d/tripvex.conf
  # Shown, not fatal: it also complains about ports that are in use on a second run.
  (cd / && runuser -u postgres -- patroni --validate-config /etc/patroni/config.yml) || true
  systemctl daemon-reload; systemctl enable patroni >/dev/null 2>&1; systemctl restart patroni ;;
roles)
  pw=$(cat db.password)
  psql_ -d postgres <<S
SELECT 'CREATE ROLE tripvex LOGIN' WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tripvex') \gexec
ALTER ROLE tripvex PASSWORD '$pw';
SELECT 'CREATE DATABASE tripvex OWNER tripvex' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'tripvex') \gexec
SELECT 'CREATE DATABASE probe' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'probe') \gexec
S
  psql_ -d probe -c 'CREATE TABLE IF NOT EXISTS probe(node text, n bigint, t double precision, PRIMARY KEY (node, n))' ;;
server)
  install -m 0644 tripvex-server.sysusers /usr/lib/sysusers.d/tripvex-server.conf; systemd-sysusers
  install -d -m 0750 -o root -g tripvex /etc/tripvex /etc/tripvex/tls
  install -m 0640 -o root -g tripvex server.toml /etc/tripvex/server.toml
  install -m 0644 -o root -g tripvex server.pem /etc/tripvex/tls/server.pem
  install -m 0644 -o root -g tripvex agents-ca.pem /etc/tripvex/tls/ca.pem
  install -m 0644 -o root -g tripvex ca.pem /etc/tripvex/tls/pg-ca.pem
  install -m 0600 backup.env secrets.list /etc/tripvex/
  if [ -d secrets ]; then install -d -m 0700 /etc/tripvex/secrets; install -m 0600 secrets/* /etc/tripvex/secrets/; fi
  install -m 0755 fetch-secrets.sh /usr/local/sbin/tripvex-fetch-secrets
  install -m 0755 tripvex-pgdump.sh /usr/local/sbin/tripvex-pgdump
  install -m 0644 tripvex-secrets.service tripvex-server.service tripvex-pgdump.service tripvex-pgdump.timer /etc/systemd/system/
  install -d /etc/systemd/system/tripvex-server.service.d; install -m 0644 tripvex-server.conf /etc/systemd/system/tripvex-server.service.d/pair.conf
  systemctl daemon-reload
  if [ -s secrets.list ]; then systemctl enable tripvex-secrets >/dev/null 2>&1; systemctl restart tripvex-secrets; fi
  if [ -f /usr/bin/tripvex-server ] && ! cmp -s tripvex-server /usr/bin/tripvex-server; then
    # (The dump, the only way back, was made before: see ../install.sh.)
    cp -p /usr/bin/tripvex-server /usr/bin/tripvex-server.prev
  fi
  install -m 0755 tripvex-server /usr/bin/tripvex-server.new; mv /usr/bin/tripvex-server.new /usr/bin/tripvex-server
  /usr/bin/tripvex-server version
  systemctl enable tripvex-server tripvex-pgdump.timer >/dev/null 2>&1
  systemctl start tripvex-pgdump.timer
  systemctl restart tripvex-server
  for _ in $(seq 1 60); do
    curl -fs -o /dev/null --cacert /etc/tripvex/tls/ca.pem -m 3 https://127.0.0.1:8443/readyz && exit 0
    sleep 1
  done
  journalctl -u tripvex-server -n 30 --no-pager >&2; echo "the server is not ready" >&2; exit 1 ;;
receiver)
  install -m 0755 receiver.py /usr/local/sbin/tvx-receiver
  install -m 0644 tvx-receiver.service /etc/systemd/system/
  systemctl daemon-reload; systemctl enable --now tvx-receiver >/dev/null 2>&1 ;;
*) sed -n '2,10p' "$0"; exit 2 ;;
esac
