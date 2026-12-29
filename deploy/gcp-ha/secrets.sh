#!/usr/bin/env bash
# Makes the pair's own certificates and secrets in PAIR_DIR (once: what is
# there is kept). None of them is shared with any other Tripvex server.
#   secrets/   what the servers and PostgreSQL need
#   ca.pem     what agents and operators trust (ca_file)
#   nodes-ca.pem, node-*.pem   between the three machines (etcd, Patroni, PostgreSQL)
set -euo pipefail
# shellcheck source-path=SCRIPTDIR
. "$(dirname "$0")/lib.sh"
: "${PUB_a:?}" "${PUB_b:?}"
umask 077; mkdir -p "$PAIR_DIR/secrets"; cd "$PAIR_DIR"

ca() { # ca <name> <subject>
  [ -f "$1.pem" ] && return 0
  openssl ecparam -name prime256v1 -genkey -noout -out "$1.key"
  openssl req -x509 -new -key "$1.key" -sha256 -days 90 -subj "/CN=$2" \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -addext 'keyUsage=critical,keyCertSign,cRLSign' -out "$1.pem"
}
cert() { # cert <ca> <key file> <certificate> <CN> <subjectAltName> <extendedKeyUsage>
  [ -f "$3" ] && return 0
  [ -f "$2" ] || openssl ecparam -name prime256v1 -genkey -noout -out "$2"
  printf 'subjectAltName=%s\nextendedKeyUsage=%s\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n' "$5" "$6" > "$3.ext"
  openssl req -new -key "$2" -subj "/CN=$4" -out "$3.csr"
  openssl x509 -req -in "$3.csr" -CA "$1.pem" -CAkey "$1.key" -CAcreateserial -days 60 -sha256 -extfile "$3.ext" -out "$3" 2>/dev/null
  rm -f "${3:?}.csr" "${3:?}.ext"
}
ca ca "Tripvex pair CA"
ca nodes-ca "Tripvex pair internal CA"
# One certificate for both servers: agents know them by address.
cert ca secrets/tls.key server.pem "tripvex pair" "IP:$PUB_a,IP:$PUB_b,IP:127.0.0.1,DNS:localhost" serverAuth
for n in $NODES; do
  # clientAuth too: etcd presents its server certificate as a client to itself.
  cert nodes-ca "node-$n.key" "node-$n.pem" "tvx-ha-$n" "IP:$(ip_of "$n"),IP:127.0.0.1,DNS:localhost,DNS:tvx-ha-$n" serverAuth,clientAuth
done
new() { [ -s "secrets/$1" ] || openssl rand -hex 32 | tr -d '\n' > "secrets/$1"; }
for f in agent.token admin.token audit.key agent-key.secret metrics.token db.password replication.password rewind.password patroni-api.password; do new $f; done
# Each server asks its own PostgreSQL first, and goes to whichever takes writes.
# connect_timeout: a host that swallows packets must not hold up the start.
# keepalives: a query sent to a machine that then vanished would hang for hours.
for n in a b; do
  printf 'postgres://tripvex:%s@%s:5432,%s:5432/tripvex?sslmode=require&target_session_attrs=read-write&connect_timeout=2&keepalives_idle=10&keepalives_interval=5&keepalives_retries=3' \
    "$(cat secrets/db.password)" "$(ip_of $n)" "$(ip_of "$(other $n)")" > "secrets/db-url.$n"
done
