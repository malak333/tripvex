#!/usr/bin/env bash
# Account lockout in Active Directory against a real domain controller:
# Samba AD (Ubuntu packages) in a container, LDAPS with a certificate from a
# private CA, users alice and bob. A Tripvex server is told that a host
# contained itself and locked alice, bob (protected) and ghost (no such user).
# alice must be disabled and unable to sign in, bob untouched, ghost failed;
# then the restore must re-enable alice.
#
#   scripts/ad-e2e.sh <dir with a Linux tripvex-server>
set -euo pipefail
BIN="${1:?usage: scripts/ad-e2e.sh <bin dir>}"
NET="tvx-ad-$$"; DC="tvx-dc-$$"; SRV="tvx-adsrv-$$"
WORK="$(mktemp -d)"
cleanup() { docker rm -f "$DC" "$SRV" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; docker exec "$SRV" tail -n 30 /var/log/tvx.log >&2 || true; exit 1; }
step() { echo "== $*"; }
gen() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
ADMIN_PW='Adm1n-Passw0rd!'

step "domain controller"
cat > "$WORK/Dockerfile" <<'EOF'
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq samba samba-ad-dc winbind ldb-tools openssl >/dev/null && rm -f /etc/samba/smb.conf
EOF
docker build -q -t tvx-samba-dc "$WORK" >/dev/null
docker network create "$NET" >/dev/null
docker run -d --name "$DC" --hostname dc1 --network "$NET" --network-alias dc1.example.test --privileged tvx-samba-dc sleep infinity >/dev/null
docker exec "$DC" bash -ec "
samba-tool domain provision --realm=EXAMPLE.TEST --domain=EXAMPLE --server-role=dc --dns-backend=SAMBA_INTERNAL --adminpass='$ADMIN_PW' >/dev/null
cd /var/lib/samba/private/tls
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=Example Test Root CA' -keyout ca.key -out corp-ca.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj '/CN=dc1.example.test' -keyout dc.key -out dc.csr 2>/dev/null
printf 'subjectAltName=DNS:dc1.example.test\nextendedKeyUsage=serverAuth\n' > ext.cnf
openssl x509 -req -in dc.csr -CA corp-ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile ext.cnf -out dc.pem 2>/dev/null
chmod 600 dc.key
sed -i '/\[global\]/a \        tls enabled = yes\n        tls keyfile = /var/lib/samba/private/tls/dc.key\n        tls certfile = /var/lib/samba/private/tls/dc.pem\n        tls cafile = /var/lib/samba/private/tls/corp-ca.pem' /etc/samba/smb.conf
samba -D
for i in \$(seq 60); do samba-tool user list >/dev/null 2>&1 && break; sleep 1; done
samba-tool user create alice 'Al1ce-Passw0rd!' >/dev/null
samba-tool user create bob 'B0b-Passw0rd!' >/dev/null"
docker cp "$DC:/var/lib/samba/private/tls/corp-ca.pem" "$WORK/corp-ca.pem"
uac() { docker exec "$DC" ldbsearch -H /var/lib/samba/private/sam.ldb "(sAMAccountName=$1)" userAccountControl 2>/dev/null | awk '/^userAccountControl/ {print $2}'; }
can_sign_in() { docker exec "$DC" ldbsearch -H ldap://localhost -U "EXAMPLE\\alice%Al1ce-Passw0rd!" -b "DC=example,DC=test" -s base dn >/dev/null 2>&1; }
[ "$(uac alice)" = 512 ] || fail "alice should start enabled"

step "tripvex-server with the domain as a directory"
T=$(gen); A=$(gen)
cat > "$WORK/server.toml" <<EOF
[server]
listen = "127.0.0.1:8443"
db_path = "/var/lib/tvx/tripvex.db"
agent_tokens = ["$T"]
admin_token = "$A"
[[directory]]
type = "active_directory"
name = "corp-ad"
url = "ldaps://dc1.example.test:636"
bind_dn = "CN=Administrator,CN=Users,DC=example,DC=test"
bind_password = "$ADMIN_PW"
base_dn = "DC=example,DC=test"
ca_file = "/etc/corp-ca.pem"
protect = ["bob"]
EOF
cat > "$WORK/send.py" <<EOF
import hmac, hashlib, json, time, urllib.request
raw = json.dumps({"incident_id": "inc-ad-e2e", "phase": "action", "seq": 3, "ts": int(time.time()),
  "agent": {"id": "web-07", "hostname": "web-07.example.test", "os": "linux"}, "severity": "critical",
  "summary": "alice given admin rights", "test": False,
  "findings": [{"rule": "account.admin_added", "severity": "critical", "title": "alice given admin rights", "key": "k",
                "ts": int(time.time()), "evidence": {"user": "alice"}}],
  "action": {"response": "isolate", "dry_run": False, "reason": "e2e", "accounts": ["alice", "bob", "ghost"]}}).encode()
ts = str(int(time.time()))
sig = hmac.new(b"$T", ts.encode() + b"." + raw, hashlib.sha256).hexdigest()
req = urllib.request.Request("http://127.0.0.1:8443/api/v1/events", data=raw, method="POST", headers={
  "Authorization": "Bearer $T", "X-Tripvex-Timestamp": ts, "X-Tripvex-Signature": sig, "Content-Type": "application/json"})
print(urllib.request.urlopen(req).read().decode())
EOF
docker run -d --name "$SRV" --network "$NET" ubuntu:24.04 sleep infinity >/dev/null
docker cp "$BIN/tripvex-server" "$SRV:/usr/bin/"
docker cp "$WORK/server.toml" "$SRV:/etc/server.toml"
docker cp "$WORK/corp-ca.pem" "$SRV:/etc/corp-ca.pem"
docker cp "$WORK/send.py" "$SRV:/root/send.py"
docker exec "$SRV" bash -c 'apt-get update -qq >/dev/null && apt-get install -y -qq curl python3 >/dev/null 2>&1; mkdir -p /var/lib/tvx
  nohup tripvex-server run --config /etc/server.toml > /var/log/tvx.log 2>&1 &
  for i in $(seq 30); do curl -fsS http://127.0.0.1:8443/readyz >/dev/null 2>&1 && break; sleep 0.5; done'

step "a host contained itself and locked alice, bob and ghost"
docker exec "$SRV" python3 /root/send.py >/dev/null
for i in $(seq 60); do [ "$(uac alice)" = 514 ] && break; sleep 1; done
[ "$(uac alice)" = 514 ] || fail "alice not disabled (userAccountControl $(uac alice))"
[ "$(uac bob)" = 512 ] || fail "protected bob was touched"
if can_sign_in; then fail "alice can still sign in"; fi
api() { docker exec "$SRV" curl -fsS -H "Authorization: Bearer $A" "$@"; }
acts=$(api http://127.0.0.1:8443/api/v1/incidents/inc-ad-e2e)
echo "$acts" | grep -q '"login":"ghost"' || fail "ghost not recorded"
echo "$acts" | python3 -c "import json,sys; a={x['login']:x['status'] for x in json.load(sys.stdin)['directory_actions']}; assert a=={'alice':'done','bob':'skipped','ghost':'failed'}, a"
echo "alice disabled and refused at sign-in, bob protected, ghost failed without retries"

step "restore"
api -X POST http://127.0.0.1:8443/api/v1/incidents/inc-ad-e2e/restore-accounts >/dev/null
for i in $(seq 60); do [ "$(uac alice)" = 512 ] && break; sleep 1; done
[ "$(uac alice)" = 512 ] || fail "alice not re-enabled"
can_sign_in || fail "alice still cannot sign in after the restore"
api "http://127.0.0.1:8443/api/v1/audit?action=directory" | grep -q '"directory.enable"' || fail "restore not audited"
echo "PASS: Active Directory lockout and restore against a real domain controller"
