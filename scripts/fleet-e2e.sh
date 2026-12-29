#!/usr/bin/env bash
# Fleet-wide local account lockout on real Linux accounts, across three
# Docker containers on one network:
#
#   srv     tripvex-server with a `fleet` directory
#   host-a  agent armed for real isolation (privileged container), user mallory
#   host-b  agent armed, user mallory and an unrelated user bob
#
# mallory is given sudo rights on host-a: host-a must isolate itself, lock
# mallory, and the server must have host-b lock its own mallory. Then the
# accounts are restored through the API and host-a is released.
#
#   scripts/fleet-e2e.sh <dir with Linux tripvex-server and tripvex-agent>
#
# TRIPVEX_E2E_FIREWALL=nftables gives host-a only nftables (default iptables).
#
# The binaries must run in ubuntu:24.04 (static musl builds, or glibc builds
# from Ubuntu 24.04). Needs docker. Removes its containers afterwards.
set -euo pipefail
FIREWALL="${TRIPVEX_E2E_FIREWALL:-iptables}"
BIN="${1:?usage: scripts/fleet-e2e.sh <bin dir>}"
NET="tvx-fleet-$$"
C_SRV="tvx-srv-$$"; C_A="tvx-host-a-$$"; C_B="tvx-host-b-$$"
WORK="$(mktemp -d)"
cleanup() { docker rm -f "$C_SRV" "$C_A" "$C_B" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT
fail() {
    echo "FAIL: $*" >&2
    for c in "$C_A" "$C_B"; do echo "--- $c agent log" >&2; docker exec "$c" tail -n 30 /var/log/agent.log >&2 || true; done
    echo "--- server log" >&2; docker exec "$C_SRV" tail -n 30 /var/log/tvx.log >&2 || true
    exit 1
}
step() { echo "== $*"; }
gen() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
T=$(gen); A=$(gen)

cat > "$WORK/server.toml" <<EOF
[server]
listen = "0.0.0.0:8443"
db_path = "/var/lib/tvx/tripvex.db"
agent_tokens = ["$T"]
admin_token = "$A"
heartbeat_flush_ms = 0
[[directory]]
type = "fleet"
name = "all-hosts"
max_per_hour = 5
EOF
for h in a b; do
    # A host that only alerts ignores fleet locks, so both are armed.
    action=isolate
    cat > "$WORK/agent-$h.toml" <<EOF
[agent]
id = "host-$h"
state_dir = "/var/lib/tripvex"
interval_secs = 1
[server]
urls = ["http://$C_SRV:8443"]
token = "$T"
heartbeat_secs = 3
[response]
action = "$action"
min_severity = "critical"
alert_only_days = 0
dry_run = false
lock_account = true
EOF
done

step "start three hosts"
docker network create "$NET" >/dev/null
docker run -d --name "$C_SRV" --network "$NET" ubuntu:24.04 sleep infinity >/dev/null
docker run -d --name "$C_A" --network "$NET" --privileged ubuntu:24.04 sleep infinity >/dev/null
docker run -d --name "$C_B" --network "$NET" ubuntu:24.04 sleep infinity >/dev/null
docker cp "$BIN/tripvex-server" "$C_SRV:/usr/bin/"
docker cp "$WORK/server.toml" "$C_SRV:/etc/server.toml"
docker exec "$C_SRV" bash -c 'apt-get update -qq >/dev/null && apt-get install -y -qq curl python3 >/dev/null 2>&1
    mkdir -p /var/lib/tvx && nohup tripvex-server run --config /etc/server.toml > /var/log/tvx.log 2>&1 &'
docker exec "$C_A" bash -c 'apt-get update -qq >/dev/null && apt-get install -y -qq '"$FIREWALL"' >/dev/null 2>&1'
for c in "$C_A" "$C_B"; do
    docker cp "$BIN/tripvex-agent" "$c:/usr/sbin/"
    docker exec "$c" bash -c 'useradd -m mallory && echo mallory:Pw-12345 | chpasswd && useradd -m bob && echo bob:Pw-67890 | chpasswd'
done
docker cp "$WORK/agent-a.toml" "$C_A:/etc/agent.toml"
docker cp "$WORK/agent-b.toml" "$C_B:/etc/agent.toml"
for c in "$C_A" "$C_B"; do docker exec -d "$c" bash -c 'tripvex-agent run --config /etc/agent.toml > /var/log/agent.log 2>&1'; done

api() { docker exec "$C_SRV" curl -fsS -H "Authorization: Bearer $A" "$@" "http://127.0.0.1:8443${URLPATH}"; }
pyq() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }
wait_for() { local secs="$1" what="$2"; shift 2
    for _ in $(seq 1 $((secs * 2))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.5; done
    fail "timed out waiting for: $what"; }
both_online() { URLPATH=/api/v1/agents api | pyq "sorted(a['id'] for a in d['agents'] if a['status']=='online')" | grep -q "'host-a', 'host-b'"; }
wait_for 60 "both agents online" both_online
# Let the agents learn their baseline (who is an administrator now).
sleep 4
state() { docker exec "$1" passwd -S "$2" | awk '{print $2}'; }
[ "$(state "$C_B" mallory)" = P ] || fail "mallory should start usable on host-b"

step "mallory is given sudo rights on host-a"
docker exec "$C_A" usermod -aG sudo mallory
locked_b() { [ "$(state "$C_B" mallory)" = L ]; }
wait_for 60 "mallory locked on host-b" locked_b
# host-a cuts its network before it locks accounts, so host-b, whose heartbeat
# may come at that very moment, can be done first.
locked_a() { [ "$(state "$C_A" mallory)" = L ]; }
wait_for 30 "mallory locked on host-a" locked_a
isolated_a() { docker exec "$C_A" bash -c 'iptables -S TRIPVEX_ISOLATE 2>/dev/null | grep -q -- "-j DROP" || nft list table inet tripvex_isolate 2>/dev/null | grep -q "policy drop"'; }
isolated_a || fail "host-a not isolated"
# The way to the server (another host, unlike in e2e.sh) must stay open.
seen_a() { URLPATH=/api/v1/agents api | pyq "[a['last_seen'] for a in d['agents'] if a['id']=='host-a'][0]"; }
SEEN=$(seen_a)
reported() { [ "$(seen_a)" -gt "$((SEEN + 4))" ]; }
wait_for 40 "host-a still reporting while isolated" reported
isolated_a || fail "host-a no longer isolated"
echo "host-a isolated with $FIREWALL and still reporting"
[ "$(state "$C_B" bob)" = P ] || fail "bob on host-b was touched"
INC=$(URLPATH="/api/v1/incidents?min_severity=critical" api | pyq "[i['incident_id'] for i in d['incidents'] if 'administrator' in i['summary']][0]")
echo "incident $INC: host-a isolated, mallory locked on host-a and host-b, bob untouched"

step "restore through the API, release host-a"
docker exec "$C_SRV" curl -fsS -X POST -H "Authorization: Bearer $A" "http://127.0.0.1:8443/api/v1/incidents/$INC/restore-accounts" >/dev/null
usable_b() { [ "$(state "$C_B" mallory)" = P ]; }
wait_for 60 "mallory unlocked on host-b" usable_b
docker exec "$C_B" chage -l mallory | grep -q "Account expires.*never" || fail "expiry not restored on host-b"
if docker exec "$C_A" tripvex-agent release --config /etc/agent.toml > "$WORK/listed" 2>&1; then fail "release did not ask first"; fi
for want in "incident $INC" "account 'mallory'"; do
    grep -q "$want" "$WORK/listed" || fail "release does not list $want: $(cat "$WORK/listed")"
done
isolated_a || fail "host-a was released without a yes"
docker exec "$C_A" tripvex-agent release --yes --config /etc/agent.toml >/dev/null
[ "$(state "$C_A" mallory)" = P ] || fail "mallory not unlocked on host-a"
if isolated_a; then fail "host-a still isolated"; fi
counts=$(URLPATH="/api/v1/incidents/$INC" api | pyq "d['fleet_commands']['counts']")
echo "$counts" | grep -q "'lock_account:done': 1" || fail "fleet counts: $counts"
echo "$counts" | grep -q "'unlock_account:done': 1" || fail "fleet counts: $counts"
echo "PASS: fleet lockout and restore on real accounts"
