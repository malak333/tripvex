#!/usr/bin/env bash
# End-to-end test of the real binaries: a tripvex-server and a tripvex-agent
# running together on this machine, talking over HTTP.
#
#   scripts/e2e.sh [path/to/bin/dir]     (default: target/debug)
#
# Optional: TRIPVEX_E2E_DATABASE_URL=postgres://... runs the server on
# PostgreSQL instead of SQLite. The agent runs with response.dry_run = true,
# so nothing on this machine is isolated, locked or shut down. Needs curl,
# openssl and python3.
#
# TRIPVEX_E2E_REAL_ISOLATION=1 (Linux, root, a throwaway container or VM
# only): the agent really isolates this machine with iptables/ip6tables,
# the test checks the server stays reachable, then `release` undoes it.
set -euo pipefail

BIN="${1:-target/debug}"
SERVER="$BIN/tripvex-server"
AGENT="$BIN/tripvex-agent"
[ -x "$SERVER" ] && [ -x "$AGENT" ] || { echo "build first: cargo build -p tripvex-server -p tripvex-agent" >&2; exit 2; }

WORK="$(mktemp -d)"
SERVER_PID=""
AGENT_PID=""
cleanup() {
    [ -n "$AGENT_PID" ] && kill "$AGENT_PID" 2>/dev/null || true
    [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
    wait 2>/dev/null || true
    if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    echo "--- server log"; tail -n 40 "$WORK/server.log" >&2 || true
    echo "--- agent log"; tail -n 40 "$WORK/agent.log" >&2 || true
    exit 1
}
step() { echo "== $*"; }

PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
URL="http://127.0.0.1:$PORT"
AGENT_TOKEN=$("$SERVER" gen-token)
ADMIN_TOKEN=$("$SERVER" gen-token)
AUDIT_KEY=$("$SERVER" gen-token)
REAL="${TRIPVEX_E2E_REAL_ISOLATION:-0}"
DRY=true
[ "$REAL" = 1 ] && DRY=false
DB_LINE="db_path = \"$WORK/tripvex.db\""
[ -n "${TRIPVEX_E2E_DATABASE_URL:-}" ] && DB_LINE="database_url = \"$TRIPVEX_E2E_DATABASE_URL\""

cat > "$WORK/server.toml" <<TOML
[server]
listen = "127.0.0.1:$PORT"
$DB_LINE
agent_tokens = ["$AGENT_TOKEN"]
admin_token = "$ADMIN_TOKEN"
audit_key = "$AUDIT_KEY"
offline_after_secs = 30
heartbeat_flush_ms = 200
TOML

mkdir -p "$WORK/honey" "$WORK/state"
cat > "$WORK/agent.toml" <<TOML
[agent]
id = "e2e-host-01"
state_dir = "$WORK/state"
interval_secs = 1

[server]
urls = ["$URL"]
token = "$AGENT_TOKEN"
heartbeat_secs = 5

[response]
action = "isolate"
min_severity = "critical"
alert_only_days = 0
# Server and agent share this machine, which is otherwise never contained.
contain_server_host = true
dry_run = $DRY
lock_account = false
# A network, and an address inside it: firewalls differ in what they accept.
isolate_allow = ["192.0.2.0/24", "192.0.2.7", "2001:db8::/64"]

[honeytokens]
dir = "$WORK/honey"
TOML

api() { curl -fsS -H "Authorization: Bearer $ADMIN_TOKEN" "$URL$1"; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }
wait_for() { # wait_for <seconds> <description> <command...>
    local secs="$1" what="$2"; shift 2
    for _ in $(seq 1 $((secs * 5))); do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 0.2
    done
    fail "timed out waiting for: $what"
}

step "config checks"
"$SERVER" check-config --config "$WORK/server.toml"
"$SERVER" migrate --config "$WORK/server.toml"

step "start the server"
"$SERVER" run --config "$WORK/server.toml" > "$WORK/server.log" 2>&1 &
SERVER_PID=$!
wait_for 20 "server ready" curl -fsS "$URL/readyz"

step "test alert: three calls delivered"
"$AGENT" test-alert --config "$WORK/agent.toml" | tee "$WORK/test-alert.out"
grep -q "3/3 calls" "$WORK/test-alert.out" || fail "test alert not fully delivered"
api "/api/v1/incidents" | json "d['incidents'][0]['test']" | grep -q True || fail "test incident missing"

step "start the agent"
"$AGENT" run --config "$WORK/agent.toml" > "$WORK/agent.log" 2>&1 &
AGENT_PID=$!
wait_for 20 "agent enrolled" test -s "$WORK/state/agent.key"
has_agent() { api "/api/v1/agents" | json "[a['status'] for a in d['agents'] if a['id']=='e2e-host-01'][0]" | grep -q online; }
wait_for 30 "agent online" has_agent
# test-alert already enrolled this agent id and made it known, so wait for
# what only the running agent does: plant its decoys.
planted() { [ -n "$(find "$WORK/honey" -type f -name '*passwords*' 2>/dev/null)" ]; }
wait_for 30 "decoys planted under $WORK/honey" planted
decoy=$(find "$WORK/honey" -type f -name '*passwords*' | head -n 1)
# Let the first (start-up) scan pass: its findings never trigger containment.
sleep 3

OUTSIDE=0
if [ "$REAL" = 1 ] && curl -fsS -m 10 -o /dev/null https://1.1.1.1 2>/dev/null; then OUTSIDE=1; fi

step "trip a decoy credential"
echo "stolen" >> "$decoy"
honey_incident() {
    api "/api/v1/incidents?min_severity=critical" \
        | json "[i['incident_id'] for i in d['incidents'] if 'honeytoken' in i['summary'].lower() or 'decoy' in i['summary'].lower()][0]"
}
wait_for 30 "honeytoken incident" honey_incident
INC=$(honey_incident)
has_action() { api "/api/v1/incidents/$INC" | json "len(d['events'])" | grep -q 3; }
wait_for 30 "all three calls of $INC" has_action
DETAIL=$(api "/api/v1/incidents/$INC")
echo "$DETAIL" | json "d['events'][0]['envelope']['findings'][0]['rule']" | grep -q honeytoken.tripped || fail "wrong rule"
echo "$DETAIL" | json "d['incident']['response']" | grep -q isolate || fail "containment was not decided"
if [ "$REAL" = 1 ]; then
    echo "$DETAIL" | json "d['incident']['dry_run']" | grep -q False || fail "expected real containment"
    isolated() { iptables -S TRIPVEX_ISOLATE >/dev/null 2>&1 || nft list table inet tripvex_isolate >/dev/null 2>&1; }
    wait_for 20 "firewall isolation in place" isolated
    if command -v ip6tables >/dev/null 2>&1; then
        v6_done() { ip6tables -S TRIPVEX_ISOLATE 2>/dev/null | grep -q -- '-j DROP'; }
        wait_for 20 "ipv6 isolation in place" v6_done
        nd=$(ip6tables -S TRIPVEX_ISOLATE | grep -c -- '--icmpv6-type')
        echo "  ipv6: isolated, $nd neighbour/router discovery rules"
        [ "$nd" = 4 ] || fail "expected 4 IPv6 neighbour-discovery rules, found $nd"
    fi
    iptables -S TRIPVEX_ISOLATE 2>/dev/null | sed 's/^/  ipv4: /' || true
    nft list table inet tripvex_isolate 2>/dev/null | sed 's/^/  nft: /' || true
    if [ -n "${TRIPVEX_E2E_EXPECT:-}" ]; then
        with_expected() { tr -d ' \n' < "$WORK/state/state.json" | grep -q "\"isolation\":\[\"$TRIPVEX_E2E_EXPECT\""; }
        wait_for 20 "isolation with $TRIPVEX_E2E_EXPECT on record" with_expected
    fi
    # Outside traffic is cut; the Tripvex server (here on loopback) is not.
    curl -fsS -m 5 "$URL/readyz" >/dev/null || fail "server unreachable while isolated"
    if curl -fsS -m 5 -o /dev/null https://1.1.1.1 2>/dev/null; then fail "outbound traffic still flows while isolated"; fi
    step "release undoes the isolation"
    # Without a terminal nobody can say yes: it lists what it would undo.
    if "$AGENT" release --config "$WORK/agent.toml" </dev/null > "$WORK/listed" 2>&1; then
        fail "release did not ask first"
    fi
    sed 's/^/  /' "$WORK/listed"
    grep -q "incident $INC" "$WORK/listed" || fail "release does not list the incident"
    isolated || fail "released without a yes"
    "$AGENT" release --yes --config "$WORK/agent.toml"
    if isolated; then fail "isolation still in place after release"; fi
    if [ "$OUTSIDE" = 1 ]; then
        curl -fsS -m 10 -o /dev/null https://1.1.1.1 || fail "no way out after release"
        echo "  outside traffic: worked before, cut while isolated, works again"
    fi
    echo "incident $INC: honeytoken.tripped, host really isolated, then released"
else
    echo "$DETAIL" | json "d['incident']['dry_run']" | grep -q True || fail "dry run not honoured"
    echo "incident $INC: honeytoken.tripped, isolate (dry run)"
fi

step "the shared token cannot speak for an enrolled agent"
BODY='{"agent":{"id":"e2e-host-01","hostname":"x","os":"linux"},"ts":1,"uptime_secs":1,"response":"alert","stopping":true}'
TS=$(date +%s)
SIG=$(printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac "$AGENT_TOKEN" | awk '{print $NF}')
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$URL/api/v1/heartbeat" \
    -H "Authorization: Bearer $AGENT_TOKEN" -H "X-Tripvex-Timestamp: $TS" -H "X-Tripvex-Signature: $SIG" \
    -H 'Content-Type: application/json' --data "$BODY")
[ "$CODE" = 401 ] || fail "forged clean stop got HTTP $CODE, expected 401"

step "stop the agent: the stop is reported"
kill -TERM "$AGENT_PID"
wait "$AGENT_PID" 2>/dev/null || true
AGENT_PID=""
stopped() { api "/api/v1/agents" | json "[a['status'] for a in d['agents'] if a['id']=='e2e-host-01'][0]" | grep -q stopped; }
wait_for 20 "agent status stopped" stopped
api "/api/v1/incidents" | json "[i['summary'] for i in d['incidents']]" | grep -q "agent was stopped" || fail "no agent.stopped incident"

step "audit trail verifies"
api "/api/v1/audit/verify" | json "d['ok']" | grep -q True || fail "audit chain does not verify"
api "/api/v1/audit?action=agent" | json "[e['action'] for e in d['entries']]" | grep -q agent.enroll || fail "enrollment not audited"
api "/metrics" | grep -q '^tripvex_events_received_total' || fail "metrics missing"

echo "PASS: agent and server end to end"
