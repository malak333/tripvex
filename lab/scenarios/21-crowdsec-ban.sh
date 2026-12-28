#!/usr/bin/env bash
# Scenario 21 — the attacker's address is banned in CrowdSec (default host: web1).
#
# The attacker logs in over ssh with a stolen key and reads a decoy credential,
# as in 02. The agent isolates the host and says where the session came from; the
# server has CrowdSec's local API on the monitor ban that address, and lifts the
# ban when the operator asks. From an address on never_ban, nothing is banned.
# No bouncer is involved: what is tested ends at CrowdSec's decision.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$HERE/../lib.sh"
TGT="${TVX_TARGET:-web1}"; ASSERT_HOST="$TGT"; WIP="$(seg_ip "$TGT")"; CFG=/opt/tvx/server.toml
echo "[21] incident  ->  attacker's address banned in CrowdSec  ->  unban ($TGT)"

if [ "$TVX_API_URL" != "http://127.0.0.1:$MON_API" ]; then
  skip "crowdsec" "the agents report to a server outside the lab"; exit 0
fi
if ! op_sudo "$SEG_HUB" "grep -q '^\[crowdsec\]' $CFG" 2>/dev/null; then
  skip "crowdsec" "this tripvex-server knows no [crowdsec] (see provision/monitor.sh)"; exit 0
fi

server_restart() {
  op_sudo "$SEG_HUB" "pkill -x tripvex-server; for i in 1 2 3 4 5 6 7 8 9 10; do pgrep -x tripvex-server >/dev/null || break; sleep 1; done
    setsid /opt/tvx/tripvex-server run --config $CFG >>/opt/tvx/server.log 2>&1 </dev/null &" 2>/dev/null
  local _; for _ in $(seq 1 30); do sleep 1; api /api/v1/agents >/dev/null 2>&1 && return 0; done
  return 1
}
# (-a: without it CrowdSec 1.4, which Ubuntu 24.04 has, lists only its own bans)
decisions() { # decisions <address>: "<origin> <type> <value> <scenario>" of each ban in force there
  op_sudo "$SEG_HUB" "cscli decisions list -a -o json --ip $1" 2>/dev/null | python3 -c '
import json, sys
for a in json.load(sys.stdin) or []:
    for d in a.get("decisions") or []:
        print(d.get("origin"), d.get("type"), d.get("value"), d.get("scenario"))' 2>/dev/null
}
read_decoy() { # read_decoy <source address> <decoy>; the session stays open for a moment, as a real one would
  # (the isolation cuts it, which ssh would not notice for a long time)
  op_ssh attacker "timeout 12 ssh -b $1 $ATK_SSH appsvc@$WIP 'sudo /usr/bin/env cat /root/honey/$2 >/dev/null 2>&1; sleep 8'" 2>/dev/null || true
}
INC=""; INC2=""
restore() {
  for i in $INC $INC2; do api_post "/api/v1/incidents/$i/unban-addresses" >/dev/null 2>&1; done
  lab_release "$TGT"
  op_sudo "$SEG_HUB" "[ -f $CFG.lab21 ] && mv -f $CFG.lab21 $CFG" 2>/dev/null
  server_restart || echo "  the lab server did not come back: ./labctl deploy"
}

# A ban needs an agent the server has reason to trust: its key a day old, or
# approved by an administrator. The lab's keys are minutes old, so the server
# runs with approval for this scenario, which takes the keys it has as approved.
op_sudo "$SEG_HUB" "[ -f $CFG.lab21 ] && mv -f $CFG.lab21 $CFG   # an earlier run was cut short
  cp -p $CFG $CFG.lab21 && sed -i -e '/^enrollment = /d' -e 's/^\[server\]\$/[server]\nenrollment = \"approval\"/' $CFG
  systemctl start crowdsec"
trap restore EXIT
server_restart || { echo "  [FAIL] the server did not start with enrollment = \"approval\" (see /opt/tvx/server.log on $SEG_HUB)"; exit 1; }

R=0
if OUT="$(op_sudo "$SEG_HUB" "/opt/tvx/tripvex-server test-crowdsec --config $CFG" 2>&1)"; then
  printf '  [PASS] %-26s %s\n' "crowdsec/connection" "$(echo "$OUT" | tail -1)"
else
  printf '  [FAIL] %-26s %s\n' "crowdsec/connection" "$OUT"; exit 1
fi
atk_addrs || { echo "  [FAIL] could not give the attacker its extra addresses"; exit 1; }
SRC="$(atk_src 7)"
op_sudo "$SEG_HUB" "for a in $SRC $ATK_NEVERBAN; do cscli decisions delete --ip \$a; cscli alerts delete --ip \$a; done" >/dev/null 2>&1
for _ in $(seq 1 30); do [ "$(agent_status "$TGT")" = online ] && break; sleep 1; done

# ---- the ban
lab_release "$TGT"; sleep 3
EX="$(snapshot_incidents)"
read_decoy "$SRC" .aws/credentials.bak
echo "  attacker: read the cloud credential decoy over ssh from $SRC"
assert_rule     "crowdsec/incident" honeytoken.tripped isolate "$EX" || R=1
INC="$LAST_INC"
assert_evidence "crowdsec/session_source" honeytoken.tripped session_source "$SRC" || R=1
GOT=""
for _ in $(seq 1 60); do GOT="$(decisions "$SRC")"; [ -n "$GOT" ] && break; sleep 1; done
if [ "$GOT" = "tripvex ban $SRC tripvex/honeytoken.tripped" ]; then
  printf '  [PASS] %-26s %s\n' "crowdsec/banned" "$GOT"
else
  printf '  [FAIL] %-26s decisions for %s: "%s"\n' "crowdsec/banned" "$SRC" "$GOT"; R=1
fi
# CrowdSec may share what it is told, so nothing about the lab may be in it.
ALERTS="$(op_sudo "$SEG_HUB" "cscli alerts list -a -o json --ip $SRC" 2>/dev/null)"
if [ -z "$ALERTS" ] || [ "$ALERTS" = null ]; then
  printf '  [FAIL] %-26s no alert for %s\n' "crowdsec/says_nothing" "$SRC"; R=1
elif LEAK="$(grep -oE "$TGT|appsvc|honey/|credentials|${INC:-no-incident}|$WIP" <<<"$ALERTS" | sort -u)"; [ -n "$LEAK" ]; then
  printf '  [FAIL] %-26s the alert names: %s\n' "crowdsec/says_nothing" "$(echo $LEAK)"; R=1
else
  printf '  [PASS] %-26s no host, user, file or incident in the alert\n' "crowdsec/says_nothing"
fi

# ---- and its end
if [ -z "$GOT" ]; then
  skip "crowdsec/unbanned" "there was no ban to lift"
elif api_post "/api/v1/incidents/$INC/unban-addresses" >/dev/null; then
  for _ in $(seq 1 60); do GOT="$(decisions "$SRC")"; [ -z "$GOT" ] && break; sleep 1; done
  # (an empty answer must be CrowdSec's, not a failed question's)
  if [ -z "$GOT" ] && op_sudo "$SEG_HUB" "cscli decisions list -a -o json --ip $SRC" >/dev/null 2>&1; then
    printf '  [PASS] %-26s no decision left for %s\n' "crowdsec/unbanned" "$SRC"
  else
    printf '  [FAIL] %-26s still there: "%s"\n' "crowdsec/unbanned" "$GOT"; R=1
  fi
else
  printf '  [FAIL] %-26s the server refused the unban\n' "crowdsec/unbanned"; R=1
fi

# ---- never_ban
lab_release "$TGT"; sleep 4
EX="$(snapshot_incidents)"
read_decoy "$ATK_NEVERBAN" db_backup_passwords.txt
echo "  attacker: read the database password decoy from $ATK_NEVERBAN, which is on never_ban"
assert_rule     "never_ban/incident" honeytoken.tripped isolate "$EX" || R=1
INC2="$LAST_INC"
assert_evidence "never_ban/session_source" honeytoken.tripped session_source "$ATK_NEVERBAN" || R=1
sleep 20
GOT="$(decisions "$ATK_NEVERBAN")"
if [ -z "$GOT" ] && op_sudo "$SEG_HUB" "cscli decisions list -a -o json --ip $ATK_NEVERBAN" >/dev/null 2>&1; then
  printf '  [PASS] %-26s nothing banned\n' "never_ban/not_banned"
else
  printf '  [FAIL] %-26s decisions: "%s"\n' "never_ban/not_banned" "$GOT"; R=1
fi
exit $R
