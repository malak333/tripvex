#!/usr/bin/env bash
# Scenario 25 — somebody stops the agent, politely, and it does not come back.
#   - after `quiet_after_secs`           -> agent.quiet (critical, by the server)
#   - on a host that is allowed to be silent  -> nothing
#   - the allowance is taken back        -> the alarm comes at once
# Needs the lab's own server with a short `quiet_after_secs` (90, provision/monitor.sh).
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT="${TVX_TARGET:-web1}"; ASSERT_HOST="$TGT"
echo "[25] a host goes quiet  ->  agent.quiet  ($TGT)"
R=0
AFTER="$(op_ssh "$SEG_HUB" "sudo sed -n 's/^quiet_after_secs *= *//p' /opt/tvx/server.toml" 2>/dev/null | tr -dc 0-9)"
[ -n "$AFTER" ] && [ "$AFTER" -gt 0 ] && [ "$AFTER" -le 300 ] \
  || { skip "quiet" "the lab's server has no quiet_after_secs of 300 or less"; exit 0; }
WAIT=$((AFTER + 45))   # (the server looks every few seconds)

ensure_online() { local i; for i in $(seq 1 30); do [ "$(agent_status "$TGT")" = online ] && return 0; sleep 2; done; return 1; }
stop_agent() { # and make sure of it: an agent that still runs is not quiet either
  local i
  if is_win "$TGT"; then op_ssh "$TGT" 'powershell -NoProfile -Command "Stop-ScheduledTask TripvexAgent; Start-Sleep 1; Get-Process tripvex-agent -EA SilentlyContinue | Stop-Process -Force"' </dev/null
  elif is_mac "$TGT"; then op_ssh "$TGT" 'sudo launchctl bootout system/com.tripvex.agent' </dev/null
  else op_sudo "$TGT" 'pkill -TERM -x tripvex-agent' 2>/dev/null; fi
  # (30: the lab server's offline_after_secs, for one that ended without a word)
  for i in $(seq 1 60); do [ "$(agent_status "$TGT")" = online ] || return 0; sleep 1; done
  printf '  [FAIL] %-26s the agent did not stop\n' "quiet/stop"; R=1
}
start_agent() {
  if is_win "$TGT"; then op_ssh "$TGT" 'powershell -NoProfile -Command "Start-ScheduledTask TripvexAgent"' </dev/null
  elif is_mac "$TGT"; then op_ssh "$TGT" 'sudo launchctl bootstrap system /Library/LaunchDaemons/com.tripvex.agent.plist' </dev/null
  else agent_restart "$TGT"; fi
  ensure_online || { printf '  [FAIL] %-26s the agent does not report again\n' "quiet/restart"; R=1; }
}
# Hosts that go quiet together share one alarm, booked under one of them.
quiet_since() { # quiet_since <unix time> -> "<incident> <severity>" of an alarm that names this host; fails if it can't tell
  python3 - "$1" "$TGT" <<'PY'
import json, os, re, ssl, sys, urllib.request
since, host = int(sys.argv[1]), sys.argv[2]
ctx = ssl.create_default_context(cafile=os.environ.get("TVX_API_CA") or None)
tok = open(os.environ["TVX_ADMIN_TOKEN_FILE"]).read().strip()
def get(p):
    r = urllib.request.Request(os.environ["TVX_API_URL"] + p, headers={"Authorization": "Bearer " + tok})
    return json.load(urllib.request.urlopen(r, timeout=5, context=ctx))
try:
    for i in get("/api/v1/incidents?limit=1000").get("incidents", []):
        if int(i.get("last_ts") or 0) < since or "nobody is watching" not in str(i.get("summary", "")).lower():
            continue
        for e in get("/api/v1/incidents/" + i["incident_id"]).get("events") or []:
            for f in e.get("envelope", {}).get("findings", []):
                named = f.get("title", "") + " " + (f.get("evidence") or {}).get("hosts", "")
                if f.get("rule") == "agent.quiet" and re.search(r"(?<![\w-])%s(?![\w-])" % re.escape(host), named, re.I):
                    print(i["incident_id"], f.get("severity")); sys.exit()
except Exception as e:
    sys.exit("error: %s" % e)
PY
}
assert_alarm() { # assert_alarm <label> <since> <secs>
  local hit="" i t0; t0=$(date +%s)
  for i in $(seq 1 $(($3 / 3))); do hit="$(quiet_since "$2")"; [ -n "$hit" ] && break; sleep 3; done
  case "$hit" in
    *" critical") printf '  [PASS] %-26s rule=agent.quiet inc=%s after %s s\n' "$1" "${hit% *}" $(($(date +%s) - t0)) ;;
    *) printf '  [FAIL] %-26s no critical agent.quiet for %s within %s s (%s)\n' "$1" "$TGT" "$3" "$hit"; R=1 ;;
  esac
}
allow() { api_post "/api/v1/agents/$TGT/quiet" "{\"allow\": \"$1\"}" >/dev/null || { printf '  [FAIL] %-26s the server refused "%s"\n' "quiet/allow" "$1"; R=1; }; }

lab_release "$TGT"; allow no
ensure_online || { printf '  [FAIL] %-26s %s is not online\n' "quiet/before" "$TGT"; exit 1; }
# --- stopped, and nobody starts it again ------------------------------------
T="$(date +%s)"; stop_agent
echo "  on-host: stopped the agent; the alarm is due after $AFTER s"
assert_alarm "quiet/alarm" "$T" "$WAIT"
start_agent

# --- the same on a host that may be silent ----------------------------------
allow 2h; sleep 3
T="$(date +%s)"; stop_agent
echo "  on-host: stopped it again, on a host allowed to be silent"
sleep "$WAIT"
LOOKED=no; for i in 1 2 3; do HIT="$(quiet_since "$T")" && { LOOKED=yes; break; }; sleep 3; done
if [ -z "$HIT" ] && [ "$LOOKED" = yes ]; then printf '  [PASS] %-26s no alarm in %s s\n' "quiet/allowed" "$WAIT"
else printf '  [FAIL] %-26s %s\n' "quiet/allowed" "${HIT:-the server does not answer}"; R=1; fi
allow no
assert_alarm "quiet/allowance ends" "$T" 45
start_agent
exit $R
