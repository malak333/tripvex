#!/usr/bin/env bash
# Scenario 07 — a backdoor bind-shell listener appears on web1.
#   - listener on a bind-shell port  -> net.backdoor_port
#   - any new non-loopback listener   -> net.new_listener
#   - a listener open for 0.5 s       -> net.backdoor_port (kernel audit)
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT="${TVX_TARGET:-web1}"; ASSERT_HOST="$TGT"
echo "[07] backdoor listener  ->  net.backdoor_port / net.new_listener  ($TGT)"
EX="$(snapshot_incidents)"

# Fresh ports each run (the agent reports a port again only after it was closed for
# 10 minutes, or 26 hours, so a fixed port would not fire in a run soon after).
# A port is EITHER a backdoor port OR a plain new listener.
BDP=(1337 4444 4445 5555 6666 6667 6697 9001 12345 31337 54321)
# Only ports the agent has not learned yet; once two are left, start a new baseline.
FREE=($(unseen_ports "$TGT" "${BDP[@]}"))
[ ${#FREE[@]} -ge 2 ] || { agent_rebaseline "$TGT"; FREE=("${BDP[@]}"); }
BDP=("${FREE[@]}")
BP=${BDP[$((RANDOM % ${#BDP[@]}))]}
NP=$((20000 + RANDOM % 9000))
op_sudo "$TGT" "setsid /opt/tvx/tvxhelp listen $BP 40000 >/dev/null 2>&1 & setsid /opt/tvx/tvxhelp listen $NP 40000 >/dev/null 2>&1 &" 2>/dev/null || true
echo "  on-host: opened listeners on tcp/$BP (backdoor) and tcp/$NP (new)"

R=0
assert_fired "listener/backdoor_port" net.backdoor_port "$EX" || R=1
assert_fired "listener/new_listener"  net.new_listener  "$EX" || R=1

# A listener open for half a second, between two passes: only kernel audit
# (Linux) sees it, as it opens.
if audit_blocked "$TGT"; then
  skip "listener/short_lived" "$AUDIT_BLOCKED_WHY"
else
  EX="$(snapshot_incidents)"
  SP=$BP; while [ "$SP" = "$BP" ]; do SP=${BDP[$((RANDOM % ${#BDP[@]}))]}; done
  op_sudo "$TGT" "/opt/tvx/tvxhelp listen $SP 500" 2>/dev/null || true
  echo "  on-host: tcp/$SP listened on for 0.5 s"
  assert_fired "listener/short_lived"   net.backdoor_port "$EX" || R=1
fi
lab_release "$TGT"
pkill_f "$TGT" 'tvxhelp listen' 2>/dev/null || true
exit $R
