#!/usr/bin/env bash
# Scenario 07 — a backdoor bind-shell listener appears on web1.
#   - listener on a bind-shell port  -> net.backdoor_port
#   - any new non-loopback listener   -> net.new_listener
#   - a listener open for 0.5 s       -> net.backdoor_port (kernel audit)
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT=web1
echo "[07] backdoor listener  ->  net.backdoor_port / net.new_listener  (web1)"
EX="$(snapshot_incidents)"

# Fresh ports each run (the agent baselines seen listeners, so a fixed port only
# fires once per lab). A port is EITHER a backdoor port OR a plain new listener.
BDP=(1337 4444 4445 5555 6666 6667 6697 9001 12345 31337 54321)
BP=${BDP[$((RANDOM % ${#BDP[@]}))]}
NP=$((20000 + RANDOM % 9000))
op_ssh "$TGT" 'cat > /tmp/listen.py' <<'PY'
import socket, sys, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("", int(sys.argv[1]))); s.listen(); time.sleep(40)
PY
op_sudo "$TGT" "setsid python3 /tmp/listen.py $BP >/dev/null 2>&1 & setsid python3 /tmp/listen.py $NP >/dev/null 2>&1 &" 2>/dev/null || true
echo "  on-host: opened listeners on tcp/$BP (backdoor) and tcp/$NP (new)"

R=0
assert_fired "listener/backdoor_port" net.backdoor_port "$EX" || R=1
assert_fired "listener/new_listener"  net.new_listener  "$EX" || R=1

# A listener open for half a second, between two passes: only kernel audit
# (Linux) sees it, as it opens.
EX="$(snapshot_incidents)"
SP=$BP; while [ "$SP" = "$BP" ]; do SP=${BDP[$((RANDOM % ${#BDP[@]}))]}; done
op_ssh "$TGT" 'cat > /tmp/blink.py' <<'PY'
import socket, sys, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("", int(sys.argv[1]))); s.listen(); time.sleep(0.5); s.close()
PY
op_sudo "$TGT" "python3 /tmp/blink.py $SP" 2>/dev/null || true
echo "  on-host: tcp/$SP listened on for 0.5 s"
assert_fired "listener/short_lived"   net.backdoor_port "$EX" || R=1
lab_release "$TGT"
op_sudo "$TGT" "fuser -k $BP/tcp $NP/tcp" 2>/dev/null || true
exit $R
