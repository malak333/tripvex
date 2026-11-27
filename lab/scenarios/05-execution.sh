#!/usr/bin/env bash
# Scenario 05 — suspicious execution (attacker already has code-exec on web1).
# Models three ways autonomous implants run code to evade disk-based AV:
#   - from a world-writable dir  -> proc.suspicious_path
#   - from a deleted binary      -> proc.deleted_exe
#   - from an anonymous memfd     -> proc.fileless
# Actions run via the operator channel (survives containment); the signal on
# the host is identical to a real on-box compromise.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT=web1
echo "[05] suspicious execution  ->  proc.suspicious_path / proc.deleted_exe / proc.fileless  (web1)"
EX="$(snapshot_incidents)"

op_sudo "$TGT" '
  # from /tmp
  cp /bin/sleep /tmp/.payload; setsid /tmp/.payload 40 >/dev/null 2>&1 &
  # deleted exe outside system dirs — delete immediately so the process is
  # FIRST observed already "(deleted)" (the agent evaluates a process once).
  cp /bin/sleep /root/.gone; setsid /root/.gone 40 >/dev/null 2>&1 & rm -f /root/.gone
  # fileless: exec a copy of sleep from an anonymous in-memory file
  python3 - <<PY
import os
fd=os.memfd_create("x")
os.write(fd, open("/bin/sleep","rb").read())
if os.fork()==0:
    os.execv(f"/proc/self/fd/{fd}", ["sleep","40"])
PY
' 2>/dev/null || true
echo "  on-host: ran payloads from /tmp, a deleted path, and a memfd"

R=0
assert_fired "exec/suspicious_path" proc.suspicious_path "$EX" || R=1
assert_fired "exec/deleted_exe"     proc.deleted_exe     "$EX" || R=1
assert_fired "exec/fileless"        proc.fileless        "$EX" || R=1
lab_release "$TGT"
op_sudo "$TGT" 'pkill -f /tmp/.payload; pkill -f /root/.gone; pkill -x sleep' 2>/dev/null || true
exit $R
