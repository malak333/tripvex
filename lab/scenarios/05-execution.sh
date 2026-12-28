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
TGT="${TVX_TARGET:-web1}"; ASSERT_HOST="$TGT"
echo "[05] suspicious execution  ->  proc.suspicious_path / proc.deleted_exe / proc.fileless  ($TGT)"
EX="$(snapshot_incidents)"

op_sudo "$TGT" '
  # (found by name, and still called sleep: NixOS has no /bin/sleep, and there it
  # is one program with all of coreutils that goes by the name it is started as)
  S="$(command -v sleep)"
  # from /tmp
  cp -L "$S" /tmp/.payload; setsid bash -c "exec -a sleep /tmp/.payload 40" >/dev/null 2>&1 &
  # deleted exe outside system dirs: delete it once it is running (removing it
  # straight away can win the race against exec; the agent re-checks every pass)
  cp -L "$S" /root/.gone; setsid bash -c "exec -a sleep /root/.gone 40" >/dev/null 2>&1 &
  for i in 1 2 3 4 5 6 7 8 9 10; do pgrep -x .gone >/dev/null && break; sleep 0.2; done
  rm -f /root/.gone
  # fileless: run a copy of sleep from an anonymous in-memory file (memfd)
  setsid /opt/tvx/tvxhelp memfd "$S" sleep 40 >/dev/null 2>&1 &
' 2>/dev/null || true
echo "  on-host: ran payloads from /tmp, a deleted path, and a memfd"

R=0
assert_fired "exec/suspicious_path" proc.suspicious_path "$EX" || R=1
assert_fired "exec/deleted_exe"     proc.deleted_exe     "$EX" || R=1
# (type -P: `command -v true` names the shell's own true, not the file)
if op_sudo "$TGT" '/opt/tvx/tvxhelp memfd "$(type -P true)" true' >/dev/null 2>&1; then
  assert_fired "exec/fileless"        proc.fileless        "$EX" || R=1
else
  skip "exec/fileless" "no memfd_create on this kernel (needs Linux 3.17)"
fi
lab_release "$TGT"
op_sudo "$TGT" 'pkill -x .payload; pkill -x .gone; pkill -x sleep; rm -f /tmp/.payload' 2>/dev/null || true
exit $R
