#!/usr/bin/env bash
# Scenario 19 — one process attaches to sshd with ptrace on web1, as
# credential stealers do; attaching to its own child stays quiet.
#   - ptrace attach to sshd   -> proc.ptrace_attach (high, kernel audit)
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT=web1
echo "[19] ptrace  ->  proc.ptrace_attach  (web1)"
EX="$(snapshot_incidents)"

op_ssh "$TGT" 'cat > /tmp/attach.py' <<'PY'
import ctypes, os, subprocess
libc = ctypes.CDLL(None, use_errno=True)
pid = int(subprocess.check_output(["pgrep", "-o", "-x", "sshd"]).split()[0])
if libc.ptrace(16, pid, 0, 0) == 0:  # PTRACE_ATTACH
    os.waitpid(pid, 0x40000000)      # __WALL
    libc.ptrace(17, pid, 0, 0)       # PTRACE_DETACH
    print("attached to sshd", pid)
PY
op_sudo "$TGT" "python3 /tmp/attach.py" 2>/dev/null || true

R=0
assert_fired "ptrace/sshd" proc.ptrace_attach "$EX" || R=1
lab_release "$TGT"
op_sudo "$TGT" "rm -f /tmp/attach.py" 2>/dev/null || true
exit $R
