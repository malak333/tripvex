#!/usr/bin/env bash
# Scenario 19 — one process attaches to sshd with ptrace on web1, as
# credential stealers do; attaching to its own child stays quiet.
#   - ptrace attach to sshd   -> proc.ptrace_attach (high, kernel audit)
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT="${TVX_TARGET:-web1}"; ASSERT_HOST="$TGT"
echo "[19] ptrace  ->  proc.ptrace_attach  ($TGT)"
EX="$(snapshot_incidents)"

if audit_blocked "$TGT"; then skip "ptrace/sshd" "$AUDIT_BLOCKED_WHY"; exit 0; fi
op_sudo "$TGT" '/opt/tvx/tvxhelp ptrace $(pgrep -o -x sshd)' 2>/dev/null || true
R=0
assert_fired "ptrace/sshd" proc.ptrace_attach "$EX" || R=1
lab_release "$TGT"
exit $R
