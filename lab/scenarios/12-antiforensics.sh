#!/usr/bin/env bash
# Scenario 12 — anti-forensics: wipe the auth log on web1.
#   - auth log shrinks without rotation  -> log.truncated (critical path for HC)
#   - no auth log (Debian 12+, Fedora, Arch log only to the journal): the
#     journal is wiped with `--rotate --vacuum-time=1s` -> log.truncated
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT="${TVX_TARGET:-web1}"; ASSERT_HOST="$TGT"
echo "[12] anti-forensics  ->  log.truncated  ($TGT)"
EX="$(snapshot_incidents)"

op_sudo "$TGT" '
  # make sure the log has size the agent has baselined, then truncate it
  L=""
  for f in /var/log/auth.log /var/log/secure; do [ -f $f ] && { L=$f; break; }; done
  if [ -n "$L" ]; then
    for i in $(seq 1 30); do echo "$(date) sshd[1]: filler line $i" >> $L; done
    sleep 2
    : > $L
    echo "  on-host: truncated $L"
  else
    for i in $(seq 1 30); do logger -t lab-filler "filler line $i"; done
    journalctl --rotate >/dev/null 2>&1; sleep 2
    journalctl --rotate --vacuum-time=1s >/dev/null 2>&1
    echo "  on-host: no auth log; wiped the systemd journal"
  fi
' 2>/dev/null || true

R=0
assert_fired "antiforensics/truncate" log.truncated "$EX" || R=1
lab_release "$TGT"
exit $R
