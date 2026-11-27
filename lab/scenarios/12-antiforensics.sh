#!/usr/bin/env bash
# Scenario 12 — anti-forensics: wipe the auth log on web1.
#   - auth log shrinks without rotation  -> log.truncated (critical path for HC)
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT=web1
echo "[12] anti-forensics  ->  log.truncated  (web1)"
EX="$(snapshot_incidents)"

op_sudo "$TGT" '
  # make sure the log has size the agent has baselined, then truncate it
  for i in $(seq 1 30); do echo "$(date) sshd[1]: filler line $i" >> /var/log/auth.log; done
  sleep 2
  : > /var/log/auth.log
' 2>/dev/null || true
echo "  on-host: truncated /var/log/auth.log"

R=0
assert_fired "antiforensics/truncate" log.truncated "$EX" || R=1
lab_release "$TGT"
exit $R
