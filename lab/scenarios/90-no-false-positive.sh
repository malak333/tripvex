#!/usr/bin/env bash
# Cross-cutting 90 — benign activity must NOT raise an incident.
# The whole point of high-certainty detection is that routine operations don't
# page or contain. Even with the test lab on the noisier `extended` profile and
# alerting from `low`, ordinary use should produce zero new incidents.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT="${TVX_TARGET:-web1}"; ASSERT_HOST="$TGT"
echo "[90] benign activity  ->  NO new incident (false-positive gate)  ($TGT)"
lab_release "$TGT" >/dev/null 2>&1
EX="$(snapshot_incidents)"

# routine, legitimate operations by the expected user from the mgmt network
op_ssh "$TGT" '
  whoami >/dev/null; id >/dev/null
  ls -la /etc >/dev/null; cat /etc/hostname /etc/os-release >/dev/null
  grep -c . /etc/passwd >/dev/null; ps aux >/dev/null; df -h >/dev/null
  echo "routine note $(date)" >> "$HOME/notes.txt"
  /bin/true
' 2>/dev/null || true
echo "  on-host: ran routine commands and wrote a file in \$HOME"
sleep 12

NEW="$(api /api/v1/incidents 2>/dev/null | python3 -c '
import json, sys
ex, host = set(sys.argv[1].split()), sys.argv[2]
print(sum(1 for i in json.load(sys.stdin).get("incidents", [])
          if i["incident_id"] not in ex and host in (i.get("hostname"), i.get("agent_id"))))' "$EX" "$TGT")"
if [ "${NEW:-0}" -eq 0 ]; then
  printf '  [PASS] %-26s 0 new incidents after benign activity\n' "no-false-positive"; R=0
else
  printf '  [FAIL] %-26s %s new incident(s) after benign activity\n' "no-false-positive" "$NEW"; R=1
fi
exit $R
