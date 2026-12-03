#!/usr/bin/env bash
# Scenario 13 — operator-planted tripwires on web1 (configured in agent.toml
# watch.canaries / watch.files).
#   - touch a canary path   -> canary.tripped (critical)
#   - modify a watched file  -> fim.watched
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT="${TVX_TARGET:-web1}"; ASSERT_HOST="$TGT"
echo "[13] tripwires  ->  canary.tripped / fim.watched  ($TGT)"
EX="$(snapshot_incidents)"

op_sudo "$TGT" '
  echo "touched by attacker" >> /root/.tvx-canary
  echo "altered by attacker" >> /root/.tvx-watched
' 2>/dev/null || true
echo "  on-host: modified the canary and the watched file"

R=0
assert_fired "tripwire/canary"  canary.tripped "$EX" || R=1
assert_fired "tripwire/watched" fim.watched    "$EX" || R=1
lab_release "$TGT"
exit $R
