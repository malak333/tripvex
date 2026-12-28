#!/usr/bin/env bash
# Scenario 09 — persistence via scheduled jobs / boot hooks on web1.
#   - cron drop-in     -> fim.cron
#   - systemd unit      -> fim.systemd_unit
#   - init / rc.local    -> fim.init
#   - system shell profile -> fim.shell_profile
# All medium severity: these should ALERT (open an incident) but not isolate.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT="${TVX_TARGET:-web1}"; ASSERT_HOST="$TGT"
echo "[09] schedule persistence  ->  fim.cron / fim.systemd_unit / fim.init / fim.shell_profile  ($TGT)"
EX="$(snapshot_incidents)"
SFX="$(date +%s)"   # unique each run (the agent baselines file state)

NIX=0; is_nixos "$TGT" && NIX=1   # its /etc/systemd/system is a link into the read-only store

op_sudo "$TGT" "$OWN
  mkdir -p /etc/cron.d; echo '* * * * * root /tmp/implant$SFX' > /etc/cron.d/evil$SFX
  [ -d /run/systemd/system ] && [ $NIX = 0 ] && printf '[Unit]\nDescription=evil$SFX\n[Service]\nExecStart=/tmp/implant$SFX\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/evil$SFX.service
  mkdir -p /etc/init.d; printf '#!/bin/sh\n/tmp/implant$SFX &\nexit 0\n' > /etc/init.d/evil$SFX; chmod +x /etc/init.d/evil$SFX
  printf '#!/bin/sh\n/tmp/implant$SFX &\nexit 0\n' > /etc/rc.local; chmod +x /etc/rc.local
  own /etc/profile
  echo '/tmp/implant$SFX >/dev/null 2>&1 || true' >> /etc/profile
" 2>/dev/null || true
echo "  on-host: added cron, systemd unit, rc.local, /etc/profile hooks"

R=0
assert_fired "persist/cron"          fim.cron          "$EX" || R=1
if [ "$NIX" = 1 ]; then
  skip "persist/systemd_unit" "NixOS keeps its units in the read-only store"
elif op_ssh "$TGT" 'test -d /run/systemd/system'; then
  assert_fired "persist/systemd_unit"  fim.systemd_unit  "$EX" || R=1
else
  skip "persist/systemd_unit" "no systemd on this host"
fi
assert_fired "persist/init"          fim.init          "$EX" || R=1
assert_fired "persist/shell_profile" fim.shell_profile "$EX" || R=1
lab_release "$TGT"
exit $R
