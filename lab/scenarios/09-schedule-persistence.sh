#!/usr/bin/env bash
# Scenario 09 — persistence via scheduled jobs / boot hooks on web1.
#   - cron drop-in     -> fim.cron
#   - systemd unit      -> fim.systemd_unit
#   - init / rc.local    -> fim.init
#   - system shell profile -> fim.shell_profile
# All medium severity: these should ALERT (open an incident) but not isolate.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT=web1
echo "[09] schedule persistence  ->  fim.cron / fim.systemd_unit / fim.init / fim.shell_profile  (web1)"
EX="$(snapshot_incidents)"
SFX="$(date +%s)"   # unique each run (the agent baselines file state)

op_sudo "$TGT" "
  echo '* * * * * root /tmp/implant$SFX' > /etc/cron.d/evil$SFX
  printf '[Unit]\nDescription=evil$SFX\n[Service]\nExecStart=/tmp/implant$SFX\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/evil$SFX.service
  printf '#!/bin/sh\n/tmp/implant$SFX &\nexit 0\n' > /etc/rc.local; chmod +x /etc/rc.local
  echo '/tmp/implant$SFX >/dev/null 2>&1 || true' >> /etc/profile
" 2>/dev/null || true
echo "  on-host: added cron, systemd unit, rc.local, /etc/profile hooks"

R=0
assert_fired "persist/cron"          fim.cron          "$EX" || R=1
assert_fired "persist/systemd_unit"  fim.systemd_unit  "$EX" || R=1
assert_fired "persist/init"          fim.init          "$EX" || R=1
assert_fired "persist/shell_profile" fim.shell_profile "$EX" || R=1
lab_release "$TGT"
exit $R
