#!/usr/bin/env bash
# Scenario 08 — persistence via security-config tampering on web1.
#   - drop a sudoers rule      -> fim.sudoers (critical)
#   - edit a PAM stack          -> fim.pam
#   - weaken sshd_config         -> fim.sshd_config
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT=web1
echo "[08] config persistence  ->  fim.sudoers / fim.pam / fim.sshd_config  (web1)"
EX="$(snapshot_incidents)"
SFX="$(date +%s)"   # unique each run (the agent baselines file state)

op_sudo "$TGT" "
  echo 'evil$SFX ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/evil$SFX
  echo '# implanted $SFX' >> /etc/pam.d/common-auth
  echo '# backdoor $SFX (PermitRootLogin)' >> /etc/ssh/sshd_config
" 2>/dev/null || true
echo "  on-host: added sudoers rule, edited PAM, weakened sshd_config"

R=0
assert_fired "persist/sudoers"     fim.sudoers     "$EX" || R=1
assert_fired "persist/pam"         fim.pam         "$EX" || R=1
assert_fired "persist/sshd_config" fim.sshd_config "$EX" || R=1
lab_release "$TGT"
exit $R
