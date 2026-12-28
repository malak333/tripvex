#!/usr/bin/env bash
# Scenario 08 — persistence via security-config tampering on web1.
#   - drop a sudoers rule      -> fim.sudoers (critical)
#   - edit a PAM stack          -> fim.pam
#   - weaken sshd_config         -> fim.sshd_config
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT="${TVX_TARGET:-web1}"; ASSERT_HOST="$TGT"
echo "[08] config persistence  ->  fim.sudoers / fim.pam / fim.sshd_config  ($TGT)"
EX="$(snapshot_incidents)"
SFX="$(date +%s)"   # unique each run (the agent baselines file state)

op_sudo "$TGT" "$OWN
  echo 'evil$SFX ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/evil$SFX
  chmod 440 /etc/sudoers.d/evil$SFX   # older sudo rejects all rules while any drop-in is 0644
  for p in /etc/pam.d/common-auth /etc/pam.d/system-auth /etc/pam.d/login; do [ -f \$p ] && { own \$p; echo '# implanted $SFX' >> \$p; break; }; done
  own /etc/ssh/sshd_config
  echo '# backdoor $SFX (PermitRootLogin)' >> /etc/ssh/sshd_config
" 2>/dev/null || true
echo "  on-host: added sudoers rule, edited PAM, weakened sshd_config"

R=0
assert_fired "persist/sudoers"     fim.sudoers     "$EX" || R=1
assert_fired "persist/pam"         fim.pam         "$EX" || R=1
assert_fired "persist/sshd_config" fim.sshd_config "$EX" || R=1
lab_release "$TGT"
exit $R
