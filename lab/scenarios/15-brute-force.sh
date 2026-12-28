#!/usr/bin/env bash
# Scenario 15 — SSH brute-force that succeeds (Tier 2).
# The attacker guesses a weak password over the segment; after >= the threshold
# of failures a successful login trips auth.bruteforce_success. Needs password
# auth and rsyslog's duplicate-line suppression OFF (it would otherwise collapse
# the "Failed password" lines below the threshold — a documented gotcha):
# pw_login_setup in lib.sh does both.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT="${TVX_TARGET:-web1}"; ASSERT_HOST="$TGT"; AIP="$(seg_ip "$TGT")"; PW="Brute$RANDOM.pw"
echo "[15] ssh brute-force -> success  ->  auth.bruteforce_success  ($TGT)"

pw_login_setup "$TGT" "$PW" bruteuser
agent_rebaseline "$TGT"   # make the setup the baseline; the brute is the signal
sleep 4                    # let sshd/rsyslog settle and the auth.log baseline set
lab_release "$TGT" >/dev/null 2>&1
EX="$(snapshot_incidents)"

op_ssh attacker "
  for i in \$(seq 1 6); do timeout 20 sshpass -p wrong\$i$RANDOM ssh $ATK_PWSSH bruteuser@$AIP true 2>/dev/null; done
  timeout 20 sshpass -p '$PW' ssh $ATK_PWSSH bruteuser@$AIP true 2>/dev/null; echo '  attacker: 6 failures then a correct password'
" 2>/dev/null || true

assert_fired "brute/bruteforce_success" auth.bruteforce_success "$EX" 90; R=$?
lab_release "$TGT"
pw_login_off "$TGT" bruteuser
exit $R
