#!/usr/bin/env bash
# Scenario 15 — SSH brute-force that succeeds (Tier 2).
# The attacker guesses a weak password over the segment; after >= the threshold
# of failures a successful login trips auth.bruteforce_success. Needs password
# auth and rsyslog's duplicate-line suppression OFF (it would otherwise collapse
# the "Failed password" lines below the threshold — a documented gotcha).
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT=web1; AIP="$(seg_ip web1)"; PW="Brute$RANDOM.pw"
echo "[15] ssh brute-force -> success  ->  auth.bruteforce_success  (web1)"

op_sudo "$TGT" "
  useradd -m -s /bin/bash bruteuser 2>/dev/null || true
  echo 'bruteuser:$PW' | chpasswd
  # Ubuntu cloud images force 'PasswordAuthentication no' in a 60-* drop-in, and
  # sshd is first-wins, so our override must sort EARLIER (00-).
  printf 'PasswordAuthentication yes\nKbdInteractiveAuthentication no\n' > /etc/ssh/sshd_config.d/00-lab.conf
  grep -q 'RepeatedMsgReduction off' /etc/rsyslog.conf || echo '\$RepeatedMsgReduction off' >> /etc/rsyslog.conf
  systemctl restart ssh rsyslog
" 2>/dev/null || true
agent_rebaseline "$TGT"   # make the setup the baseline; the brute is the signal
sleep 4                    # let sshd/rsyslog settle and the auth.log baseline set
lab_release "$TGT" >/dev/null 2>&1
EX="$(snapshot_incidents)"

PWO='-o PreferredAuthentications=password -o PubkeyAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=6'
op_ssh attacker "
  for i in \$(seq 1 6); do sshpass -p wrong\$i$RANDOM ssh $PWO bruteuser@$AIP true 2>/dev/null; done
  sshpass -p '$PW' ssh $PWO bruteuser@$AIP true 2>/dev/null; echo '  attacker: 6 failures then a correct password'
" 2>/dev/null || true

assert_fired "brute/bruteforce_success" auth.bruteforce_success "$EX" 90; R=$?
lab_release "$TGT"
exit $R
