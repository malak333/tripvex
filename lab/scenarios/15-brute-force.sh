#!/usr/bin/env bash
# Scenario 15 — SSH brute-force that succeeds (Tier 2).
# The attacker guesses a weak password over the segment; after >= the threshold
# of failures a successful login trips auth.bruteforce_success. Needs password
# auth and rsyslog's duplicate-line suppression OFF (it would otherwise collapse
# the "Failed password" lines below the threshold — a documented gotcha).
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT="${TVX_TARGET:-web1}"; ASSERT_HOST="$TGT"; AIP="$(seg_ip "$TGT")"; PW="Brute$RANDOM.pw"
echo "[15] ssh brute-force -> success  ->  auth.bruteforce_success  ($TGT)"

op_sudo "$TGT" "
  useradd -m -s /bin/bash bruteuser 2>/dev/null || true
  echo 'bruteuser:$PW' | chpasswd
  # Password logins on: Ubuntu forces 'no' in a 60-* drop-in (sshd is
  # first-wins, so ours sorts first); Red Hat cloud images set it in sshd_config.
  sed -i 's/^PasswordAuthentication .*/PasswordAuthentication yes/' /etc/ssh/sshd_config
  [ -d /etc/ssh/sshd_config.d ] && printf 'PasswordAuthentication yes\\nKbdInteractiveAuthentication no\\n' > /etc/ssh/sshd_config.d/00-lab.conf
  # OpenSSH 9.8+ (Debian 13, Fedora, Arch) refuses a source for a while after a
  # few failed logins (PerSourcePenalties), so the guessed password would never
  # arrive. Older sshd rejects the keyword, so only where it is known.
  if [ -d /etc/ssh/sshd_config.d ] && sshd -T 2>/dev/null | grep -qi '^persourcepenalties'; then
    echo 'PerSourcePenalties no' >> /etc/ssh/sshd_config.d/00-lab.conf
  fi
  # Arch locks an account after 3 failed logins (pam_faillock, deny = 3), so
  # the right password would be refused too.
  [ -f /etc/security/faillock.conf ] && { grep -q '^deny = 50' /etc/security/faillock.conf || echo 'deny = 50' >> /etc/security/faillock.conf; }
  command -v faillock >/dev/null && faillock --user bruteuser --reset
  # repeated-message folding would hide failures (the agent reads them, but slower)
  [ -f /etc/rsyslog.conf ] && { grep -q 'RepeatedMsgReduction off' /etc/rsyslog.conf || echo '\$RepeatedMsgReduction off' >> /etc/rsyslog.conf; }
  if [ -d /run/systemd/system ]; then
    systemctl restart sshd 2>/dev/null || systemctl restart ssh; systemctl restart rsyslog 2>/dev/null
  else
    service sshd restart 2>/dev/null || service ssh restart; service rsyslog restart 2>/dev/null || service syslog restart 2>/dev/null
  fi
" 2>/dev/null || true
agent_rebaseline "$TGT"   # make the setup the baseline; the brute is the signal
sleep 4                    # let sshd/rsyslog settle and the auth.log baseline set
lab_release "$TGT" >/dev/null 2>&1
EX="$(snapshot_incidents)"

PWO="-o PreferredAuthentications=password -o PubkeyAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=6 $ATK_LEGACY"
op_ssh attacker "
  for i in \$(seq 1 6); do timeout 20 sshpass -p wrong\$i$RANDOM ssh $PWO bruteuser@$AIP true 2>/dev/null; done
  timeout 20 sshpass -p '$PW' ssh $PWO bruteuser@$AIP true 2>/dev/null; echo '  attacker: 6 failures then a correct password'
" 2>/dev/null || true

assert_fired "brute/bruteforce_success" auth.bruteforce_success "$EX" 90; R=$?
lab_release "$TGT"
exit $R
