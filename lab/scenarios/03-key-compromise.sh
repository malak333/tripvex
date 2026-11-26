#!/usr/bin/env bash
# Scenario 03 — Keys compromised and used.
#
# On app1 (a second server the attacker also has a foothold on), the attacker
# reads the SSH private-key decoy and then plants its own key in root's
# authorized_keys for persistence. The decoy read trips honeytoken.tripped
# (critical); the authorized_keys write trips fim.authorized_keys (critical for
# root). Expected response on app1: isolate.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$HERE/../lib.sh"

echo "[03] stolen SSH key read + authorized_keys tamper  ->  honeytoken.tripped / fim.authorized_keys  ->  isolate (app1)"
EX="$(snapshot_incidents)"
PIP="$(seg_ip app1)"
ATKKEY='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAABACKDOORBACKDOORBACKDOORBACKDOORBACKDOOR00 attacker@implant'

op_ssh attacker "ssh $ATK_SSH appsvc@$PIP '
  sudo /usr/bin/env cat /root/honey/.ssh/id_rsa.bak >/dev/null 2>&1
  sudo /usr/bin/env bash -c \"mkdir -p /root/.ssh; chmod 700 /root/.ssh; echo $ATKKEY >> /root/.ssh/authorized_keys\"
  echo \"  attacker: read SSH key decoy and backdoored root authorized_keys\"
'" 2>/dev/null || true

assert_rule "key/honeytoken" honeytoken.tripped isolate "$EX"; R=$?
find_inc fim.authorized_keys "$EX" >/dev/null 2>&1 && echo "  [info] fim.authorized_keys also fired (persistence)"
lab_release app1
exit $R
