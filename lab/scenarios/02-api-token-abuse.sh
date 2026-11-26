#!/usr/bin/env bash
# Scenario 02 — API tokens compromised and used.
#
# The attacker is already in on web1 as the foothold account. It escalates via
# the misconfigured sudo rule and reads the planted AWS credential / DB
# password decoys, exactly as a credential thief harvesting cloud keys would.
# The read trips honeytoken.tripped (critical). Expected response on web1:
# isolate.
#
# (Note: the decoy keys are not registered with a cloud provider, so detecting
# their USE off-box is honeytoken.used_elsewhere via the canary callback path —
# a documented future extension of this framework. The local read is the
# reliable high-certainty signal and is what this scenario asserts.)
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$HERE/../lib.sh"

echo "[02] stolen API token read  ->  honeytoken.tripped  ->  isolate (web1)"
EX="$(snapshot_incidents)"
WIP="$(seg_ip web1)"

op_ssh attacker "ssh $ATK_SSH appsvc@$WIP '
  sudo /usr/bin/env cat /root/honey/.aws/credentials.bak >/dev/null 2>&1
  sudo /usr/bin/env cat /root/honey/db_backup_passwords.txt >/dev/null 2>&1
  echo \"  attacker: exfiltrated cloud + DB credential decoys\"
'" 2>/dev/null || true

assert_rule "api-token/honeytoken" honeytoken.tripped isolate "$EX"; R=$?
lab_release web1
exit $R
