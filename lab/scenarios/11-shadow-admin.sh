#!/usr/bin/env bash
# Scenario 11 — stealth privileged accounts on web1.
#   - a second uid-0 account        -> account.uid0 (critical)
#   - add a user to a root-equivalent group (disk) -> account.root_group_added
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT="${TVX_TARGET:-web1}"; ASSERT_HOST="$TGT"; SFX="$(date +%s)"
echo "[11] shadow admin  ->  account.uid0 / account.root_group_added  ($TGT)"
EX="$(snapshot_incidents)"

op_sudo "$TGT" "
  useradd -o -u 0 -M uidzero$SFX 2>/dev/null || true
  useradd -M rgroup$SFX 2>/dev/null || true
  usermod -aG disk rgroup$SFX 2>/dev/null || true
" 2>/dev/null || true
echo "  on-host: created a uid-0 account and added a fresh user to the disk group"

R=0
assert_fired "account/uid0"             account.uid0             "$EX" || R=1
assert_fired "account/root_group_added" account.root_group_added "$EX" || R=1
lab_release "$TGT"
exit $R
