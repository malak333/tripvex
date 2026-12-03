#!/usr/bin/env bash
# Scenario 16 — logins that violate policy (Tier 2), on app1.
#   - remote login as root                       -> auth.root_remote_login
#   - a user not in allow.users logs in           -> auth.unknown_user
#   - a login from outside allow.login_sources     -> auth.unknown_source
# allow.users / allow.login_sources are set in the agent config for this test.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT="${TVX_TARGET:-app1}"; ASSERT_HOST="$TGT"; AIP="$(seg_ip "$TGT")"
echo "[16] policy-violating logins  ->  auth.root_remote_login / auth.unknown_user / auth.unknown_source  ($TGT)"

op_scp "$WORK/atk.pub" "$TGT" /tmp/atk.pub
op_sudo "$TGT" "
  useradd -m -s /bin/bash stranger 2>/dev/null || true
  mkdir -p /root/.ssh /home/stranger/.ssh
  cat /tmp/atk.pub >> /root/.ssh/authorized_keys
  cat /tmp/atk.pub >> /home/stranger/.ssh/authorized_keys
  chmod 700 /root/.ssh /home/stranger/.ssh; chown -R stranger:stranger /home/stranger/.ssh
  # a login policy: only these users / only the mgmt network are expected
  grep -q '^\[allow\]' /opt/tvx/agent.toml || printf '\\n[allow]\\nusers = [\"lab\",\"appsvc\",\"root\"]\\nlogin_sources = [\"$OPERATOR_NET\"]\\n' >> /opt/tvx/agent.toml
" 2>/dev/null || true
agent_rebaseline "$TGT"   # policy + keys become baseline; the logins are the signal
# Seeding authorized_keys trips fim.authorized_keys (a home appearing with keys)
# and isolates app1; let that settle, then release so the attacker can reach it.
sleep 6
lab_release "$TGT"
EX="$(snapshot_incidents)"

# (timeout: a target that isolates mid-handshake would otherwise hang the ssh for good)
K="-i /home/lab/.ssh/atk -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=6 -o BatchMode=yes $ATK_LEGACY"
op_ssh attacker "timeout 20 ssh $K root@$AIP true 2>/dev/null; echo '  attacker: logged in as root from the segment'" 2>/dev/null || true
# The root login isolates the target; release it so the second login gets through
# (on a slower host isolation lands before that login otherwise).
sleep 3; lab_release "$TGT"
op_ssh attacker "timeout 20 ssh $K stranger@$AIP true 2>/dev/null; echo '  attacker: logged in as an unexpected user from the segment'" 2>/dev/null || true

R=0
assert_fired "policy/root_remote"   auth.root_remote_login "$EX" || R=1
assert_fired "policy/unknown_user"  auth.unknown_user      "$EX" || R=1
assert_fired "policy/unknown_source" auth.unknown_source   "$EX" || R=1
# restore the stock config so later scenarios aren't under a login policy
op_sudo "$TGT" "sed -i '/^\[allow\]/,/^login_sources/d' /opt/tvx/agent.toml" 2>/dev/null || true
agent_rebaseline "$TGT"
lab_release "$TGT"
exit $R
