#!/usr/bin/env bash
# Scenario 18 — response modes (Tier 2), on app1.
#   - dry_run: a critical finding is decided but NOT enforced (no iptables cut)
#   - action="shutdown": the decision is recorded as shutdown (run under dry_run
#     so the VM is not actually powered off)
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT=app1
echo "[18] response modes  ->  dry_run (no enforce) / action=shutdown (decision)  (app1)"
R=0

set_resp() { # set_resp <dry_run> <action>
  op_sudo "$TGT" "sed -i 's/^dry_run = .*/dry_run = $1/; s/^action = .*/action = \"$2\"/' /opt/tvx/agent.toml"
}
wait_hit() { # wait_hit <rule> <exclude> -> echoes "id response dry host"
  local r="$1" ex="$2" h="" i
  for i in $(seq 1 60); do h="$(find_inc "$r" "$ex")"; [ -n "$h" ] && break; sleep 1; done
  echo "$h"
}

# (A) dry-run: decide isolate but do not enforce it
set_resp true isolate; agent_rebaseline "$TGT"
EX="$(snapshot_incidents)"
op_sudo "$TGT" "useradd -o -u 0 -M dz$(date +%s)" 2>/dev/null || true
read -r id resp dry host <<<"$(wait_hit account.uid0 "$EX")"
chain="$(op_ssh "$TGT" 'sudo iptables -S TRIPVEX_ISOLATE >/dev/null 2>&1 && echo yes || echo no')"
if [ "$dry" = True ] && [ "$chain" = no ]; then
  printf '  [PASS] %-26s dry_run=%s enforced=%s (no iptables cut)\n' "response/dry_run" "$dry" "$chain"
else
  printf '  [FAIL] %-26s dry_run=%s iptables_chain=%s inc=%s\n' "response/dry_run" "$dry" "$chain" "$id"; R=1
fi

# (B) action=shutdown, still dry-run so the VM survives
set_resp true shutdown; agent_rebaseline "$TGT"
EX="$(snapshot_incidents)"
op_sudo "$TGT" "useradd -o -u 0 -M sd$(date +%s)" 2>/dev/null || true
read -r id2 resp2 dry2 host2 <<<"$(wait_hit account.uid0 "$EX")"
if [ "$resp2" = shutdown ] && [ "$dry2" = True ]; then
  printf '  [PASS] %-26s response=%s dry_run=%s (decision only)\n' "response/shutdown" "$resp2" "$dry2"
else
  printf '  [FAIL] %-26s response=%s dry_run=%s inc=%s\n' "response/shutdown" "$resp2" "$dry2" "$id2"; R=1
fi

# restore stock response policy
set_resp false isolate; agent_rebaseline "$TGT"
exit $R
