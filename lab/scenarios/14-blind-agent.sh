#!/usr/bin/env bash
# Scenario 14 — attacker tries to blind the EDR on web1.
#   - SIGKILL the agent  -> agent.offline (server dead-man switch, no clean stop)
#   - SIGTERM the agent  -> agent.stopped (agent reports it on the way out)
# Offline is tested FIRST, on an online agent: a clean stop (SIGTERM) marks the
# agent "stopped" and SUPPRESSES the dead-man, so it must not precede the kill.
# The agent is restarted after each so the lab stays usable.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT="${TVX_TARGET:-web1}"; ASSERT_HOST="$TGT"
echo "[14] blind the agent  ->  agent.offline / agent.stopped  ($TGT)"
R=0

ensure_online() { local i; for i in $(seq 1 20); do [ "$(agent_status "$TGT")" = online ] && return 0; sleep 2; done; }

# --- hard kill -> server marks the agent offline (dead-man switch) -----------
ensure_online
op_sudo "$TGT" 'pkill -KILL -x tripvex-agent' 2>/dev/null || true
echo "  on-host: SIGKILLed tripvex-agent; waiting for the server dead-man switch"
ok=0
for i in $(seq 1 20); do sleep 4; [ "$(agent_status "$TGT")" = offline ] && { ok=1; break; }; done
if [ "$ok" = 1 ]; then
  printf '  [PASS] %-26s server marked %s offline (agent.offline dead-man)\n' "blind/agent_offline" "$TGT"
else
  printf '  [FAIL] %-26s %s did not go offline (status=%s)\n' "blind/agent_offline" "$TGT" "$(agent_status "$TGT")"; R=1
fi
agent_restart "$TGT"; ensure_online

# --- clean termination -> agent.stopped -------------------------------------
EX="$(snapshot_incidents)"
op_sudo "$TGT" 'pkill -TERM -x tripvex-agent' 2>/dev/null || true
echo "  on-host: sent SIGTERM to tripvex-agent"
assert_fired "blind/agent_stopped" agent.stopped "$EX" || R=1
agent_restart "$TGT"; ensure_online

lab_release "$TGT"
exit $R
