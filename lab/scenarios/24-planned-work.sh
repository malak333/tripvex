#!/usr/bin/env bash
# Scenario 24 — planned work: `disarm --for 1m` ends by itself.
#   - during the work a critical finding only alerts
#   - when the time is up the host is armed again, and the report lists it
#   - the next critical finding isolates the host
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT="${TVX_TARGET:-web1}"; ASSERT_HOST="$TGT"
echo "[24] planned work that ends by itself  ->  agent.disarmed / agent.armed  ($TGT)"
SFX="$(date +%s)"; R=0
tell_agent() { # tell_agent <arguments>: the agent's answer
  if is_win "$TGT"; then op_ssh "$TGT" "\"C:\\Program Files\\Tripvex\\tripvex-agent.exe\" $*" </dev/null 2>&1 | tr -d '\r'
  elif is_mac "$TGT"; then op_ssh "$TGT" "sudo /usr/local/sbin/tripvex-agent $*" </dev/null 2>&1
  else op_sudo "$TGT" "/opt/tvx/tripvex-agent $* --config /opt/tvx/agent.toml" </dev/null 2>&1; fi
}
trip() { # trip <1|2>: a critical finding, another one each time
  if is_win "$TGT"; then op_ssh "$TGT" "echo $SFX>> C:\\tvx\\canary$1.txt" </dev/null
  elif is_mac "$TGT"; then op_ssh "$TGT" "echo $SFX | sudo tee -a /opt/tvx/canary$1 >/dev/null" </dev/null
  elif [ "$1" = 1 ]; then op_sudo "$TGT" "echo $SFX >> /root/.tvx-canary"
  else op_sudo "$TGT" "echo 'lab$SFX ALL=(ALL) /bin/true' > /etc/sudoers.d/work$SFX; chmod 440 /etc/sudoers.d/work$SFX"; fi 2>/dev/null
}
RULE2=canary.tripped; is_linux "$TGT" && RULE2=fim.sudoers
armed() { # -> "True -", "False 1798765432", ...: armed, and until when it is not
  api /api/v1/agents 2>/dev/null | python3 -c '
import json, sys
for a in json.load(sys.stdin).get("agents", []):
    if a.get("id") == sys.argv[1]:
        print(a.get("armed"), a.get("work_until") or "-"); break' "$TGT" 2>/dev/null
}
wait_armed() { local i; for i in $(seq 1 "$2"); do [[ "$(armed)" =~ ^$1$ ]] && return 0; sleep 1; done; return 1; }
say() { # say <label> <ok?> <text>
  if [ "$2" = 0 ]; then printf '  [PASS] %-26s %s\n' "$1" "$3"; else printf '  [FAIL] %-26s %s\n' "$1" "$3"; R=1; fi
}

lab_release "$TGT"
wait_armed "True -" 30 || { say "work/armed before" 1 "the host is not armed: $(armed)"; exit 1; }
EX="$(snapshot_incidents)"
OUT="$(tell_agent disarm --for 1m)"; T0=$(date +%s)
echo "$OUT" | sed 's/^/    /'
grep -q "disarmed for 60 seconds" <<<"$OUT"; say "work/answer" $? "says how long"
[ "$R" = 0 ] || exit 1   # (the rest would prove nothing)
assert_fired "work/reported" agent.disarmed "$EX" 30 || R=1
wait_armed "False [0-9]+" 20; say "work/dashboard" $? "armed, until: $(armed)"

EX="$(snapshot_incidents)"; trip 1
echo "  on-host: tripped a canary during the work"
assert_rule "work/only alerts" canary.tripped alert "$EX" 30 || R=1

wait_armed "True -" 110; say "work/over" $? "armed again after $(( $(date +%s) - T0 )) s"
if assert_fired "work/report" agent.armed "$EX" 30; then
  L="$(evidence "$LAST_INC" agent.armed would_have_contained | head -n 1)"   # (each call has it)
  grep -q canary.tripped <<<"$L"; say "work/report lists it" $? "$L"
else R=1; fi

EX="$(snapshot_incidents)"; trip 2
echo "  on-host: another critical finding after the work"
assert_rule "after/isolates" "$RULE2" isolate "$EX" 60 || R=1
lab_release "$TGT"
is_linux "$TGT" && { op_sudo "$TGT" "rm -f /etc/sudoers.d/work$SFX" 2>/dev/null; sleep 6; lab_release "$TGT"; }
exit $R
