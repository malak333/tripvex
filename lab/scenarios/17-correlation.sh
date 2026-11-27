#!/usr/bin/env bash
# Scenario 17 — the same indicator on two hosts (Tier 2).
# The attacker adds a sudo backdoor with the SAME username on web1 AND app1
# within the correlation window. The server groups the two account.admin_added
# incidents by rule+indicator and raises correlation.multi_host at 2 hosts.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
echo "[17] same backdoor on two hosts  ->  correlation.multi_host  (web1 + app1)"
EX="$(snapshot_incidents)"
U="corr$(date +%s)"

for n in web1 app1; do
  op_sudo "$n" "useradd -M $U 2>/dev/null; usermod -aG sudo $U" 2>/dev/null || true
done
echo "  on-host: added sudo backdoor '$U' on web1 and app1"

R=0
assert_fired "correlate/admin_added" account.admin_added "$EX" || R=1
# correlation.multi_host is delivered to notifiers, not stored as an incident;
# observe it via the server's incident-group view (same rule+indicator, 2 hosts).
ok=0
for i in $(seq 1 60); do hc="$(group_hosts "user=$U")"; [ "${hc:-0}" -ge 2 ] && { ok=1; break; }; sleep 1; done
if [ "$ok" = 1 ]; then
  printf '  [PASS] %-26s correlation group host_count=%s (user=%s)\n' "correlate/multi_host" "$hc" "$U"
else
  printf '  [FAIL] %-26s no 2-host correlation group for user=%s\n' "correlate/multi_host" "$U"; R=1
fi
lab_release web1; lab_release app1
exit $R
