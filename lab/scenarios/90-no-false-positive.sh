#!/usr/bin/env bash
# Cross-cutting 90 — benign activity must NOT raise an incident.
# The whole point of high-certainty detection is that routine operations don't
# page or contain. Even with the test lab on the noisier `extended` profile and
# alerting from `low`, ordinary use should produce zero new incidents.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT="${TVX_TARGET:-web1}"; ASSERT_HOST="$TGT"
echo "[90] benign activity  ->  NO new incident (false-positive gate)  ($TGT)"
if is_pve "$TGT"; then
  # Give root's authorized_keys a repeated key (this alerts), for pveproxy to
  # remove below (this must not). Its comment is new each time: the agent does
  # not report the same content again within 10 minutes.
  MARK="tvx90-$$-$RANDOM"
  drop_key() { # if it is still there (removing a repeated key is no finding)
    op_sudo "$TGT" "f=/root/.ssh/authorized_keys; k=\$(LC_ALL=C grep -av ' $MARK\$' \$f) && grep -q ' $MARK\$' \$f && echo \"\$k\" > \$f" >/dev/null 2>&1 || true
  }
  EX="$(snapshot_incidents)"
  op_sudo "$TGT" "f=/root/.ssh/authorized_keys; k=\$(awk '/^ssh-rsa /{print \$1, \$2; exit}' \$f) && [ -n \"\$k\" ] && { [ -z \"\$(tail -c1 \$f)\" ] || echo >> \$f; } && echo \"\$k $MARK\" >> \$f" >/dev/null 2>&1 \
    || echo "  [info] root has no ssh-rsa key to repeat"
  if [ -n "$(wait_inc fim.authorized_keys "$EX" 50)" ]; then
    echo "  [info] a repeated key was added, and reported"
  else
    echo "  [FAIL] the repeated key that was added was not reported"
    drop_key; lab_release "$TGT" >/dev/null 2>&1; exit 1
  fi
fi
lab_release "$TGT" >/dev/null 2>&1
EX="$(snapshot_incidents)"

# routine, legitimate operations by the expected user from the mgmt network
op_ssh "$TGT" '
  whoami >/dev/null; id >/dev/null
  ls -la /etc >/dev/null; cat /etc/hostname /etc/os-release >/dev/null
  grep -c . /etc/passwd >/dev/null; ps aux >/dev/null; df -h >/dev/null
  echo "routine note $(date)" >> "$HOME/notes.txt"
  true
' 2>/dev/null || true
echo "  on-host: ran routine commands and wrote a file in \$HOME"
if is_pve "$TGT"; then
  # Proxmox VE: root's authorized_keys is a link into /etc/pve, which is gone for
  # a moment while pve-cluster restarts and read-only (0400) without quorum.
  op_sudo "$TGT" '
    for i in 1 2 3 4 5; do systemctl restart pve-cluster; sleep 4; done
    systemctl restart pvedaemon pveproxy; pct exec 101 -- true
    if [ -f /etc/pve/corosync.conf ]; then systemctl stop corosync; sleep 10; systemctl start corosync; sleep 10; fi
  ' >/dev/null 2>&1 || true
  echo "  on-host: restarted Proxmox's services, ran a command in the container, lost and regained quorum"
  op_sudo "$TGT" "grep -q ' $MARK\$' /root/.ssh/authorized_keys" 2>/dev/null \
    && echo "  [info] Proxmox did not remove the repeated key: that part was not tested"
fi
sleep 12

NEW="$(api /api/v1/incidents 2>/dev/null | python3 -c '
import json, sys
ex, host = set(sys.argv[1].split()), sys.argv[2]
print(sum(1 for i in json.load(sys.stdin).get("incidents", [])
          if i["incident_id"] not in ex and host in (i.get("hostname"), i.get("agent_id"))))' "$EX" "$TGT")"
if [ "${NEW:-0}" -eq 0 ]; then
  printf '  [PASS] %-26s 0 new incidents after benign activity\n' "no-false-positive"; R=0
else
  printf '  [FAIL] %-26s %s new incident(s) after benign activity\n' "no-false-positive" "$NEW"; R=1
  lab_release "$TGT" >/dev/null 2>&1 # it may have been isolated for them
fi
is_pve "$TGT" && drop_key
exit $R
