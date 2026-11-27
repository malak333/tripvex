#!/usr/bin/env bash
# Shared library for the Tripvex test lab. Sourced by labctl and by scenarios.
# Pure helpers only — no side effects at source time except config loading.

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$LAB_DIR/.." && pwd)"
# shellcheck source=/dev/null
source "$LAB_DIR/config/topology.env"

# Operational artifacts (disk images, seeds, console logs, keys, tokens) live
# here — NOT in the repo. Override to keep a lab across reboots.
: "${TVX_LAB_WORK:=${TMPDIR:-/tmp}/tvx-lab}"
WORK="$TVX_LAB_WORK"

FW_CODE=/opt/homebrew/share/qemu/edk2-aarch64-code.fd
FW_VARS=/opt/homebrew/share/qemu/edk2-arm-vars.fd
MONIP=""   # set below once topology is parsed
# vde_switch gives a real multi-point L2 hub (QEMU socket listen/connect only
# bridges one peer, and mcast does not deliver between QEMU procs on macOS).
# The control socket must live at a SHORT path: macOS caps sun_path at ~104.
VDE_CTL=/tmp/tvxvde

# ---- topology accessors --------------------------------------------------
lab_names() { awk 'NF>=7{print $1}' <<<"$TOPOLOGY"; }
_row()      { awk -v n="$1" 'NF>=7 && $1==n{print; exit}' <<<"$TOPOLOGY"; }
_f()        { _row "$1" | awk -v c="$2" '{print $c}'; }
lab_role()  { _f "$1" 2; }
seg_ip()    { _f "$1" 3; }
seg_mac()   { _f "$1" 4; }
mgmt_mac()  { _f "$1" 5; }
mgmt_port() { _f "$1" 6; }
ram_mb()    { _f "$1" 7; }
MONIP="$(seg_ip "$SEG_HUB")"

# ---- operator SSH (host -> VM over the per-VM NAT NIC) --------------------
_sshopts=(-i "$WORK/vmkey" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
          -o LogLevel=ERROR -o ConnectTimeout=6 -o BatchMode=yes)
op_ssh()  { local n="$1"; shift; ssh "${_sshopts[@]}" -p "$(mgmt_port "$n")" lab@127.0.0.1 "$@"; }
op_scp()  { scp "${_sshopts[@]}" -P "$(mgmt_port "$2")" "$1" "lab@127.0.0.1:$3"; }  # op_scp <src> <vm> <dst>
op_sudo() { local n="$1"; shift; op_ssh "$n" "sudo bash -c $(printf '%q' "$*")"; }

# SSH options the attacker VM uses to reach a foothold over the segment,
# interpolated into commands that run ON the attacker (as the `lab` user).
ATK_SSH='-i /home/lab/.ssh/atk -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=6 -o BatchMode=yes'

wait_ssh() { # wait_ssh <name> [tries]
  local n="$1" i
  for i in $(seq 1 "${2:-150}"); do op_ssh "$n" true 2>/dev/null && return 0; sleep 2; done
  return 1
}

# ---- QEMU ------------------------------------------------------------------
boot_vm() { # boot_vm <name> <provision|test>
  local n="$1" mode="$2"
  local port mem mmac smac mgmt segdev
  port="$(mgmt_port "$n")"; mem="$(ram_mb "$n")"; mmac="$(mgmt_mac "$n")"; smac="$(seg_mac "$n")"

  if [ "$mode" = provision ]; then
    mgmt="user,id=m,hostfwd=tcp::${port}-:22"            # internet ON (apt)
  else
    mgmt="user,id=m,restrict=on,hostfwd=tcp::${port}-:22" # air-gapped
  fi
  # The monitor also forwards its API off the mgmt NIC so the host can query it.
  [ "$n" = "$SEG_HUB" ] && mgmt="${mgmt},hostfwd=tcp::${MON_API}-:${MON_API}"

  # One shared L2 segment for every VM via the vde_switch hub.
  segdev="vde,id=s,sock=${VDE_CTL}"

  qemu-system-aarch64 -accel hvf -cpu host -M virt -smp 2 -m "$mem" \
    -drive if=pflash,format=raw,readonly=on,file="$FW_CODE" \
    -drive if=pflash,format=raw,file="$WORK/$n-vars.fd" \
    -drive if=virtio,format=qcow2,file="$WORK/$n.qcow2" \
    -drive if=virtio,format=raw,file="$WORK/$n-seed.iso" \
    -netdev "$mgmt"   -device virtio-net-pci,netdev=m,mac="$mmac" \
    -netdev "$segdev" -device virtio-net-pci,netdev=s,mac="$smac" \
    -display none -serial file:"$WORK/$n-console.log" \
    -pidfile "$WORK/$n.pid" -daemonize
}

start_switch() { # bring up the shared-segment hub (idempotent)
  pgrep -f "vde_switch -d -s $VDE_CTL" >/dev/null 2>&1 && return 0
  rm -rf "$VDE_CTL"
  vde_switch -d -s "$VDE_CTL" -p "$WORK/vde.pid" 2>"$WORK/vde.log"
  sleep 1
  [ -S "$VDE_CTL/ctl" ] || { echo "lib: vde_switch failed to start (see $WORK/vde.log)" >&2; return 1; }
}
stop_switch() {
  [ -f "$WORK/vde.pid" ] && kill "$(cat "$WORK/vde.pid")" 2>/dev/null
  pkill -f "vde_switch -d -s $VDE_CTL" 2>/dev/null
  rm -rf "$VDE_CTL"; rm -f "$WORK/vde.pid"
}

kill_vm() { # kill_vm <name>
  local n="$1" pf="$WORK/$1.pid"
  [ -f "$pf" ] && kill "$(cat "$pf")" 2>/dev/null
  rm -f "$pf"
}

# ---- monitor API (host -> monitor over the forwarded mgmt port) -----------
api() { # api <path>   e.g. api /api/v1/incidents
  curl -fsS -H "Authorization: Bearer $(cat "$WORK/admin.token" 2>/dev/null)" \
       "http://127.0.0.1:${MON_API}$1"
}

snapshot_incidents() { # space-separated incident ids currently known
  api /api/v1/incidents 2>/dev/null \
    | python3 -c 'import json,sys; print(" ".join(i["incident_id"] for i in json.load(sys.stdin).get("incidents",[])))' 2>/dev/null
}

# find_inc <rule> <exclude_ids> -> prints "<id> <response> <dry_run> <host>" for
# the first incident NOT in exclude whose findings include <rule>; empty if none.
# Python does all the HTTP itself (no stdin pipe — a pipe collides with the
# heredoc that carries the script).
find_inc() {
  python3 - "$1" "$2" "$WORK" "$MON_API" <<'PY'
import json, sys, urllib.request
rule, ex, work, port = sys.argv[1], set(sys.argv[2].split()), sys.argv[3], sys.argv[4]
tok = open(work + "/admin.token").read().strip()
def get(path):
    r = urllib.request.Request(f"http://127.0.0.1:{port}{path}",
                               headers={"Authorization": "Bearer " + tok})
    return json.load(urllib.request.urlopen(r, timeout=5))
try:
    incs = get("/api/v1/incidents").get("incidents", [])
except Exception:
    incs = []
for it in incs:
    iid = it["incident_id"]
    if iid in ex:
        continue
    try:
        d = get(f"/api/v1/incidents/{iid}")
    except Exception:
        continue
    hit = any(f.get("rule") == rule
              for e in (d.get("events") or [])
              for f in e.get("envelope", {}).get("findings", []))
    if hit:
        host = it.get("hostname") or it.get("agent_id") or "-"
        print(iid, it.get("response"), it.get("dry_run"), host)
        sys.exit()
PY
}

# assert_rule <label> <rule> <want_response> <exclude_ids> [tries]
# Returns 0 on pass (incident for rule exists with matching response).
assert_rule() {
  local label="$1" rule="$2" want="$3" ex="$4" tries="${5:-90}" hit i
  for i in $(seq 1 "$tries"); do
    hit="$(find_inc "$rule" "$ex")"; [ -n "$hit" ] && break; sleep 1
  done
  if [ -z "$hit" ]; then
    printf '  [FAIL] %-22s no incident for rule %s\n' "$label" "$rule"; return 1
  fi
  local iid resp dry hosts
  read -r iid resp dry hosts <<<"$hit"
  if [ "$resp" = "$want" ]; then
    printf '  [PASS] %-22s rule=%s response=%s dry_run=%s inc=%s hosts=%s\n' \
           "$label" "$rule" "$resp" "$dry" "$iid" "$hosts"
    return 0
  fi
  printf '  [FAIL] %-22s rule=%s response=%s (wanted %s) inc=%s\n' \
         "$label" "$rule" "$resp" "$want" "$iid"; return 1
}

# assert_fired <label> <rule> <exclude_ids> [tries]
# Passes if an incident opened for <rule> (any response) — detection check for
# rules whose severity is below the response threshold.
assert_fired() {
  local label="$1" rule="$2" ex="$3" tries="${4:-60}" hit i
  for i in $(seq 1 "$tries"); do
    hit="$(find_inc "$rule" "$ex")"; [ -n "$hit" ] && break; sleep 1
  done
  if [ -n "$hit" ]; then
    local iid resp dry host; read -r iid resp dry host <<<"$hit"
    printf '  [PASS] %-26s rule=%s inc=%s response=%s host=%s\n' "$label" "$rule" "$iid" "$resp" "$host"
    return 0
  fi
  printf '  [FAIL] %-26s no incident for rule %s\n' "$label" "$rule"; return 1
}

# find_summary <substr> <exclude_ids> -> "<id> <response> <dry_run> <host>" for
# the first incident NOT excluded whose summary contains <substr>. Used for
# server-raised incidents (e.g. agent.offline) that carry no agent findings.
find_summary() {
  python3 - "$1" "$2" "$WORK" "$MON_API" <<'PY'
import sys, urllib.request, json
sub, ex, work, port = sys.argv[1].lower(), set(sys.argv[2].split()), sys.argv[3], sys.argv[4]
tok = open(work + "/admin.token").read().strip()
def get(p):
    r = urllib.request.Request(f"http://127.0.0.1:{port}{p}", headers={"Authorization": "Bearer " + tok})
    return json.load(urllib.request.urlopen(r, timeout=5))
try:
    incs = get("/api/v1/incidents").get("incidents", [])
except Exception:
    incs = []
for it in incs:
    if it["incident_id"] in ex:
        continue
    if sub in str(it.get("summary", "")).lower():
        print(it["incident_id"], it.get("response"), it.get("dry_run"), it.get("hostname") or it.get("agent_id") or "-")
        sys.exit()
PY
}

assert_summary() { # <label> <substr> <exclude_ids> [tries]
  local label="$1" sub="$2" ex="$3" tries="${4:-60}" hit i
  for i in $(seq 1 "$tries"); do
    hit="$(find_summary "$sub" "$ex")"; [ -n "$hit" ] && break; sleep 1
  done
  if [ -n "$hit" ]; then
    local iid resp dry host; read -r iid resp dry host <<<"$hit"
    printf '  [PASS] %-26s match="%s" inc=%s response=%s host=%s\n' "$label" "$sub" "$iid" "$resp" "$host"
    return 0
  fi
  printf '  [FAIL] %-26s no incident with summary ~ "%s"\n' "$label" "$sub"; return 1
}

# offline_lastts <host> -> newest last_ts of an "agent.offline" incident for the
# host (0 if none). The offline incident has a stable id and is reused, so the
# agent.offline test compares last_ts rather than excluding by snapshot.
offline_lastts() {
  python3 - "$1" "$WORK" "$MON_API" <<'PY'
import sys, urllib.request, json
host, work, port = sys.argv[1], sys.argv[2], sys.argv[3]
tok = open(work + "/admin.token").read().strip()
mx = 0
try:
    r = urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/incidents", headers={"Authorization": "Bearer " + tok})
    for it in json.load(urllib.request.urlopen(r, timeout=5)).get("incidents", []):
        if "stopped reporting" in str(it.get("summary", "")).lower() and (it.get("hostname") == host or it.get("agent_id") == host):
            mx = max(mx, int(it.get("last_ts") or 0))
except Exception:
    pass
print(mx)
PY
}

agent_status() { # <agent_id> -> server-side status ("online"/"offline"/...)
  api /api/v1/agents 2>/dev/null | python3 -c '
import json, sys
want = sys.argv[1]
for a in json.load(sys.stdin).get("agents", []):
    if a.get("id") == want:
        print(a.get("status")); break' "$1" 2>/dev/null
}

agent_restart() { # restart the agent on a target (re-baseline after a kill)
  op_ssh "$1" "sudo bash -c 'setsid /opt/tvx/tripvex-agent run --config /opt/tvx/agent.toml >>/opt/tvx/agent.log 2>&1 </dev/null &'"
  sleep 3
}

# group_hosts <indicator_substr> -> max host_count among correlation groups whose
# indicator matches (0 if none). correlation.multi_host is delivered to notifiers
# rather than stored as an incident, so this is how the test observes it.
group_hosts() {
  api /api/v1/groups 2>/dev/null | python3 -c '
import json, sys
sub = sys.argv[1]; mx = 0
try:
    for g in json.load(sys.stdin).get("groups", []):
        if sub in str(g.get("indicator", "")):
            mx = max(mx, int(g.get("host_count") or 0))
except Exception:
    pass
print(mx)' "$1" 2>/dev/null
}

agent_rebaseline() { # drop learned state and restart so current state becomes
  # the baseline (used after a scenario changes config/OS setup that would
  # otherwise be flagged as the signal itself). Clears isolation too.
  lab_release "$1" >/dev/null 2>&1
  op_ssh "$1" 'sudo pkill -KILL -x tripvex-agent 2>/dev/null; sleep 1; sudo rm -f /var/lib/tripvex/state.json'
  agent_restart "$1"
  local i; for i in $(seq 1 20); do [ "$(agent_status "$1")" = online ] && break; sleep 2; done
}

lab_release() { # undo isolation on a target between scenarios
  local n="$1"
  op_sudo "$n" "/opt/tvx/tripvex-agent release --config /opt/tvx/agent.toml" >/dev/null 2>&1 || true
  sleep 2
}
