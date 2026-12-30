#!/usr/bin/env bash
# Shared library for the Tripvex test lab. Sourced by labctl and by scenarios.
# Pure helpers only — no side effects at source time except config loading.

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$LAB_DIR/.." && pwd)"
# Backend: qemu (default; VMs on this machine) or hyperv (real Hyper-V VMs on a
# Windows host reached over ssh: TVX_HV_HOST=user@host, and TVX_HV_CTL=<ssh
# ControlPath> to reuse an authenticated connection).
LAB_BACKEND="${TVX_LAB_BACKEND:-qemu}"
# shellcheck source=/dev/null
if [ "$LAB_BACKEND" = hyperv ]; then
  source "$LAB_DIR/config/topology-hyperv.env"
else
  source "$LAB_DIR/config/topology.env"
fi

# Operational artifacts (disk images, seeds, console logs, keys, tokens) live
# here — NOT in the repo. Override to keep a lab across reboots.
if [ "$LAB_BACKEND" = hyperv ]; then
  : "${TVX_LAB_WORK:=$HOME/tvx-hvlab}"
else
  : "${TVX_LAB_WORK:=${TMPDIR:-/tmp}/tvx-lab}"
fi
WORK="$TVX_LAB_WORK"

# Two hosts are supported: macOS on Apple silicon (arm64 guests under HVF, UEFI
# firmware, vde_switch segment) and x86_64 Linux with KVM (amd64 guests, BIOS
# boot, the seghub.py segment), which includes a WSL2 distribution.
LAB_HOST="$(uname -s)"
FW_CODE=/opt/homebrew/share/qemu/edk2-aarch64-code.fd
FW_VARS=/opt/homebrew/share/qemu/edk2-arm-vars.fd
MONIP=""   # set below once topology is parsed
# vde_switch gives a real multi-point L2 hub (QEMU socket listen/connect only
# bridges one peer, and mcast does not deliver between QEMU procs on macOS).
# The control socket must live at a SHORT path: macOS caps sun_path at ~104.
VDE_CTL=/tmp/tvxvde

# ---- topology accessors --------------------------------------------------
# The macOS host (role mactarget) runs on this machine, so only where that is a
# Mac with its VM set up; elsewhere it is left out of the lab.
MACVM_OK=0; [ "$LAB_HOST" = Darwin ] && [ -x "$WORK/mac/tart.app/Contents/MacOS/tart" ] && MACVM_OK=1
all_names() { awk -v mac="$MACVM_OK" 'NF>=7 && ($2!="mactarget" || mac==1){print $1}' <<<"$TOPOLOGY"; }
# TVX_LAB_HOSTS="nixos,pve9" limits everything labctl does to those hosts, the
# monitor and the attacker.
export TVX_LAB_HOSTS="${TVX_LAB_HOSTS:-}"
lab_names() {
  [ -n "$TVX_LAB_HOSTS" ] || { all_names; return; }
  local n; for n in $(all_names); do
    case ",${TVX_LAB_HOSTS// /,}," in *",$n,"*) echo "$n"; continue ;; esac
    case "$(lab_role "$n")" in monitor|attacker) echo "$n" ;; esac
  done
}
_row()      { awk -v n="$1" 'NF>=7 && $1==n{print; exit}' <<<"$TOPOLOGY"; }
_f()        { _row "$1" | awk -v c="$2" '{print $c}'; }
lab_role()  { _f "$1" 2; }
seg_ip()    { _f "$1" 3; }
seg_mac()   { _f "$1" 4; }
mgmt_mac()  { _f "$1" 5; }
mgmt_port() { _f "$1" 6; }
ram_mb()    { _f "$1" 7; }
is_win()    { [ "$(lab_role "$1")" = wintarget ]; }
is_mac()    { [ "$(lab_role "$1")" = mactarget ]; }
is_linux()  { ! is_win "$1" && ! is_mac "$1"; }
hv_names()  { local n; for n in $(lab_names); do is_mac "$n" || echo "$n"; done; }   # the VMs on the Windows host
macvm()     { TVX_LAB_WORK="$WORK" "$LAB_DIR/tools/macvm.sh" "$@"; }
lab_image() { _f "$1" 8; }   # Hyper-V: base disk name
is_pve()    { case "$1" in pve*) true ;; *) false ;; esac; }   # becomes a Proxmox VE node (provision/pve.sh)
seg_udp()   { echo $((SEG_PORT + $(all_names | grep -nx "$1" | cut -d: -f1))); }  # Linux segment port
MONIP="$(seg_ip "$SEG_HUB")"

# ---- operator SSH (host -> VM over the per-VM NAT NIC) --------------------
# Give up on a dead connection after a minute: restoring the Windows firewall
# drops the session that asked for the release, and ssh would wait for good.
SSH_ALIVE=(-o ServerAliveInterval=15 -o ServerAliveCountMax=4)
_sshopts=(-i "$WORK/vmkey" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
          -o LogLevel=ERROR -o ConnectTimeout=6 -o BatchMode=yes "${SSH_ALIVE[@]}")
if [ "$LAB_BACKEND" = hyperv ]; then
  # Old guests (CentOS 5's OpenSSH 4.3) need SHA-1 RSA and group14 key exchange.
  _legacy=(-o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa -o KexAlgorithms=+diffie-hellman-group14-sha1)
  _hvssh=(ssh -o BatchMode=yes -o ConnectTimeout=10)
  [ -n "${TVX_HV_CTL:-}" ] && _hvssh+=(-o "ControlPath=$TVX_HV_CTL")
  _sshopts+=("${_legacy[@]}" -o "ProxyCommand=${_hvssh[*]} -W %h:%p ${TVX_HV_HOST:-}")
  _macopts=(-i "$WORK/vmkey" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
            -o LogLevel=ERROR -o ConnectTimeout=6 -o BatchMode=yes "${SSH_ALIVE[@]}")
  op_ssh() { local n="$1"; shift
             if is_mac "$n"; then ssh "${_macopts[@]}" "admin@$(macvm ip "$n")" "$@"; return; fi
             ssh "${_sshopts[@]}" "lab@$(seg_ip "$n")" "$@"; }
  op_scp() { if is_mac "$2"; then scp "${_macopts[@]}" "$1" "admin@$(macvm ip "$2"):$3"; return; fi
             scp "${_sshopts[@]}" "$1" "lab@$(seg_ip "$2"):$3"; }
  # The Windows host: hv_ssh <cmd>, hv <hv.ps1 args>, hv_put <local> <C:/path>
  hv_ssh() { [ -n "${TVX_HV_HOST:-}" ] || { echo "lib: set TVX_HV_HOST=user@windows-host" >&2; return 1; }
             "${_hvssh[@]}" "$TVX_HV_HOST" "$@"; }
  hv()     { hv_ssh "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\tvx\\hvlab\\hv.ps1 $*" | tr -d '\r'; }
  hv_put() { scp -q -o BatchMode=yes ${TVX_HV_CTL:+-o ControlPath=$TVX_HV_CTL} "$1" "$TVX_HV_HOST:$2"; }
  # win_ps <vm> <local.ps1> [args]: run a PowerShell script on a Windows VM.
  win_ps() { local n="$1" f="$2" r; shift 2; r="C:/tvx/$(basename "$f")"
             op_scp "$f" "$n" "$r" && op_ssh "$n" "powershell -NoProfile -ExecutionPolicy Bypass -File $r $*" </dev/null | tr -d '\r'; }
  hv_forward() { # the monitor API on the operator's 127.0.0.1:$MON_API
    curl -fsS -m 3 "http://127.0.0.1:$MON_API/readyz" >/dev/null 2>&1 && return 0
    if [ -n "${TVX_HV_CTL:-}" ]; then
      ssh -o "ControlPath=$TVX_HV_CTL" -O forward -L "$MON_API:$(seg_ip "$SEG_HUB"):$MON_API" "$TVX_HV_HOST" 2>/dev/null
    else
      ssh -fN -o BatchMode=yes -o ExitOnForwardFailure=yes -L "$MON_API:$(seg_ip "$SEG_HUB"):$MON_API" "$TVX_HV_HOST"
    fi
  }
  OPERATOR_NET="$SEG_GW/32"   # the operator reaches the VMs from the Windows host
else
  _legacy=()
  op_ssh()  { local n="$1"; shift; ssh "${_sshopts[@]}" -p "$(mgmt_port "$n")" lab@127.0.0.1 "$@"; }
  op_scp()  { scp "${_sshopts[@]}" -P "$(mgmt_port "$2")" "$1" "lab@127.0.0.1:$3"; }  # op_scp <src> <vm> <dst>
  OPERATOR_NET="10.0.2.0/24"  # QEMU user-net: the operator's per-VM NAT NIC
fi
op_sudo() { local n="$1"; shift; op_ssh "$n" "sudo bash -c $(printf '%q' "$*")"; }
# pkill_f <host> <pattern>...: `pkill -f` for processes a scenario left behind.
# The remote shell's own command line holds the pattern too, so a plain
# `pkill -f` ends that shell and whatever was to run after it. `[x]yz` matches
# xyz but not itself. Nothing else in the same command may name the pattern.
pkill_f() { local n="$1" p c=""; shift
            for p in "$@"; do c="${c}pkill -f '[${p:0:1}]${p:1}'; "; done
            op_sudo "$n" "${c}true"; }

# SSH options the attacker VM uses to reach a foothold over the segment,
# interpolated into commands that run ON the attacker (as the `lab` user).
# ATK_LEGACY lets it reach old guests too. No GSSAPI: Red Hat servers offer it,
# and the client's Kerberos lookup stalls on the air-gapped segment.
ATK_LEGACY='-o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa -o KexAlgorithms=+diffie-hellman-group14-sha1 -o GSSAPIAuthentication=no'
ATK_SSH="-i /home/lab/.ssh/atk -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=6 -o BatchMode=yes $ATK_LEGACY"

# The same for password logins (sshpass): one guess per connection.
ATK_PWSSH="-o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=6 $ATK_LEGACY"

# The attacker's extra addresses (ATK_POOL in lab/config), so that each case of a
# scenario comes from a source of its own: `ssh -b $(atk_src 3) ...` on the attacker.
atk_src() { awk -v n="$1" '{print $n}' <<<"$ATK_POOL"; }
atk_addrs() { # put them on its segment NIC (they are gone after a reboot)
  op_sudo attacker "d=\$(ip -o -4 addr show | awk -v a='$(seg_ip attacker)/24' '\$4 == a {print \$2; exit}')
    [ -n \"\$d\" ] || exit 1
    for a in $ATK_POOL $ATK_NEVERBAN; do ip addr replace \$a/24 dev \$d || exit 1; done"
}

# ---- per-host scenario helpers ----------------------------------------------
# On-host scenarios run against TVX_TARGET (default: their usual host) and only
# count incidents from that host, so several hosts can be tested at once.
skip() { printf '  [SKIP] %-26s %s\n' "$1" "$2"; }
# Fedora's default audit rules start with `-a task,never`: no syscall audit for
# new processes, so what only kernel audit sees (ptrace, a listener or module
# that comes and goes between two passes) cannot be caught there.
audit_blocked() { op_sudo "$1" "auditctl -l 2>/dev/null | grep -q 'never,task'" 2>/dev/null; }
AUDIT_BLOCKED_WHY="the host's audit rules include -a task,never (Fedora's default)"
tgt_has() { op_ssh "$1" "command -v $2 >/dev/null 2>&1 || test -e $2"; }    # tgt_has <vm> <cmd|path>
is_nixos() { op_ssh "$1" 'test -e /etc/NIXOS'; }
# For commands on a target: `own FILE` before writing to a file of /etc. NixOS
# keeps most of them as links into its read-only store; this puts a copy in the
# link's place. The next `nixos-rebuild switch` puts the link back.
OWN='own() { case "$(readlink -f "$1")" in /nix/store/*) cp -L "$1" "$1.tvx" && chmod u+w "$1.tvx" && mv -f "$1.tvx" "$1" ;; esac; }'
tgt_first() { local n="$1"; shift; op_ssh "$n" "for f in $*; do [ -e \$f ] && { echo \$f; break; }; done"; }

wait_ssh() { # wait_ssh <name> [tries]
  local n="$1" i
  for i in $(seq 1 "${2:-150}"); do op_ssh "$n" true 2>/dev/null && return 0; sleep 2; done
  return 1
}

vm_reboot() { # vm_reboot <vm> [tries]: restart it and wait until it is back up
  # (ssh alone also answers from the system that is still going down)
  local n="$1" i before now id='cat /proc/sys/kernel/random/boot_id'
  before="$(op_ssh "$n" "$id")"; [ -n "$before" ] || return 1
  op_ssh "$n" "sudo sh -c '/sbin/reboot || reboot'" >/dev/null 2>&1 || true
  for i in $(seq 1 "${2:-150}"); do
    sleep 2; now="$(op_ssh "$n" "$id" 2>/dev/null)"
    [ -n "$now" ] && [ "$now" != "$before" ] && return 0
  done
  return 1
}

# pw_login_setup <vm> <password> <user>...: accounts with that password, and an
# sshd that lets them in with it. Rebaseline afterwards: none of this is the signal.
pw_login_setup() {
  local n="$1" pw="$2"; shift 2
  op_sudo "$n" "
  for u in $*; do
    useradd -m -s /bin/bash \$u 2>/dev/null || true
    echo \"\$u:$pw\" | chpasswd
  done
  # Password logins on: Ubuntu forces 'no' in a 60-* drop-in (sshd is
  # first-wins, so ours sorts first); Red Hat cloud images set it in sshd_config.
  # (NixOS: set in lab/nixos/configuration.nix; the file is a link to the store.)
  [ -L /etc/ssh/sshd_config ] || sed -i 's/^PasswordAuthentication .*/PasswordAuthentication yes/' /etc/ssh/sshd_config
  [ -d /etc/ssh/sshd_config.d ] && printf 'PasswordAuthentication yes\\nKbdInteractiveAuthentication no\\n' > /etc/ssh/sshd_config.d/00-lab.conf
  # OpenSSH 9.8+ (Debian 13, Fedora, Arch) refuses a source for a while after a
  # few failed logins (PerSourcePenalties), so the guessed password would never
  # arrive. Older sshd rejects the keyword, so only where it is known.
  if [ -d /etc/ssh/sshd_config.d ] && sshd -T 2>/dev/null | grep -qi '^persourcepenalties'; then
    echo 'PerSourcePenalties no' >> /etc/ssh/sshd_config.d/00-lab.conf
  fi
  # Arch locks an account after 3 failed logins (pam_faillock, deny = 3), so
  # the right password would be refused too.
  [ -f /etc/security/faillock.conf ] && { grep -q '^deny = 50' /etc/security/faillock.conf || echo 'deny = 50' >> /etc/security/faillock.conf; }
  command -v faillock >/dev/null && for u in $*; do faillock --user \$u --reset; done
  # repeated-message folding would hide failures (the agent reads them, but slower)
  [ -f /etc/rsyslog.conf ] && { grep -q 'RepeatedMsgReduction off' /etc/rsyslog.conf || echo '\$RepeatedMsgReduction off' >> /etc/rsyslog.conf; }
  if [ -d /run/systemd/system ]; then
    systemctl restart sshd 2>/dev/null || systemctl restart ssh; systemctl restart rsyslog 2>/dev/null
  else
    service sshd restart 2>/dev/null || service ssh restart; service rsyslog restart 2>/dev/null || service syslog restart 2>/dev/null
  fi
" 2>/dev/null || true
}

# pw_login_off <vm> <user>...: those accounts cannot log in any more. (sshd still
# takes passwords; the next pw_login_setup gives them a new one.)
pw_login_off() {
  local n="$1"; shift
  op_sudo "$n" "for u in $*; do usermod -L \$u; done" >/dev/null 2>&1 || true
}

# ---- QEMU ------------------------------------------------------------------
boot_vm() { # boot_vm <name> <provision|test>
  if is_mac "$1"; then macvm start "$1" >/dev/null; return; fi
  if [ "$LAB_BACKEND" = hyperv ]; then hv start "$1" >/dev/null; return; fi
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

  if [ "$LAB_HOST" = Linux ]; then
    # One shared L2 segment for every VM via seghub.py on the loopback.
    segdev="dgram,id=s,local.type=inet,local.host=127.0.0.1,local.port=$(seg_udp "$n"),remote.type=inet,remote.host=127.0.0.1,remote.port=${SEG_PORT}"
    qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m "$mem" \
      -drive if=virtio,format=qcow2,file="$WORK/$n.qcow2" \
      -drive if=virtio,format=raw,file="$WORK/$n-seed.iso" \
      -netdev "$mgmt"   -device virtio-net-pci,netdev=m,mac="$mmac" \
      -netdev "$segdev" -device virtio-net-pci,netdev=s,mac="$smac" \
      -display none -serial file:"$WORK/$n-console.log" \
      -pidfile "$WORK/$n.pid" -daemonize
    return
  fi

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
  if [ "$LAB_BACKEND" = hyperv ]; then hv setup >/dev/null; return; fi
  if [ "$LAB_HOST" = Linux ]; then
    pgrep -f "seghub.py $SEG_PORT " >/dev/null 2>&1 && return 0
    local ports="" n; for n in $(all_names); do ports="$ports $(seg_udp "$n")"; done
    # shellcheck disable=SC2086
    setsid python3 "$LAB_DIR/vm/seghub.py" "$SEG_PORT" $ports >"$WORK/seghub.log" 2>&1 < /dev/null &
    echo $! > "$WORK/seghub.pid"; sleep 1
    kill -0 "$(cat "$WORK/seghub.pid")" 2>/dev/null || { echo "lib: seghub.py failed (see $WORK/seghub.log)" >&2; return 1; }
    return 0
  fi
  pgrep -f "vde_switch -d -s $VDE_CTL" >/dev/null 2>&1 && return 0
  rm -rf "$VDE_CTL"
  vde_switch -d -s "$VDE_CTL" -p "$WORK/vde.pid" 2>"$WORK/vde.log"
  sleep 1
  [ -S "$VDE_CTL/ctl" ] || { echo "lib: vde_switch failed to start (see $WORK/vde.log)" >&2; return 1; }
}
stop_switch() {
  [ "$LAB_BACKEND" = hyperv ] && return 0
  if [ "$LAB_HOST" = Linux ]; then
    [ -f "$WORK/seghub.pid" ] && kill "$(cat "$WORK/seghub.pid")" 2>/dev/null
    pkill -f "seghub.py $SEG_PORT " 2>/dev/null; rm -f "$WORK/seghub.pid"; return 0
  fi
  [ -f "$WORK/vde.pid" ] && kill "$(cat "$WORK/vde.pid")" 2>/dev/null
  pkill -f "vde_switch -d -s $VDE_CTL" 2>/dev/null
  rm -rf "$VDE_CTL"; rm -f "$WORK/vde.pid"
}

kill_vm() { # kill_vm <name>
  if is_mac "$1"; then macvm stop "$1" >/dev/null; return; fi
  if [ "$LAB_BACKEND" = hyperv ]; then hv kill "$1" >/dev/null; return; fi
  local n="$1" pf="$WORK/$1.pid"
  [ -f "$pf" ] && kill "$(cat "$pf" 2>/dev/null)" 2>/dev/null
  rm -f "$pf"
}

# ---- monitor API (host -> monitor over the forwarded mgmt port) -----------
# The server the assertions query: the lab monitor by default, or any server
# (TVX_API_URL, e.g. https://host:8443, with TVX_API_CA for a private CA and
# TVX_ADMIN_TOKEN_FILE for its admin token).
export TVX_API_URL="${TVX_API_URL:-http://127.0.0.1:$MON_API}"
export TVX_API_CA="${TVX_API_CA:-}"
export TVX_ADMIN_TOKEN_FILE="${TVX_ADMIN_TOKEN_FILE:-$WORK/admin.token}"
api() { # api <path>   e.g. api /api/v1/incidents
  curl -fsS ${TVX_API_CA:+--cacert "$TVX_API_CA"} \
       -H "Authorization: Bearer $(cat "$TVX_ADMIN_TOKEN_FILE" 2>/dev/null)" "$TVX_API_URL$1"
}

api_post() { # api_post <path> [json]
  local body="${2:-}"; [ -n "$body" ] || body='{}'
  curl -fsS ${TVX_API_CA:+--cacert "$TVX_API_CA"} -X POST -H 'Content-Type: application/json' -d "$body" \
       -H @<(echo "Authorization: Bearer $(cat "$TVX_ADMIN_TOKEN_FILE" 2>/dev/null)") "$TVX_API_URL$1"
}

snapshot_incidents() { # space-separated incident ids currently known
  # (of ASSERT_HOST only, when set: the same list find_inc reads, or it would find older ones)
  api "/api/v1/incidents?limit=1000${ASSERT_HOST:+&host=$ASSERT_HOST}" 2>/dev/null \
    | python3 -c 'import json,sys; print(" ".join(i["incident_id"] for i in json.load(sys.stdin).get("incidents",[])))' 2>/dev/null
}

# find_inc <rule> <exclude_ids> -> prints "<id> <response> <dry_run> <host>" for
# the first incident NOT in exclude whose findings include <rule>; empty if none.
# Python does all the HTTP itself (no stdin pipe — a pipe collides with the
# heredoc that carries the script).
find_inc() {
  python3 - "$1" "$2" "$WORK" "$MON_API" "${ASSERT_HOST:-}" <<'PY'
import json, sys, urllib.request
rule, ex, work, port = sys.argv[1], set(sys.argv[2].split()), sys.argv[3], sys.argv[4]
only = sys.argv[5] if len(sys.argv) > 5 else ""
import os, ssl
base = os.environ["TVX_API_URL"]
ctx = ssl.create_default_context(cafile=os.environ.get("TVX_API_CA") or None)
tok = open(os.environ["TVX_ADMIN_TOKEN_FILE"]).read().strip()
def get(path):
    r = urllib.request.Request(f"{base}{path}",
                               headers={"Authorization": "Bearer " + tok})
    return json.load(urllib.request.urlopen(r, timeout=5, context=ctx))
try:
    # (the server lists 100 unless asked: many hosts at once can fill that in a minute)
    incs = get("/api/v1/incidents?limit=1000" + (f"&host={only}" if only else "")).get("incidents", [])
except Exception:
    incs = []
for it in incs:
    iid = it["incident_id"]
    if iid in ex or (only and only not in (it.get("hostname"), it.get("agent_id"))):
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
        print(iid, it.get("response") or "-", it.get("dry_run"), host)  # "-": response not reported yet
        sys.exit()
PY
}

# wait_inc <rule> <exclude_ids> [tries] -> find_inc's line, once the response is
# known too: it arrives in the agent's third call, a second or two after the
# incident opens, and until then reads "-" and dry_run False.
wait_inc() {
  local hit="" i
  for i in $(seq 1 "${3:-60}"); do
    hit="$(find_inc "$1" "$2")"; [ -n "$hit" ] && [ "$(echo "$hit" | awk '{print $2}')" != - ] && break; sleep 1
  done
  echo "$hit"
}

# assert_rule <label> <rule> <want_response> <exclude_ids> [tries]
# Returns 0 on pass (incident for rule exists with matching response).
# It and assert_fired leave the incident's id in LAST_INC, for assert_evidence.
LAST_INC=""
assert_rule() {
  local label="$1" rule="$2" want="$3" ex="$4" hit
  LAST_INC=""
  hit="$(wait_inc "$rule" "$ex" "${5:-90}")"
  if [ -z "$hit" ]; then
    printf '  [FAIL] %-22s no incident for rule %s\n' "$label" "$rule"; return 1
  fi
  local iid resp dry hosts
  read -r iid resp dry hosts <<<"$hit"; LAST_INC="$iid"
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
  LAST_INC=""
  for i in $(seq 1 "$tries"); do
    hit="$(find_inc "$rule" "$ex")"; [ -n "$hit" ] && break; sleep 1
  done
  if [ -n "$hit" ]; then
    local iid resp dry host; read -r iid resp dry host <<<"$hit"; LAST_INC="$iid"
    printf '  [PASS] %-26s rule=%s inc=%s response=%s host=%s\n' "$label" "$rule" "$iid" "$resp" "$host"
    return 0
  fi
  printf '  [FAIL] %-26s no incident for rule %s\n' "$label" "$rule"; return 1
}

# assert_quiet <label> <rule> <exclude_ids> [secs]
# Passes if no incident opens for <rule> in that time. An unreachable server or
# an agent that is not reporting would look just as quiet, so those fail: the
# agent must report again (an isolated host stays "contained" even without one).
assert_quiet() {
  local label="$1" rule="$2" ex="$3" hit seen="" i
  [ -n "${ASSERT_HOST:-}" ] && seen="$(agent_seen "$ASSERT_HOST")"
  sleep "${4:-12}"
  if ! api /api/v1/incidents >/dev/null 2>&1; then
    printf '  [FAIL] %-26s the server does not answer\n' "$label"; return 1
  fi
  if [ -n "${ASSERT_HOST:-}" ]; then
    for i in $(seq 1 20); do
      [ "$(agent_seen "$ASSERT_HOST")" -gt "${seen:-0}" ] 2>/dev/null && { seen=again; break; }
      sleep 1
    done
    case "$seen $(agent_status "$ASSERT_HOST")" in
      "again online"|"again contained") ;;
      *) printf '  [FAIL] %-26s the agent on %s does not report\n' "$label" "$ASSERT_HOST"; return 1 ;;
    esac
  fi
  hit="$(find_inc "$rule" "$ex")"
  if [ -n "$hit" ]; then
    printf '  [FAIL] %-26s rule %s fired: %s\n' "$label" "$rule" "$hit"; return 1
  fi
  printf '  [PASS] %-26s no incident for rule %s\n' "$label" "$rule"
}

# evidence <incident_id> <rule> <key> -> that value from each finding of the rule
evidence() {
  api "/api/v1/incidents/$1" 2>/dev/null | python3 -c '
import json, sys
rule, key = sys.argv[1:3]
for e in json.load(sys.stdin).get("events") or []:
    for f in e.get("envelope", {}).get("findings", []):
        v = (f.get("evidence") or {}).get(key)
        if f.get("rule") == rule and v is not None:
            print(v)' "$2" "$3" 2>/dev/null
}

# assert_evidence <label> <rule> <key> <want>: about the incident in LAST_INC.
# <want> is the exact value, or ">=N" for a number.
assert_evidence() {
  local label="$1" rule="$2" key="$3" want="$4" got v ok=1
  got="$(evidence "$LAST_INC" "$rule" "$key")"
  while IFS= read -r v; do
    case "$want" in
      ">="*) [[ "$v" =~ ^[0-9]+$ ]] && [ "$v" -ge "${want#>=}" ] && ok=0 ;;
      *) [ "$v" = "$want" ] && ok=0 ;;
    esac
  done <<<"$got"
  if [ "$ok" = 0 ]; then printf '  [PASS] %-26s %s %s: %s\n' "$label" "$rule" "$key" "$(echo $got)"
  else printf '  [FAIL] %-26s %s %s: "%s" (wanted %s)\n' "$label" "$rule" "$key" "$(echo $got)" "$want"; fi
  return "$ok"
}

# find_summary <substr> <exclude_ids> -> "<id> <response> <dry_run> <host>" for
# the first incident NOT excluded whose summary contains <substr>. Used for
# server-raised incidents (e.g. agent.offline) that carry no agent findings.
find_summary() {
  python3 - "$1" "$2" "$WORK" "$MON_API" "${ASSERT_HOST:-}" <<'PY'
import sys, urllib.request, json
sub, ex, work, port = sys.argv[1].lower(), set(sys.argv[2].split()), sys.argv[3], sys.argv[4]
only = sys.argv[5] if len(sys.argv) > 5 else ""
import os, ssl
base = os.environ["TVX_API_URL"]
ctx = ssl.create_default_context(cafile=os.environ.get("TVX_API_CA") or None)
tok = open(os.environ["TVX_ADMIN_TOKEN_FILE"]).read().strip()
def get(p):
    r = urllib.request.Request(f"{base}{p}", headers={"Authorization": "Bearer " + tok})
    return json.load(urllib.request.urlopen(r, timeout=5, context=ctx))
try:
    # (the server lists 100 unless asked: many hosts at once can fill that in a minute)
    incs = get("/api/v1/incidents?limit=1000" + (f"&host={only}" if only else "")).get("incidents", [])
except Exception:
    incs = []
for it in incs:
    if it["incident_id"] in ex or (only and only not in (it.get("hostname"), it.get("agent_id"))):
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
import os, ssl
base = os.environ["TVX_API_URL"]
ctx = ssl.create_default_context(cafile=os.environ.get("TVX_API_CA") or None)
tok = open(os.environ["TVX_ADMIN_TOKEN_FILE"]).read().strip()
mx = 0
try:
    r = urllib.request.Request(f"{base}/api/v1/incidents?limit=1000&host={host}", headers={"Authorization": "Bearer " + tok})
    for it in json.load(urllib.request.urlopen(r, timeout=5, context=ctx)).get("incidents", []):
        if "stopped reporting" in str(it.get("summary", "")).lower() and (it.get("hostname") == host or it.get("agent_id") == host):
            mx = max(mx, int(it.get("last_ts") or 0))
except Exception:
    pass
print(mx)
PY
}

agent_seen() { # <agent_id> -> when the server last heard from it (Unix time)
  api /api/v1/agents 2>/dev/null | python3 -c '
import json, sys
for a in json.load(sys.stdin).get("agents", []):
    if a.get("id") == sys.argv[1]:
        print(a.get("last_seen")); break' "$1" 2>/dev/null
}

agent_status() { # <agent_id> -> server-side status ("online"/"offline"/...)
  api /api/v1/agents 2>/dev/null | python3 -c '
import json, sys
want = sys.argv[1]
for a in json.load(sys.stdin).get("agents", []):
    if a.get("id") == want:
        print(a.get("status")); break' "$1" 2>/dev/null
}

unseen_ports() { # <host> <port>...: those the agent has not learned as listeners
  # (a learned port is not new, so listening on it again raises nothing)
  local n="$1" seen p; shift
  seen="$(op_sudo "$n" "grep -o '\"tcp:[0-9]*\"' /var/lib/tripvex/state.json" 2>/dev/null | tr -dc '0-9\n')"
  for p in "$@"; do grep -qx "$p" <<<"$seen" || echo "$p"; done
}

wait_agent_offline() { # <agent_id>: wait for the server's dead-man switch
  # (its offline_after_secs: 30 on the lab monitor, 180 by default) plus a minute.
  local after i
  after="$(api /api/v1/agents 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("offline_after_secs") or 180)' 2>/dev/null)"
  for i in $(seq 1 $(( (${after:-180} + 60) / 4 ))); do
    sleep 4; [ "$(agent_status "$1")" = offline ] && return 0
  done
  return 1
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
  # The decoys go too: the agent knows its decoys only from state.json and
  # does not take over files that already exist, so it plants fresh ones.
  op_ssh "$1" 'sudo pkill -KILL -x tripvex-agent 2>/dev/null; sleep 1; sudo rm -rf /var/lib/tripvex/state.json /var/lib/tripvex/state.known /root/honey'
  agent_restart "$1"
  local i; for i in $(seq 1 20); do [ "$(agent_status "$1")" = online ] && break; sleep 2; done
}

lab_release_shown() { # release a Windows or macOS target, with what the agent says
  if is_win "$1"; then op_ssh "$1" '"C:\Program Files\Tripvex\tripvex-agent.exe" release --yes' 2>&1 | tr -d '\r'
  else op_ssh "$1" "sudo /usr/local/sbin/tripvex-agent release --yes" 2>&1; fi
}

lab_release() { # undo isolation on a target between scenarios
  local n="$1"
  if ! is_linux "$n"; then lab_release_shown "$n" >/dev/null; sleep 2; return; fi
  op_sudo "$n" "/opt/tvx/tripvex-agent release --yes --config /opt/tvx/agent.toml" >/dev/null 2>&1 || true
  sleep 2
}
