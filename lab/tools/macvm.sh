#!/usr/bin/env bash
# macvm.sh — macOS side of the lab: a VM on this Mac, run by Tart. macOS may
# only be virtualized on Apple hardware, so it is not on the Hyper-V segment:
# it has its own NAT network, with this Mac as its gateway.
#
#   macvm.sh create <name>          clone the image, ssh key in, password login off
#   macvm.sh start|stop|remove <name>
#   macvm.sh ip <name>
#
# Expects Tart in $TVX_LAB_WORK/mac/tart.app (https://github.com/openai/tart/releases).
set -euo pipefail
D="${TVX_LAB_WORK:-$HOME/tvx-hvlab}/mac"; export TART_HOME="$D/home" TART_NO_AUTO_PRUNE=1
T="$D/tart.app/Contents/MacOS/tart"; KEY="$D/../vmkey"
# macOS 27.2, pinned. Prebuilt by Cirrus Labs: user admin, password admin.
IMAGE="${TVX_MAC_IMAGE:-ghcr.io/cirruslabs/macos-golden-gate-vanilla@sha256:c99bbb255b57ad469cdef23f424a0579dd7881d8c57395a90dca5166b4c5c2ed}"
[ -x "$T" ] || { echo "macvm: no Tart in $D (see lab/README.md)" >&2; exit 1; }
cmd="${1:-}"; n="${2:-}"; vm="tvx-$n"
running() { "$T" list --format json | python3 -c 'import json,sys; sys.exit(not any(v["Name"]==sys.argv[1] and v["Running"] for v in json.load(sys.stdin)))' "$vm"; }
exists()  { "$T" get "$vm" >/dev/null 2>&1; }
start() {
  running && return
  # No directory is shared with the VM.
  nohup "$T" run --no-graphics "$vm" >"$D/$n.log" 2>&1 </dev/null &
  "$T" ip --wait 180 "$vm" >/dev/null
}
case "$cmd" in
  create)
    exists || "$T" clone "$IMAGE" "$vm"
    "$T" set "$vm" --cpu 4 --memory 6144
    start; ip="$("$T" ip --wait 180 "$vm")"
    o=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=6)
    if ! ssh "${o[@]}" -i "$KEY" -o BatchMode=yes "admin@$ip" true 2>/dev/null; then
      ask="$D/askpass"; printf '#!/bin/sh\necho admin\n' > "$ask"; chmod 700 "$ask"
      for _ in $(seq 1 30); do
        SSH_ASKPASS="$ask" SSH_ASKPASS_REQUIRE=force ssh "${o[@]}" -o PubkeyAuthentication=no "admin@$ip" \
          'umask 077; mkdir -p .ssh; cat > .ssh/authorized_keys' < "$KEY.pub" 2>/dev/null && break
        sleep 4
      done
      rm -f "$ask"
    fi
    # The image's password is public: keys only from here on.
    ssh "${o[@]}" -i "$KEY" -o BatchMode=yes "admin@$ip" \
      "printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\n' | sudo tee /etc/ssh/sshd_config.d/010-tvx.conf >/dev/null; sudo scutil --set HostName $n; sudo scutil --set LocalHostName $n; sudo softwareupdate --schedule off >/dev/null; sw_vers -productVersion"
    echo "$vm ready at $ip" ;;
  start)  start; echo "$vm started" ;;
  stop)   running && "$T" stop --timeout 60 "$vm"; echo "$vm stopped" ;;
  remove) running && "$T" stop "$vm"; exists && "$T" delete "$vm"; echo "$vm removed" ;;
  ip)     "$T" ip "$vm" ;;
  *) grep -E '^#( |$)' "$0" | sed -E 's/^# ?//' ;;
esac
