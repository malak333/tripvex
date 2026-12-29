#!/bin/bash
# Moves the agents of the lab's hosts to the two-region pair (deploy/gcp-ha) and back.
#   move-all.sh check|out|back [host...]     with the lab's usual environment, LAB=<repo>/lab
# Half of the hosts get server a first, the others b. Ends with an error, and names them, if any
# host was not done: never delete the pair before every host is back.
# shellcheck disable=SC2154  # PUB_a, PUB_b: from pair.env
set -u; HERE="$(cd "$(dirname "$0")" && pwd)"; source "${LAB:?set LAB=<repo>/lab}/lib.sh"
PAIR_DIR="${PAIR_DIR:-$HOME/tvx-rehearsal}"; i=0
do_="$1"; shift; [ $# -gt 0 ] || set -- web1 app1 c5 c6 c7 a84 a88 u1404 d12 d13 f45 arch nixos pve9 win11 mac27
[ "$do_" != out ] || ( . "$PAIR_DIR/pair.env" && printf '"https://%s:8443", "https://%s:8443"' "$PUB_a" "$PUB_b" > "$PAIR_DIR/urls0" &&
  printf '"https://%s:8443", "https://%s:8443"' "$PUB_b" "$PUB_a" > "$PAIR_DIR/urls1" ) || exit 1
# (For a name it does not know, ssh would get an empty address, and that is this very machine.)
for n; do case "$(lab_role "$n")" in *target) ;; *) echo "no such lab host: '$n'. Nothing was done." >&2; exit 1 ;; esac; done
one(){ local n="$1" to=/tmp/pair
  ! is_mac "$n" || [ -n "$(macvm ip "$n" 2>/dev/null)" ] || { echo "its VM is not running"; return 1; }
  if is_win "$n"; then to=C:/tvx/pair; [ "$do_" != out ] || op_ssh "$n" 'if not exist C:\tvx\pair mkdir C:\tvx\pair'
  else is_mac "$n" || op_ssh "$n" "sudo date -u -s @$(date +%s) >/dev/null"
    [ "$do_" != out ] || op_ssh "$n" 'umask 077; rm -rf /tmp/pair; mkdir /tmp/pair'; fi
  if [ "$do_" = out ]; then
    op_scp "$PAIR_DIR/urls$((i % 2))" "$n" "$to/urls" && op_scp "$PAIR_DIR/ca.pem" "$n" "$to/ca.pem" && op_scp "$PAIR_DIR/secrets/agent.token" "$n" "$to/token" || return 1; fi
  if is_win "$n"; then [ "$do_" != back ] || ! op_ssh "$n" 'if not exist C:\ProgramData\Tripvex.prod exit 1' || lab_release "$n"; win_ps "$n" "$HERE/pair-move.ps1" "$do_"; else op_ssh "$n" "sudo bash -s $do_" < "$HERE/pair-move.sh"; fi; }
set -o pipefail; p=""; bad=""
for n; do i=$((i + 1)); ( one "$n" 2>&1 | sed "s/^/$n: /" ) & p="$p $!:$n"; done
for x in $p; do wait "${x%%:*}" || bad="$bad ${x#*:}"; done
[ -z "$bad" ] || { echo "NOT DONE:$bad" >&2; exit 1; }
