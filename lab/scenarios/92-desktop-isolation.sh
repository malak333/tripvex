#!/usr/bin/env bash
# Scenario 92 — isolation and release on Windows and macOS, for real.
#   - a canary is changed        -> canary.tripped, the host is isolated
#   - another one while isolated -> isolated again; the way back must survive
#   - release on the console     -> firewall exactly as before, network back
#   - once more, released from the server (what "Release host" does)
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
R=0
check() { # check <label> <got> <want>
  if [ "$2" = "$3" ]; then printf '  [PASS] %-26s %s\n' "$1" "$2"; else printf '  [FAIL] %-26s %s (wanted %s)\n' "$1" "$2" "$3"; R=1; fi
}
val() { sed -n "s/^$2=//p" <<<"$1"; }
if_win() { is_win "$TGT"; }
look() { # the host's firewall and network, as key=value lines
  # (the peer is a host without an agent: one that is isolated itself proves nothing)
  if if_win; then win_ps "$TGT" "$LAB_DIR/tools/win-firewall.ps1" "$(seg_ip attacker)"
  else op_ssh "$TGT" "sudo bash -s 1.1.1.1 443" < "$LAB_DIR/tools/mac-firewall.sh"; fi
}
trip() { if if_win; then op_ssh "$TGT" "echo touched>> C:\\tvx\\canary$1.txt"; else op_ssh "$TGT" "echo touched | sudo tee -a /opt/tvx/canary$1 >/dev/null"; fi; }
wait_isolations() { # wait_isolations <count>: the agent logs each one
  for _ in $(seq 1 30); do
    [ "$(val "$(look)" isolations)" -ge "$1" ] 2>/dev/null && return 0; sleep 1; done
  echo "  [FAIL] the agent did not isolate the host"; R=1
}
isolate_it() { # isolate_it <label> <canary> <count>
  local ex; ex="$(snapshot_incidents)"; trip "$2"
  # (seen through the server: an isolated host must still report)
  assert_rule "$1" canary.tripped isolate "$ex" 60 || R=1
  wait_isolations "$3"
}

run_on() {
  TGT="$1"
  # shellcheck disable=SC2034  # read by assert_rule
  ASSERT_HOST="$1"
  local before s n
  echo "[92] isolated twice, released on the console and from the server  ($TGT)"
  op_ssh "$TGT" "exit 0" 2>/dev/null || { skip "$TGT" "not running"; return; }
  before="$(look)"; n="$(val "$before" isolations)"
  check "before: outbound" "$(val "$before" outbound)" open
  check "before: network" "$(val "$before" peer)" yes
  if_win || check "binary belongs to root" "$(val "$before" owner)" "root:wheel 755"

  isolate_it "isolated" 1 $((n + 1)); s="$(look)"
  check "isolated: outbound" "$(val "$s" outbound)" blocked
  check "isolated: network" "$(val "$s" peer)" no
  sleep 5   # past the cooldown
  isolate_it "isolated again" 2 $((n + 2))

  lab_release_shown "$TGT" | sed 's/^/  release: /'
  s="$(look)"
  check "released: outbound" "$(val "$s" outbound)" open
  check "released: network" "$(val "$s" peer)" yes
  check "released: rules as before" "$(val "$s" rules)" "$(val "$before" rules)"
  check "released: backup gone" "$(val "$s" backup)" no

  sleep 5
  isolate_it "isolated once more" 3 $((n + 3))
  curl -fsS ${TVX_API_CA:+--cacert "$TVX_API_CA"} -X POST -H 'Content-Type: application/json' -d '{"keep_accounts": false}' \
    -H @<(echo "Authorization: Bearer $(cat "$TVX_ADMIN_TOKEN_FILE")") "$TVX_API_URL/api/v1/agents/$TGT/release" >/dev/null \
    || { echo "  [FAIL] the server refused the release"; R=1; }
  for _ in $(seq 1 25); do s="$(look)"; [ "$(val "$s" outbound)" = open ] && break; sleep 1; done
  check "server release: outbound" "$(val "$s" outbound)" open
  check "server release: network" "$(val "$s" peer)" yes
  check "server release: rules" "$(val "$s" rules)" "$(val "$before" rules)"
  [ "$(val "$s" outbound)" = open ] || lab_release "$TGT"
}

HOSTS="${TVX_TARGET:-$(for n in $(lab_names); do { is_win "$n" || is_mac "$n"; } && echo "$n"; done)}"
[ -n "$HOSTS" ] || skip "desktop" "no Windows or macOS target in this topology"
for h in $HOSTS; do run_on "$h"; done
exit $R
