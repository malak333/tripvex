#!/usr/bin/env bash
# The agent hangs, and somebody releases the isolated host meanwhile. Does the
# host stay released, whatever becomes of the agent?
#
# `tripvex-agent release` asks the running agent. If that doesn't react for a
# minute, the command releases the host by itself and leaves a note. The agent
# still has the isolation in memory, so it must follow the note before it does
# or saves anything else.
#
#   scripts/release-e2e.sh <dir with a Linux tripvex-agent>
#
# Needs docker, and a network to install nftables in the containers. The agent
# really isolates them, never this machine. Takes about a minute and a half and
# removes its containers.
set -euo pipefail
BIN="${1:?usage: scripts/release-e2e.sh <bin dir>}"
IMAGE="${IMAGE:-ubuntu:24.04}"
NAME="tvx-release-$$"
CASES="goes-on stopped-after-days"
WORK="$(mktemp -d)"
cleanup() {
  for c in $CASES; do docker rm -f "$NAME-$c" >/dev/null 2>&1 || true; done
  rm -rf "$WORK"
}
trap cleanup EXIT

cat > "$WORK/agent.toml" <<'EOF'
[agent]
id = "release"
state_dir = "/var/lib/tripvex"
interval_secs = 1
[server]
urls = ["http://127.0.0.1:1"]
token = "0123456789012345678901234567890123"
[response]
action = "isolate"
min_severity = "critical"
alert_only_days = 0
# The server's address is this container's own: it is contained all the same.
contain_server_host = true
lock_account = false
[honeytokens]
dir = "/srv/honey"
[detect]
fim_interval_secs = 1
EOF
cat > "$WORK/test.sh" <<'EOF'
set -euo pipefail
fail() { echo "FAIL: $*" >&2; tail -n 30 /agent.log >&2 || true; exit 1; }
wait_for() { # wait_for <seconds> <description> <command...>
  local secs="$1" what="$2"; shift 2
  for _ in $(seq $((secs * 5))); do "$@" >/dev/null 2>&1 && return; sleep 0.2; done
  fail "timed out waiting for: $what"
}
isolated() { nft list table inet tripvex_isolate >/dev/null 2>&1; }
start() {
  /tripvex-agent run --config /agent.toml >> /agent.log 2>&1 &
  P=$!
}
started() { [ "$(grep -c ' started: agent id' /agent.log)" -ge "$1" ]; }
planted() { [ -n "$(find /srv/honey -type f -name '*passwords*' 2>/dev/null)" ]; }

apt-get update -qq && apt-get install -y -qq nftables >/dev/null 2>&1 || fail "could not install nftables"
mkdir -p /var/lib/tripvex /srv
start
wait_for 30 "the decoys" planted
# (What the first pass finds never isolates.)
sleep 3
echo stolen >> "$(find /srv/honey -type f -name '*passwords*' | head -n 1)"
wait_for 30 "the isolation" isolated

# As with a file on a dead network mount: a pass doesn't come to an end while
# the account list can't be read. When it can, there is an account more, so the
# agent has something to save.
hang() {
  cp -p /etc/passwd /etc/passwd.kept
  echo 'new:x:1500:1500::/home/new:/bin/sh' >> /etc/passwd.kept
  mkfifo /etc/passwd.hang
  mv /etc/passwd.hang /etc/passwd
  sleep 4
}
go_on() {
  exec 3>/etc/passwd
  mv /etc/passwd.kept /etc/passwd
  cat /etc/passwd >&3
  exec 3>&-
}

hang
/tripvex-agent release --yes --config /agent.toml > /release.log
grep -q 'did not react' /release.log || fail "the agent did not hang: $(cat /release.log)"
! isolated || fail "not released"
notes=(/var/lib/tripvex/release.already/*.json)
[ -s "${notes[0]}" ] || fail "no note for the agent"

case "$1" in
goes-on)
  go_on ;;
stopped-after-days)
  # An agent that starts does not follow a note this old.
  sed -i 's/"at":[0-9]*/"at":1/' "${notes[0]}"
  grep -q '"at":1[,}]' "${notes[0]}" || fail "could not change the note's age"
  kill -TERM "$P"
  sleep 1
  kill -0 "$P" || fail "the agent did not hang when it was told to stop"
  go_on
  wait "$P" || fail "the agent did not stop cleanly"
  start
  wait_for 30 "the second agent" started 2 ;;
esac
# It looks after its isolation at once, and then every half minute.
sleep 10
kill -0 "$P" || fail "the agent does not run"
! isolated || fail "isolated again after somebody released it"
[ ! -e "${notes[0]}" ] || fail "the note is still there"
EOF

for c in $CASES; do
  docker create --name "$NAME-$c" --cap-add NET_ADMIN "$IMAGE" bash /test.sh "$c" >/dev/null
  chmod 755 "$BIN/tripvex-agent"
  docker cp -q "$BIN/tripvex-agent" "$NAME-$c:/tripvex-agent"
  docker cp -q "$WORK/agent.toml" "$NAME-$c:/agent.toml"
  docker cp -q "$WORK/test.sh" "$NAME-$c:/test.sh"
  docker start "$NAME-$c" >/dev/null
done
bad=0
for c in $CASES; do
  if [ "$(docker wait "$NAME-$c")" = 0 ]; then
    echo "$c: stays released"
  else
    echo "$c: failed"
    docker logs "$NAME-$c" 2>&1 | sed 's/^/  /'
    bad=1
  fi
done
[ "$bad" = 0 ] || exit 1
echo "PASS: a released host stays released when the agent hung"
