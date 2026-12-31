#!/usr/bin/env bash
# Does the agent rest between its passes on a kernel as old as CentOS 5's?
#
# Kernels before 2.6.25 don't have the system call (futex's FUTEX_WAIT_BITSET)
# that Rust's channels and condition variables wait with. A thread that waits
# there doesn't sleep: it keeps a processor busy. No newer system shows that,
# so this test runs the agent in a container that refuses the call as such a
# kernel does. 0.5.2 used a whole processor there.
#
#   scripts/idle-e2e.sh <dir with a Linux tripvex-agent>
#
# Needs docker. The agent only alerts, in dry run, in an unprivileged container
# without a network. Takes about half a minute and removes its container.
set -euo pipefail
BIN="${1:?usage: scripts/idle-e2e.sh <bin dir>}"
IMAGE="${IMAGE:-ubuntu:24.04}"
C="tvx-idle-$$"
WORK="$(mktemp -d)"
trap 'docker rm -f "$C" >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT

# 127: the operation without its flags. 9: FUTEX_WAIT_BITSET. 38: ENOSYS.
cat > "$WORK/seccomp.json" <<'EOF'
{"defaultAction": "SCMP_ACT_ALLOW", "syscalls": [{
  "names": ["futex", "futex_time64"], "action": "SCMP_ACT_ERRNO", "errnoRet": 38,
  "args": [{"index": 1, "value": 127, "valueTwo": 9, "op": "SCMP_CMP_MASKED_EQ"}]}]}
EOF
cat > "$WORK/agent.toml" <<'EOF'
[server]
urls = ["https://127.0.0.1:1"]
token = "0123456789012345678901234567890123"
[agent]
id = "idle"
state_dir = "/var/lib/tripvex"
interval_secs = 1
[detect]
profile = "extended"
fim_interval_secs = 2
[response]
action = "alert"
dry_run = true
EOF
cat > "$WORK/test.sh" <<'EOF'
set -euo pipefail
fail() { echo "FAIL: $*" >&2; tail -n 30 /agent.log >&2 || true; exit 1; }
case "$(uname -m)" in x86_64) futex=202;; aarch64) futex=98;; *) fail "unknown processor";; esac
perl -e 'my $w = pack("l", 0); syscall($ARGV[0] + 0, $w, 9, 1, 0, 0, 1); exit($! == 38 ? 0 : 1)' "$futex" ||
  fail "this container does not refuse FUTEX_WAIT_BITSET"

# Hundredths of a second of processor time in ten seconds.
used() { awk '{ print $14 + $15 }' "/proc/$P/stat"; }
rests() {
  local before; before=$(used); sleep 10
  local ticks=$(($(used) - before))
  echo "$1: $((ticks / 10)) % of one processor"
  [ "$ticks" -lt 300 ] || fail "the agent keeps a processor busy"
}
reported() {
  for _ in $(seq 60); do grep -q "INCIDENT.*$1" /agent.log && return; sleep 0.5; done
  fail "not reported: $1"
}

mkdir -p /var/lib/tripvex
/tripvex-agent run --config /agent.toml > /agent.log 2>&1 &
P=$!
for _ in $(seq 60); do grep -q ' started: agent id' /agent.log && break; sleep 0.5; done
sleep 5
rests "at rest"
# Something to look up in the package manager's records, twice.
# (Not setuid: that would be another finding.)
cp /usr/bin/su /su
echo changed >> /usr/bin/su
reported '\[high\].*modified: /usr/bin/su'
cp /su /su.new && chmod 4755 /su.new && mv /su.new /usr/bin/su
reported '\[medium\].*/usr/bin/su (package update: '
sleep 2
rests "after two lookups"
kill -0 "$P" || fail "the agent stopped"
EOF

docker create --name "$C" --network none --security-opt "seccomp=$WORK/seccomp.json" \
  "$IMAGE" bash /test.sh >/dev/null
for f in agent.toml test.sh; do docker cp -q "$WORK/$f" "$C:/$f"; done
docker cp -q "$BIN/tripvex-agent" "$C:/tripvex-agent"
docker start -a "$C"
echo "PASS: the agent rests on a kernel without FUTEX_WAIT_BITSET"
