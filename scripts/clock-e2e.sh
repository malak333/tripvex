#!/usr/bin/env bash
# Two servers on one PostgreSQL database whose clocks differ by four minutes.
#
#   scripts/clock-e2e.sh <dir with Linux tripvex-server and tripvex-agent>
#
# Everything runs in throwaway containers; the agents only alert. Server a has
# the right time, server b is 240 seconds ahead (libfaketime). Two agents ask a
# first, the other two b.
#
#   1. nobody is reported as silent who is not
#   2. every notification arrives once: neither server takes over what the
#      other one is just sending (the receiver takes its time)
#   3. an agent that is killed is reported, once and in time
#   4. the database's clock is set ahead by 240 seconds, as when another
#      database server takes over: again nobody is reported who reports, and
#      who is killed then is
#   5. it is set back again: what waits is not held back until the old time is
#      reached, and still nobody is reported who reports
#
# KEEP=1 leaves the containers. The binaries must run in ubuntu:24.04 and be
# linked to glibc (`cargo build` there): a static one takes no other clock.
# Takes about three minutes. Needs docker, curl and python3.
set -eEuo pipefail

# ubuntu:24.04, postgres:17-alpine
UBUNTU="ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09"
POSTGRES="postgres@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325"
AHEAD=240
# An agent is silent after this many seconds (server.offline_after_secs).
SILENT=20

BIN="${1:?usage: scripts/clock-e2e.sh <bin dir>}"
[ -x "$BIN/tripvex-server" ] && [ -x "$BIN/tripvex-agent" ] || { echo "no tripvex-server and tripvex-agent in $BIN" >&2; exit 2; }
ID="tvx-clock-$$"
WORK="$(mktemp -d)"
cleanup() {
    if [ "${KEEP:-0}" = 1 ]; then echo "kept: containers $ID-*, $WORK"; return; fi
    docker ps -aq --filter "name=^$ID-" | xargs docker rm -fv >/dev/null 2>&1 || true
    docker network rm "$ID" >/dev/null 2>&1 || true
    docker rmi "$ID-box" "$ID-pg" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
trap 'echo "FAIL: line $LINENO: $BASH_COMMAND" >&2' ERR

FAILED=0
step() { echo "[${SECONDS}s] == $*"; }
say() { echo "[${SECONDS}s]    $*"; }
wrong() { echo "[${SECONDS}s]    WRONG: $*" >&2; FAILED=1; }
fail() {
    echo "FAIL: $*" >&2
    for c in a b; do echo "--- server $c" >&2; docker logs --tail 40 "$ID-$c" >&2 2>&1 || true; done
    exit 1
}
gen() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
wait_for() { # wait_for <seconds> <description> <command...>
    local end=$((SECONDS + $1)) what="$2"; shift 2
    while ! "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$end" ] || fail "timed out waiting for: $what"
        sleep 0.5
    done
}
TOKEN=$(gen); ADMIN=$(gen); PGPASS=$(gen)

cat > "$WORK/server.toml" <<EOF
[server]
listen = "0.0.0.0:8443"
database_url = "postgres://tripvex:$PGPASS@pg:5432/tripvex?sslmode=disable"
agent_tokens = ["$TOKEN"]
admin_token = "$ADMIN"
agent_key_secret = "$(gen)"
offline_after_secs = $SILENT
[[notifier]]
type = "webhook"
url = "http://hook:8080/"
min_severity = "low"
EOF
agent_toml() { # agent_toml <id> <first server> <second server>
    cat <<EOF
[agent]
id = "$1"
interval_secs = 1
[server]
urls = ["http://$ID-$2:8443", "http://$ID-$3:8443"]
token = "$TOKEN"
heartbeat_secs = 5
[response]
action = "alert"
[honeytokens]
enabled = false
[watch]
files = ["/srv/watched/*"]
[rules."fim.watched"]
enabled = true
EOF
}
# Notes each notification, and answers it 1.5 seconds later.
cat > "$WORK/receiver.pl" <<'EOF'
use strict; use IO::Socket::INET; use IO::Handle;
$SIG{CHLD} = 'IGNORE';
my $l = IO::Socket::INET->new(LocalPort => 8080, Listen => 128, ReuseAddr => 1) or die;
open(my $log, '>>', '/log') or die; $log->autoflush(1);
while (1) {
    my $c = $l->accept or next;
    if (fork) { close $c; next }
    my $in = '';
    while ($in !~ /\r\n\r\n/) { sysread($c, $in, 65536, length $in) or exit }
    my ($head, $body) = split /\r\n\r\n/, $in, 2;
    my ($n) = $head =~ /content-length:\s*(\d+)/i;
    while (length $body < $n) { sysread($c, $body, 65536, length $body) or exit }
    my ($id) = $body =~ /"incident_id":"([^"]+)"/;
    my ($phase) = $body =~ /"event":"tripvex\.(\w+)"/;
    # (The last one is the message's own. A summary, "Same activity on 2 hosts",
    # has the id and the phase of the incident that led to it.)
    my ($title) = $body =~ /.*"title":"((?:[^"\\]|\\.)*)"/s;
    print $log "$id $phase $title\n";
    select(undef, undef, undef, 1.5);
    print $c "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    exit;
}
EOF

step "a database, two servers $AHEAD seconds apart, four agents, a webhook"
# (The clock is what /clock says, also when that changes. PostgreSQL does not
# start with libfaketime's shared memory.)
FAKE=(-e FAKETIME_DISABLE_SHM=1 -e FAKETIME_TIMESTAMP_FILE=/clock -e FAKETIME_NO_CACHE=1 -e FAKETIME_DONT_FAKE_MONOTONIC=1 -e DONT_FAKE_MONOTONIC=1)
docker build -q -t "$ID-box" - >/dev/null <<EOF
FROM $UBUNTU
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends libfaketime >/dev/null && ln -s /usr/lib/*/faketime/libfaketime.so.1 /libfaketime.so
RUN echo +0 > /clock
EOF
docker build -q -t "$ID-pg" - >/dev/null <<EOF
FROM $POSTGRES
RUN apk add -q --no-cache libfaketime && ln -s \$(find / -name libfaketime.so.1 | head -n 1) /libfaketime.so
RUN echo +0 > /clock && chmod 644 /clock
EOF
docker network create "$ID" >/dev/null
docker run -d --name "$ID-pg" --network "$ID" --network-alias pg "${FAKE[@]}" -e LD_PRELOAD=/libfaketime.so \
    -e POSTGRES_USER=tripvex -e POSTGRES_PASSWORD="$PGPASS" "$ID-pg" >/dev/null
sql() { docker exec -e PGPASSWORD="$PGPASS" "$ID-pg" psql -h 127.0.0.1 -U tripvex -d tripvex -Atq -c "$1"; }
wait_for 120 "PostgreSQL" sql "SELECT 1"
docker create --name "$ID-hook" --network "$ID" --network-alias hook "$ID-box" perl /receiver.pl >/dev/null
docker cp -q "$WORK/receiver.pl" "$ID-hook:/receiver.pl"
docker start "$ID-hook" >/dev/null
for s in a b; do
    docker create --name "$ID-$s" --network "$ID" -p 127.0.0.1::8443 "${FAKE[@]}" "$ID-box" \
        env LD_PRELOAD=/libfaketime.so tripvex-server run --config /etc/server.toml >/dev/null
    docker cp -q "$BIN/tripvex-server" "$ID-$s:/usr/bin/tripvex-server"
    docker cp -q "$WORK/server.toml" "$ID-$s:/etc/server.toml"
done
echo "+$AHEAD" > "$WORK/clock"; chmod 644 "$WORK/clock"
docker cp -q "$WORK/clock" "$ID-b:/clock"
docker start "$ID-a" "$ID-b" >/dev/null
url() { echo "http://$(docker port "$ID-$1" 8443/tcp | head -n 1)"; }
ready() { curl -fsS -o /dev/null -m 10 "$(url "$1")/readyz"; }
for s in a b; do wait_for 60 "server $s ready" ready $s; done
time_of() { docker exec "$@" date +%s; }
apart=$(($(time_of -e LD_PRELOAD=/libfaketime.so "$ID-b") - $(time_of "$ID-a")))
[ $((apart - AHEAD)) -ge -2 ] && [ $((apart - AHEAD)) -le 2 ] || fail "the clocks are $apart s apart, not $AHEAD"
start_agent() { # start_agent <id> <first server> <second server>
    agent_toml "$@" > "$WORK/agent.toml"
    docker create --name "$ID-$1" --hostname "$1" --network "$ID" "$ID-box" tripvex-agent run --config /etc/agent.toml >/dev/null
    docker cp -q "$BIN/tripvex-agent" "$ID-$1:/usr/bin/tripvex-agent"
    docker cp -q "$WORK/agent.toml" "$ID-$1:/etc/agent.toml"
    mkdir -p "$WORK/watched"; for n in $(seq -w 1 9); do echo x > "$WORK/watched/file-$n"; done
    docker cp -q "$WORK/watched" "$ID-$1:/srv/watched"
    docker start "$ID-$1" >/dev/null
}
start_agent asks-a a b
start_agent asks-b b a
start_agent leaves-a a b
start_agent leaves-b b a
reported() { [ "$(sql "SELECT count(*) FROM agents WHERE last_seen > 0")" = 4 ]; }
wait_for 60 "the agents report" reported
BEGAN=$SECONDS
offline() { sql "SELECT DISTINCT agent_id FROM incidents WHERE incident_id LIKE 'offline-%' ORDER BY 1" | tr '\n' ' '; }
nobody_silent() { local o; o=$(offline); [ -z "$o" ] || wrong "reported as silent: $o"; }

step "notifications while both servers look for work"
for n in $(seq -w 1 8); do
    for h in asks-a asks-b; do docker exec "$ID-$h" sh -c "echo changed >> /srv/watched/file-$n"; done
    sleep 1.3
done
sent() { [ "$(sql "SELECT count(*) FROM outbox")" = 0 ] && [ "$(docker exec "$ID-hook" sh -c 'sort -u /log | grep -c detected')" -ge 2 ]; }
sleep 3
wait_for 60 "every notification sent" sent
sleep 2
docker cp -q "$ID-hook:/log" "$WORK/hook.log"
all=$(wc -l < "$WORK/hook.log" | tr -d ' '); once=$(sort -u "$WORK/hook.log" | wc -l | tr -d ' ')
[ "$all" = "$once" ] || wrong "$(sort "$WORK/hook.log" | uniq -d | wc -l | tr -d ' ') of $once notifications arrived more than once"
say "$once notifications, $all deliveries"

step "nobody is silent"
# (The servers begin to look after that time, every few seconds.)
while [ $((SECONDS - BEGAN)) -lt $((SILENT + 15)) ]; do sleep 1; done
nobody_silent
say "4 agents reported for $((SECONDS - BEGAN))s"

step "an agent is killed"
seen_silent() { case " $(offline)" in *" $1 "*) ;; *) return 1 ;; esac; }
killed() { # killed <agent> <within>
    local t=$SECONDS
    docker kill "$ID-$1" >/dev/null
    while ! seen_silent "$1"; do
        [ $((SECONDS - t)) -lt "$2" ] || { wrong "$1 was killed and not reported within $2 s"; return 0; }
        sleep 1
    done
    say "$1: reported after $((SECONDS - t))s"
}
# (At least what is left of the time since its last heartbeat.)
killed leaves-a $((SILENT + 20))
[ "$(offline)" = "leaves-a " ] || wrong "reported as silent: $(offline)"
diff_of() { curl -fsS -m 10 -H "Authorization: Bearer $ADMIN" "$(url "$1")/metrics" | sed -n 's/^tripvex_clock_difference_seconds //p'; }
say "the database's clock against theirs: a $(diff_of a) s, b $(diff_of b) s"
b=$(diff_of b)
[ -n "$b" ] && [ "$b" -le $((2 - AHEAD)) ] || wrong "server b does not say how far its clock is off"
docker logs "$ID-b" > "$WORK/b.log" 2>&1
grep -q "clock is .* behind this machine's" "$WORK/b.log" || wrong "server b's log does not say that its clock is off"

step "the database's clock is set ahead by $AHEAD seconds"
docker cp -q "$WORK/clock" "$ID-pg:/clock"
JUMP=$SECONDS
# (The servers ask for it every 5 seconds.)
followed() { [ "$(diff_of a)" -ge $((AHEAD - 2)) ] && [ "$(diff_of b)" -ge -2 ]; }
wait_for 30 "the servers follow the database's clock" followed
while [ $((SECONDS - JUMP)) -lt $((SILENT + 10)) ]; do sleep 1; done
[ "$(offline)" = "leaves-a " ] || wrong "reported as silent: $(offline)"
killed leaves-b $((2 * SILENT + 20))
[ "$(offline)" = "leaves-a leaves-b " ] || wrong "reported as silent: $(offline)"

grep_log() { docker logs "$ID-$1" > "$WORK/$1.log" 2>&1; grep -q "$2" "$WORK/$1.log"; }
grep_log a "further ahead than a moment ago" || wrong "server a did not notice that the clock was set ahead"

step "the database's clock is set back"
# (A notification waits then to be sent again at a time by the old clock.)
docker pause "$ID-hook" >/dev/null
docker exec "$ID-asks-a" sh -c "echo changed >> /srv/watched/file-9"
tried() { [ "$(sql "SELECT count(*) FROM outbox WHERE attempts > 0 AND lease_ms = 0")" -ge 1 ]; }
wait_for 40 "a notification that waits to be sent again" tried
echo "+0" > "$WORK/clock"
docker cp -q "$WORK/clock" "$ID-pg:/clock"
docker unpause "$ID-hook" >/dev/null
BACK=$SECONDS
while [ "$(sql "SELECT count(*) FROM outbox")" != 0 ]; do
    [ $((SECONDS - BACK)) -lt 60 ] || { wrong "a notification is held back: $(sql "SELECT next_ms / 1000 - extract(epoch FROM clock_timestamp())::bigint FROM outbox LIMIT 1") s to go"; break; }
    sleep 1
done
say "the notification was sent $((SECONDS - BACK))s later"
while [ $((SECONDS - BACK)) -lt 15 ]; do sleep 1; done
[ "$(offline)" = "leaves-a leaves-b " ] || wrong "reported as silent: $(offline)"
grep_log a "further back than a moment ago" || wrong "server a did not notice that the clock was set back"

n=$(sql "SELECT count(*) FROM incidents WHERE incident_id LIKE 'offline-%'")
[ "$n" = 2 ] || wrong "$n reports of silent agents, not 2"
[ $FAILED = 0 ] || { echo "FAIL: see WRONG above (${SECONDS}s)" >&2; exit 1; }
echo "PASS: two clocks, one time (${SECONDS}s)"
