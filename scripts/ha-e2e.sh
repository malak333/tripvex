#!/usr/bin/env bash
# Two servers on one PostgreSQL database with a synchronous standby: what
# happens when a server, and then the database's host, is lost.
#
#   scripts/ha-e2e.sh <dir with Linux tripvex-server and tripvex-agent>
#
# Everything runs in throwaway containers. An agent that only alerts reports
# to both servers, and a watched file on its host changes every second or so
# all along. A webhook receiver notes what it is told.
#
#   1. server a is killed (SIGKILL) in the middle of delivering: the agent
#      goes on through server b, and every notification arrives
#   2. the primary's host vanishes, the standby takes over its name and is
#      promoted (docs/OPERATIONS.md, "High availability"): both servers say
#      that they are not ready, and recover without a restart
#   3. nothing that was acknowledged is gone, what was raised meanwhile
#      arrives from the agent's spool, and the audit log verifies
#
# Notifications are delivered at least once: the test counts the repeated
# ones. Those server a had in hand when it was killed are taken over when its
# lease ends, two minutes later: that is most of the time this test takes.
#
# KEEP=1 leaves the containers. The binaries must run in ubuntu:24.04 (static
# musl builds do). Needs docker, curl and python3.
set -eEuo pipefail

# ubuntu:24.04, postgres:17-alpine
UBUNTU="ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09"
POSTGRES="postgres@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325"
# How long a server may hold a notification (LEASE_MS in worker.rs).
LEASE=120

BIN="${1:?usage: scripts/ha-e2e.sh <bin dir>}"
[ -x "$BIN/tripvex-server" ] && [ -x "$BIN/tripvex-agent" ] || { echo "no tripvex-server and tripvex-agent in $BIN" >&2; exit 2; }
ID="tvx-ha-$$"
WORK="$(mktemp -d)"
cleanup() {
    if [ "${KEEP:-0}" = 1 ]; then echo "kept: containers $ID-*, $WORK"; return; fi
    docker ps -aq --filter "name=^$ID-" | xargs docker rm -fv >/dev/null 2>&1 || true
    docker network rm "$ID-front" "$ID-db" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
trap 'echo "FAIL: line $LINENO: $BASH_COMMAND" >&2' ERR

step() { echo "[${SECONDS}s] == $*"; }
say() { echo "[${SECONDS}s]    $*"; }
fail() {
    echo "FAIL: $*" >&2
    for c in a b; do echo "--- server $c" >&2; docker logs --tail 40 "$ID-$c" >&2 2>&1 || true; done
    echo "--- agent" >&2; docker logs --tail 40 "$ID-agent" >&2 2>&1 || true
    exit 1
}
gen() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
wait_for() { # wait_for <seconds> <description> <command...>
    local end=$((SECONDS + $1)) what="$2"; shift 2
    while ! "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$end" ] || fail "timed out waiting for: $what"
        sleep 0.3
    done
}
TOKEN=$(gen); ADMIN=$(gen); PGPASS=$(gen)

# --- files ----------------------------------------------------------------------

# The same on both servers.
cat > "$WORK/server.toml" <<EOF
[server]
listen = "0.0.0.0:8443"
database_url = "postgres://tripvex:$PGPASS@db:5432/tripvex?sslmode=disable"
agent_tokens = ["$TOKEN"]
admin_token = "$ADMIN"
audit_key = "$(gen)"
agent_key_secret = "$(gen)"
[[notifier]]
type = "webhook"
url = "http://hook:8080/"
min_severity = "low"
EOF
cat > "$WORK/agent.toml" <<EOF
[agent]
id = "ha-host-01"
interval_secs = 1
[server]
urls = ["http://$ID-a:8443", "http://$ID-b:8443"]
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
mkdir "$WORK/watched"
for n in $(seq -w 1 400); do echo x > "$WORK/watched/file-$n"; done
# Changes one file after the other until /quiet is there.
cat > "$WORK/traffic" <<'EOF'
for f in /srv/watched/*; do
    [ ! -e /quiet ] || break
    echo changed >> "$f"
    echo "$(date +%s) ${f##*/}" >> /raised
    sleep 1.3
done
echo done > /traffic-ended
EOF
# "got <from> <incident> <phase>" for each notification taken. /hold names an
# address whose deliveries are left without an answer: every second one is
# noted ("got", the sender will not know), the others are lost ("lost").
cat > "$WORK/receiver.pl" <<'EOF'
use strict; use IO::Socket::INET; use IO::Handle;
$SIG{CHLD} = 'IGNORE';
my $l = IO::Socket::INET->new(LocalPort => 8080, Listen => 128, ReuseAddr => 1) or die;
open(my $log, '>>', '/log') or die; $log->autoflush(1);
my $held = 0;
while (1) {
    my $c = $l->accept or next;
    my $from = $c->peerhost;
    my $hold = 0;
    if (open(my $h, '<', '/hold')) { $hold = <$h> =~ /^\Q$from\E$/; $held++ if $hold }
    if (fork) { close $c; next }
    my $in = '';
    while ($in !~ /\r\n\r\n/) { sysread($c, $in, 65536, length $in) or exit }
    my ($head, $body) = split /\r\n\r\n/, $in, 2;
    my ($n) = $head =~ /content-length:\s*(\d+)/i;
    while (length $body < $n) { sysread($c, $body, 65536, length $body) or exit }
    my ($id) = $body =~ /"incident_id":"([^"]+)"/;
    my ($phase) = $body =~ /"event":"tripvex\.(\w+)"/;
    my $kept = !$hold || $held % 2 == 0;
    print $log(($kept ? 'got' : 'lost') . " $from $id $phase\n");
    if ($hold) { sleep 1 while -e '/hold'; exit }
    print $c "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    exit;
}
EOF
cat > "$WORK/replication.sh" <<'EOF'
psql -v ON_ERROR_STOP=1 -U tripvex -d tripvex -c "CREATE ROLE standby LOGIN REPLICATION PASSWORD '$POSTGRES_PASSWORD'"
echo "host replication standby all scram-sha-256" >> "$PGDATA/pg_hba.conf"
EOF

# --- containers -----------------------------------------------------------------

sql() { docker exec -e PGPASSWORD="$PGPASS" "$ID-$1" psql -h 127.0.0.1 -U tripvex -d tripvex -Atq -c "$2"; }
# The port on this machine changes when a container is started again.
url() { echo "http://$(docker port "$ID-$1" 8443/tcp | head -n 1)"; }
code() { curl -s -o /dev/null -m 10 -w '%{http_code}' "$(url "$1")/readyz" || true; }
ready() { [ "$(code "$1")" = 200 ]; }
not_ready() { [ "$(code "$1")" = 503 ]; }
standby_in_sync() { [ "$(sql pg1 "SELECT sync_state FROM pg_stat_replication")" = sync ]; }

step "a primary with a synchronous standby, two servers, a webhook, an agent"
docker network create "$ID-front" >/dev/null
docker network create "$ID-db" >/dev/null
docker create --name "$ID-pg1" --network "$ID-db" --network-alias pg1 \
    -e POSTGRES_USER=tripvex -e POSTGRES_PASSWORD="$PGPASS" "$POSTGRES" >/dev/null
docker cp -q "$WORK/replication.sh" "$ID-pg1:/docker-entrypoint-initdb.d/replication.sh"
# "db" is the name that follows the primary.
docker network connect --alias db "$ID-front" "$ID-pg1"
docker start "$ID-pg1" >/dev/null
wait_for 180 "PostgreSQL" sql pg1 "SELECT 1"
# (Started before the primary insists on it, so its copy does not.)
docker run -d --name "$ID-pg2" --network "$ID-db" -u postgres --entrypoint sh -e PGPASSWORD="$PGPASS" "$POSTGRES" -c '
    pg_basebackup -h pg1 -U standby -D /var/lib/postgresql/standby -R -X stream -c fast &&
    exec postgres -D /var/lib/postgresql/standby' >/dev/null
wait_for 180 "the standby" sql pg2 "SELECT 1"
sql pg1 "ALTER SYSTEM SET synchronous_standby_names = '*'"
sql pg1 "SELECT pg_reload_conf()" >/dev/null
wait_for 60 "synchronous replication" standby_in_sync

docker create --name "$ID-hook" --network "$ID-front" --network-alias hook "$UBUNTU" perl /receiver.pl >/dev/null
docker cp -q "$WORK/receiver.pl" "$ID-hook:/receiver.pl"
docker start "$ID-hook" >/dev/null
for s in a b; do
    docker create --name "$ID-$s" --network "$ID-front" -p 127.0.0.1::8443 "$UBUNTU" tripvex-server run --config /etc/server.toml >/dev/null
    docker cp -q "$BIN/tripvex-server" "$ID-$s:/usr/bin/tripvex-server"
    docker cp -q "$WORK/server.toml" "$ID-$s:/etc/server.toml"
done
docker start "$ID-a" "$ID-b" >/dev/null
for s in a b; do wait_for 120 "server $s ready" ready $s; done
docker create --name "$ID-agent" --hostname ha-host-01 --network "$ID-front" "$UBUNTU" tripvex-agent run --config /etc/agent.toml >/dev/null
docker cp -q "$BIN/tripvex-agent" "$ID-agent:/usr/bin/tripvex-agent"
docker cp -q "$WORK/agent.toml" "$ID-agent:/etc/agent.toml"
docker cp -q "$WORK/watched" "$ID-agent:/srv/watched"
docker cp -q "$WORK/traffic" "$ID-agent:/traffic"
docker start "$ID-agent" >/dev/null

PRIMARY=pg1
# What the database holds: one JSON line for each call.
events() { sql "$PRIMARY" "SELECT json_build_object('id', incident_id, 'seq', seq, 'phase', phase, 'body', body) FROM events" > "$WORK/events"; }
stored() { events && grep -q "/$1[^0-9]" "$WORK/events"; }
raised_since() { docker exec "$ID-agent" awk -v t="$1" '$1 > t { n++ } END { print n + 0 }' /raised; }
raised_enough() { [ "$(raised_since "$1")" -ge "$2" ]; }
first_since() { docker exec "$ID-agent" awk -v t="$1" '$1 > t { print $2; exit }' /raised; }
known() { [ "$(sql pg1 "SELECT count(*) FROM agents WHERE last_seen > 0")" = 1 ]; }
wait_for 120 "the agent reports" known
sleep 3
docker exec -d "$ID-agent" sh /traffic
wait_for 40 "the first incident" stored file-001

# --- 1: a server is lost ----------------------------------------------------------

step "kill server a while it delivers"
IP_A=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$ID-front\").IPAddress}}" "$ID-a")
docker exec "$ID-hook" sh -c "echo $IP_A > /hold"
in_hand() { docker exec "$ID-hook" sh -c 'grep -q "^lost" /log && [ "$(sed "1,/^lost/d" /log | grep -c "^got '"$IP_A"' ")" -ge 1 ]'; }
wait_for 40 "deliveries by server a" in_hand
docker kill "$ID-a" >/dev/null
KILLED=$SECONDS; KILLED_AT=$(date +%s)
docker exec "$ID-hook" rm /hold
LOST=$(docker exec "$ID-hook" grep -c '^lost' /log)
say "killed with $LOST notification(s) on their way that never arrived, and others that did arrive without server a knowing"
wait_for 20 "more incidents" raised_enough "$KILLED_AT" 1
NEXT=$(first_since "$KILLED_AT")
# Each call asks server a first and gives it 5 seconds (timeout_secs), and the
# incident before this one has up to three calls to get through: about 20
# seconds is normal, and more on a busy machine.
wait_for 60 "an incident through server b" stored "$NEXT"
ready b || fail "server b is not ready"
say "the agent goes on through server b: $NEXT was stored after $((SECONDS - KILLED))s"
docker start "$ID-a" >/dev/null
wait_for 40 "server a ready again" ready a
say "server a is back"

# --- 2: the database's host is lost -------------------------------------------------

step "the primary's host vanishes"
started() { docker inspect -f '{{.State.StartedAt}} {{.State.Pid}}' "$ID-a" "$ID-b"; }
BEFORE=$(started)
wait_for 20 "the standby in sync" standby_in_sync
# Off the network first: nobody is told that its connections are gone.
docker network disconnect "$ID-front" "$ID-pg1"
DOWN=$SECONDS; DOWN_AT=$(date +%s)
docker kill "$ID-pg1" >/dev/null
for s in a b; do wait_for 40 "server $s saying that it is not ready" not_ready $s; done
say "/readyz answers 503 on both servers, $((SECONDS - DOWN))s later"
wait_for 60 "incidents during the outage" raised_enough "$DOWN_AT" 8

step "the standby gets the primary's name, then is promoted"
docker network connect --alias db "$ID-front" "$ID-pg2"
PRIMARY=pg2
# Reachable, but it takes no writes yet: still not ready.
for _ in 1 2 3 4 5 6; do
    for s in a b; do if ready $s; then fail "server $s is ready on a read-only standby"; fi; done
    sleep 1
done
[ "$(sql pg2 "SELECT pg_promote()")" = t ] || fail "the standby was not promoted"
UP=$SECONDS; UP_AT=$(date +%s)
for s in a b; do wait_for 60 "server $s ready on the new primary" ready $s; done
say "/readyz answers 200 on both servers, $((SECONDS - UP))s after the promotion"
[ "$(started)" = "$BEFORE" ] || fail "a server was restarted: $BEFORE, now $(started)"
wait_for 20 "more incidents" raised_enough "$UP_AT" 2

# --- 3: what is there ---------------------------------------------------------------

step "nothing is lost"
docker exec "$ID-agent" touch /quiet
ended() { docker exec "$ID-agent" test -e /traffic-ended; }
wait_for 20 "the end of the changes" ended
spool_empty() { [ -z "$(docker exec "$ID-agent" ls /var/lib/tripvex/spool)" ]; }
sleep 3
# The agent tries again once a minute.
wait_for 100 "the agent's spool to be delivered" spool_empty
say "the agent's spool is empty, $((SECONDS - UP))s after the promotion"
delivered() { [ "$(sql pg2 "SELECT count(*) FROM outbox")" = 0 ]; }
wait_for $((LEASE + 40)) "every notification sent" delivered
say "the queue of notifications is empty, $((SECONDS - KILLED))s after server a was killed"
events
docker logs "$ID-agent" > "$WORK/agent.log" 2>&1
docker cp -q "$ID-agent:/raised" "$WORK/raised"
docker cp -q "$ID-hook:/log" "$WORK/hook.log"
python3 - "$WORK" "$DOWN_AT" "$UP_AT" <<'EOF' || fail "something is missing"
import collections, json, re, sys
work, down, up = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
events = [json.loads(l) for l in open(f"{work}/events")]
stored = {(e["id"], e["seq"]) for e in events}
bad = []

# Raised on the host: each change is in an incident.
seen = set(re.findall(r"/srv/watched/(file-\d+)", " ".join(e["body"] for e in events if e["phase"] == "detected")))
raised = [l.split() for l in open(f"{work}/raised")]
bad += [f"never reported: {f} (changed at {t})" for t, f in raised if f not in seen]
outage = sum(down <= int(t) <= up for t, _ in raised)

# Acknowledged to the agent: it is in the database that took over.
log = open(f"{work}/agent.log").read()
acked = {(i, int(n)) for n, i in re.findall(r"alert call (\d)/3 \(\w+\) delivered for incident (\S+)", log)}
spooled = {(i, int(n)) for n, i in re.findall(r"delivered spooled alert call (\d)/3 of incident (\S+)", log)}
bad += [f"acknowledged, not stored: {i} call {n}" for i, n in (acked | spooled) - stored]
calls = collections.Counter(i for i, _ in stored)
bad += [f"incomplete: {i} has {n} of 3 calls" for i, n in calls.items() if n != 3 and not i.startswith("offline-")]
if not spooled: bad.append("nothing came from the spool: the outage was not one")

# No false alarm about the agent.
bad += [f"false alarm: {e['id']}" for e in events if e["id"].startswith("offline-")]

# Notified, at least once.
got = collections.Counter(tuple(l.split()[2:4]) for l in open(f"{work}/hook.log") if l.startswith("got "))
lost = {tuple(l.split()[2:4]) for l in open(f"{work}/hook.log") if l.startswith("lost ")}
bad += [f"never notified: {e['id']} {e['phase']}" for e in events if not got[(e["id"], e["phase"])]]
again = {k: n - 1 for k, n in got.items() if n > 1}

for b in bad: print(b, file=sys.stderr)
print(f"  {len(raised)} changes on the host, {outage} of them while the database was away: all reported, in {len(calls)} incidents")
print(f"  {len(acked | spooled)} acknowledged calls, {len(spooled)} of them from the spool: all in the database")
print(f"  {len(events)} notifications due: all arrived; {len(lost)} lost with server a were sent again; {sum(again.values())} arrived more than once")
sys.exit(bool(bad))
EOF
for s in a b; do
    curl -fsS -m 20 -H "Authorization: Bearer $ADMIN" "$(url $s)/api/v1/audit/verify" | python3 -c 'import json,sys; sys.exit(json.load(sys.stdin)["ok"] is not True)' ||
        fail "the audit log does not verify"
done
echo "PASS: a server and the primary lost, nothing else (${SECONDS}s)"
