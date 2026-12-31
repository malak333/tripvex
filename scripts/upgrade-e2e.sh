#!/usr/bin/env bash
# Upgrade from the last release and back again, with real programs and data:
#
#   scripts/upgrade-e2e.sh <dir with Linux tripvex-server and tripvex-agent>
#                          [<dir with the old release>]
#
# On SQLite and on PostgreSQL (both at once), each with a server and three
# hosts in throwaway containers:
#
#   1. the old release everywhere, set up as it was shipped: incidents, API
#      keys, verdicts, a notification still waiting to be delivered
#   2. the server is upgraded: its data is all there, the old agents go on
#   3. the agents are upgraded by running the installer again: config
#      untouched, armed hosts stay armed, the others wait for `arm`
#   4. the server goes back to the old release, from the copy it made before
#      it changed the database (PostgreSQL: from a pg_dump). Where both
#      releases have the same layout: from a backup
#   5. the agents go back, as docs/RESPONSE.md says
#
# Host a is armed and really isolates: its own container, nothing else.
#
# TRIPVEX_E2E_DB=sqlite or =postgres runs one of the two. KEEP=1 leaves the
# containers. The old release (binaries, SHA256SUMS, server.example.toml) is
# downloaded from GitHub when no folder is given, and checked either way.
# The binaries must run in ubuntu:24.04 (static musl builds do). Needs
# docker, curl, openssl and python3.
set -eEuo pipefail
cd "$(dirname "$0")/.."

# Move these to the last release of the previous minor version with each
# minor release (docs/COMPATIBILITY.md).
OLD=v0.7.0
OLD_SCHEMA=12
OLD_SUMS=31a4dfebc117b4cbdb9e0db3903739f88842a0df6f9911543fb95e401635db52
OLD_CONFIG=eb6da68ea89abf2b1888543dff148c917554a855fbeb2162019230c86ffa423c
# ubuntu:24.04, postgres:17-alpine
UBUNTU="ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09"
POSTGRES="postgres@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325"

usage() { echo "usage: scripts/upgrade-e2e.sh <bin dir> [<old release dir>]" >&2; exit 2; }
[ $# -ge 1 ] || usage
NEW_DIR="$1"; OLD_DIR="${2:-}"
[ -x "$NEW_DIR/tripvex-server" ] && [ -x "$NEW_DIR/tripvex-agent" ] || { echo "no tripvex-server and tripvex-agent in $NEW_DIR" >&2; exit 2; }
case "$(docker version -f '{{.Server.Arch}}')" in
    arm64) TARGET=aarch64-unknown-linux-musl ;;
    amd64) TARGET=x86_64-unknown-linux-musl ;;
    *) echo "no released binaries for this processor" >&2; exit 2 ;;
esac

ID="tvx-upgrade-$$"
WORK="$(mktemp -d)"
STARTED=$SECONDS
cleanup() {
    if [ "${KEEP:-0}" = 1 ]; then echo "kept: containers $ID-*, $WORK"; return; fi
    docker ps -aq --filter "name=^$ID-" | xargs docker rm -fv >/dev/null 2>&1 || true
    docker network rm "$ID-sqlite" "$ID-postgres" >/dev/null 2>&1 || true
    docker rmi -f "$ID" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

step() { echo "[$DB $((SECONDS - STARTED))s] == $*"; }
say() { echo "[$DB $((SECONDS - STARTED))s]    $*"; }
fail() {
    echo "[$DB] FAIL: $*" >&2
    local h
    { echo "--- server log"; docker exec "$SRV" tail -n 40 /var/log/tvx.log
      for h in a b c; do echo "--- host-$h agent log"; docker exec "$N-$h" tail -n 25 /var/lib/tripvex/agent.log; done
    } 2>/dev/null | sed "s/^/[$DB] /" >&2 || true
    exit 1
}
sha() { python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"; }
gen() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
# d: the JSON on standard input.
pyq() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))' "$1"; }
wait_for() { # wait_for <seconds> <description> <command...>
    local end=$((SECONDS + $1)) what="$2"; shift 2
    while ! "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$end" ] || fail "timed out waiting for: $what"
        sleep 0.3
    done
}

# --- the old release ----------------------------------------------------------

old_release() {
    local f url="https://github.com/malak333/tripvex"
    mkdir "$WORK/old"
    for f in SHA256SUMS "tripvex-server-$TARGET" "tripvex-agent-$TARGET"; do
        if [ -n "$OLD_DIR" ]; then cp "$OLD_DIR/$f" "$WORK/old/$f"
        else curl -fsSL --retry 3 -o "$WORK/old/$f" "$url/releases/download/$OLD/$f"; fi
    done
    # The config as the old release shipped it.
    f=crates/server/server.example.toml
    if [ -n "$OLD_DIR" ] && [ -f "$OLD_DIR/server.example.toml" ]; then cp "$OLD_DIR/server.example.toml" "$WORK/old/"
    elif git cat-file -e "$OLD:$f" 2>/dev/null; then git show "$OLD:$f" > "$WORK/old/server.example.toml"
    else curl -fsSL --retry 3 -o "$WORK/old/server.example.toml" "https://raw.githubusercontent.com/malak333/tripvex/$OLD/$f"; fi
    [ "$(sha "$WORK/old/SHA256SUMS")" = "$OLD_SUMS" ] || { echo "SHA256SUMS is not that of $OLD" >&2; exit 1; }
    [ "$(sha "$WORK/old/server.example.toml")" = "$OLD_CONFIG" ] || { echo "server.example.toml is not that of $OLD" >&2; exit 1; }
    for f in server agent; do
        [ "$(sha "$WORK/old/tripvex-$f-$TARGET")" = "$(awk -v n="tripvex-$f-$TARGET" '$2 == n { print $1 }' "$WORK/old/SHA256SUMS")" ] ||
            { echo "checksum mismatch: tripvex-$f-$TARGET" >&2; exit 1; }
        mkdir -p "$WORK/bin/old" "$WORK/bin/new"
        cp "$WORK/old/tripvex-$f-$TARGET" "$WORK/bin/old/tripvex-$f"
        cp "$NEW_DIR/tripvex-$f" "$WORK/bin/new/tripvex-$f"
    done
    chmod 755 "$WORK"/bin/*/*
}

# What GitHub would answer: the old release, and the new one as the latest
# (under a version of its own: it has none yet). install.sh runs unchanged;
# only the `curl` it finds reads from this folder.
fake_github() {
    local r="$WORK/release"
    mkdir "$r"
    cp "$WORK/old/SHA256SUMS" "$r/1"; cp "$WORK/bin/old/tripvex-agent" "$r/2"
    cp "$WORK/bin/new/tripvex-agent" "$r/4"
    echo "$(sha "$r/4")  tripvex-agent-$TARGET" > "$r/3"
    json() { printf '{"tag_name": "%s","assets":[{"url":"https://api.github.com/repos/malak333/tripvex/releases/assets/%s","name":"SHA256SUMS"},{"url":"https://api.github.com/repos/malak333/tripvex/releases/assets/%s","name":"tripvex-agent-%s"}]}\n' "$1" "$2" "$3" "$TARGET"; }
    json "$OLD" 1 2 > "$r/old.json"
    json v99.0.0 3 4 > "$r/latest.json"
    cat > "$WORK/curl" <<'EOF'
#!/bin/sh
out=""; url=""
while [ $# -gt 0 ]; do
    case "$1" in -o) out="$2"; shift ;; -H) shift ;; https://*) url="$1" ;; esac
    shift
done
case "$url" in
    */releases/latest) f=/release/latest.json ;;
    */releases/tags/v0.*) f=/release/old.json ;;
    */releases/assets/*) f="/release/${url##*/}" ;;
    *) exit 22 ;;
esac
if [ -n "$out" ]; then cat "$f" > "$out"; else cat "$f"; fi
EOF
    chmod 755 "$WORK/curl"
}

# The webhook: answers 200 and notes "<incident> <phase>". While /refuse is
# there it hangs up on everyone.
receiver() {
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
    exit if -e '/refuse';
    my ($id) = $body =~ /"incident_id":"([^"]+)"/;
    my ($phase) = $body =~ /"event":"tripvex\.(\w+)"/;
    print $log "$id $phase\n";
    print $c "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    exit;
}
EOF
}

# A CA and the server's certificate.
certificates() {
    local t="$WORK/tls"
    mkdir "$t"
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Tripvex test CA" -keyout "$t/ca.key" -out "$t/ca.pem" 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -subj "/CN=srv" -keyout "$t/server.key" -out "$t/server.csr" 2>/dev/null
    printf 'subjectAltName=DNS:srv,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > "$t/ext"
    openssl x509 -req -in "$t/server.csr" -CA "$t/ca.pem" -CAkey "$t/ca.key" -set_serial 2 -days 2 -extfile "$t/ext" -out "$t/server.pem" 2>/dev/null
    chmod 644 "$t"/*
}

# --- containers ---------------------------------------------------------------

api() { curl -fsS -m 30 --cacert "$WORK/tls/ca.pem" -H "Authorization: Bearer ${AS:-$ADMIN}" "$@"; }
get() { api "$URL/api/v1/$1"; }
server_up() { curl -fsS -m 5 --cacert "$WORK/tls/ca.pem" "$URL/readyz"; }
server_down() { ! docker exec "$SRV" pidof tripvex-server; }
start_server() {
    # As the package's unit does: the config is checked, and the service
    # account runs it.
    docker exec -u tripvex "$SRV" tripvex-server check-config --config /etc/tripvex/server.toml >/dev/null || fail "check-config refuses the config"
    docker exec -d -u tripvex "$SRV" sh -c 'exec tripvex-server run --config /etc/tripvex/server.toml >> /var/log/tvx.log 2>&1'
    wait_for 40 "server ready" server_up
}
stop_server() { docker exec "$SRV" pkill -TERM -x tripvex-server; wait_for 20 "server stopped" server_down; }
server_cli() { docker exec "$SRV" tripvex-server "$@" --config /etc/tripvex/server.toml; }
use_server() { docker cp -q "$WORK/bin/$1/tripvex-server" "$SRV:/usr/bin/tripvex-server"; }

agent_field() { get agents | pyq "[a.get('$2') for a in d['agents'] if a['id'] == 'host-$1'][0]"; }
newer() { local t="$1"; shift; get agents | pyq "1 / all(any(a['id'] == 'host-' + h and a['last_seen'] > $t for a in d['agents']) for h in '$*'.split())"; }
# These hosts report now, not some time ago.
reporting() { wait_for 60 "a heartbeat of host $*" newer "$(date +%s)" "$@"; }
# Only a heartbeat says so. An alert that was waiting for the approval can
# arrive before the first one, and counts as heard from.
says_if_armed() { [ "$(agent_field "$1" armed)" != None ]; }
agent_running() { docker exec "$N-$1" pidof tripvex-agent; }
agent_stopped() { ! agent_running "$1"; }
service() { docker exec "$N-$1" /etc/init.d/tripvex-agent "$2" >/dev/null; }
stop_agent() { service "$1" stop; wait_for 30 "agent on host-$1 stopped" agent_stopped "$1"; }
# A host that asks to join is let in. (It would ask again within a minute:
# started again, it does so at once.)
asks_to_join() { server_cli agent pending | grep -q "^host-$1 "; }
join() {
    wait_for 100 "host-$1 asking to join" asks_to_join "$1"
    server_cli agent approve "host-$1" >/dev/null || fail "host-$1 cannot be approved"
    stop_agent "$1"; service "$1" start
    reporting "$1"
}
installed() { [ "$(docker exec "$N-$1" sha256sum /usr/local/sbin/tripvex-agent | cut -d' ' -f1)" = "$(sha "$WORK/bin/$2/tripvex-agent")" ]; }
config_sum() { docker exec "$N-$1" sha256sum /etc/tripvex/agent.toml; }
armed() { docker exec "$N-$1" tripvex-agent check --config /etc/tripvex/agent.toml 2>&1 | grep '^armed: '; }
# The one-line installer: installer <host> <arguments...>
installer() {
    local h="$1"; shift
    docker exec -i -e TRIPVEX_TOKEN="$TOKEN" "$N-$h" sh -s -- "$@" < install.sh > "$WORK/$DB-install-$h.log" 2>&1 ||
        { sed "s/^/[$DB] installer: /" "$WORK/$DB-install-$h.log" >&2; fail "the installer failed on host-$h"; }
}

# incident <host> <watched|canary> <n>: change a watched file (high), or a
# canary (critical); waits for all three calls and leaves the incident's id
# in INC and its answer in RESPONSE ("isolate", "alert").
found() {
    get "incidents?agent=host-$1&summary=$2" > "$WORK/$DB-found" &&
        read -r INC RESPONSE < <(pyq "[i['incident_id'] + ' ' + i['response'] for i in d['incidents'] if 'action' in i['phases']][0]" < "$WORK/$DB-found")
}
incident() {
    local file="$2-$1-$3"
    docker exec "$N-$1" sh /trip "/srv/$2/$file"
    # (A call that fails twice waits for the agent's next minute.)
    wait_for 100 "the three calls about $file" found "$1" "$file"
    found "$1" "$file"
}
isolated() { docker exec "$N-$1" nft list table inet tripvex_isolate >/dev/null 2>&1; }
connected() { ! isolated "$1"; }
# Host a acts: the server is asked first, the host is cut off, goes on
# reporting, and is released from the server.
contains_and_releases() {
    incident a canary "$1"
    [ "$RESPONSE" = isolate ] || fail "host-a is armed but answered $INC with '$RESPONSE'"
    wait_for 15 "host-a isolated" isolated a
    get "incidents/$INC" | pyq "[e['envelope']['action']['reason'] for e in d['events'] if e['phase'] == 'action'][0]" > "$WORK/$DB-reason"
    if grep -qi "unavailable" "$WORK/$DB-reason"; then fail "the server did not answer the review: $(cat "$WORK/$DB-reason")"; fi
    reporting a
    AS=$ALICE api -X POST -H 'Content-Type: application/json' -d '{"keep_accounts": false}' "$URL/api/v1/incidents/$INC/release-host" >/dev/null || fail "release-host was refused"
    wait_for 30 "host-a released" connected a
    say "host-a: asked for a review, isolated itself, kept reporting, was released from the server ($INC)"
}
only_alerts() { # only_alerts <host> <n>
    incident "$1" canary "$2"
    [ "$RESPONSE" = alert ] || fail "host-$1 is not armed but answered $INC with '$RESPONSE'"
    if isolated "$1" >/dev/null 2>&1; then fail "host-$1 is isolated"; fi
    say "host-$1: a critical finding only alerts ($INC)"
}

# --- what must survive ----------------------------------------------------------

snapshot() { # snapshot <name>
    get "incidents?limit=1000&sort=time&order=asc" > "$WORK/$DB-$1-incidents.json"
    get "audit?limit=1000" > "$WORK/$DB-$1-audit.json"
}
# Everything in snapshot <old> is there now, unchanged.
kept() {
    snapshot now
    python3 - "$WORK/$DB-$1" "$WORK/$DB-now" <<'EOF' || fail "data is missing or changed since '$1'"
import json, sys
old, new = ({k: json.load(open(f"{p}-{k}.json")) for k in ("incidents", "audit")} for p in sys.argv[1:3])
now = {i["incident_id"]: i for i in new["incidents"]["incidents"]}
bad = []
for i in old["incidents"]["incidents"]:
    n = now.get(i["incident_id"], {})
    bad += [(i["incident_id"], k, v, n.get(k)) for k, v in i.items() if n.get(k) != v]
hashes = {e["seq"]: e["hash"] for e in new["audit"]["entries"]}
bad += [("audit", e["seq"]) for e in old["audit"]["entries"] if hashes.get(e["seq"]) != e["hash"]]
for b in bad: print("differs:", b, file=sys.stderr)
sys.exit(bool(bad))
EOF
    say "$(pyq "len(d['incidents'])" < "$WORK/$DB-$1-incidents.json") incidents with their verdicts and $(pyq "len(d['entries'])" < "$WORK/$DB-$1-audit.json") audit entries are there, unchanged"
}
audit_verifies() { [ "$(get audit/verify | pyq "d['ok']")" = True ] || fail "the audit log does not verify"; }
people() {
    [ "$(AS=$ALICE get whoami | pyq "d['role']")" = responder ] || fail "alice's key does not work"
    if AS=$BOB get whoami >/dev/null 2>&1; then fail "bob's revoked key works"; fi
}
schema() { # schema <SQLite file in the server's container>
    docker cp -q "$SRV:$1" "$WORK/$DB-look.db"
    python3 -c 'import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute("select max(version) from schema_migrations").fetchone()[0])' "$WORK/$DB-look.db"
}
notified() { docker exec "$N-hook" grep -q "^$1 detected" /log; }
pg() { docker exec -e PGPASSWORD="$PGPASS" "$N-db" "$@"; }

# --- one run --------------------------------------------------------------------

run() {
    DB="$1"; N="$ID-$DB"; SRV="$N-srv"
    trap 'echo "[$DB] FAIL: line $LINENO: $BASH_COMMAND" >&2' ERR
    TOKEN=$(gen); ADMIN=$(gen); PGPASS=$(gen)
    DATA=/var/lib/tripvex-server

    step "$OLD everywhere, set up as it was shipped"
    docker network create "$N" >/dev/null
    docker run -d --name "$SRV" --network "$N" --network-alias srv -p 127.0.0.1::8443 "$ID" sleep infinity >/dev/null
    docker run -d --name "$N-hook" --network "$N" --network-alias hook "$ID" sleep infinity >/dev/null
    [ "$DB" = sqlite ] || docker run -d --name "$N-db" --network "$N" --network-alias db -e POSTGRES_USER=tripvex -e POSTGRES_PASSWORD="$PGPASS" "$POSTGRES" >/dev/null
    # NET_ADMIN: for the firewall of the container itself.
    for h in a b c; do docker run -d --name "$N-$h" --hostname "host-$h" --network "$N" --cap-add NET_ADMIN "$ID" sleep infinity >/dev/null; done
    URL="https://$(docker port "$SRV" 8443/tcp | head -n 1)"

    sed -e "s/^agent_tokens = .*/agent_tokens = [\"$TOKEN\"]/" -e "s/^admin_token = .*/admin_token = \"$ADMIN\"/" \
        -e "s/^audit_key = .*/audit_key = \"$(gen)\"/" -e "s/^agent_key_secret = .*/agent_key_secret = \"$(gen)\"/" \
        -e 's|^# tls_cert = .*|tls_cert = "/etc/tripvex/tls/server.pem"|' -e 's|^# tls_key = .*|tls_key = "/etc/tripvex/tls/server.key"|' \
        "$WORK/old/server.example.toml" > "$WORK/$DB-server.toml"
    [ "$DB" = sqlite ] || sed -i.orig "s|^# database_url = .*|database_url = \"postgres://tripvex:$PGPASS@db:5432/tripvex?sslmode=disable\"|" "$WORK/$DB-server.toml"
    printf '\n[[notifier]]\ntype = "webhook"\nurl = "http://hook:8080/"\n' >> "$WORK/$DB-server.toml"
    docker exec "$SRV" mkdir -p /etc/tripvex/tls
    docker cp -q "$WORK/$DB-server.toml" "$SRV:/etc/tripvex/server.toml"
    for f in server.pem server.key; do docker cp -q "$WORK/tls/$f" "$SRV:/etc/tripvex/tls/$f"; done
    docker exec "$SRV" sh -c "chown -R root:tripvex /etc/tripvex; chmod 640 /etc/tripvex/server.toml; install -d -o tripvex -g tripvex -m 700 $DATA; install -o tripvex /dev/null /var/log/tvx.log"
    CONFIG=$(docker exec "$SRV" sha256sum /etc/tripvex/server.toml)
    docker cp -q "$WORK/receiver.pl" "$N-hook:/receiver.pl"
    docker exec -d "$N-hook" perl /receiver.pl
    [ "$DB" = sqlite ] || wait_for 60 "PostgreSQL" pg pg_isready -h 127.0.0.1 -U tripvex
    use_server old
    start_server
    ALICE=$(server_cli api-key create --name alice --role responder 2>/dev/null)
    BOB=$(server_cli api-key create --name bob --role viewer 2>/dev/null)
    server_cli api-key revoke "$(server_cli api-key list | awk '$3 == "bob" { print $1 }')" >/dev/null

    docker exec "$N-a" "/old/tripvex-agent" default-config > "$WORK/$DB-agent.toml"
    for h in a b; do
        sed -e "s|^# id = .*|id = \"host-$h\"|" -e 's|^urls = .*|urls = ["https://srv:8443"]|' -e "s|^token = .*|token = \"$TOKEN\"|" \
            -e 's|^# ca_file = .*|ca_file = "/etc/tripvex/server-ca.pem"|' -e 's|^interval_secs = .*|interval_secs = 1|' \
            -e 's|^heartbeat_secs = .*|heartbeat_secs = 1|' -e 's|^cooldown_secs = .*|cooldown_secs = 0|' \
            -e 's|^files = .*|files = ["/srv/watched/*"]|' -e 's|^canaries = \[\]|canaries = ["/srv/canary/*"]|' \
            "$WORK/$DB-agent.toml" > "$WORK/$DB-agent-$h.toml"
        printf '\n[rules."fim.watched"]\nenabled = true\n' >> "$WORK/$DB-agent-$h.toml"
        docker exec "$N-$h" mkdir -p /etc/tripvex
        docker cp -q "$WORK/$DB-agent-$h.toml" "$N-$h:/etc/tripvex/agent.toml"
        docker exec "$N-$h" sh -c "cp /tls/ca.pem /etc/tripvex/server-ca.pem; chown root:root /etc/tripvex/agent.toml; chmod 600 /etc/tripvex/agent.toml
            for n in 1 2 3 4 5 6 7 8 9; do echo x > /srv/watched/watched-$h-\$n; echo x > /srv/canary/canary-$h-\$n; done"
        docker exec "$N-$h" /old/tripvex-agent install >/dev/null || fail "$OLD does not install on host-$h"
        join "$h"
    done
    docker exec "$N-a" tripvex-agent arm --yes >/dev/null || fail "$OLD does not arm host-a"

    incident a watched 1; FALSE_ALARM=$INC
    AS=$ALICE api -X POST -H 'Content-Type: application/json' -d '{"verdict": "false_positive", "note": "our own deployment"}' "$URL/api/v1/incidents/$INC/verdict" >/dev/null
    incident b watched 1
    AS=$ALICE api -X POST -H 'Content-Type: application/json' -d '{"verdict": "benign", "note": "planned"}' "$URL/api/v1/incidents/$INC/verdict" >/dev/null
    contains_and_releases 1
    only_alerts b 1
    # One that nobody could be told about before the upgrade.
    docker exec "$N-hook" touch /refuse
    incident b watched 2; WAITING=$INC
    people; audit_verifies
    snapshot before
    KEYS=$(for h in a b; do docker exec "$N-$h" sha256sum /var/lib/tripvex/agent.key; done)
    if [ "$DB" = sqlite ]; then server_cli backup --to /root/before.db >/dev/null
    else pg pg_dump -h 127.0.0.1 -U tripvex -Fc -f /tmp/before.dump tripvex; fi

    step "upgrade the server"
    stop_server
    if [ "$(docker exec "$N-hook" grep -c "^$WAITING " /log || true)" != 0 ]; then fail "$WAITING was delivered too early"; fi
    use_server new
    start_server
    # Whatever the server says about it: is the layout another one now?
    if [ "$DB" = sqlite ]; then server_cli backup --to /root/after.db >/dev/null; NOW=$(schema /root/after.db)
    else NOW=$(pg psql -h 127.0.0.1 -U tripvex -d tripvex -Atc 'select max(version) from schema_migrations'); fi
    if [ "$NOW" = "$OLD_SCHEMA" ]; then
        COPY=/root/before.db
        say "the database has the same layout as with $OLD ($NOW)"
    elif [ "$DB" = sqlite ]; then
        COPY=$(docker exec "$SRV" sh -c "ls $DATA/tripvex.db.before-v$OLD_SCHEMA-*") || fail "no copy from before the migration"
        [ "$(schema "$COPY")" = "$OLD_SCHEMA" ] || fail "the copy is not of the old layout"
        [ "$(docker exec "$SRV" stat -c '%U %a' "$COPY")" = "tripvex 600" ] || fail "the copy is readable by others"
        say "the server kept ${COPY##*/}"
    else
        docker exec "$SRV" grep -q "needs a pg_dump" /var/log/tvx.log || fail "no word about the dump needed to go back"
    fi
    [ "$(docker exec "$SRV" sha256sum /etc/tripvex/server.toml)" = "$CONFIG" ] || fail "the server's config changed"
    kept before; people; audit_verifies
    [ "$(get "incidents/$FALSE_ALARM" | pyq "d['incident']['verdict'] + '/' + d['incident']['verdict_note']")" = "false_positive/our own deployment" ] || fail "the verdict is lost"
    docker exec "$N-hook" rm /refuse
    wait_for 60 "the notification that was waiting during the upgrade" notified "$WAITING"
    say "the notification that was waiting was delivered by the new server"

    step "old agents, new server"
    reporting a b
    incident b watched 3
    contains_and_releases 2

    step "upgrade the agents: the installer again"
    SUM_A=$(config_sum a); SUM_B=$(config_sum b)
    # With the very command that installed it, and without the server.
    installer a agent --server https://srv:8443
    # The server hangs just then: the old agent needs a while to stop, and
    # the new one must wait for it.
    docker exec "$SRV" pkill -STOP -x tripvex-server
    installer b agent
    docker exec "$SRV" pkill -CONT -x tripvex-server
    for h in a b; do
        installed $h new || fail "host-$h does not have the new agent"
        wait_for 20 "the new agent running on host-$h" agent_running $h
    done
    [ "$(config_sum a)" = "$SUM_A" ] && [ "$(config_sum b)" = "$SUM_B" ] || fail "the installer changed agent.toml"
    if docker exec "$N-a" sh -c 'ls /etc/tripvex/agent.toml.bak-*' 2>/dev/null; then fail "a config was replaced"; fi
    reporting a b
    [ "$(for h in a b; do docker exec "$N-$h" sha256sum /var/lib/tripvex/agent.key; done)" = "$KEYS" ] || fail "an agent got a new key"
    say "agent.toml is byte for byte the same, and so are the agents' keys"
    [ "$(armed a)" = "armed: yes" ] || fail "host-a was armed and is not any more: $(armed a)"
    [[ "$(armed b)" == "armed: no"* ]] || fail "host-b armed itself: $(armed b)"
    [ "$(agent_field a armed)/$(agent_field b armed)" = True/False ] || fail "the server has it wrong who is armed"
    say "host-a is still armed, host-b waits for \`arm\`"
    incident a watched 4
    contains_and_releases 3
    only_alerts b 2

    step "arm host-b"
    if docker exec "$N-b" tripvex-agent arm >/dev/null 2>&1; then fail "arm did not ask about what it found"; fi
    docker exec "$N-b" tripvex-agent arm --yes > "$WORK/$DB-arm" || fail "arm failed"
    grep -q canary "$WORK/$DB-arm" || fail "arm does not list what would have isolated the host"
    incident b canary 3
    [ "$RESPONSE" = isolate ] || fail "armed host-b answered with '$RESPONSE'"
    wait_for 15 "host-b isolated" isolated b
    if docker exec "$N-b" tripvex-agent release >/dev/null 2>&1; then fail "release did not ask first"; fi
    isolated b || fail "host-b was released without a yes"
    docker exec "$N-b" tripvex-agent release --yes >/dev/null
    connected b || fail "host-b is still isolated after release"
    say "armed, isolated itself, released on its console"

    step "a host that joins after the upgrade"
    docker exec "$N-c" sh -c 'mkdir -p /srv/x'
    installer c agent --server https://srv:8443 --ca-file /tls/ca.pem
    docker exec "$N-c" sh -c "sed -i -e 's|^heartbeat_secs = .*|heartbeat_secs = 1|' -e 's|^interval_secs = .*|interval_secs = 1|' /etc/tripvex/agent.toml"
    join c
    wait_for 60 "host-c saying whether it is armed" says_if_armed c
    [ "$(agent_field c armed)" = False ] || fail "a new host is armed"
    incident a watched 5; SINCE=$INC

    step "the server goes back to $OLD"
    stop_server
    if [ "$NOW" != "$OLD_SCHEMA" ]; then
        docker cp -q "$WORK/bin/old/tripvex-server" "$SRV:/root/tripvex-server-old"
        if docker exec -u root "$SRV" timeout 20 /root/tripvex-server-old run --config /etc/tripvex/server.toml > "$WORK/$DB-refused" 2>&1; then fail "$OLD started on the newer database"; fi
        grep -q "only knows up to" "$WORK/$DB-refused" || fail "$OLD does not say why it refuses the newer database: $(cat "$WORK/$DB-refused")"
    fi
    if [ "$DB" = sqlite ]; then
        # docs/OPERATIONS.md, "Rolling back".
        server_cli restore --from "$COPY" > "$WORK/$DB-restore" || fail "restore failed"
        docker exec "$SRV" sh -c "ls $DATA/tripvex.db.replaced-*" >/dev/null || fail "the newer database was not kept"
    else
        pg dropdb -h 127.0.0.1 -U tripvex tripvex
        pg createdb -h 127.0.0.1 -U tripvex tripvex
        pg pg_restore -h 127.0.0.1 -U tripvex -d tripvex --exit-on-error /tmp/before.dump
    fi
    use_server old
    start_server
    kept before; people; audit_verifies
    if get "incidents/$SINCE" >/dev/null 2>&1; then fail "$SINCE is newer than the backup and still there"; fi

    step "new agents, old server"
    reporting a b
    incident b watched 5
    contains_and_releases 4
    # Unknown to the restored database.
    join c
    say "host-c, which had joined since, asked again and was let in"

    step "the agents go back to $OLD"
    for h in a b; do
        installer $h agent --version "$OLD"
        installed $h old || fail "host-$h does not have $OLD"
        wait_for 20 "$OLD running on host-$h" agent_running $h
        [ "$(config_sum $h)" = "$([ $h = a ] && echo "$SUM_A" || echo "$SUM_B")" ] || fail "going back changed agent.toml"
        reporting $h
    done
    # Both were armed, and still are.
    contains_and_releases 5
    [ "$(armed b)" = "armed: yes" ] || fail "host-b was armed and is not any more: $(armed b)"
    incident b canary 4
    [ "$RESPONSE" = isolate ] || fail "armed host-b answered with '$RESPONSE'"
    wait_for 15 "host-b isolated" isolated b
    docker exec "$N-b" tripvex-agent release --yes >/dev/null
    connected b || fail "host-b is still isolated after release"
    incident b watched 6
    audit_verifies
    echo "[$DB $((SECONDS - STARTED))s] PASS: upgrade from $OLD and back on $DB"
}

# --- go -------------------------------------------------------------------------

DB=setup; N="$ID-none"; SRV="$ID-none"
old_release; fake_github; receiver; certificates
step "prepare the hosts' image"
# One image for every container: ubuntu, nftables, the service account, the
# files above. The container it is made from is gone afterwards.
docker run -d --name "$ID-image" "$UBUNTU" sleep infinity >/dev/null
docker exec "$ID-image" bash -c 'apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends nftables ca-certificates >/dev/null 2>&1
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin tripvex
    mkdir -p /srv/watched /srv/canary /release /old /tls
    printf "echo changed >> \"\$1\"\n" > /trip'
docker cp -q "$WORK/release/." "$ID-image:/release/"
docker cp -q "$WORK/bin/old/tripvex-agent" "$ID-image:/old/tripvex-agent"
docker cp -q "$WORK/tls/ca.pem" "$ID-image:/tls/ca.pem"
docker cp -q "$WORK/curl" "$ID-image:/usr/local/bin/curl"
docker commit "$ID-image" "$ID" >/dev/null
docker rm -f "$ID-image" >/dev/null

case "${TRIPVEX_E2E_DB:-both}" in
    sqlite | postgres) run "$TRIPVEX_E2E_DB" ;;
    both)
        run sqlite & P1=$!
        run postgres & P2=$!
        ok=0
        wait "$P1" || ok=1
        wait "$P2" || ok=1
        exit "$ok"
        ;;
    *) echo "TRIPVEX_E2E_DB is sqlite, postgres or both" >&2; exit 2 ;;
esac
