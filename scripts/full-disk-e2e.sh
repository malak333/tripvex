#!/usr/bin/env bash
# The database's disk is full: does the server say so?
#
#   scripts/full-disk-e2e.sh <dir with a Linux tripvex-server>
#
# At the same time, each on a small disk of its own (a tmpfs in a throwaway
# container):
#
#   sqlite      the disk is filled but for half a megabyte
#   postgresql  the disk is filled to the last block
#   elsewhere   PostgreSQL keeps its temporary files on another disk (as Amazon
#               Aurora does), and only that one is full
#
# In the first two cases /readyz must answer 503 and the log must say why,
# although the database still takes a change of a row it has. With room again,
# the server must be ready again without a restart. In the third incidents can
# be stored, so the server must stay ready.
#
# Takes about half a minute. KEEP=1 leaves the containers. The binary must run
# in ubuntu:24.04 (static musl builds do). Needs docker and curl.
set -euo pipefail

# ubuntu:24.04, postgres:17-alpine
UBUNTU="ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09"
POSTGRES="postgres@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325"

BIN="${1:?usage: scripts/full-disk-e2e.sh <bin dir>}"
[ -x "$BIN/tripvex-server" ] || { echo "no tripvex-server in $BIN" >&2; exit 2; }
ID="tvx-full-$$"
WORK="$(mktemp -d)"
cleanup() {
    if [ "${KEEP:-0}" = 1 ]; then echo "kept: containers $ID-*, $WORK"; return; fi
    docker ps -aq --filter "name=^$ID-" | xargs docker rm -fv >/dev/null 2>&1 || true
    docker network rm "$ID" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

gen() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
wait_for() { # wait_for <seconds> <command...>
    local end=$((SECONDS + $1)); shift
    while ! "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$end" ] || return 1
        sleep 0.3
    done
}
answers() { # answers <container> <status>
    [ "$(curl -s -m 8 -o /dev/null -w '%{http_code}' "http://$(docker port "$1" 8443/tcp | head -1)/readyz")" = "$2" ]
}
logged() { grep -qiE "$2" <<<"$(docker logs "$1" 2>&1)"; }
ready_but_says() { answers "$1" 200 && logged "$1" "$2"; }

one() { # one <sqlite|postgresql|elsewhere>
    local kind="$1" server="$ID-$1" disk="$ID-$1" dir=/data url="sqlite:///data/tripvex.db"
    local why="no room next to the database .*no space left on device"
    fail() { echo "FAIL ($kind): $*" >&2; docker logs --tail 20 "$server" >&2 2>&1 || true; exit 1; }
    if [ "$kind" != sqlite ]; then
        why="could not write to file .*pgsql_tmp.*no space left on device"
        local pass; pass="$(gen)"
        disk="$ID-db-$kind"; dir=/var/lib/postgresql/data; url="postgres://tripvex:$pass@$disk:5432/tripvex?sslmode=disable"
        docker run -d --name "$disk" --network "$ID" --tmpfs "$dir:size=300m" --tmpfs /scratch:size=8m,mode=1777 \
            -e POSTGRES_USER=tripvex -e POSTGRES_PASSWORD="$pass" "$POSTGRES" >/dev/null
        wait_for 60 docker exec "$disk" pg_isready -h 127.0.0.1 -U tripvex || fail "PostgreSQL does not start"
        if [ "$kind" = elsewhere ]; then
            docker exec -u postgres "$disk" sh -ec "mkdir /scratch/tmp; cd $dir/base; [ ! -e pgsql_tmp ] || rmdir pgsql_tmp; ln -s /scratch/tmp pgsql_tmp"
            dir=/scratch
        fi
    fi
    cat > "$WORK/$kind.toml" <<TOML
[server]
listen = "0.0.0.0:8443"
database_url = "$url"
agent_tokens = ["$(gen)"]
admin_token = "$(gen)"
audit_key = "$(gen)"
agent_key_secret = "$(gen)"
TOML
    docker create --name "$server" --network "$ID" --tmpfs /data:size=40m -p 127.0.0.1::8443 "$UBUNTU" \
        tripvex-server run --config /etc/server.toml >/dev/null
    docker cp -q "$BIN/tripvex-server" "$server:/usr/bin/tripvex-server"
    docker cp -q "$WORK/$kind.toml" "$server:/etc/server.toml"
    docker start "$server" >/dev/null
    wait_for 40 answers "$server" 200 || fail "not ready to begin with"

    # To the last block: first in large pieces, then in small ones.
    docker exec "$disk" sh -c "cd $dir; dd if=/dev/zero of=spare bs=4k count=128; dd if=/dev/zero of=fill1 bs=1M; dd if=/dev/zero of=fill2 bs=4k; [ $kind != sqlite ] || rm spare" 2>/dev/null
    if [ "$kind" = elsewhere ]; then
        wait_for 25 ready_but_says "$server" "PostgreSQL could not write a temporary file, but a table still has room" ||
            fail "the log does not say that temporary files have no room"
        answers "$server" 200 || fail "not ready although incidents can be stored"
        ! logged "$server" "not ready: " || fail "it was not ready for a while"
        echo "ok   $kind: ready while only the disk with temporary files is full"
        return
    fi
    wait_for 25 answers "$server" 503 || fail "still ready although the disk is full"
    logged "$server" "not ready: .*$why" || fail "the log does not say why"
    if [ "$kind" = postgresql ]; then
        docker exec "$disk" psql -qU tripvex -c "UPDATE settings SET value = '1' WHERE key = 'write_check'" >/dev/null ||
            fail "PostgreSQL takes no small change either: this did not test what it should"
    fi
    echo "ok   $kind: not ready while the disk is full"
    sleep 3
    answers "$server" 503 || fail "ready again although the disk is still full"

    docker exec "$disk" sh -c "rm -f $dir/fill1 $dir/fill2 $dir/spare"
    wait_for 15 answers "$server" 200 || fail "not ready although there is room again"
    echo "ok   $kind: ready again with room"
}

docker network create "$ID" >/dev/null
(one sqlite) & A=$!
(one postgresql) & B=$!
(one elsewhere) & C=$!
BAD=0
wait "$A" || BAD=1
wait "$B" || BAD=1
wait "$C" || BAD=1
[ "$BAD" = 0 ] || exit 1
echo "all passed in ${SECONDS}s"
