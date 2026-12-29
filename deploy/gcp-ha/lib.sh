# shellcheck shell=bash disable=SC2034
# Shared by the scripts in this directory (sourced, not run).
#
# Everything that belongs to one pair (project id, addresses, certificates,
# secrets, results) lives in PAIR_DIR, outside the repository.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${ROOT:-$(cd "$HERE/../.." && pwd)}"
PAIR_DIR="${PAIR_DIR:-$HOME/tvx-rehearsal}"
# Only pair.env says which project and bucket: a shell used for deploy/gcp may
# still hold production's.
unset P BUCKET PUB_a PUB_b END
# shellcheck source=/dev/null
[ ! -f "$PAIR_DIR/pair.env" ] || . "$PAIR_DIR/pair.env"
BACKEND="${BACKEND:-gcp}"            # gcp, or docker for local.sh

# a and b: tripvex-server and PostgreSQL. w: only a vote (and the test's
# webhook receiver). The second region is the nearest one to the first: every
# write waits for the standby there.
NODES="a b w"
RA=us-east4 ZA=us-east4-c RB=us-east5 ZB=us-east5-a RW=us-central1 ZW=us-central1-c
IP_a=10.91.0.2 IP_b=10.92.0.2 IP_w=10.93.0.2
LABELS=app=tripvex,env=rehearsal

die() { echo "$(basename "$0"): $*" >&2; exit 1; }
say() { echo ">> $*"; }
ip_of() { local v="IP_$1"; echo "${!v}"; }
zone_of() { case "$1" in a) echo $ZA ;; b) echo $ZB ;; w) echo $ZW ;; esac; }
other() { [ "$1" = a ] && echo b || echo a; }

# Nothing here may ever run against a project that is in use: only one that
# create.sh made (its name and its label say so), never gcloud's default.
guard() {
  local def
  def="$(env -u CLOUDSDK_CORE_PROJECT gcloud config get-value core/project 2>/dev/null)"
  case "${P:-}" in tvx-rehearsal-*) ;; *) die "refused: P=${P:-} is not a tvx-rehearsal-* project" ;; esac
  [ "$P" != "$def" ] || die "refused: $P is gcloud's default project"
  [ "$(gcloud projects describe "$P" --format='value(labels.purpose)' 2>/dev/null)" = tvx-rehearsal ] ||
    die "refused: $P has no label purpose=tvx-rehearsal (or does not exist)"
  [ -z "$(gcloud compute instances list --project "$P" --filter='name=tvx-server-a' --format='value(name)' 2>/dev/null)" ] ||
    die "refused: $P holds a VM named like the production server"
} </dev/null   # gcloud would ask, unseen, whether to enable a service that is off

# on <node> <shell command>: as root there. put <node> <local dir> <new remote dir>.
# (ssh expands the ~. Not in /tmp, where somebody else could put a socket of that name.)
# shellcheck disable=SC2088
SSH_REUSE=(-o ControlMaster=auto -o "ControlPath=~/.ssh/tvxha-%C" -o ControlPersist=15m -o ServerAliveInterval=5 -o ServerAliveCountMax=2)
if [ "$BACKEND" = docker ]; then
  on() { local n="$1"; shift; docker exec -i "tvxha-$n" bash -c "$*" </dev/null; }
  put() { docker exec "tvxha-$1" rm -rf "${3:?}" && docker cp -q "$2" "tvxha-$1:$3" && docker exec "tvxha-$1" chown -R root:root "$3"; }
else
  on() {
    local n="$1"; shift
    gcloud compute ssh "tvx-ha-$n" --project "$P" --zone "$(zone_of "$n")" --tunnel-through-iap --quiet \
      --command "sudo bash -c $(printf %q "$*")" -- "${SSH_REUSE[@]}" </dev/null
  }
  put() { # (secrets are among the files: never world-readable on the way)
    tar -C "$2" -czf - . | gcloud compute ssh "tvx-ha-$1" --project "$P" --zone "$(zone_of "$1")" --tunnel-through-iap --quiet \
      --command "sudo bash -c $(printf %q "rm -rf ${3:?}; umask 077; mkdir -p $3; tar -C $3 --no-same-owner -xzf -")" -- "${SSH_REUSE[@]}"
  }
fi

wait_for() { # wait_for <seconds> <what> <command...>
  local end=$((SECONDS + $1)) what="$2"; shift 2
  while ! "$@" >/dev/null 2>&1; do
    [ "$SECONDS" -lt "$end" ] || die "timed out waiting for: $what"
    sleep 2
  done
}

# What Patroni says, asked on node $1 (default: a, then b).
patroni_list() { on "$1" "cd /; runuser -u postgres -- patronictl -c /etc/patroni/config.yml list${2:+ -f $2}"; }
patroni_json() { patroni_list a json 2>/dev/null || patroni_list b json; }
leader() { { patroni_json || echo '[]'; } | python3 -c '
import json, sys
print(next((m["Member"][-1] for m in json.load(sys.stdin) if m["Role"] == "Leader" and m["State"] == "running"), ""))'; }
in_sync() { [[ "$(patroni_json)" = *'"Sync Standby"'* ]]; }
