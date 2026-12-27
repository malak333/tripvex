#!/usr/bin/env bash
# Which backups deploy/gcp/tripvex-backup.sh deletes: old_backups, fed with
# made-up names, as if a backup were taken every six hours for 30 days.
set -eu
cd "$(dirname "$0")/../.."
eval "$(sed -n '/^old_backups() {/,/^}/p' deploy/gcp/tripvex-backup.sh)"
fail() { echo "FAIL: $*" >&2; exit 1; }
prune() { # file of names, one a line
  old_backups < "$1" > "$1.old" || true
  grep -vxFf "$1.old" "$1" > "$1.new" || true
  # (an empty pattern file matches nothing, so everything stays)
  mv "$1.new" "$1"
}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
F=$T/names; : > "$F"

for day in $(seq -w 1 30); do
  for hour in 00 06 12 18; do
    echo "tripvex-202611${day}T${hour}1503Z.db.gz" >> "$F"
    tail -3 "$F" > "$T/latest"
    prune "$F"
    n=$(wc -l < "$F")
    [ "$n" -le 10 ] || fail "day $day $hour: $n kept"
    [ "$(tail -3 "$F")" = "$(cat "$T/latest")" ] || fail "day $day $hour: the latest 3 are not all there"
    if [ "$day" -ge 10 ]; then
      [ "$n" -eq 10 ] || fail "day $day $hour: only $n kept"
      # The other 7: seven days in a row, the last backup of each, up to the
      # day before the oldest of the latest 3.
      first=$(head -1 "$T/latest" | cut -c15-16)
      want=$(for d in $(seq $((10#$first - 7)) $((10#$first - 1))); do printf 'tripvex-202611%02dT181503Z.db.gz\n' "$d"; done)
      [ "$(head -7 "$F")" = "$want" ] || fail "day $day $hour: kept $(head -7 "$F" | tr '\n' ' ')"
    fi
  done
done
echo "ok: 10 kept, the latest 3 and one a day for 7 days"

cp "$F" "$T/before"; prune "$F"
cmp -s "$F" "$T/before" || fail "a second run deleted more"
echo "ok: running it again deletes nothing"

for m in 01 02 03 04 05; do echo "tripvex-20261130T19${m}00Z.db.gz" >> "$F"; done
prune "$F"
[ "$(wc -l < "$F")" -eq 10 ] || fail "extra backups on one day: $(wc -l < "$F") kept"
grep -q 20261123 "$F" || fail "extra backups on one day pushed out an older day"
echo "ok: several backups on one day do not push out the days before"

printf '%s\n' before-upgrade-20260101T000000Z.db tripvex-20260101T000000Z.db notes.txt >> "$F"
old_backups < "$F" | grep . && fail "it would delete something that is not one of its backups"
echo "ok: other files are left alone"
[ -z "$(old_backups < /dev/null)" ] || fail "output for no backups"
echo "ok: no backups, nothing to do"
