#!/bin/sh
# A dump of the database, taken on the node that has the primary (the other one
# does nothing), kept here (the last 3) and sent to the bucket named in
# /etc/tripvex/backup.env. The machine can add objects there but not read,
# replace or delete them. Run by tripvex-pgdump.timer on both nodes.
set -eu
umask 077
. /etc/tripvex/backup.env
cd /
R=$(runuser -u postgres -- psql -Atqc 'SELECT pg_is_in_recovery()') || { echo "PostgreSQL does not answer here: no dump was made" >&2; exit 1; }
[ "$R" = f ] || { echo "not the primary: nothing to do"; exit 0; }
install -d -m 0700 /var/backups/tripvex
NAME=tripvex-$(date -u +%Y%m%dT%H%M%SZ).dump
OUT=/var/backups/tripvex/$NAME
runuser -u postgres -- pg_dump --format=custom --no-owner tripvex > /var/backups/tripvex/partial
pg_restore --list /var/backups/tripvex/partial > /dev/null
mv /var/backups/tripvex/partial "$OUT"
find /var/backups/tripvex -name 'tripvex-*.dump' | sort | head -n -3 | while read -r old; do rm -f "${old:?}"; done
[ -n "${BUCKET:-}" ] || { echo "backup $NAME written (no bucket)"; exit 0; }
TOKEN=$(curl -fsS -H 'Metadata-Flavor: Google' \
  http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token |
  sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')
printf 'Authorization: Bearer %s\n' "$TOKEN" |
  curl -fsS -o /dev/null -X POST -H @- -H 'Content-Type: application/octet-stream' --data-binary "@$OUT" \
  "https://storage.googleapis.com/upload/storage/v1/b/$BUCKET/o?uploadType=media&ifGenerationMatch=0&name=$(hostname)%2F$NAME"
echo "backup $NAME sent to gs://$BUCKET/$(hostname)/"
