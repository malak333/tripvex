#!/bin/sh
# Online copy of the SQLite database, kept on the disk for 7 days and sent to
# the Cloud Storage bucket named in /etc/tripvex/backup.env (BUCKET=...). The
# VM may add objects there but not delete or replace them; the bucket deletes
# them after 30 days. Run by tripvex-backup.timer.
set -eu
umask 077
. /etc/tripvex/backup.env
: "${BUCKET:?}"
D=/var/backups/tripvex
NAME=tripvex-$(date -u +%Y%m%dT%H%M%SZ).db
install -d -m 0700 "$D"
# A run that does not get to the end must not leave its uncompressed copy: it
# would take the room the database and the next run need. What a reboot left
# goes after a day (by ctime: a backup somebody has just unpacked here to
# restore it has an old mtime, and stays).
trap 'rm -f "$D/$NAME" "$D/$NAME".partial*' EXIT
find "$D" \( -name 'tripvex-*.db' -o -name 'tripvex-*.db.partial*' \) -ctime +0 -delete
/usr/bin/tripvex-server backup --config /etc/tripvex/server.toml --to "$D/$NAME"
gzip -9 "$D/$NAME" || { rm -f "$D/$NAME.gz"; exit 1; }
# Before the upload, which may fail for days: old copies must not fill the
# disk the database is on.
find "$D" -name 'tripvex-*.db.gz' -mtime +7 -delete
# Straight to the JSON API: create-only (ifGenerationMatch=0), which needs no
# read access to the bucket (gcloud storage cp looks the object up first).
TOKEN=$(curl -fsS -H 'Metadata-Flavor: Google' \
  http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token |
  sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')
# (The token goes in on standard input: arguments show in the process list.)
printf 'Authorization: Bearer %s\n' "$TOKEN" |
  curl -fsS -o /dev/null -X POST -H @- -H 'Content-Type: application/gzip' \
  --data-binary "@$D/$NAME.gz" \
  "https://storage.googleapis.com/upload/storage/v1/b/$BUCKET/o?uploadType=media&ifGenerationMatch=0&name=$(hostname)%2F$NAME.gz"
echo "backup $NAME.gz sent to gs://$BUCKET/$(hostname)/"
