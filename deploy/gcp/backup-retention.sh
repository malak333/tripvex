#!/bin/sh
# Keep at most 10 backups in the bucket: the latest 3 and one a day for the 7
# days before those (idempotent). Sets up prune-backups.yaml as a workflow
# that runs 25 minutes after each scheduled backup, with a service account
# that can list and delete backups and nothing else. The VM still cannot.
#   deploy/gcp/backup-retention.sh          set it up, and say what it would delete
#   deploy/gcp/backup-retention.sh --run    ...then delete that, and schedule it
# Env: P (project), R (region), BUCKET, BACKUP_HOST (the VM's name).
set -eu
P=${P:-my-gcp-project}
R=${R:-us-east4}
BUCKET=${BUCKET:-tvx-backups-$P}
BACKUP_HOST=${BACKUP_HOST:-tvx-server-a}
HERE=$(cd "$(dirname "$0")" && pwd)
SA=tvx-backup-pruner@$P.iam.gserviceaccount.com
case ${1:-} in
  '' | --run) ;;
  *) echo "usage: backup-retention.sh [--run]" >&2; exit 2 ;;
esac

gcloud services enable workflows.googleapis.com workflowexecutions.googleapis.com cloudscheduler.googleapis.com --project "$P"
gcloud iam service-accounts describe "$SA" --project "$P" >/dev/null 2>&1 ||
  gcloud iam service-accounts create tvx-backup-pruner --project "$P" --display-name "Tripvex: thins out the backups"
gcloud iam roles describe tvxBackupPruner --project "$P" >/dev/null 2>&1 ||
  gcloud iam roles create tvxBackupPruner --project "$P" --title "Tripvex backup pruner" \
    --permissions storage.objects.list,storage.objects.delete >/dev/null

# A new service account takes a moment to be known everywhere.
retry() {
  for _ in 1 2 3 4 5 6; do
    "$@" >/dev/null && return 0
    sleep 10
  done
  echo "gave up on: $*" >&2
  return 1
}
retry gcloud storage buckets add-iam-policy-binding "gs://$BUCKET" --member "serviceAccount:$SA" \
  --role "projects/$P/roles/tvxBackupPruner"
for role in roles/logging.logWriter roles/workflows.invoker; do
  retry gcloud projects add-iam-policy-binding "$P" --member "serviceAccount:$SA" --role "$role" --condition None
done
retry gcloud workflows deploy tvx-prune-backups --project "$P" --location "$R" --source "$HERE/prune-backups.yaml" \
  --service-account "$SA" --set-env-vars "BUCKET=$BUCKET,BACKUP_HOST=$BACKUP_HOST"

# gcloud also exits 0 when the workflow failed. Tried again: the new role takes
# a moment to work.
prune() {
  for _ in 1 2 3 4 5 6; do
    OUT=$(gcloud workflows run tvx-prune-backups --project "$P" --location "$R" --data "$1" \
      --format 'value(state,result,error.payload)') || true
    echo "$OUT"
    case $OUT in SUCCEEDED*) return 0 ;; esac
    sleep 10
  done
  echo "The clean-up does not work (see above), so nothing was scheduled now. No backup is lost." >&2
  return 1
}
if [ "${1:-}" != --run ]; then
  prune '{"dry_run": true}'
  echo "Nothing was deleted. To delete what is listed under \"deleted\", and from now on after every backup:"
  echo "  $0 --run"
  exit 0
fi
prune '{}'

URI=https://workflowexecutions.googleapis.com/v1/projects/$P/locations/$R/workflows/tvx-prune-backups/executions
DO=create
gcloud scheduler jobs describe tvx-prune-backups --project "$P" --location "$R" >/dev/null 2>&1 && DO=update
gcloud scheduler jobs $DO http tvx-prune-backups --project "$P" --location "$R" --schedule '40 */6 * * *' --time-zone Etc/UTC \
  --uri "$URI" --http-method POST --message-body '{"argument": "{}"}' --oauth-service-account-email "$SA" >/dev/null
echo "Scheduled: every six hours, at 40 minutes past."
