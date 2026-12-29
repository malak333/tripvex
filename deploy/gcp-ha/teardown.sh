#!/usr/bin/env bash
# Deletes the pair and its whole project: VMs, disks, addresses, secrets,
# backups and logs. First bring the agents back (lab/pair/move-all.sh back),
# remove the tests' own hosts (cases.py unhost) and copy off what you want to
# keep. Asks before it deletes.
#   deploy/gcp-ha/teardown.sh          what is there
#   deploy/gcp-ha/teardown.sh --delete
set -euo pipefail
# shellcheck source-path=SCRIPTDIR
. "$(dirname "$0")/lib.sh"
guard
left() { # one line for each thing that exists; nothing when it is clean
  local k
  for k in instances disks addresses snapshots resource-policies forwarding-rules routers networks; do
    gcloud compute $k list --project "$P" --format='value(name)' | sed "s/^/$k /"
  done
  gcloud compute images list --project "$P" --no-standard-images --format='value(name)' | sed 's/^/image /'
  gcloud secrets list --project "$P" --format='value(name.basename())' | sed 's/^/secret /'
  gcloud storage buckets list --project "$P" --format='value(name)' | sed 's/^/bucket /'
} </dev/null   # gcloud would ask whether to enable a service that is off
echo "Project $P:"; left | sed 's/^/  /' || true   # without billing or its services it cannot be listed, only deleted
[ "${1:-}" = --delete ] || { echo "Nothing was deleted. teardown.sh --delete deletes the whole project."; exit 0; }
printf 'Delete project %s with all of this? Type its name: ' "$P"; read -r answer
[ "$answer" = "$P" ] || die "not deleted"
for n in $NODES; do gcloud compute instances delete "tvx-ha-$n" --project "$P" --zone "$(zone_of "$n")" --quiet || true; done
gcloud compute addresses delete tvx-ha-a-ip --project "$P" --region $RA --quiet || true
gcloud compute addresses delete tvx-ha-b-ip --project "$P" --region $RB --quiet || true
B="gs://tvx-ha-backups-$P"   # the one create.sh made, whatever pair.env says
! gcloud storage buckets describe "$B" >/dev/null 2>&1 </dev/null || gcloud storage rm --recursive "$B" >/dev/null || true
for s in $(gcloud secrets list --project "$P" --format='value(name.basename())'); do gcloud secrets delete "$s" --project "$P" --quiet; done
REST="$(left | grep -v '^networks ' || true)"
[ -z "$REST" ] || die "still there, so the project was kept: $REST"
for b in $(gcloud billing budgets list --billing-account "$BILLING" --billing-project "$P" --filter="displayName=$P" --format='value(name)' </dev/null 2>/dev/null); do
  gcloud billing budgets delete "$b" --billing-project "$P" --quiet || true
done
gcloud billing projects unlink "$P" >/dev/null
gcloud projects delete "$P" --quiet
echo "project: $(gcloud projects describe "$P" --format='value(lifecycleState)'), billing: $(gcloud billing projects describe "$P" --format='value(billingEnabled)' 2>/dev/null || echo off)"
# The keys of servers that no longer exist go too; what was measured stays.
mkdir -p "$PAIR_DIR/old/$P"
for f in "$PAIR_DIR"/pair.env "$PAIR_DIR"/secrets "$PAIR_DIR"/*.key "$PAIR_DIR"/*.pem "$PAIR_DIR"/*.srl; do [ ! -e "$f" ] || mv "$f" "$PAIR_DIR/old/$P/"; done
echo "The project can be brought back for 30 days (gcloud projects undelete $P); after that it is gone."
echo "Its keys and pair.env are in $PAIR_DIR/old/$P: delete that directory when you no longer need it."
