#!/usr/bin/env bash
# Creates a project of its own on Google Cloud with everything the pair needs:
# network, addresses, service accounts, secrets, backup bucket and three VMs.
# This costs money from here on (README.md says how much). teardown.sh deletes
# the project again.
#
#   LAB_CIDRS=198.51.100.7/32 [HOURS=72] [BILLING=<account>] [ORG=<id>] deploy/gcp-ha/create.sh
#
# LAB_CIDRS: who may reach the servers' port 8443 (agents and operator).
# BILLING: who pays; without it the account of gcloud's default project.
# ORG: where the project goes (ORG=none: in none); needed if you see several.
# HOURS: the VMs stop by themselves after this time, whatever happens here.
# Can be run again after an error: what exists is kept.
set -euo pipefail
NEW_CIDRS="${LAB_CIDRS:-}" NEW_BILLING="${BILLING:-}"
# shellcheck source-path=SCRIPTDIR
. "$(dirname "$0")/lib.sh"
LAB_CIDRS="${NEW_CIDRS:-${LAB_CIDRS:-}}" BILLING="${NEW_BILLING:-${BILLING:-}}"
[ "$BACKEND" = gcp ] || die "BACKEND=$BACKEND: use local.sh for containers"
: "${LAB_CIDRS:?who may reach port 8443, e.g. 198.51.100.7/32}"
HOURS="${HOURS:-72}"
umask 077; mkdir -p "$PAIR_DIR"; chmod 700 "$PAIR_DIR"
case "$(cd "$PAIR_DIR" && pwd)/" in "$ROOT"/*) die "PAIR_DIR is inside the repository; secrets do not belong there" ;; esac

# --- the project ----------------------------------------------------------------
if [ -z "${P:-}" ]; then
  P="tvx-rehearsal-$(openssl rand -hex 3)"
  BILLING="${BILLING:-$(gcloud billing projects describe "$(gcloud config get-value core/project 2>/dev/null)" --format='value(billingAccountName.basename())' || true)}"
  [ -n "$BILLING" ] || die "no billing account found: set BILLING"
  printf 'P=%s\nBACKEND=gcp\nBILLING=%s\nLAB_CIDRS=%s\n' "$P" "$BILLING" "$LAB_CIDRS" > "$PAIR_DIR/pair.env"
fi
{ grep -v -e '^LAB_CIDRS=' -e '^BILLING=' "$PAIR_DIR/pair.env"; printf 'LAB_CIDRS=%s\nBILLING=%s\n' "$LAB_CIDRS" "$BILLING"; } > "$PAIR_DIR/pair.env.new"
mv "$PAIR_DIR/pair.env.new" "$PAIR_DIR/pair.env"
# HOURS counts from the run that makes the first VM; the others then get the same end.
if [ -z "$(gcloud compute instances list --project "$P" --format='value(name)' </dev/null 2>/dev/null)" ]; then
  END="$(python3 -c 'import datetime,sys; print((datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(hours=int(sys.argv[1]))).strftime("%Y-%m-%dT%H:%M:%SZ"))' "$HOURS")"
  { grep -v '^END=' "$PAIR_DIR/pair.env"; echo "END=$END"; } > "$PAIR_DIR/pair.env.new"; mv "$PAIR_DIR/pair.env.new" "$PAIR_DIR/pair.env"
fi
if gcloud projects describe "$P" >/dev/null 2>&1; then
  guard                                  # before anything is changed there
  say "project $P is there already; paid by billing account $BILLING"
else
  if [ -z "${ORG:-}" ]; then
    ORG="$(gcloud organizations list --format='value(name.basename())' || true)"
    [ "$(wc -w <<<"$ORG")" -le 1 ] || die "you see several organizations: set ORG to one of them ($(tr '\n' ' ' <<<"$ORG")) or to none"
  fi
  [ "$ORG" != none ] || ORG=""
  say "project $P in ${ORG:+organization }${ORG:-no organization}, paid by billing account $BILLING; the VMs stop by themselves at $END"
  gcloud projects create "$P" ${ORG:+--organization "$ORG"} --name "Tripvex rehearsal" --labels purpose=tvx-rehearsal
fi
[ "$(gcloud billing projects describe "$P" --format='value(billingAccountName.basename())')" = "$BILLING" ] ||
  gcloud billing projects link "$P" --billing-account "$BILLING" >/dev/null
export CLOUDSDK_CORE_PROJECT="$P"        # for this script only, never `gcloud config set`
say "enabling the services (a minute or two)"
gcloud services enable compute.googleapis.com iap.googleapis.com oslogin.googleapis.com secretmanager.googleapis.com \
  storage.googleapis.com logging.googleapis.com monitoring.googleapis.com cloudresourcemanager.googleapis.com \
  cloudasset.googleapis.com billingbudgets.googleapis.com --project "$P"
guard
have() { "$@" </dev/null >/dev/null 2>&1; }         # have gcloud ... describe ...

if [ -z "$(gcloud billing budgets list --billing-account "$BILLING" --billing-project "$P" --filter="displayName=$P" --format='value(name)' </dev/null 2>/dev/null)" ]; then
  # Only a warning by mail, in the account's own currency. The VMs' termination time is what limits the cost.
  gcloud billing budgets create --billing-account "$BILLING" --billing-project "$P" --display-name "$P" \
    --budget-amount "${BUDGET:-25}" --filter-projects "projects/$P" --threshold-rule percent=0.5 --threshold-rule percent=1.0 >/dev/null ||
    NO_BUDGET="No budget alert could be made: nobody gets a mail about the cost."
fi

# --- network --------------------------------------------------------------------
# A new project has a "default" network with ssh and rdp open to everyone.
if have gcloud compute networks describe default --project "$P"; then
  for f in $(gcloud compute firewall-rules list --project "$P" --filter='network~/default$' --format='value(name)'); do
    gcloud compute firewall-rules delete "$f" --project "$P" --quiet
  done
  gcloud compute networks delete default --project "$P" --quiet
fi
have gcloud compute networks describe tvx-ha-net --project "$P" ||
  gcloud compute networks create tvx-ha-net --project "$P" --subnet-mode custom
for x in $RA:10.91.0.0/24 $RB:10.92.0.0/24 $RW:10.93.0.0/24; do
  have gcloud compute networks subnets describe "tvx-ha-${x%%:*}" --project "$P" --region "${x%%:*}" ||
    gcloud compute networks subnets create "tvx-ha-${x%%:*}" --project "$P" --network tvx-ha-net --region "${x%%:*}" --range "${x#*:}"
done
fw() { local n="$1"; shift; have gcloud compute firewall-rules describe "$n" --project "$P" ||
  gcloud compute firewall-rules create "$n" --project "$P" --network tvx-ha-net "$@"; }
fw tvx-ha-agents   --allow tcp:8443 --source-ranges "$LAB_CIDRS" --target-tags tvx-ha-server
gcloud compute firewall-rules update tvx-ha-agents --project "$P" --source-ranges "$LAB_CIDRS" --quiet
fw tvx-ha-internal --allow tcp:5432,tcp:8008,tcp:2379-2380,tcp:8080,icmp --source-tags tvx-ha --target-tags tvx-ha
fw tvx-ha-ssh-iap  --allow tcp:22 --source-ranges 35.235.240.0/20 --target-tags tvx-ha
for x in a:$RA b:$RB; do
  have gcloud compute addresses describe "tvx-ha-${x%%:*}-ip" --project "$P" --region "${x#*:}" ||
    gcloud compute addresses create "tvx-ha-${x%%:*}-ip" --project "$P" --region "${x#*:}"
done
PUB_a="$(gcloud compute addresses describe tvx-ha-a-ip --project "$P" --region $RA --format='value(address)')"
PUB_b="$(gcloud compute addresses describe tvx-ha-b-ip --project "$P" --region $RB --format='value(address)')"
BUCKET="tvx-ha-backups-$P"
grep -v -e '^PUB_' -e '^BUCKET=' -e '^LAB_CIDRS=' -e '^BILLING=' "$PAIR_DIR/pair.env" > "$PAIR_DIR/pair.env.new"
printf 'PUB_a=%s\nPUB_b=%s\nBUCKET=%s\nLAB_CIDRS=%s\nBILLING=%s\n' "$PUB_a" "$PUB_b" "$BUCKET" "$LAB_CIDRS" "$BILLING" >> "$PAIR_DIR/pair.env.new"
mv "$PAIR_DIR/pair.env.new" "$PAIR_DIR/pair.env"

# --- identities, bucket, secrets --------------------------------------------------
SRV="tvx-ha-server@$P.iam.gserviceaccount.com" WIT="tvx-ha-witness@$P.iam.gserviceaccount.com"
have gcloud iam service-accounts describe "$SRV" --project "$P" || gcloud iam service-accounts create tvx-ha-server --project "$P" --display-name "Tripvex pair: servers"
have gcloud iam service-accounts describe "$WIT" --project "$P" || gcloud iam service-accounts create tvx-ha-witness --project "$P" --display-name "Tripvex pair: witness, no secrets"
retry() { local _; for _ in 1 2 3 4 5 6; do "$@" </dev/null >/dev/null 2>"$PAIR_DIR/last-error" && return 0; sleep 10; done; cat "$PAIR_DIR/last-error" >&2; die "gave up on: $*"; }
for sa in "$SRV" "$WIT"; do for role in roles/logging.logWriter roles/monitoring.metricWriter; do
  retry gcloud projects add-iam-policy-binding "$P" --member "serviceAccount:$sa" --role "$role" --condition None
done; done
have gcloud storage buckets describe "gs://$BUCKET" || # in several regions: a backup must outlive either
  gcloud storage buckets create "gs://$BUCKET" --project "$P" --location US --uniform-bucket-level-access --public-access-prevention --soft-delete-duration 0
retry gcloud storage buckets add-iam-policy-binding "gs://$BUCKET" --member "serviceAccount:$SRV" --role roles/storage.objectCreator

"$HERE/secrets.sh"
while IFS=: read -r file secret; do
  have gcloud secrets describe "$secret" --project "$P" || # a copy in each region: B must start without A's
    gcloud secrets create "$secret" --project "$P" --replication-policy user-managed --locations "$RA,$RB" --labels "$LABELS" --data-file "$PAIR_DIR/secrets/$file" </dev/null >/dev/null
  have gcloud secrets versions describe latest --secret "$secret" --project "$P" || # made, but interrupted before its value
    gcloud secrets versions add "$secret" --project "$P" --data-file "$PAIR_DIR/secrets/$file" </dev/null >/dev/null
  retry gcloud secrets add-iam-policy-binding "$secret" --project "$P" --member "serviceAccount:$SRV" --role roles/secretmanager.secretAccessor
done < <(cat "$HERE/node/secrets.list"; echo "db-url.a:tvx-db-url-a"; echo "db-url.b:tvx-db-url-b")

# --- VMs --------------------------------------------------------------------------
vm() { # vm <node> <type> <region> <disk GB> <service account> <tags> [public address]
  local n="tvx-ha-$1" z; z="$(zone_of "$1")"
  have gcloud compute instances describe "$n" --project "$P" --zone "$z" && return 0
  # --skip-guest-os-shutdown: `instances stop` is a power cut, as the tests need.
  gcloud compute instances create "$n" --project "$P" --zone "$z" --machine-type "$2" --subnet "tvx-ha-$3" \
    --private-network-ip "$(ip_of "$1")" ${7:+--address "$7"} --tags "$6" --labels "$LABELS,node=$1" \
    --image-family debian-13 --image-project debian-cloud --boot-disk-size "$4GB" --boot-disk-type pd-balanced \
    --shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring \
    --service-account "$5" --scopes cloud-platform --metadata enable-oslogin=TRUE \
    --termination-time "$END" --instance-termination-action STOP --skip-guest-os-shutdown
}
vm a "${TYPE:-e2-standard-2}" $RA 30 "$SRV" tvx-ha,tvx-ha-server "$PUB_a"
vm b "${TYPE:-e2-standard-2}" $RB 30 "$SRV" tvx-ha,tvx-ha-server "$PUB_b"
vm w e2-small $RW 10 "$WIT" tvx-ha
for n in $NODES; do
  t="$(gcloud compute instances describe "tvx-ha-$n" --project "$P" --zone "$(zone_of "$n")" --format='value(scheduling.terminationTime)')"
  [ -n "$t" ] || die "tvx-ha-$n has no termination time: it would run, and cost, until somebody deletes it"
done
[ -z "${NO_BUDGET:-}" ] || say "$NO_BUDGET"
say "created; it costs money until teardown.sh. Next: deploy/gcp-ha/install.sh <tripvex-server for x86_64 Linux>"
