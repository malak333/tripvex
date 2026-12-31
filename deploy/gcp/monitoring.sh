#!/bin/sh
# Alerting and log anchors for the Tripvex servers (idempotent).
#   deploy/gcp/monitoring.sh            policies, uptime checks, anchor bucket
#   ALERT_EMAIL=ops@example.com deploy/gcp/monitoring.sh   ...and email them
# Env: P (project), Z (zone), PUBLIC_IP (the server's static address),
#      VM (its name), BUCKET (backups).
# Run it again after building the VM anew: the disk warning goes by its id.
set -eu
P=${P:-my-gcp-project}
Z=${Z:-us-east4-a}
VM=${VM:-tvx-server-a}
BUCKET=${BUCKET:-tvx-backups-$P}
: "${PUBLIC_IP:?}"
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
RC=0

# The hourly "audit chain head" lines: 400 days in a bucket of their own, so
# `tripvex-server audit verify` can be checked against anchors that database
# access alone cannot touch.
gcloud logging buckets describe tvx-audit-anchors --project "$P" --location global >/dev/null 2>&1 ||
  gcloud logging buckets create tvx-audit-anchors --project "$P" --location global --retention-days 400 \
    --description "Tripvex audit chain heads (external anchors)"
gcloud logging sinks describe tvx-audit-anchors --project "$P" >/dev/null 2>&1 ||
  gcloud logging sinks create tvx-audit-anchors \
    "logging.googleapis.com/projects/$P/locations/global/buckets/tvx-audit-anchors" --project "$P" \
    --log-filter 'resource.type="gce_instance" AND jsonPayload.message:"audit chain head"'

# Where alerts go.
CHANNEL=
if [ -n "${ALERT_EMAIL:-}" ]; then
  CHANNEL=$(gcloud beta monitoring channels list --project "$P" --filter "type=\"email\" AND labels.email_address=\"$ALERT_EMAIL\"" --format 'value(name)' | head -1)
  [ -n "$CHANNEL" ] || CHANNEL=$(gcloud beta monitoring channels create --project "$P" --type email \
    --display-name "Tripvex alerts ($ALERT_EMAIL)" --channel-labels "email_address=$ALERT_EMAIL" --format 'value(name)')
fi

# The server as agents see it, from several regions, every minute. Without a
# check of the certificate: it is from a private CA, which Google does not know
# (the agents check it). That is gcloud's default. Never write `--validate-ssl
# false`: gcloud takes any word for yes, and then the check always fails, its
# one incident stays open for good, and nobody is told when the server cannot be
# reached.
gcloud monitoring uptime list-configs --project "$P" \
  --format 'csv[no-heading,separator="|"](displayName,name,monitoredResource.labels.host,httpCheck.validateSsl)' > "$TMP/checks"
uptime_check() { # uptime_check <name> <path>: prints its id
  U=$(awk -F'|' -v n="$1" '$1 == n { print $2; exit }' "$TMP/checks")
  if [ -z "$U" ]; then
    U=$(gcloud monitoring uptime create "$1" --project "$P" \
      --resource-type uptime-url --resource-labels "host=$PUBLIC_IP,project_id=$P" \
      --protocol https --port 8443 --path "$2" --period 1 --timeout 10 --format 'value(name)')
  elif ! grep -qF "$1|$U|$PUBLIC_IP|" "$TMP/checks"; then
    echo "\"$1\" watches another address than $PUBLIC_IP. Delete it and its alert policy, and run this again:" >&2
    echo "  gcloud monitoring uptime delete ${U##*/} --project $P" >&2
    exit 1
  elif grep -qxF "$1|$U|$PUBLIC_IP|True" "$TMP/checks"; then
    echo "repaired: \"$1\" checked the certificate, and so always failed" >&2
    gcloud monitoring uptime update "$U" --project "$P" --validate-ssl= >/dev/null
  fi
  echo "${U##*/}"
}
UP_CHECK=$(uptime_check "Tripvex agent endpoint" /healthz)
READY_CHECK=$(uptime_check "Tripvex server ready" /readyz)

# Cloud Monitoring advises against the VM's name in a policy's query.
VM_ID=$(gcloud compute instances describe "$VM" --project "$P" --zone "$Z" --format 'value(id)')

# The policies: fill in the files, and compare them with what is there.
gcloud monitoring policies list --project "$P" --format json > "$TMP/live.json"
mkdir "$TMP/create" "$TMP/update"
python3 - "$HERE/alerts" "$TMP" "$CHANNEL" "PUBLIC_IP=$PUBLIC_IP" "VM=$VM" "VM_ID=$VM_ID" \
  "BUCKET=$BUCKET" "UP_CHECK=$UP_CHECK" "READY_CHECK=$READY_CHECK" <<'PY'
import glob, json, os, sys
alerts, tmp, channel, *values = sys.argv[1:]
live = {p["displayName"]: p for p in json.load(open(f"{tmp}/live.json"))}
unmailed = []

def asks(policy):  # what its conditions look at
    return [c.get("conditionPrometheusQueryLanguage", {}).get("query")
            or c.get("conditionThreshold", c.get("conditionMatchedLog", {})).get("filter")
            for c in policy["conditions"]]

for path in sorted(glob.glob(f"{alerts}/*.json")):
    text = open(path).read()
    for v in values:
        name, _, value = v.partition("=")
        text = text.replace(f"@{name}@", value)
    policy = json.loads(text)
    title = policy["displayName"]
    # "repeatEvery" is ours: mail again while it lasts (Google wants the
    # channel's name there, and 30 minutes to 24 hours).
    repeat = policy.pop("repeatEvery", None)
    there = live.get(title)
    if there:
        if asks(there) != asks(policy):
            print(f"left as it is: \"{title}\" looks at something else than {os.path.basename(path)} says "
                  "(edited by hand, or the VM or the bucket is another one now). "
                  "To have it made anew, delete it and run this again.")
        policy = there
        for k in ("creationRecord", "mutationRecord"):
            policy.pop(k, None)
    before = json.dumps(policy, sort_keys=True)
    if channel:
        policy["notificationChannels"] = [channel]
        if repeat:
            policy.setdefault("alertStrategy", {})["notificationChannelStrategy"] = [
                {"notificationChannelNames": [channel], "renotifyInterval": repeat}]
    if not policy.get("notificationChannels"):
        unmailed.append(title)
    if not there:
        json.dump(policy, open(f"{tmp}/create/{os.path.basename(path)}", "w"))
    elif json.dumps(policy, sort_keys=True) != before:
        json.dump(policy, open(f"{tmp}/update/{policy['name'].rsplit('/', 1)[1]}", "w"))
if unmailed:
    print(f"NOBODY IS MAILED about {len(unmailed)} of these alerts: run this again with ALERT_EMAIL.")
PY

for R in "$TMP"/create/*; do
  [ -e "$R" ] || continue
  gcloud monitoring policies create --project "$P" --policy-from-file "$R" --format 'value(displayName)' 2>"$TMP/err" && continue
  echo "NOT created: alerts/${R##*/}: $(grep -v '^$' "$TMP/err" | tail -1)"
  # Cloud Monitoring refuses a query on a metric it has never received, such as
  # Tripvex's own before a notifier or directory is configured.
  if grep -q tripvex_ "$R"; then
    echo "  (normal while its metric has no data yet: run this again later)"
  else
    RC=1
  fi
done
# One that fails must not keep the others from the new address.
for R in "$TMP"/update/*; do
  [ -e "$R" ] || continue
  gcloud monitoring policies update "projects/$P/alertPolicies/${R##*/}" --project "$P" --policy-from-file "$R" \
    --format 'value(displayName)' || RC=1
done

# A check that fails although all is well warns of nothing: see that both pass.
# A new or repaired one takes about two minutes to say so.
ask() { # prints "pass", or the checks that do not pass from every region yet
  # (The token goes in on standard input: arguments show in the process list.)
  gcloud auth print-access-token 2>/dev/null | sed 's/^/Authorization: Bearer /' |
    curl -fsS -m 20 -G -H @- -H "X-Goog-User-Project: $P" --data-urlencode \
      'query=min by (check_id) ({"monitoring.googleapis.com/uptime_check/check_passed",monitored_resource="uptime_url"})' \
      "https://monitoring.googleapis.com/v1/projects/$P/location/global/prometheus/api/v1/query" > "$TMP/passed.json" || return 0
  python3 - "$TMP/passed.json" "$UP_CHECK" "$READY_CHECK" <<'PY'
import json, sys
result = json.load(open(sys.argv[1]))["data"]["result"]
passed = {r["metric"].get("check_id") for r in result if r["value"][1] == "1"}
print(*[c for c in sys.argv[2:] if c not in passed] or ["pass"])
PY
}
# Only the word counts: no answer is not a pass.
TRY=1
while ANSWER=$(ask) || :; [ "$ANSWER" != pass ]; do
  if [ "$TRY" -ge "${CHECK_TRIES:-16}" ]; then
    echo "These uptime checks do not pass: ${ANSWER:-unknown, Google gave no answer}" >&2
    echo "Until they do, they cannot tell you that the server is down. Run this again in a few minutes." >&2
    exit 1
  fi
  [ "$TRY" -gt 1 ] || echo "waiting for the first answers of the uptime checks (up to 4 minutes)"
  TRY=$((TRY + 1))
  sleep "${CHECK_SLEEP:-15}"
done
echo "Both uptime checks pass from every region."
[ "$RC" = 0 ] || echo "But an alert policy was NOT created or updated, see above." >&2
exit "$RC"
