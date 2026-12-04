#!/bin/sh
# Alerting and log anchors for the Tripvex servers (idempotent).
#   deploy/gcp/monitoring.sh            policies, uptime check, anchor bucket
#   ALERT_EMAIL=ops@example.com deploy/gcp/monitoring.sh   ...and email them
# Env: P (project), PUBLIC_IP (the load balancer's address).
set -eu
P=${P:-my-gcp-project}
: "${PUBLIC_IP:?}"
HERE=$(cd "$(dirname "$0")" && pwd)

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
  CHANNEL=$(gcloud monitoring channels list --project "$P" --filter "type=email AND labels.email_address=$ALERT_EMAIL" --format 'value(name)' | head -1)
  [ -n "$CHANNEL" ] || CHANNEL=$(gcloud monitoring channels create --project "$P" --type email \
    --display-name "Tripvex alerts ($ALERT_EMAIL)" --channel-labels "email_address=$ALERT_EMAIL" --format 'value(name)')
fi

# The service as agents see it, from several regions (private CA: no
# certificate check; the agents check it).
UPTIME=$(gcloud monitoring uptime list-configs --project "$P" --filter 'displayName="Tripvex agent endpoint"' --format 'value(name)' | head -1)
[ -n "$UPTIME" ] || UPTIME=$(gcloud monitoring uptime create "Tripvex agent endpoint" --project "$P" \
  --resource-type uptime-url --resource-labels "host=$PUBLIC_IP,project_id=$P" \
  --protocol https --port 8443 --path /healthz --validate-ssl false --period 1 --timeout 10 --format 'value(name)')
CHECK_ID=${UPTIME##*/}
sed "s|@CHECK_ID@|$CHECK_ID|" > "$HERE/alerts/.uptime.json" <<'JSON'
{
  "displayName": "Tripvex: agent endpoint unreachable",
  "combiner": "OR",
  "severity": "CRITICAL",
  "conditions": [{
    "displayName": "Uptime check failing in two or more regions",
    "conditionThreshold": {
      "filter": "metric.type=\"monitoring.googleapis.com/uptime_check/check_passed\" AND resource.type=\"uptime_url\" AND metric.label.\"check_id\"=\"@CHECK_ID@\"",
      "aggregations": [{"alignmentPeriod": "60s", "perSeriesAligner": "ALIGN_NEXT_OLDER", "crossSeriesReducer": "REDUCE_COUNT_FALSE", "groupByFields": ["resource.label.*"]}],
      "comparison": "COMPARISON_GT",
      "thresholdValue": 1,
      "duration": "120s"
    }
  }],
  "documentation": {"content": "Agents cannot reach https://PUBLIC_IP:8443 from the internet: the load balancer, both servers or the network are down. Agents spool their calls meanwhile; isolated hosts keep only this address reachable.", "mimeType": "text/markdown"},
  "alertStrategy": {"autoClose": "1800s"},
  "userLabels": {"app": "tripvex"}
}
JSON
sed -i.bak "s|PUBLIC_IP|$PUBLIC_IP|" "$HERE/alerts/.uptime.json" && rm -f "$HERE/alerts/.uptime.json.bak"

for f in "$HERE"/alerts/*.json "$HERE/alerts/.uptime.json"; do
  name=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["displayName"])' "$f")
  existing=$(gcloud monitoring policies list --project "$P" --filter "displayName=\"$name\"" --format 'value(name)' | head -1)
  if [ -z "$existing" ]; then
    # Cloud Monitoring refuses a query on a metric it has never received
    # (no notifier or directory configured yet): run this again later.
    gcloud monitoring policies create --project "$P" --policy-from-file "$f" \
      ${CHANNEL:+--notification-channels "$CHANNEL"} --format 'value(displayName)' 2>/dev/null ||
      echo "skipped for now (its metric has no data yet): $name"
  elif [ -n "$CHANNEL" ]; then
    gcloud monitoring policies update "$existing" --project "$P" --set-notification-channels "$CHANNEL" --format 'value(displayName)'
  fi
done
rm -f "$HERE/alerts/.uptime.json"
