#!/usr/bin/env bash
# deploy/gcp/monitoring.sh against a stand-in for gcloud and curl, which keeps
# the policies it is given: every policy is filled in, an uptime check that
# validates the (private) certificate, and so always fails, is repaired, and a
# check that does not pass is never taken for one that does.
set -eu
cd "$(dirname "$0")/../.."
fail() { echo "FAIL: $*" >&2; [ ! -f "$T/out" ] || sed 's/^/  | /' "$T/out" >&2; exit 1; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir "$T/bin" "$T/live"
cat > "$T/bin/gcloud" <<'SH'
#!/usr/bin/env bash
echo "$*" >> "$T/calls"
file() { while [ "$1" != --policy-from-file ]; do shift; done; echo "$2"; }
case "$*" in
  *"channels list"*) echo "projects/p/notificationChannels/${ALERT_EMAIL%%@*}" ;;
  *"uptime list-configs"*) echo "Tripvex agent endpoint|projects/p/uptimeCheckConfigs/old-check|192.0.2.1|True" ;;
  *"uptime create"*) echo projects/p/uptimeCheckConfigs/new-check ;;
  *"instances describe"*) echo "id-of-$4" ;;
  *"policies list"*) python3 -c 'import glob,json; print(json.dumps([json.load(open(f)) for f in glob.glob("'"$T"'/live/*")]))' ;;
  *"policies create"*)
    ! grep -q "${NO_DATA:-^$}" "$(file "$@")" || { echo "no such metric" >&2; exit 1; }
    n=$(($(ls "$T/live" | wc -l) + 1))
    python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); p["name"]="projects/p/alertPolicies/"+sys.argv[2]; json.dump(p,open(sys.argv[3],"w"))' \
      "$(file "$@")" "$n" "$T/live/$n" ;;
  *"policies update"*)
    id=${4##*/}; [ "$id" != "${REFUSE:-}" ] || { echo "refused" >&2; exit 1; }
    cp "$(file "$@")" "$T/live/$id" ;;
  *print-access-token*) [ -z "${SIGNED_OUT:-}" ] || exit 1; echo token ;;
esac
SH
cat > "$T/bin/curl" <<'SH'
#!/usr/bin/env bash
[ -n "$(cat)" ] || exit 22
n=$(($(cat "$T/asked" 2>/dev/null || echo 0) + 1)); echo "$n" > "$T/asked"
[ "$n" -gt "${REFUSED:-0}" ] || exit 22
printf '{"data":{"result":[{"metric":{"check_id":"old-check"},"value":[1,"%s"]},{"metric":{"check_id":"new-check"},"value":[1,"1"]}]}}' "${PASSES:-1}"
SH
chmod +x "$T/bin/"*
export T PATH="$T/bin:$PATH" P=p PUBLIC_IP=192.0.2.1 VM=vm-1 BUCKET=bucket-1 CHECK_TRIES=3 CHECK_SLEEP=0
run() { # run [NAME=value...]
  rm -f "$T/calls" "$T/asked"
  env "$@" "${SH:-sh}" deploy/gcp/monitoring.sh > "$T/out" 2>&1
}
updates() { grep -c 'policies update' "$T/calls" || true; }
policies() { # policies <channel>: are all there, filled in, and mailed to it?
  python3 - "$1" "$(find deploy/gcp/alerts -name '*.json' | wc -l)" "$T/live"/* <<'PY' || fail "a policy is wrong"
import json, re, sys
channel, count, *files = sys.argv[1:]
live = {p["displayName"]: p for p in (json.load(open(f)) for f in files)}
assert len(live) == len(files) == int(count), (len(live), len(files), count)
repeated = {"Tripvex: the server cannot store alerts", "Tripvex: the server's disk is 80% full", "Tripvex: no new backup for 12 hours"}
for name, p in live.items():
    assert not re.search(r"@[A-Z_]+@", json.dumps(p)), f"not filled in: {name}"
    assert "repeatEvery" not in p, name
    want = [f"projects/p/notificationChannels/{channel}"] if channel else None
    assert p.get("notificationChannels") == want, name
    repeat = p["alertStrategy"].get("notificationChannelStrategy")
    if channel and name in repeated:
        assert repeat == [{"notificationChannelNames": want, "renotifyInterval": "86400s"}], name
    else:
        assert not repeat, name
def has(name, *words):
    query = json.dumps(live[name]["conditions"])
    for w in words:
        assert w in query, f"{name}: no {w}"
has("Tripvex: agent endpoint unreachable", "old-check")
has("Tripvex: the server cannot store alerts", "new-check")
has("Tripvex: the server's disk is 80% full", "id-of-vm-1", "vector(0)")
has("Tripvex: no new backup for 12 hours", "bucket-1", "vector(0)")
# The first failure of a notifier brings a new series, which Google stores as 0:
# increase() alone does not see it.
failed = 'tripvex_notifications_total{status="failed"}'
query = live["Tripvex: notification deliveries failed"]["conditions"][0]["conditionPrometheusQueryLanguage"]["query"]
assert query == (f"sum(increase({failed}[15m])) > 0 or count(max by (notifier) ({failed}) unless "
                 f"max by (notifier) (present_over_time({failed}[6h] offset 15m))) > 0"), query
PY
}

run NO_DATA=tripvex_ || fail "a new server, whose own metrics have no data yet"
grep -q 'NOT created: alerts/outbox-stuck.json: no such metric' "$T/out" || fail "does not say what is missing"
rm -f "$T/live"/*
if run NO_DATA=uptime_check; then fail "a refused warning went unnoticed"; fi
rm -f "$T/live"/*
echo "ok: says so when a policy cannot be created"

run || fail "a first run without an address"
policies ""
grep -q 'NOBODY IS MAILED' "$T/out" || fail "does not say that nobody is mailed"
grep -q 'uptime update .*old-check .*--validate-ssl=$' "$T/calls" || fail "the check that validates the certificate was not repaired"
if grep -E 'uptime (create|update)' "$T/calls" | grep -qE 'validate-ssl[= ][^ ]'; then
  fail "a check validates the certificate (gcloud takes any word for yes)"
fi
echo "ok: policies filled in, a check that always fails is repaired"

run ALERT_EMAIL=one@example.com || fail "with an address"
policies one
if grep -q 'NOBODY IS MAILED' "$T/out"; then fail "says that nobody is mailed"; fi
run ALERT_EMAIL=one@example.com || fail "again with the same address"
[ "$(updates)" = 0 ] || fail "changed policies that were right"
if run ALERT_EMAIL=two@example.com REFUSE=2; then fail "a refused update went unnoticed"; fi
run ALERT_EMAIL=two@example.com || fail "with another address"
[ "$(updates)" = 1 ] || fail "the refused update kept others from the new address"
policies two
echo "ok: the address and the daily repeat reach policies that exist"

run ALERT_EMAIL=two@example.com BUCKET=bucket-2 || fail "with another bucket"
[ "$(grep -c 'left as it is' "$T/out")" = 1 ] && grep -q 'left as it is: "Tripvex: no new backup' "$T/out" ||
  fail "does not say that the backup warning looks at the old bucket"
echo "ok: says so when a policy looks at another VM or bucket"

if run PUBLIC_IP=192.0.2.2; then fail "an uptime check of another address went unnoticed"; fi
grep -q 'watches another address than 192.0.2.2' "$T/out" || fail "does not name the address"
echo "ok: says so when an uptime check watches another address"

if run PASSES=0; then fail "a failing uptime check went unnoticed"; fi
grep -q 'do not pass: old-check$' "$T/out" || fail "the failing check is not named"
if run SIGNED_OUT=1; then fail "no answer was taken for a pass"; fi
grep -q 'Google gave no answer' "$T/out" || fail "does not say that Google gave no answer"
run REFUSED=2 || fail "gave up after two refused questions"
echo "ok: says so when an uptime check does not pass, or cannot be asked"
