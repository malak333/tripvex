#!/usr/bin/env bash
# A real PHP site under a real agent: which of the shells it starts would
# isolate the host?
#
# One throwaway container runs Apache with PHP, a tripvex-server and a
# tripvex-agent that is armed but in dry run: it decides to isolate, reports
# that, and changes nothing. The site's pages call exec() and mail(), first
# with no settings, then with [[allow.service_shells]] entries.
#
#   scripts/webshell-e2e.sh <dir with Linux tripvex-server and tripvex-agent>
#
# The binaries must run in Debian (static musl builds do; `docker build
# --target binaries --output dist .` makes them). Needs docker. Takes about
# a minute and removes its container afterwards.
#
# In a container the agent learns of process starts from fanotify. With
# TRIPVEX_E2E_HOST_PID=1 the container shares the Docker host's process ids
# and network (loopback ports 18480 and 18443), and they come from the
# process-events connector, as on a real host. The agent is still in dry run,
# but it does look at every process there. Docker Desktop's kernel has no
# connector.
set -euo pipefail
BIN="${1:?usage: scripts/webshell-e2e.sh <bin dir>}"
# php:8-apache
IMAGE="php@sha256:e3165d36189834070b41574d388dbd831cc5ecfefe0e925e2bcc49dfdf42fca5"
C="tvx-webshell-$$"
WORK="$(mktemp -d)"
cleanup() { docker rm -f "$C" >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT
fail() {
    echo "FAIL: $*" >&2
    echo "--- agent log" >&2; docker exec "$C" tail -n 40 /var/log/agent.log >&2 || true
    echo "--- server log" >&2; docker exec "$C" tail -n 20 /var/log/tvx.log >&2 || true
    exit 1
}
step() { echo "== $*"; }
gen() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
T=$(gen); A=$(gen)

OPTS=(--privileged)
SOURCE=fanotify
if [ "${TRIPVEX_E2E_HOST_PID:-0}" = 1 ]; then OPTS+=(--pid=host --network=host); SOURCE=connector; fi
WEB=18480; API=18443

cat > "$WORK/server.toml" <<EOF
[server]
listen = "127.0.0.1:$API"
db_path = "/var/lib/tvx/tripvex.db"
agent_tokens = ["$T"]
admin_token = "$A"
heartbeat_flush_ms = 0
EOF
cat > "$WORK/agent.toml" <<EOF
[agent]
id = "web-01"
state_dir = "/var/lib/tripvex"
interval_secs = 1
[server]
urls = ["http://127.0.0.1:$API"]
token = "$T"
heartbeat_secs = 5
[response]
action = "isolate"
min_severity = "critical"
alert_only_days = 0
dry_run = true
lock_account = false
cooldown_secs = 0
[honeytokens]
dir = "/srv/decoys"
[detect]
kernel_audit = "off"
EOF
cat > "$WORK/allow.toml" <<'EOF'
[[allow.service_shells]]
service = "apache2"
command = "/bin/sleep 1"
[[allow.service_shells]]
service = "apache2"
command = "/usr/bin/id -u"
[[allow.service_shells]]
service = "apache2"
command = "/usr/bin/printf "
match = "prefix"
[[allow.service_shells]]
service = "apache2"
command = "/opt/app/report.sh"
EOF
# The site. run.php is a stand-in for any page with a command of its own:
# the test chooses which.
mkdir "$WORK/www"
echo '<?php echo "up";' > "$WORK/www/index.php"
echo '<?php var_dump(mail("a@example.com", "hi", "text"));' > "$WORK/www/mail.php"
echo '<?php var_dump(mail("a@example.com", "hi", "text", "", "-fshop@example.com"));' > "$WORK/www/mailfrom.php"
echo '<?php putenv("LD_PRELOAD=/var/www/html/x.so"); var_dump(mail("a@example.com", "hi", "text"));' > "$WORK/www/mailenv.php"
# shellcheck disable=SC2016,SC2028
echo '<?php exec(file_get_contents("/srv/command"), $o); echo implode("\n", $o);' > "$WORK/www/run.php"
# shellcheck disable=SC2016,SC2028
echo '<?php exec("/usr/bin/printf %s " . escapeshellarg("photo (1).jpg"), $o);  echo implode("\n", $o);' > "$WORK/www/quoted.php"
# Commands here last a second where the test depends on the agent reading
# them: a shorter one can end first. Those are tried further down.
# Stand-ins: a mail program, and a script of the site's own that starts
# another shell.
printf '#!/bin/sh\ncat >/dev/null\n' > "$WORK/sendmail"
printf '#!/bin/sh\necho report\nsh -c "/usr/bin/uname; sleep 1"\n' > "$WORK/report.sh"
chmod 755 "$WORK/sendmail" "$WORK/report.sh"

step "start a PHP site, a server and an agent (dry run)"
docker run -d --name "$C" "${OPTS[@]}" --entrypoint sleep "$IMAGE" infinity >/dev/null
docker exec "$C" mkdir -p /var/lib/tvx /srv/decoys /opt/app
for f in server.toml agent.toml allow.toml; do docker cp -q "$WORK/$f" "$C:/etc/$f"; done
docker cp -q "$WORK/www/." "$C:/var/www/html/"
docker cp -q "$WORK/sendmail" "$C:/usr/sbin/sendmail"
docker cp -q "$WORK/report.sh" "$C:/opt/app/report.sh"
docker cp -q "$BIN/tripvex-server" "$C:/usr/bin/"
docker cp -q "$BIN/tripvex-agent" "$C:/usr/sbin/"
docker exec "$C" bash -c "chown -R root:root /opt/app /usr/sbin/sendmail
    sed -i 's/^Listen .*/Listen 127.0.0.1:$WEB/' /etc/apache2/ports.conf
    sed -i 's/\*:80/*:$WEB/' /etc/apache2/sites-available/000-default.conf"
docker exec -d "$C" bash -c 'exec tripvex-server run --config /etc/server.toml > /var/log/tvx.log 2>&1'
docker exec -d "$C" bash -c 'exec apache2-foreground > /var/log/web.log 2>&1'

api() { docker exec "$C" curl -fsS -m 10 -H "Authorization: Bearer $A" "http://127.0.0.1:$API$1"; }
page() { docker exec "$C" curl -fsS -m 10 "http://127.0.0.1:$WEB/$1"; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }
wait_for() { local secs="$1" what="$2"; shift 2
    for _ in $(seq 1 $((secs * 4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done
    fail "timed out waiting for: $what"; }
wait_for 30 "server ready" api /api/v1/incidents
wait_for 30 "site up" page index.php

# The agent on its first pass learns; what it finds then never contains.
start_agent() {
    docker exec -d "$C" bash -c 'echo $$ > /run/agent.pid; exec tripvex-agent run --config /etc/agent.toml > /var/log/agent.log 2>&1'
    online() { docker exec "$C" test -s /var/lib/tripvex/agent.key && api /api/v1/agents | json "[a['status'] for a in d['agents']]" | grep online >/dev/null; }
    wait_for 30 "agent online" online
    local how; how=$(docker exec "$C" grep -m1 "process starts:" /var/log/agent.log | sed 's/.*process starts: //')
    echo "  process starts: $how"
    case "$how" in
        "kernel events ($SOURCE"*|"kernel events (process-events $SOURCE;"*) ;;
        *) fail "this Docker host does not report process starts through $SOURCE" ;;
    esac
    sleep 4
}
# By its pid: with the host's process ids in view, a name could be another
# agent's.
stop_agent() {
    docker exec "$C" bash -c 'kill -TERM "$(cat /run/agent.pid)"'
    gone() { ! docker exec "$C" bash -c 'kill -0 "$(cat /run/agent.pid)"'; }
    wait_for 30 "agent stopped" gone
}
# Incidents about shells: how many, and the newest one's facts.
shells() { api "/api/v1/incidents?limit=200" | json "len([i for i in d['incidents'] if 'spawned a shell' in i['summary']])"; }
# Critical ones since $SINCE.
critical() { api "/api/v1/incidents?limit=200" | json "len([i for i in d['incidents'] if 'spawned a shell' in i['summary'] and i['severity'] == 'critical' and i['first_ts'] >= $SINCE])"; }
unread() { docker exec "$C" grep -c "finding \[high\] proc.service_shell:" /var/log/agent.log || true; }
logged() { docker exec "$C" grep -c "finding \[low\] proc.service_shell_allowed" /var/log/agent.log || true; }
newest() { api "/api/v1/incidents?limit=200" | json "[i['incident_id'] for i in d['incidents'] if 'spawned a shell' in i['summary']][0]"; }

# contains <page> <what>: a critical incident, and the decision to isolate.
contains() {
    local before; before=$(shells)
    page "$1" >/dev/null || true
    more() { [ "$(shells)" -gt "$before" ]; }
    wait_for 15 "an incident for $2" more
    local id; id=$(newest)
    three() { api "/api/v1/incidents/$id" | json "len(d['events'])" | grep 3 >/dev/null; }
    wait_for 15 "all calls for $2" three
    api "/api/v1/incidents/$id" > "$WORK/inc.json"
    json "(d['incident']['severity'], d['incident']['response'], d['incident']['dry_run'])" < "$WORK/inc.json" \
        | grep "'critical', 'isolate', True" >/dev/null || fail "$2 would not isolate"
    echo "  would isolate: $2"
}
# passes <page> <what>: the page works and there is no incident.
passes() {
    local before out; before=$(shells)
    out=$(page "$1") || fail "page $1 failed"
    [ -z "${3:-}" ] || [ "$out" = "$3" ] || fail "$1 printed '$out', expected '$3'"
    sleep 3
    [ "$(shells)" = "$before" ] || { api "/api/v1/incidents/$(newest)" >&2; fail "$2 raised an incident"; }
    echo "  left alone:    $2"
}
command() { printf '%s' "$1" | docker exec -i "$C" tee /srv/command >/dev/null; }

step "no settings: mail() is known, any other command would isolate"
start_agent
passes mail.php "mail()"
passes mailfrom.php "mail() with a sender address"
# The mail program here ends as soon as it has read the mail: faster than a
# real one, so now and then the agent is too late to read the command. That may
# alert, but must not isolate.
SINCE=$(docker exec "$C" date +%s)
before=$(shells)
MAILS=300
docker exec "$C" bash -c "for ((i = 0; i < $MAILS; i++)); do curl -fsS -m 10 -o /dev/null http://127.0.0.1:$WEB/mail.php || exit 1; done" \
    || fail "mail.php does not work"
sleep 3
[ "$(critical)" = 0 ] || { api "/api/v1/incidents/$(newest)" >&2; fail "$(critical) of $MAILS mails would isolate"; }
echo "  left alone:    mail(), $MAILS times ($(unread) ended unread: $(($(shells) - before)) alert, not contained)"
wait_for 10 "mail() in the agent's log" test "$(logged)" -ge 1
contains mailenv.php "mail() with LD_PRELOAD set by the page"
command "/bin/sleep 1"
contains run.php "exec(\"/bin/sleep 1\")"
STEP=$(json "[f['next_steps'][-1] for e in d['events'] for f in e['envelope'].get('findings', []) if f['rule']=='proc.service_shell'][0]" < "$WORK/inc.json")
echo "$STEP" | grep '^command = "/bin/sleep 1"$' >/dev/null || fail "the alert shows no entry to paste: $STEP"
stop_agent

step "with entries: those commands pass, and nothing else"
docker exec "$C" bash -c 'cat /etc/allow.toml >> /etc/agent.toml'
SINCE=$(docker exec "$C" date +%s)
start_agent
command "/bin/sleep 1"
passes run.php "exec(\"/bin/sleep 1\"), listed"
passes quoted.php "a listed prefix with escapeshellarg()" "photo (1).jpg"
# Over in a millisecond, often before the agent has read what it was: such a
# shell may alert, but must not isolate.
command "/usr/bin/id -u"
before=$(shells)
for _ in $(seq 40); do [ "$(page run.php)" = 33 ] || fail "run.php does not work"; done
sleep 3
[ "$(critical)" = 0 ] || fail "a listed command that ended quickly would isolate"
alerts=$(($(shells) - before))
[ "$alerts" -le 1 ] || fail "$alerts alerts for the same command within ten minutes"
echo "  left alone:    exec(\"/usr/bin/id -u\"), 40 times ($(unread) ended unread: $alerts alert, not contained)"
# shellcheck disable=SC2016
for c in '/usr/bin/printf a; /bin/sleep 1' '/usr/bin/printf $(/bin/sleep 1)' '/bin/sleep 1.5'; do
    command "$c"
    contains run.php "exec(\"$c\")"
done
command "/opt/app/report.sh"
contains run.php "a shell started by a listed script"
json "[f['evidence'].get('command') for e in d['events'] for f in e['envelope'].get('findings', [])]" < "$WORK/inc.json" \
    | grep "/usr/bin/uname; sleep 1" >/dev/null || fail "the wrong shell was reported"
stop_agent
echo "PASS: ordinary PHP is left alone, everything else would isolate"
