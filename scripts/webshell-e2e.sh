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
# In a container the agent learns of process starts from fanotify. On a real
# host they come from the process-events connector, which Docker Desktop's
# kernel does not have. To test that, name a THROWAWAY Debian virtual machine
# with apache2, php and curl installed, and the command that reaches it as root:
#
#   TRIPVEX_E2E_VM="ssh -p 2222 root@127.0.0.1" scripts/webshell-e2e.sh <dir>
#
# The test changes its web server and its /usr/sbin/sendmail, and leaves them so.
# With TRIPVEX_E2E_HOST_PID=1 and a Docker host whose kernel has the connector,
# the container shares that host's process ids and network (loopback ports
# 18480 and 18443) instead. The agent is still in dry run, but it does look at
# every process there.
set -euo pipefail
BIN="${1:?usage: scripts/webshell-e2e.sh <bin dir>}"
# php:8-apache
IMAGE="php@sha256:e3165d36189834070b41574d388dbd831cc5ecfefe0e925e2bcc49dfdf42fca5"
C="tvx-webshell-$$"
WORK="$(mktemp -d)"
read -ra VM <<< "${TRIPVEX_E2E_VM:-}"
# on <command...>: run it on the test machine, with this standard input.
# bg <script>: start it there and leave it. put <file> <path there>.
if [ "${#VM[@]}" -gt 0 ]; then
    on() { "${VM[@]}" "$(printf '%q ' "$@")"; }
    bg() { on bash -c "setsid bash -c $(printf '%q' "$1") </dev/null >/dev/null 2>&1 &"; }
    put() { on bash -c "cat > $2.new && chmod 755 $2.new && mv $2.new $2" < "$1"; }
    cleanup() {
        on bash -c 'for f in agent server; do kill "$(cat /run/tvx-$f.pid)"; done' </dev/null >/dev/null 2>&1 || true
        rm -rf "$WORK"
    }
else
    on() { docker exec -i "$C" "$@"; }
    bg() { docker exec -d "$C" bash -c "$1"; }
    put() { docker cp -q "$1" "$C:$2"; }
    cleanup() { docker rm -f "$C" >/dev/null 2>&1 || true; rm -rf "$WORK"; }
fi
trap cleanup EXIT
fail() {
    echo >&2; echo "FAIL: $*" >&2
    echo "--- agent log" >&2; on tail -n 40 /var/log/agent.log >&2 </dev/null || true
    echo "--- server log" >&2; on tail -n 20 /var/log/tvx.log >&2 </dev/null || true
    exit 1
}
step() { echo "== $*"; }
gen() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
T=$(gen); A=$(gen)

OPTS=(--privileged)
SOURCE=fanotify
if [ "${TRIPVEX_E2E_HOST_PID:-0}" = 1 ]; then OPTS+=(--pid=host --network=host); SOURCE=connector; fi
[ "${#VM[@]}" -eq 0 ] || SOURCE=connector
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
# The server runs beside the agent here, which would otherwise only alert.
contain_server_host = true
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
if [ "${#VM[@]}" -gt 0 ]; then
    on bash -c 'command -v apache2 php curl && [ -d /etc/apache2/sites-available ]' </dev/null >/dev/null \
        || fail "the machine needs apache2, php and curl"
    on bash -c 'systemctl stop apache2; rm -rf /var/lib/tvx /var/lib/tripvex /srv/decoys /var/log/agent.log /var/www/html/*' </dev/null
else
    docker run -d --name "$C" "${OPTS[@]}" --entrypoint sleep "$IMAGE" infinity >/dev/null
fi
on mkdir -p /var/lib/tvx /srv/decoys /opt/app </dev/null
for f in server.toml agent.toml allow.toml; do put "$WORK/$f" "/etc/$f"; done
for f in "$WORK"/www/*; do put "$f" "/var/www/html/${f##*/}"; done
put "$WORK/sendmail" /usr/sbin/sendmail
put "$WORK/report.sh" /opt/app/report.sh
put "$BIN/tripvex-server" /usr/bin/tripvex-server
put "$BIN/tripvex-agent" /usr/sbin/tripvex-agent
on bash -c "chown -R root:root /opt/app /usr/sbin/sendmail
    sed -i 's/^Listen .*/Listen 127.0.0.1:$WEB/' /etc/apache2/ports.conf
    sed -i 's/\*:80/*:$WEB/' /etc/apache2/sites-available/000-default.conf" </dev/null
bg 'echo $$ > /run/tvx-server.pid; exec tripvex-server run --config /etc/server.toml > /var/log/tvx.log 2>&1'
if [ "${#VM[@]}" -gt 0 ]; then
    on systemctl start apache2 </dev/null
else
    bg 'exec apache2-foreground > /var/log/web.log 2>&1'
fi

api() { on curl -fsS -m 10 -H "Authorization: Bearer $A" "http://127.0.0.1:$API$1"; }
page() { on curl -fsS -m 10 "http://127.0.0.1:$WEB/$1"; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }
wait_for() { local secs="$1" what="$2"; shift 2
    for _ in $(seq 1 $((secs * 4))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done
    fail "timed out waiting for: $what"; }
wait_for 30 "server ready" api /api/v1/incidents
wait_for 30 "site up" page index.php

# The agent on its first pass learns; what it finds then never contains.
start_agent() {
    bg 'echo $$ > /run/tvx-agent.pid; exec tripvex-agent run --config /etc/agent.toml > /var/log/agent.log 2>&1'
    online() { on test -s /var/lib/tripvex/agent.key && api /api/v1/agents | json "[a['status'] for a in d['agents']]" | grep online >/dev/null; }
    wait_for 30 "agent online" online
    local how; how=$(on grep -m1 "process starts:" /var/log/agent.log | sed 's/.*process starts: //')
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
    on bash -c 'kill -TERM "$(cat /run/tvx-agent.pid)"'
    gone() { ! on bash -c 'kill -0 "$(cat /run/tvx-agent.pid)"'; }
    wait_for 30 "agent stopped" gone
}
# Incidents about shells: how many, and the newest one's facts.
shells() { api "/api/v1/incidents?limit=200" | json "len([i for i in d['incidents'] if 'spawned a shell' in i['summary']])"; }
# Critical ones since $SINCE.
critical() { api "/api/v1/incidents?limit=200" | json "len([i for i in d['incidents'] if 'spawned a shell' in i['summary'] and i['severity'] == 'critical' and i['first_ts'] >= $SINCE])"; }
unread() { on grep -c "finding \[high\] proc.service_shell:" /var/log/agent.log || true; }
logged() { on grep -c "finding \[low\] proc.service_shell_allowed" /var/log/agent.log || true; }
newest() { api "/api/v1/incidents?limit=200" | json "[i['incident_id'] for i in d['incidents'] if 'spawned a shell' in i['summary'] and i['severity'].startswith('${1:-}')][0]"; }
all_critical() { SINCE=0 critical; }

# contains <page> <what>: a critical incident, and the decision to isolate.
# On a busy machine a shell can be over before the agent gets to read it, and
# then only counts as unread. So up to three tries, and it says how many.
contains() {
    local before try; before=$(all_critical)
    more() { [ "$(all_critical)" -gt "$before" ]; }
    for try in 1 2 3; do
        page "$1" >/dev/null || true
        for _ in $(seq 1 24); do more && break 2; sleep 0.25; done
    done
    more || fail "no critical incident for $2 in $try tries"
    local id; id=$(newest critical)
    three() { api "/api/v1/incidents/$id" | json "len(d['events'])" | grep 3 >/dev/null; }
    wait_for 15 "all calls for $2" three
    api "/api/v1/incidents/$id" > "$WORK/inc.json"
    json "(d['incident']['severity'], d['incident']['response'], d['incident']['dry_run'])" < "$WORK/inc.json" \
        | grep "'critical', 'isolate', True" >/dev/null || fail "$2 would not isolate"
    echo "  would isolate: $2$([ "$try" = 1 ] || echo " (seen at try $try)")"
}
# passes <page> <what>: the page works and nothing would isolate. The one alert
# there may be is for a shell that was over before the agent could read it.
passes() {
    local before crit out note=""; before=$(shells); crit=$(all_critical)
    out=$(page "$1") || fail "page $1 failed"
    [ -z "${3:-}" ] || [ "$out" = "$3" ] || fail "$1 printed '$out', expected '$3'"
    sleep 3
    if [ "$(shells)" != "$before" ]; then
        api "/api/v1/incidents/$(newest)" > "$WORK/inc.json"
        if [ "$(all_critical)" != "$crit" ] || ! grep "had already ended" "$WORK/inc.json" >/dev/null; then
            cat "$WORK/inc.json" >&2; fail "$2 raised an incident"
        fi
        note=" (ended unread: alert, not contained)"
    fi
    echo "  left alone:    $2$note"
}
command() { printf '%s' "$1" | on tee /srv/command >/dev/null; }

step "no settings: mail() is known, any other command would isolate"
start_agent
passes mail.php "mail()"
passes mailfrom.php "mail() with a sender address"
# The mail program here ends as soon as it has read the mail: faster than a
# real one, so now and then the agent is too late to read the command. That may
# alert, but must not isolate.
SINCE=$(on date +%s)
before=$(shells)
MAILS=300
on bash -c "for ((i = 0; i < $MAILS; i++)); do curl -fsS -m 10 -o /dev/null http://127.0.0.1:$WEB/mail.php || exit 1; done" \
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
on bash -c 'cat /etc/allow.toml >> /etc/agent.toml'
start_agent
command "/bin/sleep 1"
passes run.php "exec(\"/bin/sleep 1\"), listed"
passes quoted.php "a listed prefix with escapeshellarg()" "photo (1).jpg"
# Over in a millisecond, often before the agent has read what it was: such a
# shell may alert, but must not isolate.
command "/usr/bin/id -u"
before=$(shells); crit=$(all_critical)
for _ in $(seq 40); do [ "$(page run.php)" = 33 ] || fail "run.php does not work"; done
sleep 3
[ "$(all_critical)" = "$crit" ] || fail "a listed command that ended quickly would isolate"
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
