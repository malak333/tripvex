#!/bin/bash
# Runs on the macOS target during provision, as root: the agent's config, its
# canaries, and the agent through its own `install` (a launch daemon), from a
# copy that an ordinary user owns, as after a download.
# args: <name> <server url> <operator net> <has ca: 0|1>
# pre-staged in /tmp/tvx by labctl: tripvex-agent, agent.token, ca.pem
set -euo pipefail
NAME="$1"; URL="$2"; OPNET="$3"; CA="$4"; BIN=/usr/local/sbin/tripvex-agent
if [ -x "$BIN" ]; then
  "$BIN" release --yes >/dev/null 2>&1 || true
  launchctl bootout system/com.tripvex.agent 2>/dev/null || true
fi
rm -rf /var/lib/tripvex /etc/tripvex /opt/tvx "$BIN" /var/log/tripvex-agent.log
install -d -m 700 -o root -g wheel /etc/tripvex /opt/tvx
[ "$CA" = 1 ] && install -m 644 -o root -g wheel /tmp/tvx/ca.pem /etc/tripvex/ca.pem
for i in 1 2 3 4; do echo "canary do-not-touch" > "/opt/tvx/canary$i"; done
umask 077
cat > /tmp/tvx/agent.toml <<TOML
[agent]
id = "$NAME"
interval_secs = 1
[server]
urls = ["$URL"]
token = "$(cat /tmp/tvx/agent.token)"
$([ "$CA" = 1 ] && echo 'ca_file = "/etc/tripvex/ca.pem"')
heartbeat_secs = 5
[alert]
min_severity = "low"
[response]
action = "isolate"
min_severity = "high"
alert_only_days = 0
cooldown_secs = 3
ai_review = false
lock_account = false
isolate_allow = ["$OPNET"]
[detect]
profile = "extended"
fim_interval_secs = 3
[watch]
canaries = ["/opt/tvx/canary1", "/opt/tvx/canary2", "/opt/tvx/canary3", "/opt/tvx/canary4"]
TOML
/tmp/tvx/tripvex-agent install --config /tmp/tvx/agent.toml
rm -rf /tmp/tvx
echo "$NAME: provisioned (agent -> $URL)"
