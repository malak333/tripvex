#!/bin/bash
# Runs on the monitor VM during provision. Installs tripvex-server, generates
# the token set, writes the config and runs the DB migration. The server is
# STARTED later by `labctl deploy` (on the air-gapped test boot), so the whole
# system is baselined clean before any attack. Also installs CrowdSec, whose
# local API the server sends its bans to (scenario 21).
#
# Run again, the server keeps its tokens, so agents that are not provisioned
# again still get in, and starts with an empty database: the old one would
# refuse a host that was set up anew since (409), and does not verify with the
# new audit key. It is kept in /opt/tvx/old-db until the next run.
#
# args: <api_port> <own segment address> [address the server must never ban]
set -euo pipefail
PORT="$1"; SELF="$2"; NEVER_BAN=""; [ -z "${3:-}" ] || NEVER_BAN="\"$3\""

[ -f /tmp/tripvex-server ] && sudo mv /tmp/tripvex-server /opt/tvx/
sudo chmod +x /opt/tvx/tripvex-server

sudo sh -c 'pkill -x tripvex-server; for i in 1 2 3 4 5 6 7 8 9 10; do pgrep -x tripvex-server >/dev/null || break; sleep 1; done
  cd /opt/tvx; rm -f server.toml.lab21
  if [ -e tripvex.db ]; then rm -rf old-db; mkdir -m 700 old-db; mv tripvex.db* old-db/; fi'

token() { grep . "/opt/tvx/$1.token" 2>/dev/null || /opt/tvx/tripvex-server gen-token; }
TOK=$(token agent)
ADM=$(token admin)
AUD=$(/opt/tvx/tripvex-server gen-token)

sudo tee /opt/tvx/server.toml >/dev/null <<TOML
[server]
listen = "0.0.0.0:$PORT"
public_url = "http://$SELF:$PORT"
db_path = "/opt/tvx/tripvex.db"
agent_tokens = ["$TOK"]
admin_token = "$ADM"
audit_key = "$AUD"
offline_after_secs = 30
heartbeat_flush_ms = 200
TOML
# (a server from before this setting refuses to start with it; scenario 25 is then skipped)
if sudo /opt/tvx/tripvex-server help 2>&1 | grep 'agent quiet' >/dev/null; then
  echo 'quiet_after_secs = 90' | sudo tee -a /opt/tvx/server.toml >/dev/null
fi

# CrowdSec from the distribution, on this machine only (127.0.0.1:8080). A
# credentials file with only a comment, there before the package, keeps it from
# registering with CrowdSec's Central API: nothing of the lab is shared.
sudo mkdir -p /etc/crowdsec
[ -s /etc/crowdsec/online_api_credentials.yaml ] || \
  echo '# no thanks: test lab' | sudo tee /etc/crowdsec/online_api_credentials.yaml >/dev/null
sudo DEBIAN_FRONTEND=noninteractive apt-get update -y >/dev/null
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y crowdsec >/dev/null
# The server's machine account. Always with -f: without it cscli overwrites the
# credentials CrowdSec itself uses. Everything with the password is root's only.
sudo sh -c 'set -e; umask 077; rm -f /opt/tvx/crowdsec.yaml /opt/tvx/crowdsec.password
  cscli --error machines add tripvex --auto --force -f /opt/tvx/crowdsec.yaml
  sed -n "s/^password: *//p" /opt/tvx/crowdsec.yaml > /opt/tvx/crowdsec.password
  test -s /opt/tvx/crowdsec.password'
sudo systemctl enable crowdsec >/dev/null 2>&1
# (a server from before the [crowdsec] table refuses to start with one)
if sudo /opt/tvx/tripvex-server help 2>&1 | grep test-crowdsec >/dev/null; then
  sudo tee -a /opt/tvx/server.toml >/dev/null <<TOML
[crowdsec]
enabled = true
url = "http://127.0.0.1:8080"
machine_id = "tripvex"
password = "file:/opt/tvx/crowdsec.password"
# The lab's attacker has a private address, which is not banned otherwise.
ban_private = true
never_ban = [$NEVER_BAN]
max_per_hour = 100
TOML
else
  echo "monitor: this tripvex-server knows no [crowdsec]; scenario 21 will be skipped"
fi

# Tokens the operator (host) needs; world-readable inside this throwaway VM.
echo "$ADM" | sudo tee /opt/tvx/admin.token >/dev/null
echo "$TOK" | sudo tee /opt/tvx/agent.token >/dev/null
sudo chmod 644 /opt/tvx/admin.token /opt/tvx/agent.token

sudo /opt/tvx/tripvex-server migrate --config /opt/tvx/server.toml >/dev/null
echo "monitor: provisioned, server API will listen on :$PORT"
