#!/bin/bash
# Runs on the monitor VM during provision. Installs tripvex-server, generates
# the token set, writes the config and runs the DB migration. The server is
# STARTED later by `labctl deploy` (on the air-gapped test boot), so the whole
# system is baselined clean before any attack.
set -euo pipefail
PORT="$1"

[ -f /tmp/tripvex-server ] && sudo mv /tmp/tripvex-server /opt/tvx/
sudo chmod +x /opt/tvx/tripvex-server

TOK=$(/opt/tvx/tripvex-server gen-token)
ADM=$(/opt/tvx/tripvex-server gen-token)
AUD=$(/opt/tvx/tripvex-server gen-token)

sudo tee /opt/tvx/server.toml >/dev/null <<TOML
[server]
listen = "0.0.0.0:$PORT"
db_path = "/opt/tvx/tripvex.db"
agent_tokens = ["$TOK"]
admin_token = "$ADM"
audit_key = "$AUD"
offline_after_secs = 30
heartbeat_flush_ms = 200
TOML

# Tokens the operator (host) needs; world-readable inside this throwaway VM.
echo "$ADM" | sudo tee /opt/tvx/admin.token >/dev/null
echo "$TOK" | sudo tee /opt/tvx/agent.token >/dev/null
sudo chmod 644 /opt/tvx/admin.token /opt/tvx/agent.token

sudo /opt/tvx/tripvex-server migrate --config /opt/tvx/server.toml >/dev/null
echo "monitor: provisioned, server API will listen on :$PORT"
