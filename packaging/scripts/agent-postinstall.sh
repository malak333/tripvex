#!/bin/sh
# Runs after the agent package is installed or upgraded (deb and rpm).
set -e
command -v systemctl >/dev/null 2>&1 || exit 0
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload || true
if systemctl is-active --quiet tripvex-agent; then
    # Upgrade: pick up the new binary.
    systemctl restart tripvex-agent || true
elif grep -q 'token = "CHANGE-ME"' /etc/tripvex/agent.toml 2>/dev/null; then
    echo "tripvex-agent: set server.urls and server.token in /etc/tripvex/agent.toml,"
    echo "  then run: systemctl enable --now tripvex-agent"
else
    systemctl enable --now tripvex-agent || true
fi
exit 0
