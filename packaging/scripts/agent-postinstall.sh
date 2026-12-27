#!/bin/sh
# Runs after the agent package is installed or upgraded (deb and rpm).
set -e
# deb: the first config. One that is there is never touched.
example=/usr/share/tripvex-agent/agent.example.toml
if [ -e "$example" ] && [ ! -e /etc/tripvex/agent.toml ] && [ ! -L /etc/tripvex/agent.toml ]; then
    install -m 0600 "$example" /etc/tripvex/agent.toml
fi
command -v systemctl >/dev/null 2>&1 || exit 0
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload || true
if systemctl is-active --quiet tripvex-agent; then
    # Upgrade: pick up the new binary.
    systemctl restart tripvex-agent || true
elif grep -q 'token = "CHANGE-ME"' /etc/tripvex/agent.toml 2>/dev/null; then
    echo "tripvex-agent: set server.urls and server.token in /etc/tripvex/agent.toml,"
    echo "  then run: systemctl enable --now tripvex-agent"
    echo "  It only alerts at first. Once you have reviewed its alerts, let it act on"
    echo "  a breach with: tripvex-agent arm"
elif [ "$1" = 1 ] || [ -e /var/lib/tripvex/.package-removed ] || { [ "$1" = configure ] && [ -z "$2" ]; }; then
    rm -f /var/lib/tripvex/.package-removed
    # First install only: an agent an admin disabled stays disabled.
    systemctl enable --now tripvex-agent || true
fi
exit 0
