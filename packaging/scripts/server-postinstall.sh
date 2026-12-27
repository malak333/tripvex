#!/bin/sh
# Runs after the server package is installed or upgraded (deb and rpm).
set -e
# deb: the first config. One that is there is never touched.
example=/usr/share/tripvex-server/server.example.toml
if [ -e "$example" ] && [ ! -e /etc/tripvex/server.toml ] && [ ! -L /etc/tripvex/server.toml ]; then
    install -m 0640 -g tripvex "$example" /etc/tripvex/server.toml
fi
command -v systemctl >/dev/null 2>&1 || exit 0
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload || true
if systemctl is-active --quiet tripvex-server; then
    systemctl restart tripvex-server || true
else
    echo "tripvex-server: edit /etc/tripvex/server.toml (tokens: tripvex-server gen-token),"
    echo "  check it with: tripvex-server check-config"
    echo "  then run:      systemctl enable --now tripvex-server"
fi
exit 0
