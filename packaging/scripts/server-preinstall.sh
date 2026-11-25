#!/bin/sh
# Runs before the server package's files are unpacked: the config file is
# owned by the tripvex group, so the account must exist first.
set -e
if ! getent passwd tripvex >/dev/null 2>&1; then
    if command -v useradd >/dev/null 2>&1; then
        useradd --system --user-group --no-create-home --home-dir /var/lib/tripvex-server \
            --shell /usr/sbin/nologin --comment "Tripvex server" tripvex
    else
        adduser --system --group --no-create-home --home /var/lib/tripvex-server \
            --shell /usr/sbin/nologin tripvex
    fi
fi
exit 0
