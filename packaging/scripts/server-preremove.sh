#!/bin/sh
set -e
case "$1" in
    remove|purge|0) ;;
    *) exit 0 ;;
esac
command -v systemctl >/dev/null 2>&1 || exit 0
systemctl disable --now tripvex-server >/dev/null 2>&1 || true
exit 0
