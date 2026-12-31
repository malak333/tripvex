#!/bin/sh
# Runs before the agent package is removed. deb passes "remove"/"upgrade",
# rpm passes the number of versions left (0 = erase).
set -e
case "$1" in
    remove|purge|0) ;;
    *) exit 0 ;;
esac
command -v systemctl >/dev/null 2>&1 || exit 0
# A clean stop is announced to the server, so removal does not look like
# the agent being killed.
systemctl disable --now tripvex-agent >/dev/null 2>&1 || true
# So that installing it again starts it again.
: > /var/lib/tripvex/.package-removed 2>/dev/null || true
# An isolated host must not stay cut off with no tool left to undo it. The
# accounts locked as compromised stay locked: that is for a person to decide.
/usr/sbin/tripvex-agent release --keep-accounts --yes 2>/dev/null | grep -E "account '|could not" || true
# Take the planted decoy credentials back out, so nothing that looks like a
# real secret is left behind.
/usr/sbin/tripvex-agent uninstall >/dev/null 2>&1 || true
exit 0
