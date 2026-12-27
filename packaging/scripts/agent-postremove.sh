#!/bin/sh
# Runs after the agent package is removed. Only `apt-get purge` takes the
# config along: dpkg does not know it as the package's.
set -e
[ "$1" = purge ] || exit 0
rm -f /etc/tripvex/agent.toml /etc/tripvex/agent.toml.dpkg-*
exit 0
