#!/bin/bash
# The state of a macOS lab host's packet filter, network and agent, as
# key=value lines (run as root). args: <address> <port> of something outside
r="$(pfctl -sr 2>/dev/null; pfctl -sn 2>/dev/null)"
echo "outbound=$(grep -q '^block drop all' <<<"$r" && echo blocked || echo open)"
echo "peer=$(nc -z -G 3 -w 3 "$1" "$2" >/dev/null 2>&1 && echo yes || echo no)"
echo "rules=$(wc -l <<<"$r" | tr -d ' ')-$(shasum -a 256 <<<"$r" | cut -c1-12)"
echo "backup=no"   # nothing is saved: release loads /etc/pf.conf
echo "isolations=$(grep -c 'host isolated via' /var/log/tripvex-agent.log 2>/dev/null || true)"
echo "owner=$(stat -f '%Su:%Sg %Lp' /usr/local/sbin/tripvex-agent)"
