#!/bin/bash
# Faults on this machine, and their way back. As root: tvx-fault <what> [...]
#   cut <address,...>   drop everything to and from these addresses, connections
#                       that are open included (a new cloud firewall rule leaves
#                       those alone); undone by itself after 15 minutes
#   cut-clients         the same for port 8443
#   uncut               take both back
#   freeze|thaw server|postgres|patroni|etcd    SIGSTOP / SIGCONT
#   kill server|postgres|patroni|etcd           SIGKILL
#   power-off           at once, nothing is written or announced
set -u
[ -e /etc/etcd/tls/node.pem ] || { echo "this is not a machine of the pair" >&2; exit 2; }
pids() {
  case "$1" in
    server) pgrep -x tripvex-server ;;
    postgres) pgrep -u postgres -x postgres ;;
    patroni) pgrep -u postgres -f '[p]atroni /etc/patroni' ;;
    etcd) pgrep -x etcd ;;
    *) echo "no such process: $1" >&2; exit 2 ;;
  esac
}
table() {
  nft delete table inet tvxcut 2>/dev/null; systemctl stop 'tvx-uncut-*.timer' 2>/dev/null
  # The way back first: a cut without it would stay.
  systemd-run --quiet --collect --on-active=15min --unit "tvx-uncut-$$" /usr/sbin/nft delete table inet tvxcut </dev/null && nft -f -
}
case "${1:-}" in
  cut) table <<N
table inet tvxcut {
  chain in  { type filter hook input  priority -300; policy accept; ip saddr { $2 } drop; }
  chain out { type filter hook output priority -300; policy accept; ip daddr { $2 } drop; }
}
N
  ;;
  cut-clients) table <<N
table inet tvxcut {
  chain in  { type filter hook input  priority -300; policy accept; iif != lo tcp dport 8443 drop; }
  chain out { type filter hook output priority -300; policy accept; oif != lo tcp sport 8443 drop; }
}
N
  ;;
  uncut) nft delete table inet tvxcut 2>/dev/null; systemctl stop 'tvx-uncut-*.timer' 2>/dev/null; true ;;
  freeze) p=$(pids "$2"); [ -n "$p" ] && kill -STOP $p ;;
  thaw) p=$(pids "$2"); [ -n "$p" ] && kill -CONT $p ;;
  kill) p=$(pids "$2"); [ -n "$p" ] && kill -KILL $p ;;
  power-off)
    # In a container this would switch off the machine under it.
    ! systemd-detect-virt -cq || { echo "not in a container" >&2; exit 2; }
    echo 1 > /proc/sys/kernel/sysrq; echo o > /proc/sysrq-trigger ;;
  *) sed -n '2,11p' "$0"; exit 2 ;;
esac
