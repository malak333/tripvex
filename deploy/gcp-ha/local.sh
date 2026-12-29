#!/usr/bin/env bash
# The same pair in containers on this machine, for rehearsing: the same three
# nodes, addresses, files and install.sh, with the distances between the
# regions added by netem. Needs Docker with privileged containers.
#   deploy/gcp-ha/local.sh up <tripvex-server for this CPU, Linux>
#   deploy/gcp-ha/local.sh lose a      as when a VM disappears: silence, then gone
#   deploy/gcp-ha/local.sh back a
#   deploy/gcp-ha/local.sh down
#   deploy/gcp-ha/local.sh image       only the containers' image (cases.py needs it for a pair in the cloud too)
# The servers are at https://127.0.0.1:18441 (a) and :18442 (b).
set -euo pipefail
export BACKEND=docker PAIR_DIR="${PAIR_DIR:-$HOME/tvx-rehearsal-local}"
# shellcheck source-path=SCRIPTDIR
. "$(dirname "$0")/lib.sh"
[ "$BACKEND" = docker ] || die "$PAIR_DIR/pair.env is not that of a local pair"
NET=tvxha IMG=tvxha-node
port_of() { case "$1" in a) echo 18441 ;; b) echo 18442 ;; esac; }
# One way, in milliseconds. Round trips: a-b 9, a-w 25, b-w 20.
delay() { case "$1$2" in ab|ba) echo 4.5 ;; aw|wa) echo 12.5 ;; bw|wb) echo 10 ;; esac; }
net() { docker exec -i "tvxha-net-$1" bash -c "$2"; }

image() {
  # (systemd hands over credentials through a mount that has to propagate. And
  # systemd-binfmt would clear Docker's own emulation of other processors.)
  docker build -q -t $IMG - <<D
FROM debian:13
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends systemd systemd-sysv dbus iproute2 procps python3 ca-certificates curl >/dev/null
COPY <<'I' /tmp/install.sh
$(cat "$HERE/node/install.sh")
I
RUN bash /tmp/install.sh packages a
RUN systemctl mask systemd-udevd systemd-logind getty.target systemd-modules-load systemd-binfmt proc-sys-fs-binfmt_misc.automount; systemctl disable etcd patroni postgresql || true
CMD ["/bin/sh", "-c", "mount --make-rshared / && exec /sbin/init"]
D
}
up() {
  local bin="$1" n m i pub
  mkdir -p "$PAIR_DIR"; chmod 700 "$PAIR_DIR"
  printf 'BACKEND=docker\nPUB_a=%s\nPUB_b=%s\nLAB_CIDRS=10.88.0.0/13\n' "$IP_a" "$IP_b" > "$PAIR_DIR/pair.env"
  image
  docker network inspect $NET >/dev/null 2>&1 || docker network create --subnet 10.88.0.0/13 --gateway 10.88.0.1 $NET >/dev/null
  for n in $NODES; do
    # The address belongs to a container of its own, so that it can fall
    # silent before the node is gone, as an address in a cloud does.
    pub=(); [ "$n" = w ] || pub=(-p "127.0.0.1:$(port_of "$n"):8443")
    docker run -d --name "tvxha-net-$n" --network $NET --ip "$(ip_of "$n")" ${pub[@]+"${pub[@]}"} --cap-add NET_ADMIN --entrypoint sleep $IMG infinity >/dev/null
    { echo 'tc qdisc add dev eth0 root handle 1: prio bands 4 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0'
      i=1; for m in $NODES; do [ "$m" != "$n" ] || continue; i=$((i + 1))
        echo "tc qdisc add dev eth0 parent 1:$i handle ${i}0: netem delay $(delay "$n" "$m")ms limit 100000"
        echo "tc filter add dev eth0 parent 1: protocol ip prio 1 u32 match ip dst $(ip_of "$m")/32 flowid 1:$i"
      done; } | net "$n" 'bash -e'
    start "$n"
  done
  for n in $NODES; do wait_for 60 "systemd on $n" on "$n" "systemctl is-system-running | grep -Eq 'running|degraded'"; done
  # An older version may be there for x86_64 only: Docker Desktop's emulation needs what the unit forbids.
  case "$(od -An -tx1 -j18 -N1 "$bin" | tr -d ' ')$(uname -m)" in
    3ex86_64|b7arm64|b7aarch64) ;;
    *) for n in a b; do on "$n" "mkdir -p /etc/systemd/system/tripvex-server.service.d; printf '[Service]\nProcSubset=all\nMemoryDenyWriteExecute=no\n' > /etc/systemd/system/tripvex-server.service.d/emulated.conf"; done ;;
  esac
  "$HERE/secrets.sh"; "$HERE/install.sh" "$bin"
}
start() {
  docker run -d --name "tvxha-$1" --network "container:tvxha-net-$1" --privileged --cgroupns private \
    --tmpfs /run --tmpfs /tmp --stop-signal SIGRTMIN+3 -v "tvxha-data-$1:/var/lib" $IMG >/dev/null
}
case "${1:-}" in
  up) up "${2:?the tripvex-server binary}" ;;
  image) image ;;
  lose)
    net "$2" 'nft -f -' <<'N'
table inet tvxlost {
  chain in  { type filter hook input  priority -400; policy drop; }
  chain out { type filter hook output priority -400; policy drop; }
}
N
    docker kill "tvxha-$2" >/dev/null ;;
  back)
    docker start "tvxha-$2" >/dev/null; net "$2" 'nft delete table inet tvxlost' ;;
  down)
    for n in $NODES; do docker rm -f "tvxha-$n" "tvxha-net-$n" >/dev/null 2>&1 || true; docker volume rm -f "tvxha-data-$n" >/dev/null 2>&1 || true; done
    docker network rm $NET >/dev/null 2>&1 || true
    echo "gone; keys and results stay in $PAIR_DIR" ;;
  *) sed -n '2,12p' "$0"; exit 2 ;;
esac
