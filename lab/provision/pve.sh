#!/bin/bash
# Turns a Debian 13 VM into a Proxmox VE 9 node with one small container, the
# way https://pve.proxmox.com/wiki/Install_Proxmox_VE_on_Debian_13_Trixie does.
# Run by `labctl provision` as root, before target.sh; labctl restarts the VM
# after stages 1 and 2. Needs the internet (the NAT is on while provisioning).
#
# args: <stage 1|2|3> <name> <ip> <gateway> <dns> <container ip>
set -euo pipefail
STAGE="$1"; NAME="$2"; IP="$3"; GW="$4"; DNS="$5"; CTIP="$6"
FQDN="$NAME.lab.example.com"
KEY=/usr/share/keyrings/proxmox-archive-keyring.gpg
KEY_SHA256=136673be77aba35dcce385b28737689ad64fd785a797e57897589aed08db6e45   # from the page above

die() { echo "pve.sh stage $STAGE: $*" >&2; exit 1; }
apt_() { DEBIAN_FRONTEND=noninteractive apt-get -y -q -o DPkg::Lock::Timeout=300 \
           -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@" >/dev/null; }
pve_up() { local s; for s in pve-cluster pvedaemon pveproxy; do systemctl is-active -q "$s" || return 1; done; }
quorate() { case "$(pvecm status 2>/dev/null)" in *Quorate:*Yes*) return 0 ;; esac; return 1; }

case "$STAGE" in
1)
  free="$(df --output=avail -BG / | tail -1 | tr -dc 0-9)"
  [ "$free" -ge 8 ] || die "only $free GB free on /; Proxmox VE and a container need about 8"
  # Proxmox's cluster file system does not start unless the host name resolves to
  # an address other than loopback; common.sh and Debian map it to 127.0.1.1.
  sed -i "/[[:space:]]$NAME\([[:space:]]\|\$\)/d" /etc/hosts
  echo "$IP $FQDN $NAME" >> /etc/hosts
  [ "$(hostname --ip-address)" = "$IP" ] || die "the host name resolves to $(hostname --ip-address), not to $IP"

  apt_ update; apt_ install wget ca-certificates
  wget -q -O "$KEY.new" https://enterprise.proxmox.com/debian/proxmox-archive-keyring-trixie.gpg || die "could not fetch Proxmox's key"
  echo "$KEY_SHA256  $KEY.new" | sha256sum -c --quiet - || { rm -f "$KEY.new"; die "Proxmox's key is not the expected one"; }
  mv -f "$KEY.new" "$KEY"
  cat > /etc/apt/sources.list.d/proxmox.sources <<SRC
Types: deb
URIs: http://download.proxmox.com/debian/pve
Suites: trixie
Components: pve-no-subscription
Signed-By: $KEY
SRC
  apt_ update; apt_ full-upgrade
  # (its recommended GRUB packages would replace the cloud image's own)
  apt_ install --no-install-recommends proxmox-default-kernel
  echo "$NAME: Proxmox's kernel is installed"
  ;;
2)
  case "$(uname -r)" in *-pve) ;; *) die "the VM started $(uname -r), not Proxmox's kernel" ;; esac
  # The segment's adapter, by its MAC as in common.sh; never the bridge itself.
  NIC=""
  for d in /sys/class/net/*; do
    [ -e "$d/device" ] && case "$(cat "$d/address")" in 52:54:00:77:*) NIC="${d##*/}" ;; esac
  done
  [ -n "$NIC" ] || die "no network adapter of the lab segment"

  printf 'postfix postfix/main_mailer_type select Local only\npostfix postfix/mailname string %s\n' "$FQDN" | debconf-set-selections
  apt_ install proxmox-ve postfix open-iscsi chrony ifupdown2
  # The packages add the subscribers' source, which makes every later update fail.
  for f in /etc/apt/sources.list.d/*.sources; do
    if grep -q 'enterprise\.proxmox\.com' "$f" && ! grep -q '^Enabled:' "$f"; then sed -i '/^Types:/a Enabled: no' "$f"; fi
  done
  # Debian's kernels, or the next boot may pick one (the cloud image has its own flavour).
  apt_ remove linux-image-amd64 linux-image-cloud-amd64 'linux-image-6.12*' os-prober
  update-grub 2>/dev/null

  # From the next boot ifupdown2 runs the network, with the address on a bridge.
  cat > /etc/network/interfaces <<NET
auto lo
iface lo inet loopback

iface $NIC inet manual

auto vmbr0
iface vmbr0 inet static
    address $IP/24
    gateway $GW
    bridge-ports $NIC
    bridge-stp off
    bridge-fd 0
NET
  # Proxmox's packages leave a file of their own, which pvenetcommit.service
  # puts in place of ours at the next boot.
  rm -f /etc/network/interfaces.new
  printf 'network: {config: disabled}\nmanage_etc_hosts: false\n' > /etc/cloud/cloud.cfg.d/99-tvx-pve.cfg
  rm -f /etc/netplan/*.yaml
  for u in systemd-networkd.socket systemd-networkd.service systemd-networkd-wait-online.service systemd-resolved.service; do
    systemctl disable "$u" >/dev/null 2>&1 || true
    systemctl mask "$u" >/dev/null 2>&1 || true   # (still running until the restart)
  done
  rm -f /etc/resolv.conf; echo "nameserver $DNS" > /etc/resolv.conf
  systemctl enable networking.service >/dev/null 2>&1
  echo "$NAME: Proxmox VE is installed ($NIC -> vmbr0 at the next boot)"
  ;;
3)
  ip -4 addr show dev vmbr0 | grep -q " $IP/" || die "vmbr0 does not have $IP"
  for _ in $(seq 1 60); do pve_up && break; sleep 2; done
  pve_up || die "Proxmox's services are not running"

  # One small container, for what the agent makes of a guest. It shares the
  # host's kernel, so it needs no nested virtualisation.
  if ! pct status 101 >/dev/null 2>&1; then
    pveam update >/dev/null || die "could not fetch the list of container templates"
    T="$(pveam available --section system | grep -oE 'alpine-[0-9.]+-default_[0-9]+_amd64\.tar\.[a-z]+' | sort -V | tail -1 || true)"
    [ -n "$T" ] || die "no Alpine template on offer"
    pveam download local "$T" >/dev/null || die "could not download $T"
    pct create 101 "local:vztmpl/$T" --hostname ct101 --memory 256 --rootfs local:1 --unprivileged 1 --onboot 1 \
      --nameserver "$DNS" --net0 "name=eth0,bridge=vmbr0,ip=$CTIP/24,gw=$GW" >/dev/null || die "could not create the container"
  fi
  [ "$(pct status 101)" = "status: running" ] || pct start 101
  sleep 5
  # This is also the proof that the container reaches the network with its own
  # MAC address (hv.ps1 create ... nested=1).
  pct exec 101 -- sh -c 'apk add --no-cache nginx >/dev/null && rc-update add nginx default >/dev/null && rc-service nginx restart >/dev/null' \
    || die "the container cannot reach the internet, or nginx did not start in it"

  # A cluster of one: only a node with a corosync.conf can lose its quorum, which
  # changes the mode of root's authorized_keys (scenario 90 stops corosync).
  if [ ! -f /etc/pve/corosync.conf ]; then pvecm create tvxlab >/dev/null || die "pvecm create failed"; fi
  for _ in $(seq 1 30); do quorate && break; sleep 2; done
  quorate || die "the cluster of one has no quorum"

  # What the agent's Proxmox handling depends on.
  [ "$(findmnt -n -o FSTYPE /etc/pve)" = fuse ] || die "/etc/pve is not a fuse mount"
  [ "$(readlink /root/.ssh/authorized_keys)" = /etc/pve/priv/authorized_keys ] || die "root's authorized_keys is not Proxmox's link"
  touch /etc/tvx/pve-ready
  echo "$NAME: $(pveversion), container 101 at $CTIP"
  ;;
*) die "unknown stage" ;;
esac
