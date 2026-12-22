#!/usr/bin/env bash
# centos6-image.sh <CentOS-6 GenericCloud.qcow2> <out.qcow2> <ip> <gw> <dns>
# Make the CentOS 6 cloud image a Hyper-V base for one lab VM (Linux host,
# root, qemu-nbd).
#
# Its cloud-init (0.7.5) reads no network-config, and the segment has no DHCP,
# so the address is baked in, as for CentOS 5: build one disk per VM. Users and
# keys still come from the seed ISO. 2.6.32 hands IDE disks to hv_storvsc on
# Hyper-V, so the initramfs must carry it: the cloud image's does.
#
#   sudo lab/hyperv/centos6-image.sh /root/vm/img/c6.qcow2 centos6.qcow2 10.77.0.56 10.77.0.1 1.1.1.1
#   qemu-img resize centos6.qcow2 20G
#   qemu-img convert -O vhdx -o subformat=dynamic centos6.qcow2 centos6.vhdx
set -eu
src="$1" out="$2" ip="$3" gw="$4" dns="$5"
dev=/dev/nbd0; mnt="$(mktemp -d)"
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
qemu-img convert -O qcow2 "$src" "$out"
rmmod nbd 2>/dev/null || true
modprobe nbd max_part=8
qemu-nbd -c "$dev" "$out"
cleanup(){ sync; umount -R "$mnt" 2>/dev/null || true; qemu-nbd -d "$dev" >/dev/null; rmdir "$mnt"; }
trap cleanup EXIT
sleep 2

root="$(lsblk -lnbpo NAME,FSTYPE,SIZE "$dev" | awk '$2 ~ /^ext[34]$/ {print $3, $1}' | sort -n | tail -1 | cut -d' ' -f2)"
[ -n "$root" ] || { echo "no root file system found in $out" >&2; exit 1; }
mount "$root" "$mnt"

# The stock initramfs carries every driver (el6 dracut is not host-only).
# It cannot be rebuilt here anyway: el6 binaries need vsyscall emulation,
# which current kernels lack, so they crash in a chroot.
for i in "$mnt"/boot/initramfs-*.img; do
  for m in hv_vmbus hv_storvsc ata_piix; do
    zcat "$i" | grep -aq "/$m\.ko" || { echo "$i lacks $m: it will not boot on Hyper-V" >&2; exit 1; }
  done
done
ls "$mnt"/lib/modules/*/kernel/drivers/net/hyperv/hv_netvsc.ko >/dev/null || { echo "no hv_netvsc in $out" >&2; exit 1; }

cat > "$mnt/etc/sysconfig/network-scripts/ifcfg-eth0" <<IF
DEVICE=eth0
BOOTPROTO=none
ONBOOT=yes
IPADDR=$ip
NETMASK=255.255.255.0
GATEWAY=$gw
DNS1=$dns
NM_CONTROLLED=no
IF
# A MAC from the image build would rename the Hyper-V adapter to eth1.
rm -f "$mnt/etc/udev/rules.d/70-persistent-net.rules"
# The operator runs sudo over ssh without a terminal; no reverse DNS on the segment.
sed -i 's/^Defaults[[:space:]]*requiretty/#&/' "$mnt/etc/sudoers"
grep -q '^UseDNS no' "$mnt/etc/ssh/sshd_config" || echo 'UseDNS no' >> "$mnt/etc/ssh/sshd_config"
echo "$out ready: $ip via $gw"
