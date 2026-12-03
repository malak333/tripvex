#!/usr/bin/env bash
# hv-ready.sh <image.qcow2> — make a Red Hat-family cloud image boot on Hyper-V
# Generation 1 (Linux host, root, qemu-nbd).
#
# Some cloud images (AlmaLinux 8.4's, for one) ship a host-only initramfs built
# for virtio: on Hyper-V's emulated IDE it finds no root disk and drops to the
# dracut emergency shell. This rebuilds every kernel's initramfs in the image
# without host-only mode and with the IDE and Hyper-V drivers added.
#
#   qemu-img convert -O qcow2 AlmaLinux-8-GenericCloud-8.4-*.qcow2 alma84.qcow2
#   sudo lab/hyperv/hv-ready.sh alma84.qcow2
#   qemu-img resize alma84.qcow2 20G
#   qemu-img convert -O vhdx -o subformat=dynamic alma84.qcow2 alma84.vhdx
set -eu
img="$1"; dev=/dev/nbd0; mnt="$(mktemp -d)"
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
rmmod nbd 2>/dev/null || true
modprobe nbd max_part=8
qemu-nbd -c "$dev" "$img"
cleanup(){ sync; umount -R "$mnt" 2>/dev/null || true; qemu-nbd -d "$dev" >/dev/null; rmdir "$mnt"; }
trap cleanup EXIT
sleep 2

# The root file system is the largest xfs/ext4 partition; /boot may be separate.
root="$(lsblk -lnbpo NAME,FSTYPE,SIZE "$dev" | awk '$2 ~ /^(xfs|ext4)$/ {print $3, $1}' | sort -n | tail -1 | cut -d' ' -f2)"
[ -n "$root" ] || { echo "no root file system found in $img" >&2; exit 1; }
mount "$root" "$mnt"
bootdev="$(awk '$2 == "/boot" {print $1}' "$mnt/etc/fstab")"
if [ -n "$bootdev" ]; then mount "$(blkid -o device -t "$bootdev" 2>/dev/null | grep "^$dev" | head -1)" "$mnt/boot"; fi
for d in dev proc sys; do mount --bind "/$d" "$mnt/$d"; done

for k in "$mnt"/lib/modules/*; do
  kv="$(basename "$k")"
  [ -f "$mnt/boot/vmlinuz-$kv" ] || continue
  echo "initramfs for $kv"
  chroot "$mnt" dracut -f --no-hostonly --add-drivers "ata_piix hv_vmbus hv_storvsc hv_netvsc" "/boot/initramfs-$kv.img" "$kv"
done
