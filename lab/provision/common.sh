#!/bin/bash
# Runs on every VM during the provision boot. Installs a systemd oneshot that
# assigns this host's static segment IP on each boot by finding the NIC whose
# MAC carries the lab's segment OUI. (We avoid cloud-init netplan: matching by
# MAC + set-name breaks the primary NIC on arm64 virt.)
set -euo pipefail
SEGIP="$1"

sudo mkdir -p /etc/tvx /opt/tvx
echo "$SEGIP" | sudo tee /etc/tvx/segip >/dev/null
# NixOS: the address, sshd and sudo come from lab/nixos/configuration.nix. The
# secure_path below would leave sudo without a single program there.
if [ -e /etc/NIXOS ]; then echo "common: NixOS, nothing to set"; exit 0; fi
# CentOS 5's sudo resets PATH to /usr/bin:/bin (no secure_path), so `sudo useradd`
# and friends would not be found.
sudo grep -q '^Defaults[[:space:]]*secure_path' /etc/sudoers || \
  echo 'Defaults secure_path = /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' | sudo tee -a /etc/sudoers >/dev/null
# Tests run air-gapped: sshd's reverse lookup of every client (UseDNS, on by default on
# Red Hat) would time out against an unreachable resolver and stall each login.
if ! grep -q '^UseDNS no' /etc/ssh/sshd_config; then
  echo 'UseDNS no' | sudo tee -a /etc/ssh/sshd_config >/dev/null
  sudo systemctl restart sshd 2>/dev/null || sudo systemctl restart ssh 2>/dev/null \
    || sudo service sshd restart >/dev/null 2>&1 || true   # (Debian's unit is ssh)
fi
# Older images don't map their own hostname (sudo then warns on every call).
H="$(hostname)"
grep -qw "$H" /etc/hosts 2>/dev/null || echo "127.0.1.1 $H" | sudo tee -a /etc/hosts >/dev/null 2>&1
# Hyper-V guests get their segment address statically at first boot.
if /sbin/ip -4 addr 2>/dev/null | grep -q " $SEGIP/"; then
  echo "common: segment IP $SEGIP already set"; exit 0
fi

sudo tee /usr/local/sbin/tvx-segip.sh >/dev/null <<'EOS'
#!/bin/bash
SEGIP="$(cat /etc/tvx/segip)"
DEV=""
for a in /sys/class/net/*/address; do
  m="$(cat "$a")"; d="$(basename "$(dirname "$a")")"
  case "$m" in 52:54:00:77:*) DEV="$d" ;; esac
done
[ -n "$DEV" ] || { echo "tvx-segip: no segment NIC (OUI 52:54:00:77)"; exit 1; }
ip addr replace "$SEGIP/24" dev "$DEV"
ip link set "$DEV" up
EOS
sudo chmod +x /usr/local/sbin/tvx-segip.sh

sudo tee /etc/systemd/system/tvx-segip.service >/dev/null <<'EOU'
[Unit]
Description=Assign Tripvex lab segment IP
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/tvx-segip.sh
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
EOU

sudo systemctl daemon-reload
sudo systemctl enable tvx-segip.service >/dev/null 2>&1
sudo /usr/local/sbin/tvx-segip.sh
echo "common: segment IP $SEGIP assigned"
