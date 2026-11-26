#!/bin/bash
# Runs on every VM during the provision boot. Installs a systemd oneshot that
# assigns this host's static segment IP on each boot by finding the NIC whose
# MAC carries the lab's segment OUI. (We avoid cloud-init netplan: matching by
# MAC + set-name breaks the primary NIC on arm64 virt.)
set -euo pipefail
SEGIP="$1"

sudo mkdir -p /etc/tvx /opt/tvx
echo "$SEGIP" | sudo tee /etc/tvx/segip >/dev/null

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
