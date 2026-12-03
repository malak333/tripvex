#!/usr/bin/env bash
# centos5-image.sh — build a CentOS 5.11 x86_64 disk for the Hyper-V lab.
#
#   centos5-image.sh <out.qcow2> <name> <ip> <gateway> <dns> <pubkey-file>
#
# CentOS 5 has no cloud image, so this runs a kickstart install in QEMU (KVM
# when /dev/kvm is there, emulated otherwise: about 15 minutes on Apple
# silicon). The installer comes from vault.centos.org, which serves HTTPS
# only; the 2007 installer cannot speak modern TLS, so a small local relay
# serves it over HTTP (passing Range through: anaconda fails without it).
#
# The result boots on Hyper-V Generation 1 with a *legacy* network adapter
# (DEC 21140, the tulip driver), with <ip>/24 set statically, user `lab`
# (passwordless sudo, <pubkey-file> for ssh) and no root password.
set -euo pipefail
OUT="$1"; NAME="$2"; IP="$3"; GW="$4"; DNS="$5"; PUB="$(cat "$6")"
VAULT=https://vault.centos.org/5.11/os/x86_64
PORT="${RELAY_PORT:-8089}"
TMP="$(mktemp -d)"; trap 'kill $RELAY 2>/dev/null; rm -rf "$TMP"' EXIT

curl -fsSL -o "$TMP/vmlinuz" "$VAULT/images/pxeboot/vmlinuz"
curl -fsSL -o "$TMP/initrd.img" "$VAULT/images/pxeboot/initrd.img"

cat > "$TMP/ks.cfg" <<KS
install
text
url --url http://10.0.2.2:$PORT/os
lang en_US.UTF-8
keyboard us
network --device eth0 --bootproto dhcp
rootpw --iscrypted \$1\$tvxlab\$lockedlockedlockedlock
firewall --disabled
selinux --disabled
authconfig --enableshadow --enablemd5
timezone --utc UTC
bootloader --location=mbr --append="console=tty0 console=ttyS0,115200 clocksource=acpi_pm"
zerombr
clearpart --all --initlabel
part /boot --fstype ext3 --size=200
part swap --size=512
part / --fstype ext3 --size=1 --grow
skipx
poweroff

%packages --nobase
@core
openssh-server
openssh-clients
sudo
curl
vixie-cron
iptables
which
psmisc

%post
useradd -m -s /bin/bash lab
mkdir -p /home/lab/.ssh
echo '$PUB' > /home/lab/.ssh/authorized_keys
chmod 700 /home/lab/.ssh; chmod 600 /home/lab/.ssh/authorized_keys; chown -R lab:lab /home/lab/.ssh
echo 'lab ALL=(ALL) NOPASSWD: ALL' >> /etc/sudoers
sed -i 's/^Defaults[[:space:]]*requiretty/#&/' /etc/sudoers
cat > /etc/sysconfig/network-scripts/ifcfg-eth0 <<EOF
DEVICE=eth0
BOOTPROTO=static
IPADDR=$IP
NETMASK=255.255.255.0
ONBOOT=yes
EOF
printf 'NETWORKING=yes\nHOSTNAME=$NAME\nGATEWAY=$GW\n' > /etc/sysconfig/network
echo 'nameserver $DNS' > /etc/resolv.conf
sed -i '/^alias eth0 /d' /etc/modprobe.conf; echo 'alias eth0 tulip' >> /etc/modprobe.conf
chkconfig kudzu off
echo 'UseDNS no' >> /etc/ssh/sshd_config
# 5.11's kernel hands Hyper-V IDE disks to its own hv_storvsc ("defer IDE disk to
# hyperv driver"), so the initrd must carry the Hyper-V drivers to find root.
KV=\$(rpm -q --qf '%{VERSION}-%{RELEASE}\n' kernel | tail -1); W=
for m in hv_vmbus hv_storvsc hv_netvsc; do modinfo -k \$KV \$m >/dev/null 2>&1 && W="\$W --with=\$m"; done
mkinitrd -f \$W /boot/initrd-\$KV.img \$KV
KS

cat > "$TMP/relay.py" <<'PY'
import http.server, shutil, sys, urllib.request
VAULT, KS = sys.argv[1], sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/ks.cfg":
            body = open(KS, "rb").read()
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body); return
        if not self.path.startswith("/os/"):
            self.send_error(404); return
        req = urllib.request.Request(VAULT + self.path[3:])
        if self.headers.get("Range"):
            req.add_header("Range", self.headers["Range"])
        try:
            r = urllib.request.urlopen(req, timeout=60)
        except urllib.error.HTTPError as e:
            self.send_error(e.code); return
        self.send_response(r.status)
        for h in ("Content-Length", "Content-Range", "Content-Type", "Last-Modified"):
            if r.headers.get(h):
                self.send_header(h, r.headers[h])
        self.end_headers()
        shutil.copyfileobj(r, self.wfile)
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("0.0.0.0", int(sys.argv[3])), H).serve_forever()
PY
python3 "$TMP/relay.py" "$VAULT" "$TMP/ks.cfg" "$PORT" & RELAY=$!
sleep 1

ACCEL=(-accel tcg); [ -w /dev/kvm ] && ACCEL=(-enable-kvm -cpu host)
qemu-img create -q -f qcow2 "$OUT" 8G
echo "installing CentOS 5.11 into $OUT (console: $OUT.console.log) ..."
timeout 3600 qemu-system-x86_64 "${ACCEL[@]}" -m 1024 -smp 2 \
  -drive file="$OUT",if=ide,format=qcow2 \
  -netdev user,id=n0 -device e1000,netdev=n0 \
  -kernel "$TMP/vmlinuz" -initrd "$TMP/initrd.img" \
  -append "ks=http://10.0.2.2:$PORT/ks.cfg ksdevice=eth0 text console=ttyS0,115200 noipv6" \
  -display none -serial file:"$OUT.console.log" -no-reboot
grep -q "Installing" "$OUT.console.log" || { echo "install did not run (see $OUT.console.log)" >&2; exit 1; }
echo "done: $OUT"
