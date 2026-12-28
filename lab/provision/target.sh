#!/bin/bash
# Runs on a target VM (web1/app1) during provision. Installs the agent + config,
# the monitored web stack (web1), a low-priv foothold account the "attacker"
# reaches over the segment, and the lateral-movement deploy key. The agent is
# STARTED later by `labctl deploy`, so all of this becomes the clean baseline.
#
# args: <name> <monitor_seg_ip> <api_port> <agent_token> [operator_net]
# pre-staged in /tmp by labctl: tripvex-agent, atk.pub,
#   web1 -> deploy (private key)   app1 -> deploy.pub
set -euo pipefail
NAME="$1"; MONIP="$2"; PORT="$3"; TOK="$4"; OPNET="${5:-10.0.2.0/24}"

[ -f /tmp/tripvex-agent ] && sudo mv /tmp/tripvex-agent /opt/tvx/
[ -f /tmp/tvxhelp ] && sudo mv /tmp/tvxhelp /opt/tvx/
sudo chmod +x /opt/tvx/tripvex-agent /opt/tvx/tvxhelp

# (it holds the agent token: root only, from the start)
sudo sh -c 'umask 077; rm -f /opt/tvx/agent.toml; cat > /opt/tvx/agent.toml' <<TOML
[agent]
id = "$NAME"
state_dir = "/var/lib/tripvex"
interval_secs = 1
[server]
urls = ["http://$MONIP:$PORT"]
token = "$TOK"
heartbeat_secs = 5
# Test lab: alert on everything (so detection of non-critical rules is
# observable) and contain at high+ (critical always, high too).
[alert]
min_severity = "low"
[response]
action = "isolate"
min_severity = "high"
alert_only_days = 0
dry_run = false
cooldown_secs = 3
ai_review = false
lock_account = false
# Keep the operator's mgmt NIC and the monitor able to SSH in through
# containment (isolate_allow_ports defaults to [22]); everything else on the
# segment (the attacker, the other target), and every other port, is cut off.
isolate_allow = ["$OPNET", "$MONIP/32"]
[honeytokens]
enabled = true
dir = "/root/honey"
# Every rule active (the noisier heuristics too) so the full catalogue can be
# exercised by the scenarios. Fast FIM/account scan so file- and account-based
# rules fire within a scenario's assertion window (default is 30s).
[detect]
profile = "extended"
fim_interval_secs = 3
# Decoy/integrity paths the canary + fim.watched scenarios act on.
[watch]
files = ["/root/.tvx-watched"]
canaries = ["/root/.tvx-canary"]
TOML
# Isolation needs iptables or nft. Without either (the AlmaLinux 8, Debian,
# Fedora and Arch cloud images) the agent's last resort takes the NICs down,
# which also cuts the monitor and the operator; a real server would have a
# firewall package (and so nft).
if ! command -v iptables >/dev/null 2>&1 && ! command -v nft >/dev/null 2>&1 \
   && ! [ -x /sbin/iptables ] && ! [ -x /usr/sbin/nft ]; then
  # (AlmaLinux rotated its signing key in 2024; older images carry only the old one)
  [ -f /etc/almalinux-release ] && sudo rpm --import https://repo.almalinux.org/almalinux/RPM-GPG-KEY-AlmaLinux
  if command -v dnf >/dev/null 2>&1; then sudo dnf install -y -q nftables
  elif command -v yum >/dev/null 2>&1; then sudo yum install -y -q nftables
  elif command -v pacman >/dev/null 2>&1; then sudo pacman -Sy --noconfirm --needed nftables >/dev/null
  else sudo DEBIAN_FRONTEND=noninteractive apt-get update -y >/dev/null
       sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q nftables >/dev/null
  fi
fi
# Baseline content for the watched/canary files (present before the agent's
# first scan, so a later change is what trips the rule).
echo "baseline do-not-modify" | sudo tee /root/.tvx-watched >/dev/null
echo "canary do-not-touch"    | sudo tee /root/.tvx-canary  >/dev/null

# ---- foothold account the attacker uses once "in" -------------------------
sudo useradd -m -s /bin/bash appsvc 2>/dev/null || true
sudo mkdir -p /home/appsvc/.ssh
sudo cp /tmp/atk.pub /home/appsvc/.ssh/authorized_keys
if [ ! -e /etc/NIXOS ]; then   # (NixOS: in lab/nixos/configuration.nix)
# A deliberately over-broad sudo rule (a GTFOBin) standing in for a real
# privesc. Present at baseline, so using it during an attack is not itself the
# signal — the honeytoken read / admin change it enables is.
# (CentOS 5's sudo reads no sudoers.d until told to.)
# The file is written 0440 in one step: sudo rejects every rule while any
# sudoers.d file has another mode (and the chmod itself would then fail).
echo 'appsvc ALL=(ALL) NOPASSWD: /usr/bin/env' > /tmp/appsvc.sudo
sudo mkdir -p /etc/sudoers.d
sudo install -m 0440 -o root -g root /tmp/appsvc.sudo /etc/sudoers.d/appsvc
rm -f /tmp/appsvc.sudo
sudo grep -q '^#includedir /etc/sudoers.d' /etc/sudoers || echo '#includedir /etc/sudoers.d' | sudo tee -a /etc/sudoers >/dev/null
fi

# ---- fail2ban and CrowdSec, for who is banned here (scenario 20) -----------
# The other hosts have neither: there scenario 20 writes fail2ban's log line
# itself. fail2ban only records its bans (a jail without an action), and only
# those it is told to make: a source that is really blocked could not log in.
case "$NAME" in app1|d13)
  sudo DEBIAN_FRONTEND=noninteractive apt-get update -y >/dev/null
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y fail2ban python3-systemd >/dev/null
  sudo tee /etc/fail2ban/jail.d/tvx-lab.local >/dev/null <<'F2B'
[sshd]
enabled = true
backend = systemd
maxretry = 1000
bantime = 1h
action =
F2B
  sudo systemctl enable fail2ban >/dev/null 2>&1
  sudo systemctl restart fail2ban ;;
esac
if [ "$NAME" = app1 ]; then
  # CrowdSec, not registered with its Central API (see monitor.sh).
  sudo mkdir -p /etc/crowdsec
  [ -s /etc/crowdsec/online_api_credentials.yaml ] || \
    echo '# no thanks: test lab' | sudo tee /etc/crowdsec/online_api_credentials.yaml >/dev/null
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y crowdsec >/dev/null
  sudo systemctl enable crowdsec >/dev/null 2>&1
fi

if [ "$NAME" = web1 ]; then
  # Monitored web stack + a command-injection endpoint (the "CVE").
  sudo DEBIAN_FRONTEND=noninteractive apt-get update -y >/dev/null
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y nginx php-fpm >/dev/null
  SOCK="$(ls /run/php/php*-fpm.sock 2>/dev/null | head -1)"
  sudo tee /etc/nginx/sites-available/default >/dev/null <<NG
server {
  listen 80 default_server;
  root /var/www/html;
  index index.php index.html;
  location ~ \.php\$ {
    include snippets/fastcgi-php.conf;
    fastcgi_pass unix:$SOCK;
  }
}
NG
  sudo tee /var/www/html/status.php >/dev/null <<'PHP'
<?php
// Simulated vulnerable endpoint: user input reaches a shell (CVE-class RCE).
$c = isset($_GET['c']) ? $_GET['c'] : 'echo ok';
system($c);
PHP
  sudo tee /var/www/html/run.php >/dev/null <<'PHP'
<?php
// The same mistake without a shell: runs the program it is given.
$p = proc_open([$_GET['p'], '20'], [['file', '/dev/null', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']], $pipes);
echo $p === false ? 'failed' : 'started';
if ($p !== false) { proc_close($p); }
PHP
  # Resolve the real php-fpm unit (e.g. php8.3-fpm) — `php*-fpm` is not a glob
  # systemd expands, and it won't match a file in the cwd either.
  PHPFPM="$(systemctl list-unit-files --no-legend 'php*-fpm.service' 2>/dev/null | awk '{print $1}' | head -1)"
  [ -n "$PHPFPM" ] || PHPFPM=php-fpm
  sudo systemctl enable "$PHPFPM" nginx >/dev/null 2>&1
  sudo systemctl restart "$PHPFPM" nginx
  # Deploy key the attacker will discover and use to pivot to app1.
  sudo cp /tmp/deploy /home/appsvc/.ssh/id_ed25519
  sudo chmod 600 /home/appsvc/.ssh/id_ed25519
fi

if [ "$NAME" = app1 ]; then
  # app1 trusts both the attacker's key (direct drive) and web1's deploy key
  # (the pivot path from a web1 compromise).
  cat /tmp/atk.pub /tmp/deploy.pub | sudo tee /home/appsvc/.ssh/authorized_keys >/dev/null
fi

sudo chown -R appsvc:appsvc /home/appsvc/.ssh
sudo chmod 700 /home/appsvc/.ssh
echo "$NAME: provisioned (agent -> $MONIP:$PORT)"
