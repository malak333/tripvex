#!/bin/bash
# Runs on a target VM (web1/app1) during provision. Installs the agent + config,
# the monitored web stack (web1), a low-priv foothold account the "attacker"
# reaches over the segment, and the lateral-movement deploy key. The agent is
# STARTED later by `labctl deploy`, so all of this becomes the clean baseline.
#
# args: <name> <monitor_seg_ip> <api_port> <agent_token>
# pre-staged in /tmp by labctl: tripvex-agent, atk.pub,
#   web1 -> deploy (private key)   app1 -> deploy.pub
set -euo pipefail
NAME="$1"; MONIP="$2"; PORT="$3"; TOK="$4"

[ -f /tmp/tripvex-agent ] && sudo mv /tmp/tripvex-agent /opt/tvx/
sudo chmod +x /opt/tvx/tripvex-agent

sudo tee /opt/tvx/agent.toml >/dev/null <<TOML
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
# Keep the operator's mgmt NIC and the monitor reachable through containment;
# everything else on the segment (the attacker, the other target) is cut off.
isolate_allow = ["10.0.2.0/24", "$MONIP/32"]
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
# Baseline content for the watched/canary files (present before the agent's
# first scan, so a later change is what trips the rule).
echo "baseline do-not-modify" | sudo tee /root/.tvx-watched >/dev/null
echo "canary do-not-touch"    | sudo tee /root/.tvx-canary  >/dev/null

# ---- foothold account the attacker uses once "in" -------------------------
sudo useradd -m -s /bin/bash appsvc 2>/dev/null || true
sudo mkdir -p /home/appsvc/.ssh
sudo cp /tmp/atk.pub /home/appsvc/.ssh/authorized_keys
# A deliberately over-broad sudo rule (a GTFOBin) standing in for a real
# privesc. Present at baseline, so using it during an attack is not itself the
# signal — the honeytoken read / admin change it enables is.
echo 'appsvc ALL=(ALL) NOPASSWD: /usr/bin/env' | sudo tee /etc/sudoers.d/appsvc >/dev/null
sudo chmod 440 /etc/sudoers.d/appsvc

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
