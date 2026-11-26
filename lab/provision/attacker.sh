#!/bin/bash
# Runs on the attacker VM during provision. Installs a small, standard
# offensive toolset (recon + a listener) and the keys used to reach the
# footholds over the segment. No autonomous/LLM pentest frameworks are used:
# scenarios reproduce the post-exploitation SIGNAL, which is what Tripvex
# detects. pre-staged in /tmp by labctl: atk (private key).
set -euo pipefail

sudo DEBIAN_FRONTEND=noninteractive apt-get update -y >/dev/null
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y nmap sshpass netcat-openbsd curl >/dev/null

mkdir -p "$HOME/.ssh"
cp /tmp/atk "$HOME/.ssh/atk"
chmod 600 "$HOME/.ssh/atk"
echo "attacker: provisioned (nmap/nc/curl/sshpass + foothold key)"
