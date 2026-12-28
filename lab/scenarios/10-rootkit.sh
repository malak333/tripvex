#!/usr/bin/env bash
# Scenario 10 — rootkit-style tampering on web1.
#   - /etc/ld.so.preload hook   -> fim.ld_preload (critical)
#   - load a kernel module       -> kernel.module_loaded
#   - load and unload one at once -> kernel.module_loaded (kernel audit)
#   - modify a watched system binary -> fim.system_binary
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT="${TVX_TARGET:-web1}"; ASSERT_HOST="$TGT"
echo "[10] rootkit  ->  fim.ld_preload / kernel.module_loaded / fim.system_binary  ($TGT)"
EX="$(snapshot_incidents)"

SFX="$(date +%s)"
MODS="udf nf_conntrack_tftp ac97_bus nf_conntrack_ftp udp_tunnel 8021q"
op_sudo "$TGT" "
  echo '/tmp/evil$SFX.so' > /etc/ld.so.preload
  # load the first candidate NOT already loaded, so each run is a fresh load
  # event (reloading the same module can net out within one scan interval)
  for m in $MODS; do lsmod | grep -q \"^\$m \" || { modprobe \$m 2>/dev/null && { echo \"loaded \$m\"; break; }; }; done
  L=\$(readlink -f \$(command -v ls)); cp -a \$L \$L.bak 2>/dev/null; printf '\n#tampered $SFX\n' >> \$L
" 2>/dev/null || true
echo "  on-host: wrote ld.so.preload, loaded a kernel module, modified /usr/bin/ls"

R=0
assert_fired "rootkit/ld_preload"    fim.ld_preload       "$EX" || R=1
assert_fired "rootkit/kmod"          kernel.module_loaded "$EX" || R=1
if is_nixos "$TGT"; then
  skip "rootkit/system_binary" "NixOS keeps its programs in the read-only store, which the agent does not watch"
else
  assert_fired "rootkit/system_binary" fim.system_binary    "$EX" || R=1
fi

# A module loaded and unloaded at once, gone before the list is read: only
# kernel audit (Linux) sees it.
if audit_blocked "$TGT"; then
  skip "rootkit/kmod_blink" "$AUDIT_BLOCKED_WHY"
else
  EX="$(snapshot_incidents)"
  op_sudo "$TGT" "for m in $MODS; do lsmod | grep -q \"^\$m \" || { modprobe \$m 2>/dev/null && modprobe -r \$m && { echo \"blinked \$m\"; break; }; }; done" 2>/dev/null || true
  assert_fired "rootkit/kmod_blink"    kernel.module_loaded "$EX" || R=1
fi
lab_release "$TGT"
# restore ls and unload the candidate modules so the pool resets for next run
op_sudo "$TGT" "rm -f /etc/ld.so.preload; L=\$(readlink -f \$(command -v ls)); [ -f \$L.bak ] && mv -f \$L.bak \$L; for m in $MODS; do modprobe -r \$m 2>/dev/null; done" 2>/dev/null || true
exit $R
