#!/bin/bash
# pair-move.sh check|out|back   as root, on one Linux or macOS lab host.
# out needs /tmp/pair/{urls,token,ca.pem}; urls holds: "https://A:8443", "https://B:8443"
set -u; umask 077; export LC_ALL=C PATH="$PATH:/sbin:/usr/sbin:/usr/local/sbin"
S=/var/lib/tripvex; P=/tmp/pair; K=/opt/tvx/aside; GW=10.77.0.1
die(){ echo "$(uname -n): $*" >&2; exit 1; }
running(){ pgrep -x tripvex-agent >/dev/null; }
gone(){ for _ in $(seq 1 60); do running || return 0; sleep 1; done; return 1; }
if [ "$(uname)" = Darwin ]; then
  C=/etc/tripvex/agent.toml; B=/usr/local/sbin/tripvex-agent; L=/var/log/tripvex-agent.log
  r=/var/root; H="$r/.aws/credentials.bak $r/.ssh/id_rsa.bak $r/db_backup_passwords.txt $r/.ssh/config.bak $r/.git-credentials.bak $r/.config/prod-db.env.bak $r/.aws/credentials.old"
  F="opt/tvx/canary1 opt/tvx/canary2 opt/tvx/canary3 opt/tvx/canary4"; D=""
  stop(){ launchctl bootout system/com.tripvex.agent; gone; }          # TERM: a clean stop
  start(){ : > $L; launchctl bootstrap system /Library/LaunchDaemons/com.tripvex.agent.plist; sleep 8; running; }
else
  C=/opt/tvx/agent.toml; B=/opt/tvx/tripvex-agent; L=/opt/tvx/agent.log; H=/root/honey
  F="etc/passwd etc/shadow etc/group etc/gshadow etc/subuid etc/subgid etc/sudoers etc/ssh/sshd_config etc/crontab etc/rc.local etc/profile etc/bash.bashrc etc/bashrc etc/ld.so.preload etc/security/faillock.conf etc/rsyslog.conf root/.tvx-watched root/.tvx-canary"
  D="etc/sudoers.d etc/ssh/sshd_config.d etc/pam.d etc/authselect etc/cron.d etc/systemd/system etc/init.d etc/rc.d etc/profile.d var/spool/cron"
  stop(){ pkill -TERM -x tripvex-agent; gone; }                         # never -KILL
  start(){ setsid $B run --config $C >$L 2>&1 </dev/null & sleep 8; running; }
fi
A=/root/.ssh/authorized_keys                                            # a link into /etc/pve on pve9: by content
isolated(){ grep -q '"isolation":\["' $S/state.json; }
fenced(){ iptables -S TRIPVEX_ISOLATE || nft list table inet tripvex_isolate; } >/dev/null 2>&1
entries(){ (cd / && for d in $D; do [ -d $d ] && [ ! -L $d ] && find $d; done; [ -z "$D" ] || find home -mindepth 1 -maxdepth 1) 2>/dev/null | sort; }
there(){ (cd / && for p in $F $D home/*/.ssh/authorized_keys; do { [ -e "$p" ] || [ -L "$p" ]; } && echo "$p"; done); }
preflight(){ [ -s /etc/tvx/segip ] || [ -e /opt/tvx/canary1 ] || die "not a lab host"; [ -e $K ] && die "already moved"; running || die "agent not running"
  isolated && die "ISOLATED: release it first, or leave it out"
  grep -q '^action = "isolate"' $C || die "not armed as the lab leaves it (scenario 18 interrupted?)"
  grep -Eq '^dry_run = true|^\[allow\]' $C && die "leftover dry_run or [allow] in $C"
  echo "$(uname -n): ok, returns to: $(grep '^urls' $C)"; }
case "${1:-}" in
check) preflight ;;
out) trap 'rm -rf "${P:?}"' EXIT; preflight; for f in urls token ca.pem; do [ -s $P/$f ] || die "no $P/$f"; done
  [ "$(uname)" = Darwin ] || ip route | grep -q '^default' || ip route add default via $GW
  stop || { gone && start; die "did not stop in time: it stays on its old server"; }
  mkdir -m 700 $K; entries > $K/entries; there > $K/list; tar -C / -cpf $K/files.tar -T $K/list || { rm -rf "${K:?}"; start; die "tar failed: nothing was moved, the old agent runs again"; }
  [ -n "$D" ] && [ -e $A ] && cat $A > $K/root_keys
  sync                                                                  # or a reset could leave the renames and an empty record
  for x in $C $S $H; do [ -e $x ] && mv $x $x.prod; done                # renames in place keep the decoys' access times
  install -m 644 $P/ca.pem ${C%/*}/ca-pair.pem
  U="$(cat $P/urls)" T="$(cat $P/token)" CA="${C%/*}/ca-pair.pem" awk '/^ca_file = /{next} /^urls = /{$0="urls = [" ENVIRON["U"] "]"}
    /^token = /{$0="token = \"" ENVIRON["T"] "\"\nca_file = \"" ENVIRON["CA"] "\""} {print}' $C.prod > $C
  rm -rf $P; start || die "pair agent did not start: see $L"; echo "$(uname -n): moved" ;;
back)
  if [ ! -e $K ] && [ ! -e $C.prod ]; then
    running || die "nothing is set aside, and no agent runs"
    echo "$(uname -n): already back on $(grep '^urls' $C)"; exit 0; fi
  if [ ! -f $C ] || [ ! -e $C.prod ]; then                              # out was interrupted before it wrote the pair's config
    [ -e $S ] && [ -e $S.prod ] && die "both $S and $S.prod are there: look which is the old one"
    for x in $C $S $H; do [ ! -e $x.prod ] || [ -e $x ] || mv $x.prod $x; done; rm -rf "${K:?}" ${C%/*}/ca-pair.pem
    running || start || die "all is back, but the old agent did not start: see $L, then start it by hand"
    echo "$(uname -n): it had not left: on $(grep '^urls' $C)"; exit 0; fi
  [ -d $K ] && [ -d $S.prod ] || die "not all of it is set aside: look at $K and $S.prod"
  # What is not in the record is deleted below, so an empty one would cost /etc/passwd and every home directory.
  tar -tf $K/files.tar >/dev/null 2>&1 && { [ -z "$D" ] || { [ -s $K/entries ] && grep -qx etc/passwd $K/list; }; } || die "the record in $K is damaged: nothing was changed"
  if [ -f $C ]; then $B release --yes --config $C; running && { stop || die "did not stop"; }; fi
  [ -f $S/state.json ] && isolated && die "still isolated"; fenced && die "isolation rules still there"
  if [ -n "$D" ]; then                                                  # leftovers go BEFORE the old agent starts
    pkill -f '[t]vxhelp'
    entries | comm -13 $K/entries - | sort -r | while IFS= read -r p; do rm -rf "/${p:?}"; done
    for p in $F; do grep -qx "$p" $K/list || rm -f "/$p"; done
  fi
  tar -C / -xpf $K/files.tar || die "tar"
  if [ -n "$D" ]; then
    if [ -f $K/root_keys ]; then cmp -s $K/root_keys $A || cat $K/root_keys > $A; else rm -f $A; fi
    command -v restorecon >/dev/null && restorecon -RF /etc /root/.ssh /var/spool/cron /root/.tvx-* 2>/dev/null
    systemctl daemon-reload 2>/dev/null
    q="$(command -v sshd)" && "$q" -t && for s in sshd ssh rsyslog; do systemctl restart $s 2>/dev/null || service $s restart 2>/dev/null; done
  fi
  rm -rf $S ${C%/*}/ca-pair.pem; for x in $H; do rm -rf $x; done
  for x in $C $S $H; do [ -e $x.prod ] && mv $x.prod $x; done; sync; rm -rf "${K:?}"   # all is back in its place, on the disk too: nothing to repeat
  start || die "all is back, but the old agent did not start: see $L, then start it by hand"; sleep 12
  awk '/heartbeat failed/{b=1} /server reachable again/{b=0} END{exit !b}' $L && die "back, but not reporting (it goes on trying): see $L"
  echo "$(uname -n): back on $(grep '^urls' $C)" ;;
*) die "check|out|back" ;;
esac
