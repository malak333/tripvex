#!/usr/bin/env bash
# Scenario 20 — a password is guessed from an address that tries many accounts,
# or that fail2ban or CrowdSec had banned (default host: app1, which has both).
#   A several accounts tried, then in, never banned  -> auth.guessed_login
#   B banned by fail2ban, too few guesses for a brute force, then in
#                                                    -> auth.guessed_login
#   C one person locked out who then gets it right   -> auth.login_from_banned,
#                                                       which alerts, no more
#   D colleagues behind one banned address who each mistype once and then get
#     in                                             -> never auth.guessed_login
#   E a key login from a banned address              -> neither rule
#   F as B, banned by CrowdSec                       -> auth.guessed_login
# Each case comes from an address of its own (ATK_POOL in lab/config), so that
# the failures and the ban of one do not count against the next.
#
# Hosts without fail2ban get its log line written for them: what is tested is
# what the agent makes of a ban, not fail2ban. Its jail in the lab does not
# block (provision/target.sh), as a source that is blocked cannot log in; in
# real life it comes back when the ban runs out.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT="${TVX_TARGET:-app1}"; ASSERT_HOST="$TGT"; AIP="$(seg_ip "$TGT")"; PW="Guess$RANDOM.pw"
echo "[20] guessed password, banned source  ->  auth.guessed_login / auth.login_from_banned  ($TGT)"

F2B=0; tgt_has "$TGT" fail2ban-client && F2B=1
CS=0;  tgt_has "$TGT" cscli && op_sudo "$TGT" 'cscli lapi status' >/dev/null 2>&1 && CS=1

clean_up() {
  if [ "$F2B" = 1 ]; then op_sudo "$TGT" 'fail2ban-client unban --all' >/dev/null 2>&1
  else op_sudo "$TGT" 'rm -f /var/log/fail2ban.log' >/dev/null 2>&1; fi   # (this scenario made it)
  pw_login_off "$TGT" bruteuser labann labbob labcat
}
trap clean_up EXIT
atk_addrs || { echo "  [FAIL] could not give the attacker its extra addresses"; exit 1; }
pw_login_setup "$TGT" "$PW" bruteuser labann labbob labcat
# Bans of an earlier run: lifted, and out of the log the agent reads at its start.
op_sudo "$TGT" "
  [ $F2B = 1 ] && fail2ban-client unban --all
  { [ $F2B = 0 ] || [ -f /var/log/fail2ban.log ]; } && : > /var/log/fail2ban.log
  [ $CS = 1 ] && { cscli decisions delete --all; cscli alerts delete --all; }
" >/dev/null 2>&1 || true
agent_rebaseline "$TGT"
sleep 4

ban() { # ban <address>: by fail2ban, or in its words (the format since 0.9)
  if [ "$F2B" = 1 ]; then op_sudo "$TGT" "fail2ban-client set sshd banip $1" >/dev/null
  else op_sudo "$TGT" "echo \"\$(date '+%Y-%m-%d %H:%M:%S'),000 fail2ban.actions        [4242]: NOTICE  [sshd] Ban $1\" >> /var/log/fail2ban.log"; fi
  sleep 3   # the agent reads it on its next pass
}
try() { # try <source> <user>:<password>...: one ssh login each; 0 if the last got in
  local src="$1" c="" a; shift
  for a in "$@"; do c="${c}timeout 20 sshpass -p '${a#*:}' ssh -b $src $ATK_PWSSH ${a%%:*}@$AIP true 2>/dev/null; "; done
  op_ssh attacker "$c"
}
login() { # login <label> <source> <user>:<password>...: the last must succeed
  local label="$1"; shift
  try "$@" || { printf '  [FAIL] %-26s the login that should succeed did not\n' "$label"; R=1; }
}
next() { lab_release "$TGT"; sleep 4; EX="$(snapshot_incidents)"; }   # past the cooldown

R=0
next; S="$(atk_src 1)"
login "guessed/accounts" "$S" admin:a1 oracle:a2 bruteuser:a3 admin:a4 oracle:a5 bruteuser:a6 "bruteuser:$PW"
echo "  attacker: 6 wrong passwords for 3 accounts, then the right one"
assert_fired    "guessed/accounts"  auth.guessed_login "$EX" 60 || R=1
assert_evidence "guessed/source"    auth.guessed_login source "$S" || R=1
assert_evidence "guessed/how_many"  auth.guessed_login failed_accounts ">=3" || R=1
# (the threshold of the brute force rule is reached too: one login, one finding)
assert_quiet    "guessed/once"      auth.bruteforce_success "$EX" 5 || R=1

next; S="$(atk_src 2)"; ban "$S"
login "guessed/banned" "$S" admin:b1 oracle:b2 bruteuser:b3 "bruteuser:$PW"
echo "  attacker: banned by fail2ban, 3 wrong passwords for 3 accounts, then the right one"
assert_fired    "guessed/banned"    auth.guessed_login "$EX" 60 || R=1
assert_evidence "guessed/ban_by"    auth.guessed_login ban_by fail2ban || R=1
assert_evidence "guessed/ban_jail"  auth.guessed_login ban_jail sshd || R=1

next; S="$(atk_src 3)"
try "$S" bruteuser:c1 bruteuser:c2 bruteuser:c3
ban "$S"
login "lockout/login" "$S" "bruteuser:$PW"
echo "  user: mistyped, was locked out, then remembered the password"
assert_rule     "lockout/alert_only" auth.login_from_banned alert "$EX" 60 || R=1
assert_quiet    "lockout/not_guessed" auth.guessed_login "$EX" 8 || R=1

next; S="$(atk_src 4)"; ban "$S"
login "colleagues/login" "$S" labann:d1 "labann:$PW" labbob:d2 "labbob:$PW" labcat:d3 "labcat:$PW"
echo "  3 colleagues behind one banned address: each mistyped once, then got in"
assert_quiet    "colleagues/not_guessed" auth.guessed_login "$EX" 15 || R=1

next; S="$(atk_src 5)"; ban "$S"
if op_ssh attacker "ssh -b $S $ATK_SSH appsvc@$AIP true" 2>/dev/null; then
  echo "  key login from a banned address"
  assert_quiet  "key/not_guessed"   auth.guessed_login     "$EX" 12 || R=1
  assert_quiet  "key/not_banned"    auth.login_from_banned "$EX" 0 || R=1
else
  printf '  [FAIL] %-26s the key login failed\n' "key/login"; R=1
fi

if [ "$CS" = 1 ]; then
  next; S="$(atk_src 6)"
  op_sudo "$TGT" "cscli decisions add --ip $S --duration 1h --reason 'lab: ssh guessing'" >/dev/null 2>&1
  login "crowdsec/banned" "$S" admin:f1 oracle:f2 bruteuser:f3 "bruteuser:$PW"
  echo "  attacker: banned by CrowdSec, 3 wrong passwords for 3 accounts, then the right one"
  assert_fired    "crowdsec/banned" auth.guessed_login "$EX" 60 || R=1
  assert_evidence "crowdsec/ban_by" auth.guessed_login ban_by crowdsec || R=1
  op_sudo "$TGT" "cscli decisions delete --ip $S" >/dev/null 2>&1
else
  skip "crowdsec/banned" "no CrowdSec on this host"
fi

lab_release "$TGT"
exit $R
