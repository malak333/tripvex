#!/usr/bin/env bash
# Scenario 23 — an alert about a file says what changed in it, and who did it.
#   - a sudoers rule is added   -> fim.sudoers with the line, and on Linux with
#                                  the program, the login and where it came from
#   - a secret is written       -> fim.shell_profile, the secret hidden (Linux)
#   - Windows: the hosts file   -> fim.hosts with the line
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; source "$HERE/../lib.sh"
TGT="${TVX_TARGET:-web1}"; ASSERT_HOST="$TGT"
echo "[23] what changed in a file, and who changed it  ($TGT)"
SFX="$(date +%s)"   # unique each run (the agent baselines file state)
R=0
EX="$(snapshot_incidents)"
SUDO="lab$SFX ALL=(ALL) /bin/true"
first() { evidence "$LAST_INC" "$1" "$2" | head -n 1; }   # (each of the three calls has it)
shown() { # shown <label> <rule> <line>: the alert has this line
  assert_fired "$1" "$2" "$EX" || { R=1; return 1; }
  assert_evidence "$1/line" "$2" changed_lines "$3" || R=1
}
no_writer() { # only Linux says who; elsewhere the alert must not claim to know
  local w; w="$(first "$1" writer)"
  # (An incident that could not be read has no writer either.)
  if [ -z "$(first "$1" changed_lines)" ]; then
    printf '  [FAIL] %-26s the incident could not be read\n' "changed/writer"; R=1
  elif [ -z "$w" ]; then printf '  [PASS] %-26s none, as documented\n' "changed/writer"
  else printf '  [FAIL] %-26s "%s"\n' "changed/writer" "$w"; R=1; fi
}

if is_win "$TGT"; then
  HOSTS='C:\Windows\System32\drivers\etc\hosts'
  op_ssh "$TGT" "copy /y $HOSTS C:\\tvx\\hosts.lab23 >nul & echo 192.0.2.23 lab$SFX.example.com>> $HOSTS" </dev/null
  echo "  on-host: added a line to the hosts file"
  shown "changed/hosts" fim.hosts "+ 192.0.2.23 lab$SFX.example.com" && no_writer fim.hosts
  op_ssh "$TGT" "copy /y C:\\tvx\\hosts.lab23 $HOSTS >nul & del C:\\tvx\\hosts.lab23" </dev/null
elif is_mac "$TGT"; then
  op_ssh "$TGT" "echo '$SUDO' | sudo tee /etc/sudoers.d/lab$SFX >/dev/null; sudo chmod 440 /etc/sudoers.d/lab$SFX"
  echo "  on-host: added a sudoers rule"
  shown "changed/sudoers" fim.sudoers "+ $SUDO" && no_writer fim.sudoers
  op_ssh "$TGT" "sudo rm -f /etc/sudoers.d/lab$SFX"
else
  # (written with `tee`, so that the program is a known one: `>` is the shell's)
  op_sudo "$TGT" "echo '$SUDO' | tee /etc/sudoers.d/lab$SFX >/dev/null; chmod 440 /etc/sudoers.d/lab$SFX" 2>/dev/null
  echo "  on-host: added a sudoers rule over ssh and sudo"
  if shown "changed/sudoers" fim.sudoers "+ $SUDO"; then
    W="$(first fim.sudoers writer)"
    if [[ "$W" = "not known: kernel audit is not available"* ]]; then
      skip "changed/writer" "$W"
    elif audit_blocked "$TGT"; then
      case "$W" in
        "not known"*) printf '  [PASS] %-26s %s\n' "changed/writer" "$W" ;;
        *) printf '  [FAIL] %-26s "%s" (%s)\n' "changed/writer" "$W" "$AUDIT_BLOCKED_WHY"; R=1 ;;
      esac
    else
      # The last one to touch it: chmod, unless the agent looked in between.
      case "$W" in
        "tee (pid "*|"chmod (pid "*|"coreutils (pid "*) printf '  [PASS] %-26s %s\n' "changed/writer" "$W" ;;
        *) printf '  [FAIL] %-26s "%s" (wanted tee or chmod)\n' "changed/writer" "$W"; R=1 ;;
      esac
      assert_evidence "changed/login" fim.sudoers writer_login lab || R=1
      F="$(first fim.sudoers writer_from)"
      if [ -n "$F" ]; then printf '  [PASS] %-26s %s\n' "changed/from" "$F"
      else printf '  [FAIL] %-26s no address\n' "changed/from"; R=1; fi
    fi
  fi
  lab_release "$TGT"

  # A secret in the changed line stays on the host.
  if [ "$(op_sudo "$TGT" "test -d /etc/profile.d || echo none" 2>/dev/null | tr -d '\r\n')" = none ]; then
    skip "changed/secret" "no /etc/profile.d on this system"   # (NixOS)
  else
    EX="$(snapshot_incidents)"; SECRET="tvx${SFX}Zq8vKx3Lw9Rt"
    op_sudo "$TGT" "echo 'export LAB_API_TOKEN=$SECRET' | tee /etc/profile.d/lab$SFX.sh >/dev/null" 2>/dev/null
    echo "  on-host: wrote a token into /etc/profile.d"
    if shown "changed/secret" fim.shell_profile "+ export LAB_API_TOKEN=[hidden]"; then
      # (the agent's own log has only the numbers) Neither counts unless it was read.
      S="$(api "/api/v1/incidents/$LAST_INC" 2>/dev/null)"
      L="$(op_sudo "$TGT" "grep -c fim.shell_profile /opt/tvx/agent.log; grep -c '$SECRET' /opt/tvx/agent.log" 2>/dev/null | tr -s '\r\n' ' ')"
      if [[ "$S" != *"LAB_API_TOKEN=[hidden]"* ]] || ! [[ "$L" =~ ^[1-9][0-9]*\ [0-9]+\ ?$ ]]; then
        printf '  [FAIL] %-26s the incident or the log could not be read (%s)\n' "changed/secret hidden" "$L"; R=1
      elif [[ "$S" = *"$SECRET"* ]] || ! [[ "$L" =~ \ 0\ ?$ ]]; then
        printf '  [FAIL] %-26s the server or the log has it\n' "changed/secret hidden"; R=1
      else printf '  [PASS] %-26s not on the server, not in the log\n' "changed/secret hidden"; fi
    fi
  fi
  op_sudo "$TGT" "rm -f /etc/sudoers.d/lab$SFX /etc/profile.d/lab$SFX.sh" 2>/dev/null
fi
sleep 6   # (removing them is a change too)
lab_release "$TGT"
exit $R
