#!/usr/bin/env bash
# What a trial period on real hosts has shown so far: alerts per rule, how
# many would have cut a host off, and when agents were silent. Read-only: it
# sends GET requests to the server's API and changes nothing.
#
#   scripts/soak-report.sh --url https://tripvex.example.com:8443 \
#       --key-file ~/viewer.key [--ca-file ca.pem] [--days 14 | --since 2026-01-05]
#
# The key is an API key with the role "viewer":
#   tripvex-server api-key create --name soak --role viewer
# Give it in a file (--key-file) or in TRIPVEX_API_KEY, never as an argument.
#
#   --contain-at <severity>   what would have cut a host off: the hosts'
#                             response.min_severity (default critical)
#
# How to run the trial and what counts as passing: docs/SOAK.md.
# Needs curl and python3.
set -euo pipefail

die() { echo "soak-report: $*" >&2; exit 2; }
usage() { sed -n '2,/^# Needs/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

url="${TRIPVEX_URL:-}"; key_file=""; ca=""; days=14; since=""; contain=critical
while [ $# -gt 0 ]; do
  case "$1" in
    --url | --key-file | --ca-file | --days | --since | --contain-at)
      [ $# -ge 2 ] || die "$1 needs a value"
      case "$1" in
        --url) url="$2" ;; --key-file) key_file="$2" ;; --ca-file) ca="$2" ;;
        --days) days="$2" ;; --since) since="$2" ;; --contain-at) contain="$2" ;;
      esac
      shift 2 ;;
    -h | --help) usage ;;
    *) die "unknown argument '$1' (try --help)" ;;
  esac
done
[ -n "$url" ] || die "--url is missing (try --help)"
case "$url" in
  https://*) ;;
  http://127.0.0.1 | http://127.0.0.1[:/]* | http://localhost | http://localhost[:/]*) ;;
  *) die "$url is not https://: the key would cross the network readable" ;;
esac
[[ $days =~ ^[1-9][0-9]{0,3}$ ]] || die "--days must be a number of days"
case "$contain" in critical | high | medium) ;; *) die "--contain-at must be critical, high or medium" ;; esac
command -v python3 >/dev/null || die "python3 is needed"

if [ -n "$key_file" ]; then
  [ -r "$key_file" ] || die "cannot read $key_file"
  key="$(tr -d '[:space:]' < "$key_file")"
else
  key="${TRIPVEX_API_KEY:-}"
fi
[ -n "$key" ] || die "no API key: use --key-file or TRIPVEX_API_KEY"
[[ $key =~ ^[A-Za-z0-9_.-]+$ ]] || die "that does not look like an API key"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The key reaches curl on its standard input, not on its command line.
get() { # get <path and query> <file>
  printf 'header = "Authorization: Bearer %s"\n' "$key" |
    curl -K - -fsS --max-time 60 ${ca:+--cacert "$ca"} -o "$2" "${url%/}$1" ||
    die "GET $1 failed (see above). 401: wrong or revoked key. 404: this address is not in the server's admin_networks"
}
field() { python3 -I -c 'import json,sys,urllib.parse; v=json.load(open(sys.argv[1])).get(sys.argv[2]); print("" if v is None else urllib.parse.quote(str(v), safe=""))' "$1" "$2"; }

now="$(date +%s)"
if [ -n "$since" ]; then
  start="$(python3 -I -c 'import datetime,sys; print(int(datetime.datetime.strptime(sys.argv[1], "%Y-%m-%d").replace(tzinfo=datetime.timezone.utc).timestamp()))' "$since" 2>/dev/null)" ||
    die "--since must be a date like 2026-01-05"
  [ "$start" -lt "$now" ] || die "--since is in the future"
  # Whole days, as the server counts them for the per-rule numbers.
  days=$(((now - start + 86399) / 86400))
fi
start=$((now - days * 86400))

pages() { # pages <name> <path with query, no cursor> <cursor parameter>
  local n=0 cursor=""
  while :; do
    get "$2${cursor:+&$3=$cursor}" "$work/$1-$(printf %05d "$n").json"
    cursor="$(field "$work/$1-$(printf %05d "$n").json" next)"
    [ -n "$cursor" ] || break
    n=$((n + 1))
    [ "$n" -lt 1000 ] || die "more than 1000 pages of $1: choose a shorter period"
  done
}
pages agents "/api/v1/agents?limit=1000" after
pages incidents "/api/v1/incidents?limit=1000&since=$start" before
get "/api/v1/stats/false-alarms?days=$days" "$work/stats.json"

python3 -I - "$work" "$start" "$now" "$contain" <<'EOF'
import collections, datetime, glob, json, sys

work, start, now, contain = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
DAY = 86400

def rows(name):
    for f in sorted(glob.glob(f"{work}/{name}-*.json")):
        yield from json.load(open(f))[name]

def show(text, width=70):
    """Host names and summaries come from the hosts: no control characters,
    and nothing that breaks the table."""
    s = "".join(c if c.isprintable() else "?" for c in str(text)).replace("|", "/")
    return s if len(s) <= width else s[: width - 3] + "..."

def when(ts):
    return datetime.datetime.fromtimestamp(int(ts), datetime.timezone.utc).strftime("%Y-%m-%d %H:%M")

agents = list(rows("agents"))
incidents = [i for i in rows("incidents") if not i.get("test")]
stats = json.load(open(f"{work}/stats.json"))

offline, stopped, contained = (collections.defaultdict(list) for _ in range(3))
for i in incidents:
    host = i["agent_id"]
    if i["incident_id"].startswith("offline-"):
        offline[host].append(i)
    elif "agent was stopped" in i["summary"].lower():
        stopped[host].append(i)
    # Alarms the server raised itself never cut the host off.
    if i.get("source", "agent") == "agent" and RANK.get(i["severity"], 0) >= RANK[contain]:
        contained[host].append(i)
would = sorted((i for l in contained.values() for i in l), key=lambda i: i["first_ts"])
real = [i for i in would if i["verdict"] == "true_positive"]
wrong = [i for i in would if i["verdict"] in ("false_positive", "benign")]
open_ = [i for i in would if i["verdict"] in ("", "undetermined")]

print(f"Trial report, {when(start)} to {when(now)} UTC ({(now - start) / DAY:.0f} days)\n")

print("## Hosts\n")
print("| Host | OS | Agent | Reporting since | Days | Armed | Would have been cut off | Went silent | Stopped | Now |")
print("|---|---|---|---|---|---|---|---|---|---|")
short, silent_now = [], []
for a in agents:
    seen = max(start, int(a["first_seen"]))
    days = max(0, (min(now, int(a["last_seen"])) - seen) / DAY)
    if days < 14 - 1 / 24:  # (up to an hour is the time since the last heartbeat)
        short.append(a["id"])
    if not a.get("connected"):
        silent_now.append(a["id"])
    armed = {True: "yes", False: "no"}.get(a.get("armed"), "not said")
    state = "reporting" if a.get("connected") else f"{show(a['status'])}, last seen {when(a['last_seen'])}"
    print(f"| {show(a['id'])} | {show(a['os'])} {show(a['os_version'], 30)} | {show(a['version'])} | {when(a['first_seen'])} | {days:.1f} | {armed} "
          f"| {len(contained[a['id']])} | {len(offline[a['id']])} | {len(stopped[a['id']])} | {state} |")
if not agents:
    print("\nNo agents.")

print("\n## Alerts per rule\n")
print("An incident with several findings counts under each of its rules.\n")
print("| Rule | Alerts | True positive | Benign | False positive | Undetermined | Not reviewed |")
print("|---|---|---|---|---|---|---|")
def line(name, c):
    left = c["incidents"] - c["reviewed"]
    print(f"| {name} | {c['incidents']} | {c['true_positive']} | {c['benign']} | {c['false_positive']} | {c['undetermined']} | {left} |")
for r in sorted(stats["rules"], key=lambda r: (-r["incidents"], r["rule"])):
    line(show(r["rule"]), r)
line("**all incidents**", stats["overall"])

print(f"\n## Would have cut a host off: {len(would)}\n")
print(f"Incidents at {contain} or above that an agent sent. An armed agent also leaves out")
print("findings of its start-up scan and repeats within its cooldown, so the real number")
print("can be lower, never higher (unless the hosts contain at a lower severity).\n")
for i in would:
    print(f"- {when(i['first_ts'])} {show(i['hostname'] or i['agent_id'], 40)}: {show(i['summary'])} "
          f"[{i['verdict'] or 'NOT REVIEWED'}; {show(i['response'] or 'pending')}{' (dry run)' if i.get('dry_run') else ''}] {show(i['incident_id'], 60)}")

gaps = sorted(((i, "went silent") for l in offline.values() for i in l), key=lambda x: x[0]["first_ts"])
gaps += sorted(((i, "was stopped") for l in stopped.values() for i in l), key=lambda x: x[0]["first_ts"])
print(f"\n## Agents that were silent or stopped: {len(gaps)}\n")
print("The server records when an agent went silent, not when it came back.\n")
for i, what in gaps:
    print(f"- {when(i['first_ts'])} {show(i['agent_id'], 40)} {what} [{i['verdict'] or 'NOT EXPLAINED'}]")

o = stats["overall"]
weeks = sum(max(0, (min(now, int(a["last_seen"])) - max(start, int(a["first_seen"]))) / DAY) for a in agents) / 7
unreviewed = o["incidents"] - o["reviewed"] + o["undetermined"]
rate = o["false_positive"] / weeks if weeks else 0.0
checks = [
    (bool(agents) and not short, "every host reported for at least 14 days",
     "none did" if not agents else "too short: " + ", ".join(show(h, 40) for h in short)),
    (unreviewed == 0, "every incident has a verdict", f"{unreviewed} without one"),
    (not wrong and not open_, "nothing but real attacks and planned tests would have cut a host off",
     f"{len(wrong)} would have done so wrongly, {len(open_)} not judged"),
    (bool(agents) and rate <= 1, "at most one false positive per host and week", f"{rate:.2f}"),
    (all(i["verdict"] not in ("", "undetermined") for i, _ in gaps) and not silent_now,
     "every silence and stop is explained, and every host is reporting now",
     "; ".join(filter(None, [f"{sum(i['verdict'] in ('', 'undetermined') for i, _ in gaps)} not explained",
                             "silent now: " + ", ".join(show(h, 40) for h in silent_now) if silent_now else ""]))),
]
print("\n## Against the criteria in docs/SOAK.md\n")
for ok, what, detail in checks:
    print(f"- {'met    ' if ok else 'NOT MET'}  {what}{'' if ok else ' (' + detail + ')'}")
print(f"\nCaught for real or on purpose (true positive): {len(real)}. "
      "The remaining criteria (the kinds of hosts, what was done on them) are for a person to judge.")
EOF
