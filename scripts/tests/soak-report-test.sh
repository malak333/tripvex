#!/usr/bin/env bash
# Tests scripts/soak-report.sh against a made-up server on this machine.
set -euo pipefail
cd "$(dirname "$0")/../.."
work="$(mktemp -d)"
pid=""
trap '[ -z "$pid" ] || { kill "$pid"; wait "$pid"; } 2>/dev/null || true; rm -rf "$work"' EXIT
fail() { echo "FAIL: $*" >&2; cat "$work/out" >&2; exit 1; }

cat > "$work/mock.py" <<'EOF'
import http.server, json, os, sys, time, urllib.parse
work, now = sys.argv[1], int(time.time())
DAY = 86400
def agent(i, days, **kw):
    return dict({"id": i, "hostname": i, "os": "linux", "os_version": "Debian 12", "arch": "x86_64", "version": "0.5.0",
                 "first_seen": now - int(days * DAY), "last_seen": now - 5, "response": "isolate", "status": "online",
                 "connected": True, "armed": False}, **kw)
def inc(n, host, sev, summary, verdict="", **kw):
    return dict({"incident_id": f"inc-{n}", "agent_id": host, "hostname": host, "first_ts": now - n * 3600, "last_ts": now - n * 3600,
                 "severity": sev, "summary": summary, "response": "alert", "dry_run": False, "test": False, "source": "agent",
                 "verdict": verdict}, **kw)
def rule(name, tp=0, benign=0, fp=0, un=0, left=0):
    n = tp + benign + fp + un
    return {"rule": name, "incidents": n + left, "reviewed": n, "true_positive": tp, "benign": benign, "false_positive": fp, "undetermined": un}
CASES = {
    "bad": ([agent("web-01", 20), agent("db-01", 3, status="offline", connected=False, last_seen=now - DAY)],
            [inc(1, "web-01", "critical", "Decoy read | by \x1b[31mcat"), inc(2, "web-01", "critical", "sudoers changed", "benign"),
             inc(3, "web-01", "critical", "Test alert", test=True), inc(4, "db-01", "high", "port opened", "false_positive"),
             inc(5, "db-01", "high", "Agent on db-01 stopped reporting", incident_id="offline-db-01-1", source="server"),
             inc(6, "web-01", "medium", "Tripvex agent was stopped", "benign"),
             inc(7, "web-01", "critical", "A decoy was used elsewhere", "true_positive", source="server", incident_id="decoy-1")],
            [rule("honeytoken.tripped", left=1), rule("fim.sudoers", benign=1), rule("net.new_listener", fp=1)]),
    "good": ([agent("web-01", 20)],
             [inc(1, "web-01", "critical", "Decoy read by cat (planned)", "true_positive")], [rule("honeytoken.tripped", tp=1)]),
    "empty": ([], [], []),
}
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def other(self): open(f"{work}/wrote", "a").write(self.command + "\n"); self.send_error(405)
    do_POST = do_PUT = do_DELETE = do_PATCH = other
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = dict(urllib.parse.parse_qsl(u.query))
        _, case, path = u.path.split("/", 2)
        if self.headers.get("Authorization") != "Bearer tvx_a_b": return self.send_error(401)
        agents, incs, rules = CASES[case]
        if path == "api/v1/stats/false-alarms":
            keys = [k for k in rule("") if k != "rule"]
            out = {"rules": rules, "overall": {k: sum(r[k] for r in rules) for k in keys}}
        else:
            # Two to a page, with a cursor that needs escaping.
            name, key, cur = ("agents", agents, "after") if path == "api/v1/agents" else ("incidents", incs, "before")
            at = int(q.get(cur, "severity:0&x").split(":")[1].split("&")[0])
            out = {name: key[at:at + 2], "next": f"severity:{at + 2}&x" if at + 2 < len(key) else None}
        b = json.dumps(out).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
open(f"{work}/port.tmp", "w").write(str(s.server_port)); os.rename(f"{work}/port.tmp", f"{work}/port")
s.serve_forever()
EOF
python3 -I "$work/mock.py" "$work" & pid=$!
for _ in $(seq 100); do [ ! -e "$work/port" ] || break; sleep 0.1; done
base="http://127.0.0.1:$(cat "$work/port")"
echo "tvx_a_b" > "$work/key"
report() { local c="$1"; shift; scripts/soak-report.sh --url "$base/$c" --key-file "$work/key" "$@" > "$work/out" 2>&1; }
says() { grep -qF -- "$1" "$work/out" || fail "does not say: $1"; }
not() { if grep -qF -- "$1" "$work/out"; then fail "says: $1"; fi; }

report bad || fail "bad case"
says "Would have cut a host off: 2"
not "Test alert"; not "decoy-1"
says "Decoy read / by ?[31mcat"
says "[NOT REVIEWED; alert] inc-1"
says "| web-01 | linux Debian 12 | 0.5.0 |"
says "| net.new_listener | 1 | 0 | 0 | 1 | 0 | 0 |"
says "| **all incidents** | 3 | 0 | 1 | 1 | 0 | 1 |"
says "db-01 went silent [NOT EXPLAINED]"; says "web-01 was stopped [benign]"
[ "$(grep -c '^- NOT MET' "$work/out")" = 4 ] || fail "criteria"
says "too short: db-01"; says "1 would have done so wrongly, 1 not judged"

report bad --contain-at high || fail "contain at high"
says "Would have cut a host off: 3"

report good --since "$(python3 -I -c 'import datetime as d; print((d.datetime.now(d.timezone.utc) - d.timedelta(15)).date())')" || fail "good case"
not "NOT MET"
report good || fail "14 days exactly"
not "NOT MET"
TRIPVEX_API_KEY=tvx_a_b scripts/soak-report.sh --url "$base/good" > "$work/out" 2>&1 || fail "key from the environment"

report empty || fail "no agents"
says "NOT MET  every host reported"

if TRIPVEX_API_KEY=tvx_x_y scripts/soak-report.sh --url "$base/good" > "$work/out" 2>&1; then fail "wrong key accepted"; fi
says "wrong or revoked key"
if TRIPVEX_API_KEY=tvx_a_b scripts/soak-report.sh --url http://tripvex.example.com:8443 > "$work/out" 2>&1; then fail "sent the key in the clear"; fi
says "not https"
if scripts/soak-report.sh --url "$base/good" > "$work/out" 2>&1; then fail "went on without a key"; fi
[ ! -e "$work/wrote" ] || fail "the report is not read-only"
echo "soak-report: all passed"
