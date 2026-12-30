#!/usr/bin/env python3
"""Failure tests of the two-region pair (TESTPLAN.md), for the one in the cloud and the local one alike.

    cases.py hosts            start the test's own hosts (containers on this machine) and enroll them
    cases.py run 3 7 11 ...   run these cases in this order; `all`: every one that applies here
    cases.py check            only the standard check
    cases.py unhost           remove the test's hosts

All the while two hosts that only alert change a watched file every few seconds, each data node writes
a row a second to a database of its own, and /readyz of both servers is asked every second. After each
case the standard check compares what the hosts did, what they were told, and what is there.
Env: AGENT (tripvex-agent for this machine's Docker), BIN (the tripvex-server that case 22 installs), HOLD (seconds
that a fault lasts), and PAIR_DIR, which says which pair: ~/tvx-rehearsal, the one in the cloud, unless set. The local one is in ~/tvx-rehearsal-local.
Needs Docker for the hosts, one of which isolates itself: never point this at a real machine."""
import collections, hashlib, json, os, re, shlex, shutil, ssl, subprocess, sys, threading, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
PAIR = os.environ.get("PAIR_DIR") or os.path.expanduser("~/tvx-rehearsal")
if sys.argv[1:2] == ["unhost"]:   # also after teardown.sh, which takes the cloud pair's pair.env away
    if not os.path.isdir(PAIR): sys.exit(f"There is no directory {PAIR}: see PAIR_DIR above")
    box = "tvxha" if os.path.exists(f"{PAIR}/pair.env") and "BACKEND=docker" in open(f"{PAIR}/pair.env").read() else "tvxpair"
    for x in subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}}"], capture_output=True, text=True, check=True).stdout.split():
        if re.fullmatch(box + r"-(h\d|iso)", x): subprocess.run(["docker", "rm", "-f", x], check=True)
    sys.exit()
if not os.path.exists(f"{PAIR}/pair.env"): print(__doc__); sys.exit(f"There is no pair in {PAIR}: see PAIR_DIR above")
ENV = dict(l.split("=", 1) for l in subprocess.run(
    ["bash", "-c", f"set -a; PAIR_DIR={shlex.quote(PAIR)}; . {shlex.quote(HERE)}/lib.sh; env"],
    capture_output=True, text=True, check=True).stdout.splitlines() if re.match(r"\w+=", l))
LOCAL = ENV["BACKEND"] == "docker"
P = ENV.get("P", "")
HOLD = int(os.environ.get("HOLD", 75 if LOCAL else 300))
URL = {"a": "https://127.0.0.1:18441", "b": "https://127.0.0.1:18442"} if LOCAL else {n: f"https://{ENV['PUB_' + n]}:8443" for n in "ab"}
INSIDE = {n: f"https://{ENV['PUB_' + n]}:8443" for n in "ab"}   # as the hosts see them
IP = {n: ENV["IP_" + n] for n in "abw"}
OUT = f"{PAIR}/results"; os.makedirs(OUT, exist_ok=True)
TLS = ssl.create_default_context(cafile=f"{PAIR}/ca.pem")
ADMIN = open(f"{PAIR}/secrets/admin.token").read()
other = {"a": "b", "b": "a"}.get
T0 = time.time()
BOX = "tvxha" if LOCAL else "tvxpair"     # the test hosts of a local pair and of one in the cloud can run side by side

def say(*a):
    line = f"{time.strftime('%H:%M:%S')} " + " ".join(map(str, a)); print(line, flush=True)
    with open(f"{OUT}/log", "a") as f: f.write(line + "\n")

# --- reaching things ---------------------------------------------------------------------------------------

class Failed(Exception): pass
SSH = {}
def on(n, cmd, timeout=40, check=True, data=None):
    """A root shell on node n."""
    if LOCAL: argv = ["docker", "exec", "-i", f"tvxha-{n}", "bash", "-c", cmd]
    else:
        if n not in SSH:   # gcloud takes seconds to work out the same command each time
            p = subprocess.run(["bash", "-c", f". {shlex.quote(HERE)}/lib.sh; guard; gcloud compute ssh tvx-ha-{n} --project $P --zone $(zone_of {n}) "
                "--tunnel-through-iap --quiet --dry-run -- \"${SSH_REUSE[@]}\""], capture_output=True, text=True, env={**os.environ, "PAIR_DIR": PAIR})
            if p.returncode: raise Failed(f"{n}: no ssh command: {p.stderr.strip()[-300:]}")
            SSH[n] = shlex.split(p.stdout)
        argv = SSH[n] + ["sudo bash -c " + shlex.quote(cmd)]
    try: r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, input=data or "")
    except subprocess.TimeoutExpired:
        if check: raise Failed(f"{n}: no answer: {cmd[:80]}")
        return ""
    if check and r.returncode: raise Failed(f"{n}: {cmd[:80]}: {(r.stderr or r.stdout).strip()[-300:]}")
    return r.stdout.strip()

def docker(*a, check=True, timeout=60):
    r = subprocess.run(["docker", *a], capture_output=True, text=True, timeout=timeout)
    if check and r.returncode: raise Failed(f"docker {' '.join(a)[:80]}: {r.stderr.strip()[-300:]}")
    return r.stdout.strip()
def host(h, cmd, check=True): return docker("exec", f"{BOX}-{h}", "bash", "-c", cmd, check=check)
def hostlog(h):
    r = subprocess.run(["docker", "logs", "-t", f"{BOX}-{h}"], capture_output=True, text=True); return r.stdout + r.stderr

def http(n, path, method="GET", body=None, timeout=20, auth=True):
    q = urllib.request.Request(URL[n] + path, method=method, data=None if body is None else json.dumps(body).encode(),
                               headers={"Authorization": f"Bearer {ADMIN}"} if auth else {})
    try:
        with urllib.request.urlopen(q, timeout=timeout, context=TLS) as r: return r.status, r.read()
    except urllib.error.HTTPError as e: return e.code, e.read()
    except OSError as e: return 0, str(e).encode()
def api(n, path, method="GET", body=None, timeout=20):
    code, raw = http(n, "/api/v1" + path, method, body, timeout)
    try: return code, json.loads(raw)
    except ValueError: return code, raw.decode(errors="replace")

def wait(secs, what, fn, every=0.5):
    """Seconds until fn() holds; Failed after secs."""
    t = time.time(); last = ""
    while True:
        try:
            if fn(): return round(time.time() - t, 1)
            last = ""
        except (Failed, KeyError, IndexError, TypeError, ValueError, StopIteration) as e: last = f" ({type(e).__name__}: {e})"
        if time.time() - t > secs: raise Failed(f"not within {secs}s: {what}{last}")
        time.sleep(every)

PATRONICTL = "cd /; runuser -u postgres -- patronictl -c /etc/patroni/config.yml "
def members(n=None):
    for x in [n] if n else "ab":
        try: return {m["Member"][-1]: m for m in json.loads(on(x, PATRONICTL + "list -f json 2>/dev/null", 15))}
        except (Failed, ValueError): pass
    return {}
def leader(): return next((n for n, m in members().items() if m["Role"] == "Leader" and m["State"] == "running"), None)
def healthy():
    m = members()
    return sorted(x["Role"] for x in m.values()) == ["Leader", "Sync Standby"] and {x["State"] for x in m.values()} == {"running", "streaming"} \
        and len({x["TL"] for x in m.values()}) == 1 and all(int(x.get("Lag in MB") or 0) == 0 for x in m.values() if x["Role"] != "Leader")
def sql(q, db="tripvex", n=None):
    n = n or leader()
    if not n: raise Failed("no leader to ask")
    return on(n, f"cd /; runuser -u postgres -- psql -d {db} -Atq -v ON_ERROR_STOP=1 -c {shlex.quote(q)}")
def switchover(to):
    on(to, PATRONICTL + f"switchover tripvex --candidate tvx-ha-{to} --force", 90); wait(120, f"{to} leads, the other follows", lambda: leader() == to and healthy())

# --- faults -------------------------------------------------------------------------------------------------

def lose(n):
    if LOCAL: subprocess.run([f"{HERE}/local.sh", "lose", n], check=True, env={**os.environ, "PAIR_DIR": PAIR})
    else:
        on(n, "nohup sh -c 'sleep 0.3; tvx-fault power-off' >/dev/null 2>&1 &", check=False); SSH.pop(n, None)
def back(n):
    OFF.pop(n, None)
    if LOCAL: subprocess.run([f"{HERE}/local.sh", "back", n], check=True, env={**os.environ, "PAIR_DIR": PAIR})
    else:
        z = f". {shlex.quote(HERE)}/lib.sh; guard; "
        env = {**os.environ, "PAIR_DIR": PAIR}
        wait(180, f"{n} to be off", lambda: "TERMINATED" in subprocess.run(["bash", "-c", z + f"gcloud compute instances describe tvx-ha-{n} --project $P --zone $(zone_of {n}) --format='value(status)'"], capture_output=True, text=True, env=env).stdout, 3)
        subprocess.run(["bash", "-c", z + f"gcloud compute instances start tvx-ha-{n} --project $P --zone $(zone_of {n}) --quiet"], check=True, env=env, capture_output=True)
        wait(180, f"ssh on {n}", lambda: on(n, "echo ok", 15) == "ok", 3)
def fault(n, *a): return on(n, "tvx-fault " + " ".join(a))

# --- what runs all along --------------------------------------------------------------------------------------

POLL = []            # (time, node, code)
def poller(n):
    while True:
        t = time.time(); code, _ = http(n, "/readyz", timeout=2, auth=False); POLL.append((t, n, code)); LAST[n] = (t, code)
        time.sleep(max(0.05, 1 - (time.time() - t)))
LAST = {"a": (0, 0), "b": (0, 0)}
def ready(n, after=0): t, c = LAST[n]; return c == 200 and t > after
def notready(n, after=0): t, c = LAST[n]; return c != 200 and t > after

PROBE = r"""#!/bin/bash
# A row a second into the database "probe": number, start, end, ack|fail|warn, timeline
cd /; H=$(sed -n 's/^name: tvx-ha-//p' /etc/patroni/config.yml); n=$(date +%s%N)
while sleep 1; do
  n=$((n + 1)); s=$(date +%s.%N)
  o=$(timeout -k 1 150 runuser -u postgres -- psql -d probe -Atq -v ON_ERROR_STOP=1 -c "INSERT INTO probe VALUES ('$H', $n, $s) RETURNING substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8)" 2>&1) && r=ack || r=fail
  case "$r $o" in ack*WARNING*) r=warn ;; esac
  echo "$n $s $(date +%s.%N) $r $(echo "$o" | tr '\n' ' ' | cut -c1-90)" >> /var/log/tvx-probe.log; sync -d /var/log/tvx-probe.log
done
"""
UNIT = "[Service]\nExecStart=/usr/local/sbin/tvx-probe\nRestart=always\n[Install]\nWantedBy=multi-user.target\n"
def start_probes():
    for n in "ab":
        on(n, "cat > /usr/local/sbin/tvx-probe; chmod 755 /usr/local/sbin/tvx-probe", data=PROBE)
        on(n, "cat > /etc/systemd/system/tvx-probe.service; systemctl daemon-reload; systemctl enable --now tvx-probe 2>/dev/null", data=UNIT)
OFF = {}
def offset(n):       # that machine's clock less this one's
    on(n, "true"); best = (9e9, 0)   # the first call may take ten seconds to connect
    for _ in range(5):
        t = time.time(); v = float(on(n, "date +%s.%N")); d = time.time() - t; best = min(best, (d, v - t - d / 2))
    return best[1]
def probe(n, since=0):
    """Rows of node n: (number, start, end, result, timeline or message), in this machine's time."""
    if n not in OFF: OFF[n] = offset(n)
    out = []
    for l in on(n, f"awk -v t={since + OFF[n] - 200:.0f} '$2 > t' /var/log/tvx-probe.log").splitlines():
        f = l.split(None, 4)
        if len(f) == 5 and float(f[2]) - OFF[n] >= since: out.append((int(f[0]), float(f[1]) - OFF[n], float(f[2]) - OFF[n], f[3], f[4].strip()))
    return out
def acked(n, since): return any(r[3] == "ack" and r[1] > since for r in probe(n, since))

# --- the test's hosts -------------------------------------------------------------------------------------------

ALERTING = {"h1": "ab", "h2": "ba"}        # and the order in which they know the servers
def agent_toml(h, order, armed=False, token="agent.token", extra_agent="", extra_server=""):
    urls = ", ".join(f'"{INSIDE[n]}"' for n in order)
    return f"""[agent]
id = "pair-{h}"
interval_secs = 1
[server]
urls = [{urls}]
ca_file = "/etc/tripvex/ca.pem"
token = "{open(f'{PAIR}/secrets/{token}').read()}"
heartbeat_secs = 5
{extra_server}
[response]
action = "{'isolate' if armed else 'alert'}"
min_severity = "critical"
alert_only_days = 0
cooldown_secs = 0
{extra_agent}
[honeytokens]
enabled = false
[watch]
files = ["/srv/watched/*"]
[rules."fim.watched"]
enabled = true
"""
def start_host(h, order, armed=False, **kw):
    docker("rm", "-f", f"{BOX}-{h}", check=False)
    # Its firewall and its accounts are its own: --privileged so that isolation is real in there.
    docker("create", "--name", f"{BOX}-{h}", "--hostname", f"pair-{h}", *(["--network", "tvxha"] if LOCAL else []), *(["--privileged"] if armed else []),
           "--entrypoint", "tripvex-agent", "tvxha-node", "run", "--config", "/etc/tripvex/agent.toml")
    d = f"{PAIR}/host-{h}"; shutil.rmtree(d, ignore_errors=True); os.makedirs(f"{d}/tripvex", exist_ok=True); os.makedirs(f"{d}/watched", exist_ok=True)
    open(f"{d}/tripvex/agent.toml", "w").write(agent_toml(h, order, armed, **kw))
    open(f"{d}/tripvex/ca.pem", "w").write(open(f"{PAIR}/ca.pem").read())
    if h in ALERTING:
        # Names of this build only: the database still has the incidents of the hosts before.
        for i in range(1900): open(f"{d}/watched/file-{T0:.0f}{i:04}", "w").write("x\n")
    docker("cp", "-q", os.environ["AGENT"], f"{BOX}-{h}:/usr/bin/tripvex-agent"); docker("cp", "-q", f"{d}/tripvex", f"{BOX}-{h}:/etc/tripvex")
    docker("cp", "-q", f"{d}/watched", f"{BOX}-{h}:/srv/watched"); docker("start", f"{BOX}-{h}")
def reconfigure(h, order, armed=False, **kw):
    f = f"{PAIR}/host-{h}/tripvex/agent.toml"; open(f, "w").write(agent_toml(h, order, armed, **kw)); docker("cp", "-q", f, f"{BOX}-{h}:/etc/tripvex/agent.toml"); docker("restart", "-t", "5", f"{BOX}-{h}")
def approve(h, via, ask=True):
    """Seconds from the approval until it reports. It asks once a minute; ask: restart it, which asks at once."""
    if api(via, f"/agents/pair-{h}/reset-key", "POST")[0] == 200: time.sleep(1); docker("restart", "-t", "5", f"{BOX}-{h}")   # rebuilt under a name that has a key
    wait(90, f"{h} asks to enroll", lambda: any(e["agent_id"] == f"pair-{h}" for e in api(via, "/enrollments")[1]["pending"]))
    seen = max([a["last_seen"] for a in api(via, "/agents?limit=500")[1]["agents"] if a["id"] == f"pair-{h}"], default=0)
    code, r = api(via, f"/enrollments/pair-{h}/approve", "POST"); t = time.time()
    if code != 200: raise Failed(f"approve {h} on {via}: {code} {r}")
    if ask: docker("restart", "-t", "5", f"{BOX}-{h}")
    wait(100, f"{h} online", lambda: agent(via, h)["status"] == "online" and agent(via, h)["last_seen"] > seen); return round(time.time() - t, 1)
def agent(via, h): return next(a for a in api(via, "/agents?limit=500")[1]["agents"] if a["id"] == f"pair-{h}")
def isolated(h): return "policy drop" in host(h, "nft list table inet tripvex_isolate 2>/dev/null; true")
TRIPS = [int(time.time()) % 100000]
def trip(h="iso"):
    """Give a new account administrator rights on the armed host: critical. Returns the time."""
    TRIPS[0] += 1; u = f"u{TRIPS[0]}"; host(h, f"useradd -m {u}"); time.sleep(3); host(h, f"usermod -aG sudo {u}"); return time.time()
def traffic():
    for h in ALERTING:
        if host(h, "pgrep -f '[/]srv/watched' >/dev/null && echo y; true") != "y":
            docker("exec", "-d", f"{BOX}-{h}", "bash", "-c", "for f in /srv/watched/*; do grep -q \"${f##*/}\" /raised 2>/dev/null && continue; echo changed >> $f; echo \"$(date +%s) ${f##*/}\" >> /raised; sleep 8; done")

def burst(h, n, gap=0):
    """n more changes, from the other end of the list."""
    host(h, f"for f in $(ls -r /srv/watched | grep -vxFf <(cut -d' ' -f2 /raised) | head -{n}); do echo changed >> /srv/watched/$f; echo \"$(date +%s) $f\" >> /raised; sleep {gap}; done")

# --- the standard check --------------------------------------------------------------------------------------------

RESULTS = []; EXPECT_OFFLINE = set(); STOP = []
class Case:
    def __init__(s, k, title): s.k, s.title, s.t, s.rows = k, title, time.time(), []; say(f"== {k}. {title}")
    def must(s, ok, what, got=""):
        s.rows.append((bool(ok), what, str(got))); say(("   ok   " if ok else "   FAIL ") + what + (f": {got}" if got != "" else "")); return ok
    def within(s, secs, what, fn, every=0.5, grace=None, since=None):
        """Must hold within secs, from since (a time) or from now; waits up to grace to learn how long it does take."""
        try: t = wait(grace or secs * 3, what, fn, every)
        except Failed: s.must(False, f"{what} within {secs}s", f"not in {grace or secs * 3}s"); return None
        if since: t = round(time.time() - since, 1)
        s.must(t <= secs, f"{what} within {secs}s", f"{t}s"); return t
    def note(s, what, got): s.rows.append((None, what, str(got))); say(f"   --   {what}: {got}")
HEAD = [None]
def head(): return sql("SELECT seq || ' ' || hash FROM audit_log ORDER BY seq DESC LIMIT 1")

def gaps(since):
    """Longest time without /readyz=200 for each server and for both, and without an acknowledged row."""
    now, r = time.time(), {}
    def longest(ts):
        ts = [since] + sorted(ts) + [now]; return round(max(b - a for a, b in zip(ts, ts[1:])), 1)
    for n in "ab": r[n] = longest([t for t, x, c in list(POLL) if x == n and c == 200 and t >= since])
    r["both"] = longest([t for t, _, c in list(POLL) if c == 200 and t >= since])
    r["writes"] = longest([x[2] for n in "ab" for x in probe(n, since) if x[3] == "ack"]); return r

def standard(c, lost_ok=False):
    c.within(300, "one leader, one synchronous standby, no lag", healthy, 2)
    c.within(60, "/readyz 200 on both", lambda: ready("a", c.t) and ready("b", c.t))
    def spools(): return all(host(h, "ls /var/lib/tripvex/spool 2>/dev/null | wc -l") == "0" for h in HOSTS())
    c.within(120, "agents' spools empty", spools, 1)
    now = time.time(); vm = float(host("h1", "date +%s")) - now       # the hosts' clock
    c.within(160, "notification queue empty (older than a minute)", lambda: sql(f"SELECT count(*) FROM outbox WHERE created_ts < {now + vm - 60:.0f}") == "0", 2, 1500 if c.k in ("15", "21") else None)
    ack = set()
    for h in HOSTS():
        ack |= {(i, int(k)) for k, i in re.findall(r"alert call (\d)/3 \(\w+\) delivered for incident (\S+)", hostlog(h))}
        ack |= {(i, int(k)) for k, i in re.findall(r"delivered spooled alert call (\d)/3 of incident (\S+)", hostlog(h))}
    ev = [json.loads(l) for l in sql("SELECT json_build_object('id', incident_id, 'seq', seq, 'phase', phase, 'at', received_ts, 'body', CASE WHEN seq = 1 THEN body ELSE '' END) FROM events").splitlines()]
    stored = {(e["id"], e["seq"]) for e in ev}; missing = []; n = 0
    seen = collections.defaultdict(set)
    for e in ev:
        for f in re.findall(r"/srv/watched/(file-\d+)", e["body"]): seen[f].add(e["id"])
    calls = collections.Counter(i for i, _ in stored)
    owner = dict(l.split("|", 1) for l in sql("SELECT incident_id, agent_id FROM incidents").splitlines())
    for h in ALERTING:
        for l in host(h, "cat /raised 2>/dev/null; true").splitlines():
            t, f = l.split()
            if float(t) > now + vm - 30: continue
            n += 1; ids = [i for i in seen[f] if owner.get(i) == f"pair-{h}"]
            if not ids: missing.append(f"{h} {f} (changed {time.strftime('%H:%M:%S', time.localtime(float(t) - vm))})")
            elif max(calls[i] for i in ids) < 3: missing.append(f"{h} {f}: only {max(calls[i] for i in ids)} of 3 calls")
    fresh = [h for h in ALERTING if now + vm - float((host(h, "tail -1 /raised 2>/dev/null; true") or "0 -").split()[0]) < 60]
    c.must(len(fresh) == len(ALERTING), "both hosts go on changing files", fresh)
    c.must(n and (not missing or lost_ok), "every change on the hosts is stored, with its three calls", f"{n} changes, {len(missing)} missing {missing[:4] or ''}")
    gone = ack - stored
    if not c.must(not gone or lost_ok, "every acknowledged call is in the database", f"{len(ack)} acknowledged, {len(gone)} missing {sorted(gone)[:3] or ''}"): STOP.append("an acknowledged call is missing")
    got = collections.Counter(tuple(l.split()[3:5]) for l in on("w", "cat /var/log/tvx-receiver.log 2>/dev/null; true").splitlines() if l.split()[1] == "got")
    due = [(e["id"], e["phase"]) for e in ev if START + vm < e["at"] < now + vm - 60]
    never = [d for d in due if not got[d]]
    c.must(due and not never, "every notification arrived", f"{len(due)} due, {len(never)} missing {never[:3] or ''}, {sum(v - 1 for v in got.values())} repeats or group updates in all")
    off = {i for i in owner if i.startswith("offline-")} - EXPECT_OFFLINE
    c.must(not off, "no false alarm about a silent agent", f"{len(off)} {[(i, owner[i]) for i in sorted(off)][:3] or ''}"); EXPECT_OFFLINE.update(off)
    ok = api("a", "/audit/verify", timeout=60)[1]
    kept = not HEAD[0] or sql(f"SELECT count(*) FROM audit_log WHERE seq = {HEAD[0].split()[0]} AND hash = '{HEAD[0].split()[1]}'") == "1"
    if not c.must(isinstance(ok, dict) and ok.get("ok") is True and (kept or lost_ok), "the audit log verifies and still has the entry noted before", f"verify {ok.get('ok') if isinstance(ok, dict) else ok}, entry {'there' if kept else 'GONE'}"): STOP.append("the audit log")
    HEAD[0] = head()
    rows = {x: probe(x, START) for x in "ab"}; have = set(sql("SELECT n FROM probe", "probe").split())
    lost = [r for x in "ab" for r in rows[x] if r[3] == "ack" and str(r[0]) not in have]
    reign = collections.defaultdict(list)
    for x in "ab":
        for r in rows[x]:
            if r[3] == "ack": reign[r[4]].append((r[2], x))
    spans = sorted((min(v)[0], max(v)[0], tl, {x for _, x in v}) for tl, v in reign.items())
    overlap = [f"{p[2]} on {p[3]} until {p[1] - q[0]:.1f}s into {q[2]} on {q[3]}" for p, q in zip(spans, spans[1:]) if q[0] < p[1]] + [f"{s[2]} written on both" for s in spans if len(s[3]) > 1]
    c.must(all(rows[x] and rows[x][-1][2] > time.time() - 200 for x in "ab"), "the row writers on both nodes are alive")
    warn = sum(r[3] == "warn" for x in "ab" for r in rows[x])
    if not c.must((not lost or lost_ok) and not overlap, "every acknowledged row survives and never two primaries", f"{sum(map(len, reign.values()))} rows, {len(lost)} lost, {len(spans)} timelines, overlap {overlap or 'none'}" + (f", {warn} with a warning" if warn else "")): STOP.append("acknowledged writes lost, or two primaries")
    c.note("longest time without", ", ".join(f"{k} {v}s" for k, v in gaps(c.t).items()))
    # Mostly about one's own test: a restart that nobody asked for.
    c.note("server restarts so far", ", ".join(f"{x} {on(x, 'systemctl show -p NRestarts --value tripvex-server')}" for x in "ab"))
def HOSTS(): return [x.removeprefix(f"{BOX}-") for x in docker("ps", "--format", "{{.Names}}").split() if re.fullmatch(BOX + r"-(h\d|iso)", x)]

# --- the cases ---------------------------------------------------------------------------------------------------

CASES = {}
def case(k, title, where="both"):
    def deco(f): CASES[k] = (title, where, f); return f
    return deco
def isolate(c, limit=20, via=None):
    c.must(not isolated("iso"), "the armed host is not isolated yet")
    t = trip(); c.within(limit, "the armed host isolates itself", lambda: isolated("iso"), 0.3, 90); return t
def release(c, via, limit=30, grace=90):
    c.must(isolated("iso"), "the host is isolated until then")
    code, r = api(via, "/agents/pair-iso/release", "POST"); c.must(code == 200, f"release accepted by {via}", f"{code} {r if code != 200 else ''}")
    t = c.within(limit, "the host is released", lambda: not isolated("iso"), 0.5, grace)
    if t is not None: reported()
    return t
def reported():
    """Until the server knows that it is done, it refuses the next release."""
    wait(60, "its agent to report the release", lambda: sql("SELECT status FROM agent_commands WHERE agent_id = 'pair-iso' AND kind = 'release_host' ORDER BY id DESC LIMIT 1") not in ("pending", "sent", "recalled"))
def incident_through(c, n, limit=30):
    """The next change on each host is stored although only n is there."""
    since = float(host("h1", "date +%s")); c.within(limit, f"new incidents of both hosts stored through {n}", lambda: all(int(sql(
        f"SELECT count(*) FROM incidents WHERE agent_id = 'pair-{h}' AND first_ts > {since:.0f}", n=n)) for h in ALERTING), 1)

@case("1", "Baseline: 20 changes at once, the primary far from half of the agents")
def c1(c):
    for x in ("a", "b"):
        if leader() != x: switchover(x)
        t = time.time(); vm = float(host("h1", "date +%s")) - t
        for h in ALERTING: burst(h, 10)
        time.sleep(12)
        lat = [float(v) for v in sql(f"SELECT received_ts - ts FROM events WHERE received_ts > {t + vm:.0f} AND seq = 1").split()]
        rows = sql(f"SELECT body FROM events WHERE seq = 1 AND received_ts > {t + vm - 2:.0f}").splitlines()
        late = [f"{h} {f}" for h in ALERTING for s, f in (l.split() for l in host(h, "tail -14 /raised").splitlines())
                if t + vm - 1 <= float(s) <= t + vm + 5 and not any(f'"pair-{h}"' in r and f"/srv/watched/{f}" in r for r in rows)]
        c.must(lat and max(lat) <= 5 and not late, f"primary on {x}: calls stored within 5s of being raised", f"{len(lat)} calls, slowest {max(lat or [0])}s, not there {late}")
    switchover("a")

@case("3", "A server is killed, then stays down")
def c3(c):
    for n in "ab":
        on("w", f"echo {IP[n]} > /run/tvx-hold"); time.sleep(12)
        fault(n, "kill", "server"); on(n, "systemctl stop tripvex-server"); on("w", "rm /run/tvx-hold")
        incident_through(c, other(n)); time.sleep(HOLD); on(n, "systemctl start tripvex-server"); c.within(20, f"{n} ready again", lambda: ready(n, time.time() - 1.5))

@case("4", "A server is frozen")
def c4(c):
    r = on("a", "systemctl show -p NRestarts --value tripvex-server"); fault("a", "freeze", "server"); incident_through(c, "b", 40)
    c.within(90, "systemd restarts it (WatchdogSec)", lambda: on("a", "systemctl show -p NRestarts --value tripvex-server") != r, 1, 150)
    on("a", "tvx-fault thaw server", check=False)

@case("5", "Enrollment, approval and key reset while A is down")
def c5(c):
    entries = lambda: int(sql("SELECT count(*) FROM audit_log WHERE target = 'pair-h5' AND action = 'agent.enroll_approved'")); before = entries()
    on("a", "systemctl stop tripvex-server"); start_host("h5", "ab"); c.must(True, "a new host joins through b, seconds after its approval", approve("h5", "b", False))
    # After a reset its next request is refused; it then asks again, at most every ten minutes. A restart asks at once.
    c.must(True, "after a reset of its key through b it joins again", approve("h5", "b"))
    on("a", "systemctl start tripvex-server"); c.within(20, "a ready", lambda: ready("a", time.time() - 1.5))
    c.within(20, "a sees it online too", lambda: agent("a", "h5")["status"] == "online")
    # (`actor` differs, one entry for each thing done)
    c.must(entries() - before == 2, "one audit entry for each approval")
    docker("stop", "-t", "10", f"{BOX}-h5"); docker("rm", f"{BOX}-h5")

@case("6", "A host is isolated while its first server does not answer")
def c6(c):
    fault("a", "cut-clients")
    try:
        for label, limit, kw in (("without ai_review", 8, {"extra_agent": "ai_review = false"}), ("as an agent does by default (ai_review)", 12, {})):
            reconfigure("iso", "ab", True, **kw); time.sleep(20); say(f"   {label}"); isolate(c, limit)
            reach = {n: host("iso", f"curl -s -o /dev/null -m 4 -w '%{{http_code}}' --cacert /etc/tripvex/ca.pem {INSIDE[n]}/healthz; true") for n in "ab"}
            c.must(reach["b"] == "200", "isolated, it still reaches b", reach); c.must(host("iso", "curl -s -m 3 -o /dev/null http://" + ("10.93.0.2:8080" if LOCAL else "example.com") + " && echo y; true") != "y", "and nothing else")
            release(c, "b", 40)
        c.note("the wait for the review", [l.split(" ", 1)[1][:170] for l in hostlog("iso").splitlines() if "no answer within" in l][-1:])
    finally: fault("a", "uncut")
    reconfigure("iso", "ab", True)

@case("7", "Planned switchover and back")
def c7(c):
    l = leader(); runs = lambda: [on(x, "systemctl show -p InvocationID --value tripvex-server") for x in "ab"]
    for to in (other(l), l):
        was = runs(); t = time.time(); on(to, PATRONICTL + f"switchover tripvex --candidate tvx-ha-{to} --force", 90)
        wait(90, f"{to} takes writes", lambda: acked(to, t)); wait(120, "standby", healthy); g = gaps(t)
        c.must(g["writes"] <= 30, f"{to} leads, never more than 30s without writes", g); c.must(runs() == was, "no server was restarted")

@case("8", "PostgreSQL crashes on the primary")
def c8(c):
    n = leader(); t = time.time(); fault(n, "kill", "postgres"); time.sleep(3)
    c.within(90, "writes again", lambda: acked("a", t + 2) or acked("b", t + 2)); c.note("the primary is", leader())

@case("9", "PostgreSQL is frozen on the primary")
def c9(c):
    n = leader(); fault(n, "freeze", "postgres"); t = time.time() + 2
    c.within(20, "/readyz 503 on both", lambda: all(http(x, "/readyz", timeout=8, auth=False)[0] == 503 for x in "ab"), 0.5, 60)
    # Either the other one takes over, or the watchdog resets the machine and it is back before its lease runs out.
    c.within(90, "writes again on their own", lambda: acked("a", t) or acked("b", t), grace=200, since=t - 2); SSH.clear()
    wait(180, "both machines to answer (the watchdog may have reset one)", lambda: all(on(x, "echo y", 10) == "y" for x in "ab"), 3); c.note("on", [x for x in "ab" if acked(x, t)])
    on(n, "tvx-fault thaw postgres", check=False)

def etcd_leader_to_w():
    """A new etcd leader renews every lease in full: losing a data node must not cost an election too."""
    ctl = ". /etc/profile.d/tvx-etcdctl.sh; "; ids = json.loads(on("w", ctl + "etcdctl member list -w json")); wid = next(m["ID"] for m in ids["members"] if m["name"] == "tvx-ha-w")
    lead = json.loads(on("w", ctl + "etcdctl endpoint status -w json"))[0]["Status"]["leader"]
    if lead != wid:
        lip = next(IP[m["name"][-1]] for m in ids["members"] if m["ID"] == lead); on("w", ctl + f"ETCDCTL_ENDPOINTS=https://{lip}:2379 etcdctl move-leader {wid:x}"); time.sleep(11)   # until Patroni has renewed its lease

@case("10", "Patroni hangs on the primary: the watchdog resets the machine", "live")
def c10(c):
    etcd_leader_to_w(); n = leader(); t = time.time(); b = on(n, "cat /proc/sys/kernel/random/boot_id"); fault(n, "freeze", "patroni")
    c.within(90, "the other one takes writes", lambda: acked(other(n), t)); SSH.pop(n, None)
    c.within(180, "the machine was reset", lambda: on(n, "cat /proc/sys/kernel/random/boot_id", 10) != b, 3)

@case("11", "The primary's region is lost, with a host isolated before")
def c11(c):
    if leader() != "a": switchover("a")
    isolate(c); time.sleep(5); t = time.time(); lose("a")
    c.within(45, "b takes writes", lambda: acked("b", t), 0.5, 120); c.within(90, "/readyz 200 on b", lambda: ready("b", t + 5), since=t)
    c.must(isolated("iso"), "the host is still isolated"); incident_through(c, "b", 60)
    release(c, "b", 40); start_host("h6", "ab"); c.must(True, "a new host joins through b, seconds after its approval", approve("h6", "b")); time.sleep(HOLD)
    docker("stop", "-t", "40", f"{BOX}-h6"); docker("rm", f"{BOX}-h6")
    c.t2 = time.time(); back("a"); c.within(300, "a follows again, without help", healthy, 2); c.note("the standby is", other(leader()))

@case("13", "The standby's region is lost, with 20 changes and a release at that moment")
def c13(c):
    if leader() != "a": switchover("a")
    isolate(c); time.sleep(8); lose("b"); t = time.time() + 3; rel = []   # + 3: in the cloud the power goes off just after ssh returns
    jobs = [threading.Thread(target=burst, args=(h, 10, 1)) for h in ALERTING] + [threading.Thread(target=lambda: rel.append(api("a", "/agents/pair-iso/release", "POST", timeout=60)))]
    for j in jobs: j.start()
    c.within(45, "a takes writes again", lambda: acked("a", t), 0.5, 120)
    for j in jobs: j.join()
    c.note("the release request was answered", rel[0][0])
    if c.within(30, "the release reaches the host", lambda: not isolated("iso"), 0.5, 90) is None:
        c.note("its command", sql("SELECT status || ', sent ' || (SELECT count(*) FROM audit_log WHERE action = 'host.release.requested') FROM agent_commands ORDER BY created_ts DESC LIMIT 1"))
        c.note("asking again", api("a", "/agents/pair-iso/release", "POST")); c.note("on the host itself", host("iso", "tripvex-agent release --yes --config /etc/tripvex/agent.toml 2>&1 | tail -1; true"))
        c.must(not isolated("iso"), "tripvex-agent release on the host works")
    time.sleep(HOLD); back("b")

@case("14", "A node's database is copied anew")
def c14(c):
    n = other(leader()); born = lambda: on(n, "stat -c '%i %Z' /var/lib/postgresql/17/tripvex/PG_VERSION"); old = born()
    on(n, PATRONICTL + f"reinit tripvex tvx-ha-{n} --force", 60); time.sleep(15)   # what Patroni lists can be a loop or two old
    c.within(600, "copied anew, and synchronous standby again", lambda: born() != old and healthy(), 2)

@case("15", "The third machine is lost")
def c15(c):
    l = leader(); lose("w"); time.sleep(HOLD); g = gaps(c.t); c.must(g["writes"] <= 10, "writes go on", g); c.must(leader() == l, "same primary"); back("w")

@case("16", "etcd loses its majority, a and b still see each other")
def c16(c):
    l = leader(); f = other(l)
    for n in (f, "w"): on(n, "systemctl stop etcd")
    time.sleep(HOLD); g = gaps(c.t); c.must(g["writes"] <= 30, "the primary goes on writing (failsafe)", g); c.must(not acked(f, c.t), "the standby is not promoted")
    for n in (f, "w"): on(n, "systemctl start --no-block etcd")

@case("17", "The primary is cut off from the others, but not from the agents")
def c17(c):
    if leader() != "a": switchover("a")
    fault("a", "cut", f"{IP['b']},{IP['w']}"); t = time.time()
    try:
        c.within(60, "b takes writes", lambda: acked("b", t), 0.5, 120); c.within(60, "/readyz on a is not 200", lambda: notready("a", t), 0.5, 120)
        late = [r for r in probe("a", t) if r[3] in ("ack", "warn")]; c.must(not late, "a acknowledges nothing after the cut", len(late)); incident_through(c, "b", 60); time.sleep(HOLD)
    finally: fault("a", "uncut")

@case("18", "Only the link between a and b is cut")
def c18(c):
    if leader() != "a": switchover("a")
    etcd_leader_to_w()
    t = time.time(); fault("a", "cut", IP["b"])
    try:
        c.within(45, "a takes writes again", lambda: acked("a", t + 1.5), 0.5, 120); time.sleep(HOLD); c.must(not acked("b", t), "b is not promoted"); c.must(leader() == "a", "a stays the primary")
        code = http("b", "/readyz", timeout=8, auth=False)[0]; c.must(code == 503, "/readyz on b says that it has no database", code); incident_through(c, "a", 60)
    finally: fault("a", "uncut")

@case("19", "The primary is suspended and wakes up")
def c19(c):
    if leader() != "a": switchover("a")
    t = time.time()
    if LOCAL: subprocess.run(["docker", "exec", "-i", "tvxha-net-a", "nft", "-f", "-"], input="table inet tvxlost {\nchain in { type filter hook input priority -400; policy drop; }\nchain out { type filter hook output priority -400; policy drop; }\n}\n", text=True, check=True); docker("pause", "tvxha-a")
    else: subprocess.run(["bash", "-c", f". {shlex.quote(HERE)}/lib.sh; guard; gcloud compute instances suspend tvx-ha-a --project $P --zone $ZA --quiet"], check=True, env={**os.environ, "PAIR_DIR": PAIR}, capture_output=True, timeout=600)
    c.within(45 if LOCAL else 120, "b takes writes", lambda: acked("b", t), 0.5, 240); time.sleep(HOLD); w = time.time()
    if LOCAL: docker("unpause", "tvxha-a"); docker("exec", "tvxha-net-a", "nft", "delete", "table", "inet", "tvxlost")
    else: SSH.pop("a", None); subprocess.run(["bash", "-c", f". {shlex.quote(HERE)}/lib.sh; guard; gcloud compute instances resume tvx-ha-a --project $P --zone $ZA --quiet"], check=True, env={**os.environ, "PAIR_DIR": PAIR}, capture_output=True, timeout=600)
    c.within(300, "a follows", healthy, 2); late = [r for r in probe("a", w) if r[3] == "ack"]; c.must(not late, "a acknowledged nothing after waking up", len(late))

@case("20", "An agent dies: one alarm, not two")
def c20(c):
    start_host("h7", "ab"); approve("h7", "a"); time.sleep(10)
    q = "SELECT count(*) FROM incidents WHERE agent_id = 'pair-h7' AND incident_id LIKE 'offline-%'"; n0 = int(sql(q)); docker("kill", f"{BOX}-h7")
    c.within(240, "the alarm about it", lambda: int(sql(q)) > n0, 2, 400); time.sleep(50); n1 = int(sql(q)); c.must(n1 == n0 + 1, "exactly one", n1 - n0)
    EXPECT_OFFLINE.update(sql("SELECT incident_id FROM incidents WHERE agent_id = 'pair-h7'").split()); docker("rm", "-f", f"{BOX}-h7")

@case("21", "The receiver of notifications is down, and a server dies meanwhile")
def c21(c):
    on("w", "systemctl stop tvx-receiver"); time.sleep(HOLD); fault("a", "kill", "server"); time.sleep(10); on("w", "systemctl start tvx-receiver"); t = time.time()
    c.within(1200, "everything arrives", lambda: sql("SELECT count(*) FROM outbox WHERE attempts > 0") == "0", 3); c.must(sql(f"SELECT count(*) FROM deliveries WHERE status = 'failed'") == "0", "nothing was given up")

@case("22", "Rolling upgrade: b, then a")
def c22(c):
    # BIN: the new binary. With the version that runs already it only shows that nothing is interrupted.
    ver = lambda: [on(n, "tripvex-server --version") for n in "ab"]; schema = lambda: sql("SELECT max(version) FROM schema_migrations")
    was, old, l = ver(), schema(), leader(); same = on(l, "sha256sum < /usr/bin/tripvex-server").split()[0] == hashlib.sha256(open(os.environ["BIN"], "rb").read()).hexdigest()
    newest = lambda: on(l, "ls /var/backups/tripvex/tripvex-*.dump 2>/dev/null | tail -1; true"); before = newest()
    time.sleep(30); t = time.time(); r = subprocess.run([f"{HERE}/install.sh", os.environ["BIN"], "server"], capture_output=True, text=True, env={**os.environ, "PAIR_DIR": PAIR}); c.must(r.returncode == 0, "install.sh ... server", r.stderr[-200:]); c.must(gaps(t)["both"] <= 3, "one of them is ready all the time", gaps(t))
    time.sleep(40)   # so that the standard check judges the changes made meanwhile
    c.note("versions before and after", f"{was} {ver()}, schema {old} {schema()}")
    if not same:
        d = newest(); c.must(d != before, "a dump was made", d)
        c.must(int(on(l, f"stat -c %Y {d}")) <= min(int(on(n, "date -d \"$(systemctl show -p ExecMainStartTimestamp --value tripvex-server)\" +%s")) for n in "ab"), "before the first new server started")

@case("24", "New server certificate and new database password")
def c24(c):
    env = {**os.environ, "PAIR_DIR": PAIR}; ser = lambda n: on(n, "openssl s_client -connect 127.0.0.1:8443 </dev/null 2>/dev/null | openssl x509 -noout -serial")
    old = ser("b"); os.rename(f"{PAIR}/server.pem", f"{PAIR}/server.pem.old"); subprocess.run([f"{HERE}/secrets.sh"], check=True, env=env)
    for n in "ba":
        on(n, "cat > /etc/tripvex/tls/server.pem", data=open(f"{PAIR}/server.pem").read()); on(n, "systemctl restart tripvex-server"); c.within(20, f"{n} ready with it", lambda: ready(n, time.time() - 1.5))
    c.must(ser("b") != old and ser("a") == ser("b"), "both present the new certificate")
    new = os.urandom(32).hex(); os.rename(f"{PAIR}/secrets/db.password", f"{PAIR}/secrets/db.password.old"); open(f"{PAIR}/secrets/db.password", "w").write(new); subprocess.run([f"{HERE}/secrets.sh"], check=True, env=env)
    if not LOCAL:   # the machines fetch it at every start
        for n in "ab": subprocess.run(["bash", "-c", f'. {shlex.quote(HERE)}/lib.sh; guard; gcloud secrets versions add tvx-db-url-{n} --project "$P" --data-file "$PAIR_DIR/secrets/db-url.{n}" --quiet'], check=True, env=env, capture_output=True)
    on(leader(), "cd /; runuser -u postgres -- psql -v ON_ERROR_STOP=1 -q", data=f"ALTER ROLE tripvex PASSWORD '{new}';")
    for n in "ba":
        on(n, "cat > /etc/tripvex/secrets/db.url", data=open(f"{PAIR}/secrets/db-url.{n}").read()); on(n, "systemctl restart tripvex-server"); c.within(20, f"{n} ready with the new password", lambda: ready(n, time.time() - 1.5))
    c.must(gaps(c.t)["both"] <= 3, "one of them is ready all the time", gaps(c.t))

@case("26", "The servers' clocks differ", "live")
def c26(c):
    if leader() != "a": switchover("a")   # else b's probe notes acknowledged rows in the future
    q = "SELECT count(*) FROM incidents WHERE incident_id LIKE 'offline-%'"; on("b", "systemctl stop systemd-timesyncd chrony 2>/dev/null; true"); n0 = int(sql(q))
    try:
        for ahead, secs in ((60, HOLD), (240, 60)):
            on("b", f"date -s @$(($(date +%s) + {ahead})) >/dev/null"); time.sleep(secs); n = int(sql(q)); on("b", f"date -s @$(($(date +%s) - {ahead})) >/dev/null"); c.must(n == n0, f"b {ahead}s ahead: no false alarm", n - n0); n0 = n
        c.must("behind this machine's" in on("b", "journalctl -u tripvex-server --since -30min --no-pager | grep -i clock; true"), "b's log says that its clock is off")
    finally: on("b", "systemctl start chrony 2>/dev/null || systemctl start systemd-timesyncd")
    EXPECT_OFFLINE.update(sql("SELECT incident_id FROM incidents WHERE incident_id LIKE 'offline-%'").split())

@case("27", "The standby, then the primary: what was left behind does not take over")
def c27(c):
    if leader() != "a": switchover("a")
    lose("b"); t = time.time() + 3   # (in the cloud the power goes off just after ssh returns)
    c.within(45, "a goes on alone", lambda: acked("a", t), 0.5, 120); time.sleep(75); lose("a"); time.sleep(3); t = time.time(); back("b"); time.sleep(HOLD)
    c.must(not acked("b", t), "b, which misses the last writes, is not promoted"); c.must(not ready("b"), "/readyz on b", LAST["b"][1]); back("a"); c.within(120, "a leads again", lambda: leader() == "a" and acked("a", t), 1, 300)

@case("29", "Everything is off, then on")
def c29(c):
    isolate(c); time.sleep(5)
    for n in "wba": lose(n)
    docker("restart", "-t", "2", f"{BOX}-iso"); time.sleep(HOLD); c.must(isolated("iso"), "the host is isolated again after its own restart")
    t = time.time()
    for n in "wab": back(n)
    c.within(300, "writes again, without help", lambda: acked("a", t) or acked("b", t), 1, 600); wait(120, "a server", lambda: ready("a", t) or ready("b", t)); release(c, "a" if ready("a") else "b", 60)

@case("30", "Backup and restore")
def c30(c):
    l = leader(); f = other(l)
    c.must("nothing to do" in on(f, "tripvex-pgdump"), "the standby makes no dump"); out = on(l, "tripvex-pgdump", 120); c.must("backup tripvex-" in out, "the primary does", out[-120:])
    dump = on(l, "ls /var/backups/tripvex/tripvex-*.dump | tail -1")
    on(l, f"cd /; runuser -u postgres -- createdb -O tripvex tripvex_restoretest; runuser -u postgres -- pg_restore --no-owner --role=tripvex --exit-on-error -d tripvex_restoretest < {dump}", 120)
    conf = "/root/restoretest.toml"
    on(l, f"umask 077; sed 's|/run/credentials/tripvex-server.service/|/etc/tripvex/secrets/|; /^\\[\\[notifier/,$d' /etc/tripvex/server.toml | sed 's|secrets/db.url|secrets/restoretest.url|' > {conf}; sed 's|/tripvex?|/tripvex_restoretest?|' /etc/tripvex/secrets/db.url > /etc/tripvex/secrets/restoretest.url")
    v = on(l, f"cd /; tripvex-server audit verify --config {conf} 2>&1; echo exit=$?"); c.must('"ok": true' in v and v.endswith("exit=0"), "the restored audit log verifies", v[-160:])
    n = [sql("SELECT count(*) FROM incidents", d) for d in ("tripvex_restoretest", "tripvex")]; c.must(0 < int(n[0]) <= int(n[1]), "incidents in the copy, and now", n)
    on(l, f"rm -f {conf} /etc/tripvex/secrets/restoretest.url; cd /; runuser -u postgres -- dropdb tripvex_restoretest")

LIVE_ONLY_NOTE = "applies to the cloud only"
def main():
    global START
    cmd, args = (sys.argv[1:2] or ["help"])[0], sys.argv[2:]
    if cmd not in ("hosts", "run", "check"): print(__doc__); [print(f"  {k:>3}  {t}" + ("" if w == "both" else f" ({w} only)")) for k, (t, w, _) in CASES.items()]; return
    if cmd == "run" and args != ["all"] and (not args or any(k not in CASES or (LOCAL and CASES[k][1] == "live") for k in args)): sys.exit("no such case here; there are: " + " ".join(CASES))
    if cmd == "run" and (args == ["all"] or "22" in args) and not os.path.isfile(os.environ.get("BIN", "")): sys.exit("BIN is not set to the tripvex-server that case 22 installs")
    if (cmd == "hosts" or {"5", "11", "20", "all"} & set(args)) and not os.path.isfile(os.environ.get("AGENT", "")): sys.exit("AGENT is not set to a tripvex-agent for this machine's Docker")
    say(f"the pair in {PAIR}:", "containers on this machine" if LOCAL else f"Google Cloud, project {P}")
    if not docker("images", "-q", "tvxha-node"):
        subprocess.run([f"{HERE}/local.sh", "image"], check=True, env={**os.environ, "PAIR_DIR": os.path.expanduser("~/tvx-rehearsal-local")})
    for n in "ab": threading.Thread(target=poller, args=(n,), daemon=True).start()
    if cmd == "hosts":
        start_probes()
        new = [h for h in ("h1", "h2", "iso") if h not in HOSTS()]
        for h in new: start_host(h, ALERTING.get(h, "ab"), h == "iso")
        for h, via in (("h1", "b"), ("h2", "a"), ("iso", "b")):
            if h in new or api("a", "/agents")[1]["counts"] == {} or not any(x["id"] == f"pair-{h}" for x in api("a", "/agents")[1]["agents"]): say(f"{h} approved through {via}, online after {approve(h, via)}s")
        return
    f = f"{OUT}/start"
    if not os.path.exists(f): open(f, "w").write(str(time.time()))
    START = float(open(f).read()); traffic(); time.sleep(100)   # else the first check has nothing old enough to judge
    try: EXPECT_OFFLINE.update(json.load(open(f"{OUT}/offline-seen")))
    except OSError: pass
    todo = [k for k, (_, w, _) in CASES.items() if w == "both" or (w == "live") != LOCAL] if args == ["all"] else args
    for k in todo if cmd == "run" else ["check"]:
        c = Case(k, CASES[k][0] if k in CASES else "Standard check"); traffic()
        try:
            if k in CASES:
                wait(300, "a healthy pair to begin with, both servers ready, iso not isolated", lambda: healthy() and ready("a", c.t) and ready("b", c.t) and not isolated("iso")); HEAD[0] = head(); CASES[k][2](c)
            standard(c)
        except Exception as e: c.must(False, "the case ran to its end", f"{type(e).__name__}: {e}"); STOP.append(f"case {k} broke off, its fault may still be there")
        c.took = round(time.time() - c.t); RESULTS.append(c)
        with open(f"{OUT}/results.jsonl", "a") as o: o.write(json.dumps({"case": k, "title": c.title, "at": c.t, "took": c.took, "rows": c.rows}) + "\n")
        json.dump(sorted(EXPECT_OFFLINE), open(f"{OUT}/offline-seen", "w"))
        if STOP: say("STOP:", *STOP, "- keep everything as it is and look"); break
    for h in ALERTING: host(h, "pkill -f '[/]srv/watched'; true", check=False)   # each file can be used once: none while no case runs
    bad = [(c.k, r) for c in RESULTS for r in c.rows if r[0] is False]
    say(f"{len(RESULTS)} case(s), {len(bad)} failed line(s)")
    for k, r in bad: say(f"  {k}: {r[1]}: {r[2]}")
    sys.exit(bool(bad))
main()
