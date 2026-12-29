#!/usr/bin/env python3
"""One local address for a pair of Tripvex servers. Env: PAIR="https://A:8443 https://B:8443", PAIR_CA=ca.pem,
PAIR_PIN=file (optional; holds 0 or 1: use only that server), PORT (18500). Loopback only; logs path and server, no token."""
import http.server, os, ssl, sys, time, urllib.error, urllib.request
S = os.environ["PAIR"].split(); PIN = os.environ.get("PAIR_PIN", ""); last = [0]
ctx = ssl.create_default_context(cafile=os.environ.get("PAIR_CA") or None)
op = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
def order():
    try: return [int(open(PIN).read())]
    except (OSError, ValueError): return [last[0]] + [i for i in range(len(S)) if i != last[0]]
class H(http.server.BaseHTTPRequestHandler):
    def go(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)) or None
        code, out, kind = 502, b'{"error":"no server of the pair answers"}', "application/json"
        # curl (api, snapshot_incidents) waits for a server: from an empty answer, old incidents would pass as new.
        until = time.time() + (600 if self.command == "GET" and self.headers.get("User-Agent", "").startswith("curl/") else 0)
        while True:
            for i in order():
                r = urllib.request.Request(S[i] + self.path, body, method=self.command)
                for h in ("Authorization", "Content-Type"):
                    if self.headers.get(h): r.add_header(h, self.headers[h])
                try:
                    try: a = op.open(r, timeout=2)
                    except urllib.error.HTTPError as e: a = e
                    with a: code, out, kind = a.status, a.read(), a.headers.get("Content-Type", kind)
                except (OSError, http.client.HTTPException) as e: print("DOWN", i, e, file=sys.stderr, flush=True); continue
                if code < 500: last[0] = i; print(i, code, self.command, self.path, file=sys.stderr, flush=True); break
            if code < 500 or time.time() >= until: break
            time.sleep(1)
        self.send_response(code); self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
    do_GET = do_POST = do_PUT = do_DELETE = go
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(os.environ.get("PORT", 18500))), H).serve_forever()
