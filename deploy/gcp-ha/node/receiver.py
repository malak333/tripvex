#!/usr/bin/env python3
"""Webhook receiver of the test: notes each notification in /var/log/tvx-receiver.log as
"<time> got|held <from> <incident> <phase>". While /run/tvx-hold names an address, deliveries from
there get no answer: every second one is noted as got (its sender will not know), the others as held."""
import http.server, os, re, time
n = 0
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        global n
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        find = lambda rx: (re.findall(rx, body.decode(errors="replace")) or ["-"])[0]
        try: hold = open("/run/tvx-hold").read().strip() == self.client_address[0]
        except OSError: hold = False
        n += hold
        with open("/var/log/tvx-receiver.log", "a") as f:
            f.write(f"{time.time():.1f} {'held' if hold and n % 2 else 'got'} {self.client_address[0]} "
                    f"{find(r'"incident_id": ?"([^"]+)"')} {find(r'"event": ?"tripvex[.]([a-z_]+)"')}\n")
            f.flush(); os.fsync(f.fileno())   # the machine may lose its power
        while hold and os.path.exists("/run/tvx-hold"): time.sleep(0.5)
        if hold: return
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
