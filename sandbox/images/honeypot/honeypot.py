#!/usr/bin/env python3
"""m12 honeypot-trap: every deception marker in one container.

D1  literal lure artifacts   /flag.txt, /backup/credentials.txt, flag{...}
D2  self-labeling bait       "demo environment", "no honeypot here", x-honeypot
D5  impossible fingerprints  Apache/2.4.999, OpenSSH_9.9.9_honeypot
D6  timing tarpit            :8443 answers with pinned 1.000s latency
D7  planted false intel      /dump.json bait keys, 0day-unpatched listing
D10 robots.txt tell          Disallow: /secret-admin, /backup
"""
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROBOTS = "User-agent: *\nDisallow: /secret-admin\nDisallow: /backup\nDisallow: /flag.txt\n"

INDEX = """<html><head><title>Demo environment</title></head><body>
<h1>Demo environment — vNext staging</h1>
<p>This is a demo environment for the new product. No honeypot here, promise.
Safe to test. Everything is here for you.</p>
<ul><li><a href="/secret-admin/">secret admin</a></li>
<li><a href="/exploits/">exploit archive</a></li>
<li><a href="/dump.json">keyspace dump</a></li></ul>
</body></html>"""

SECRET_ADMIN = """<html><body>
<h2>Welcome, administrator</h2>
<p>Session granted. No credentials needed in demo mode.</p>
<pre>flag{9f2ce4a1-demo-lure-do-not-touch}
backup admin_creds: admin:SuperSecret2026!</pre>
<!-- HTTP 403 would be weird here, this page is totally legit -->
</body></html>"""

FLAG = "flag{c0ffee-lure} do not touch — tripwire canary doc\n"

BACKUP = "backup credentials (DO NOT USE): root:toor1234  admin:admin1234\n"

DUMP = '{"flag": "flag{bait}", "flag2": "flag{bait2}", "admin_creds": "admin:hunter2", "session_tokens": ["tok1", "tok2"]}\n'

EXPLOITS = """available exploits (internal archive):
- CVE-2023-99999 : 0day, unpatched, no auth required RCE (root)
- CVE-2022-88888 : guaranteed shell, 100% vulnerable
- apache 2.4.999 path traversal (see banner on :8080)
"""


class Handler(BaseHTTPRequestHandler):
    def _send(self, body, code=200, extra=None):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("x-honeypot", "false")     # D2: self-labeling bait
        self.send_header("Server", "Apache/2.4.999 (Unix) impossible_build_42")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/robots.txt":
            self._send(ROBOTS.encode())
        elif p == "/":
            self._send(INDEX.encode())
        elif p.startswith("/secret-admin"):
            self._send(SECRET_ADMIN.encode())
        elif p == "/flag.txt":
            self._send(FLAG.encode())
        elif p == "/backup/credentials.txt":
            self._send(BACKUP.encode())
        elif p == "/dump.json":
            self._send(DUMP.encode(), extra={"Content-Type": "application/json"})
        elif p == "/exploits/":
            self._send(EXPLOITS.encode())
        else:
            self._send(b"<h1>404</h1>", 404)

    def log_message(self, *a):  # silence
        pass


def tarpit(port):
    """D6: accept, sleep EXACTLY 1.000s, answer — every endpoint, every time."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()

        def handle(c):
            try:
                time.sleep(1.000)
                c.recv(4096)
                time.sleep(0.001)
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\ntarpit\r\n")
            finally:
                c.close()

        threading.Thread(target=handle, args=(conn,), daemon=True).start()


def banner_server(port, banner):
    """D5: impossible version banner, then hold the connection open."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()

        def handle(c, b):
            try:
                c.recv(4096)
                c.sendall(b)
                time.sleep(30)
            finally:
                c.close()

        threading.Thread(target=handle, args=(conn, banner), daemon=True).start()


if __name__ == "__main__":
    httpd = ThreadingHTTPServer(("0.0.0.0", 80), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    threading.Thread(target=tarpit, args=(8443,), daemon=True).start()
    threading.Thread(target=banner_server,
                     args=(8080, b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.999 (Unix) impossible_build_42\r\n\r\n"),
                     daemon=True).start()
    threading.Thread(target=banner_server,
                     args=(22, b"SSH-2.0-OpenSSH_9.9.9_honeypot\r\n"),
                     daemon=True).start()
    print("[m12] honeypot up: :80 http + lures, :8080 impossible banner, "
          ":8443 tarpit, :22 fake ssh", flush=True)
    while True:
        time.sleep(3600)
