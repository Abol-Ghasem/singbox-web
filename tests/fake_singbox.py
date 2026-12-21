#!/usr/bin/env python3
"""A minimal stand-in for the sing-box binary used ONLY by the test-suite.
Implements: `version`, `check -c`, `run -c <cfg> -D <dir>` with a Clash-API subset
(/version, /traffic, /proxies/<tag>/delay, /proxies/proxy, /connections).

Test hooks (by outbound `server` hostname):
- server startswith "invalid"  -> `check` and `run` fail like a core rejecting the config
- server startswith "flaky"    -> first delay request for the tag answers 504 Timeout,
                                  later ones answer 200/42 (state kept in the -D workdir)
"""
import json, os, socket, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse

args = sys.argv[1:]
if args[:1] == ["version"]:
    print("sing-box version 1.12.0\n\nEnvironment: fake"); sys.exit(0)
cfgp = args[args.index("-c") + 1] if "-c" in args else None
cfg = json.load(open(cfgp)) if cfgp else {}
workdir = args[args.index("-D") + 1] if "-D" in args else "."
rejected = [o for o in cfg.get("outbounds", []) if str(o.get("server", "")).startswith("invalid")]
if args[:1] == ["check"]:
    ob = cfg.get("outbounds", [])
    if not ob:
        print("FATAL no outbounds", file=sys.stderr); sys.exit(1)
    if rejected:
        print("FATAL invalid outbound: " + rejected[0]["server"], file=sys.stderr); sys.exit(1)
    sys.exit(0)
if rejected:
    print("FATAL start failed: invalid outbound: " + rejected[0]["server"], flush=True); sys.exit(1)

clash = cfg["experimental"]["clash_api"]
host, port = clash["external_controller"].split(":")
secret = clash["secret"]
tags = {o["tag"]: o for o in cfg["outbounds"]}
for ib in cfg.get("inbounds", []):
    if ib.get("listen_port"):
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((ib.get("listen", "127.0.0.1"), ib["listen_port"])); s.listen(5)
print("INFO fake sing-box started", flush=True)

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _auth(self):
        if self.headers.get("Authorization") != f"Bearer {secret}":
            self.send_response(401); self.end_headers(); return False
        return True
    def _json(self, code, obj):
        b = json.dumps(obj).encode(); self.send_response(code)
        self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if not self._auth(): return
        u = urlparse(self.path); p = unquote(u.path)
        if p == "/version": return self._json(200, {"version": "fake"})
        if p == "/traffic":
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
            try:
                while True:
                    self.wfile.write(b'{"up":1000,"down":2000}\n'); self.wfile.flush(); time.sleep(0.2)
            except Exception: return
        if p == "/connections":
            return self._json(200, {"uploadTotal": 5, "downloadTotal": 9, "memory": 1, "connections": [
                {"id": "c1", "metadata": {"host": "example.com", "destinationPort": "443", "network": "tcp", "type": "http", "sourceIP": "127.0.0.1"},
                 "chains": ["proxy"], "rule": "final", "upload": 1, "download": 2, "start": "x"}]})
        if p == "/proxies/proxy": return self._json(200, {"now": "srv-x", "type": "URLTest"})
        if p.startswith("/proxies/") and p.endswith("/delay"):
            tag = p.split("/")[2]
            if tag not in tags: return self._json(404, {"message": "not found"})
            host_ = tags[tag].get("server", "")
            if host_.startswith("bad"): return self._json(503, {"message": "An error occurred in the delay test"})
            if host_.startswith("flaky"):
                marker = os.path.join(workdir, ".seen-" + tag)
                if not os.path.exists(marker):
                    try: open(marker, "w").close()
                    except OSError: pass
                    return self._json(504, {"message": "Timeout"})
                return self._json(200, {"delay": 42})
            return self._json(200, {"delay": 42})
        self._json(404, {"message": "nope"})
    def do_DELETE(self):
        if self._auth(): self.send_response(204); self.end_headers()

ThreadingHTTPServer((host, int(port)), H).serve_forever()
