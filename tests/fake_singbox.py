#!/usr/bin/env python3
"""A minimal stand-in for the sing-box binary used ONLY by the test-suite.
Implements: `version`, `check -c`, `run -c <cfg> -D <dir>` with a Clash-API subset
(/version, /traffic, /proxies/<tag>/delay, PUT /proxies/<tag> for selectors,
/proxies/proxy, /connections) and real loopback HTTP proxy listeners on inbound ports.

Test hooks (by outbound `server` hostname):
- server startswith "invalid"  -> `check` and `run` fail like a core rejecting the config
- server startswith "flaky"    -> first delay request for the tag answers 504 Timeout,
                                 later ones answer 200/42 (state kept in the -D workdir)
- server startswith "bad"      -> delay request answers 503 (so delay == -1)
- server matches ^p(\\d+)      -> delay request answers that many ms (e.g. p20... -> 20 ms)
- inbound proxy requests       -> forwarded to the requested HTTP origin, attributed to the
                                 currently selected outbound of `route.final` (selector)
- env SB_FAKE_LOG              -> if set, appends JSON lines of selector switches, download
                                 requests and delivered byte counts (survives tmp cleanup)
"""
import http.client
import json
import os
import re
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse

args = sys.argv[1:]
if args[:1] == ["version"]:
    print("sing-box version 1.12.0\n\nEnvironment: fake")
    sys.exit(0)
cfgp = args[args.index("-c") + 1] if "-c" in args else None
cfg = json.load(open(cfgp)) if cfgp else {}
workdir = args[args.index("-D") + 1] if "-D" in args else "."
rejected = [o for o in cfg.get("outbounds", []) if str(o.get("server", "")).startswith("invalid")]
if args[:1] == ["check"]:
    ob = cfg.get("outbounds", [])
    if not ob:
        print("FATAL no outbounds", file=sys.stderr)
        sys.exit(1)
    if rejected:
        print("FATAL invalid outbound: " + rejected[0]["server"], file=sys.stderr)
        sys.exit(1)
    sys.exit(0)
if rejected:
    print("FATAL start failed: invalid outbound: " + rejected[0]["server"], flush=True)
    sys.exit(1)

clash = cfg["experimental"]["clash_api"]
host, port = clash["external_controller"].split(":")
secret = clash["secret"]
tags = {o["tag"]: o for o in cfg.get("outbounds", [])}
sels = {o["tag"]: list(o.get("outbounds", [])) for o in cfg.get("outbounds", []) if o.get("type") == "selector"}
sel_now = {o["tag"]: (o.get("default") or (o.get("outbounds") or [""])[0])
           for o in cfg.get("outbounds", []) if o.get("type") == "selector"}
route_final = str(cfg.get("route", {}).get("final", ""))
LOGF = os.environ.get("SB_FAKE_LOG", "")
LOCK = threading.Lock()


def flog(obj):
    if not LOGF:
        return
    with LOCK:
        try:
            with open(LOGF, "a", encoding="utf-8") as f:
                f.write(json.dumps(obj) + "\n")
        except OSError:
            pass


class InboundProxyH(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.close_connection = True
        u = urlparse(self.path)
        if not u.scheme or not u.hostname:
            self.send_response(400)
            self.end_headers()
            return
        rt = route_final
        with LOCK:
            chosen = sel_now.get(rt, rt)
        ob = tags.get(chosen, {})
        ob_server = str(ob.get("server", ""))
        flog({"kind": "speed_req", "tag": chosen, "server": ob_server,
              "in_port": self.server.server_address[1], "ts": time.time()})
        conn = None
        resp = None
        sent = 0
        try:
            conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=10)
            hdrs = {}
            for k in ("Range", "Accept-Encoding", "User-Agent"):
                v = self.headers.get(k)
                if v:
                    hdrs[k] = v
            path_q = (u.path or "/") + (("?" + u.query) if u.query else "")
            conn.request("GET", path_q, headers=hdrs)
            resp = conn.getresponse()
            self.send_response(resp.status)
            for k in ("Content-Length", "Content-Type", "Content-Disposition"):
                v = resp.getheader(k)
                if v:
                    self.send_header(k, v)
            self.send_header("Connection", "close")
            self.end_headers()
            while True:
                data = resp.read(65536)
                if not data:
                    break
                self.wfile.write(data)
                self.wfile.flush()
                sent += len(data)
        except Exception:
            pass
        finally:
            flog({"kind": "speed_done", "tag": chosen, "server": ob_server, "bytes": sent})
            for x in (resp, conn):
                try:
                    if x:
                        x.close()
                except Exception:
                    pass


_inbounds_srvs = []
for ib in cfg.get("inbounds", []):
    if ib.get("listen_port"):
        ih = ThreadingHTTPServer((ib.get("listen", "127.0.0.1"), int(ib["listen_port"])), InboundProxyH)
        ih.daemon_threads = True
        _inbounds_srvs.append(ih)
        threading.Thread(target=ih.serve_forever, daemon=True).start()

print("INFO fake sing-box started", flush=True)


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _auth(self):
        if self.headers.get("Authorization") != f"Bearer {secret}":
            self.send_response(401)
            self.end_headers()
            return False
        return True

    def _json(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if not self._auth():
            return
        u = urlparse(self.path)
        p = unquote(u.path)
        if p == "/version":
            return self._json(200, {"version": "fake"})
        if p == "/traffic":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            try:
                while True:
                    self.wfile.write(b'{"up":1000,"down":2000}\n')
                    self.wfile.flush()
                    time.sleep(0.2)
            except Exception:
                return
        if p == "/connections":
            return self._json(200, {"uploadTotal": 5, "downloadTotal": 9, "memory": 1, "connections": [
                {"id": "c1", "metadata": {"host": "example.com", "destinationPort": "443", "network": "tcp",
                                         "type": "http", "sourceIP": "127.0.0.1"},
                 "chains": ["proxy"], "rule": "final", "upload": 1, "download": 2, "start": "x"}]})
        if p == "/proxies/proxy":
            return self._json(200, {"now": "srv-x", "type": "URLTest"})
        if p.startswith("/proxies/") and p.endswith("/delay"):
            tag = p.split("/")[2]
            if tag not in tags:
                return self._json(404, {"message": "not found"})
            host_ = tags[tag].get("server", "")
            if host_.startswith("bad"):
                return self._json(503, {"message": "An error occurred in the delay test"})
            if host_.startswith("flaky"):
                marker = os.path.join(workdir, ".seen-" + tag)
                if not os.path.exists(marker):
                    try:
                        open(marker, "w").close()
                    except OSError:
                        pass
                    return self._json(504, {"message": "Timeout"})
                return self._json(200, {"delay": 42})
            m = re.match(r"^p(\d+)", host_)
            if m:
                return self._json(200, {"delay": int(m.group(1))})
            return self._json(200, {"delay": 42})
        self._json(404, {"message": "nope"})

    def do_PUT(self):
        if not self._auth():
            return
        u = urlparse(self.path)
        p = unquote(u.path)
        if p.startswith("/proxies/"):
            tag = p.split("/")[2]
            ln = int(self.headers.get("Content-Length") or 0)
            try:
                body = json.loads(self.rfile.read(ln) or b"{}")
            except Exception:
                body = {}
            name = body.get("name")
            if tag in sels and name in sels[tag]:
                with LOCK:
                    sel_now[tag] = name
                flog({"kind": "select", "selector": tag, "name": name})
                self.send_response(204)
                self.end_headers()
                return
            return self._json(400, {"message": "Must be a Selector or not found"})
        self._json(404, {"message": "nope"})

    def do_DELETE(self):
        if self._auth():
            self.send_response(204)
            self.end_headers()


ThreadingHTTPServer((host, int(port)), H).serve_forever()
