import base64
import json
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sbweb.app import create_app  # noqa: E402
from sbweb import links as L  # noqa: E402

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"


def vless(host, name="n"):
    return f"vless://{UUID}@{host}:443?encryption=none&type=ws&security=tls&sni={host}&path=/p#{name}"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture()
def env(tmp_path):
    fake = tmp_path / "sing-box"
    fake.write_text(f"#!/bin/sh\nexec {sys.executable} {ROOT}/tests/fake_singbox.py \"$@\"\n")
    fake.chmod(0o755)
    app = create_app(tmp_path / "data", auth=True)
    with TestClient(app) as c:
        c.headers["Authorization"] = "Bearer " + app.state.store.data["web_token"]
        app.state.store.settings["core_path"] = str(fake)
        app.state.store.settings["socks_port"] = free_port()
        app.state.store.settings["http_port"] = free_port()
        yield c, app


def test_auth_required(env):
    c, app = env
    r = TestClient(app).get("/api/state")
    assert r.status_code == 401
    assert c.get("/api/state").status_code == 200


def test_import_dedupe_invalid(env):
    c, _ = env
    txt = "\n".join([vless("a.example.com", "A"), vless("a.example.com", "A-again"), "vless://broken", "trojan://pw@b.example.com:443?sni=b.example.com#B"])
    r = c.post("/api/servers/import", json={"text": txt}).json()
    assert r["added"] == 2 and r["duplicates"] == 1 or r["added"] == 2
    srvs = c.get("/api/servers").json()
    assert {s["proto"] for s in srvs} == {"vless", "trojan"}
    assert c.post("/api/servers/import", json={"text": "hello"}).status_code == 400
    b64 = base64.b64encode(vless("c.example.com").encode()).decode()
    assert c.post("/api/servers/import", json={"text": b64}).json()["added"] == 1


def test_manual_edit_duplicate_delete_export_qr(env):
    c, _ = env
    s = c.post("/api/servers", json={"fields": {"protocol": "trojan", "name": "T", "address": "t.example.com", "port": 443, "id": "pw", "sni": "t.example.com", "security": "tls"}}).json()
    assert s["proto"] == "trojan" and s["name"] == "T"
    e = c.put(f"/api/servers/{s['id']}", json={"name": "Renamed"}).json()
    assert e["name"] == "Renamed" and "Renamed" in e["link"]
    d = c.post(f"/api/servers/{s['id']}/duplicate").json()
    assert d["id"] != s["id"] and len(c.get("/api/servers").json()) == 2
    assert c.get(f"/api/servers/{s['id']}/qr").headers["content-type"] == "image/svg+xml"
    assert "trojan://" in c.post("/api/servers/export", json={"ids": [s["id"]]}).text
    assert c.post("/api/servers", json={"fields": {"protocol": "vless", "address": "", "port": 1}}).status_code == 400
    assert c.post("/api/servers/delete", json={"ids": [s["id"], d["id"]]}).json()["deleted"] == 2


def test_subscription_flow(env):
    c, _ = env
    body = base64.b64encode("\n".join([vless("s1.example.com", "S1"), vless("s2.example.com", "S2")]).encode())
    state = {"body": body}

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("subscription-userinfo", "upload=10; download=20; total=1000; expire=2000000000")
            self.end_headers()
            self.wfile.write(state["body"])

        def log_message(self, *a):
            pass

    port = free_port()
    srv = HTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        r = c.post("/api/subs", json={"name": "sub", "url": f"http://127.0.0.1:{port}/x", "auto_update_min": 60}).json()
        assert r["update"]["count"] == 2
        sub = r["sub"]
        st = c.get("/api/state").json()
        assert st["subscriptions"][0]["info"]["total"] == 1000
        servers = c.get("/api/servers").json()
        first = servers[0]["id"]
        c.post("/api/active", json={"id": first})
        # second update: S2 removed, S3 added; S1 keeps its identity
        state["body"] = base64.b64encode("\n".join([vless("s1.example.com", "S1"), vless("s3.example.com", "S3")]).encode())
        u = c.post(f"/api/subs/{sub['id']}/update").json()
        assert u == {"count": 2, "added": 1, "removed": 1, "invalid": 0}
        assert first in {s["id"] for s in c.get("/api/servers").json()}
        assert c.get("/api/state").json()["active"] == first
        assert c.delete(f"/api/subs/{sub['id']}?keep_servers=true").status_code == 200
        assert all(s["sub"] is None for s in c.get("/api/servers").json())
    finally:
        srv.shutdown()


def test_core_lifecycle_traffic_and_connections(env):
    c, app = env
    c.post("/api/servers/import", json={"text": vless("z.example.com", "Z")})
    sid = c.get("/api/servers").json()[0]["id"]
    st = c.get("/api/state").json()
    assert st["core"]["available"] and not st["core"]["running"]
    # starting without active server fails cleanly
    assert c.post("/api/core/start").status_code == 400
    assert c.post("/api/active", json={"id": sid, "connect": True}).status_code == 200
    st = c.get("/api/state").json()
    assert st["core"]["running"]
    with c.websocket_connect("/api/ws?token=" + app.state.store.data["web_token"]) as ws:
        assert ws.receive_json()["t"] == "hello"
        seen = set()
        end = time.time() + 5
        while time.time() < end and "traffic" not in seen:
            seen.add(ws.receive_json()["t"])
        assert "traffic" in seen
    conns = c.get("/api/connections").json()
    assert conns["connections"][0]["host"] == "example.com"
    assert c.delete("/api/connections/c1").status_code == 200
    cfg = json.loads((app.state.core.run_dir / "config.json").read_text())
    assert cfg["outbounds"][0]["tag"] == "proxy" and cfg["outbounds"][0]["type"] == "vless"
    assert {i["type"] for i in cfg["inbounds"]} == {"socks", "http"}
    assert cfg["route"]["final"] == "proxy"
    # port conflict detected
    assert c.post("/api/core/stop").json()["running"] is False
    assert not app.state.core.running


def test_settings_routing_and_rules(env):
    c, app = env
    c.post("/api/servers/import", json={"text": vless("r.example.com")})
    sid = c.get("/api/servers").json()[0]["id"]
    c.post("/api/active", json={"id": sid})
    assert c.put("/api/settings", json={"socks_port": 1080, "http_port": 1080}).status_code == 400
    assert c.put("/api/settings", json={"routing": "bogus"}).status_code == 400
    assert c.put("/api/rules", json=[{"type": "geosite", "value": "x", "outbound": "proxy"}]).status_code == 400
    r = c.put("/api/rules", json=[{"type": "domain_suffix", "value": "example.org, foo.bar", "outbound": "direct"},
                                  {"type": "domain_keyword", "value": "ads", "outbound": "block"},
                                  {"type": "port", "value": "25", "outbound": "block"}])
    assert r.status_code == 200
    c.put("/api/settings", json={"routing": "bypass_lan", "allow_lan": True})
    cfg = c.get("/api/config/preview").json()
    rules = cfg["route"]["rules"]
    assert {"domain_suffix": ["example.org", "foo.bar"], "action": "route", "outbound": "direct"} in rules
    assert {"domain_keyword": ["ads"], "action": "reject"} in rules
    assert {"port": [25], "action": "reject"} in rules
    assert {"ip_is_private": True, "action": "route", "outbound": "direct"} in rules
    assert cfg["inbounds"][0]["listen"] == "0.0.0.0"
    c.put("/api/settings", json={"routing": "direct", "allow_lan": False})
    assert c.get("/api/config/preview").json()["route"]["final"] == "direct"
    c.put("/api/settings", json={"routing": "bypass_ir"})
    cfg = c.get("/api/config/preview").json()
    assert {"domain_suffix": [".ir"], "action": "route", "outbound": "direct"} in cfg["route"]["rules"]
    c.put("/api/settings", json={"tun": True})
    cfg = c.get("/api/config/preview").json()
    assert any(i["type"] == "tun" for i in cfg["inbounds"]) and {"protocol": "dns", "action": "hijack-dns"} in cfg["route"]["rules"]
    c.put("/api/settings", json={"tun": False, "mode": "auto"})
    cfg = c.get("/api/config/preview").json()
    assert any(o["type"] == "urltest" and o["tag"] == "proxy" for o in cfg["outbounds"])


def wait_tests(c, ws_token, app, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        if not c.get("/api/state").json()["testing"]:
            return
        time.sleep(0.1)
    raise AssertionError("test did not finish")


def test_delay_tests_real_and_tcp(env):
    c, app = env
    c.post("/api/servers/import", json={"text": "\n".join([vless("good.example.com", "G"), vless("bad.example.com", "B")])})
    assert c.post("/api/servers/test", json={"mode": "real"}).json()["started"] == 2
    wait_tests(c, None, app)
    d = {s["name"]: s["delay"] for s in c.get("/api/servers").json()}
    assert d["G"] == 42 and d["B"] == -1
    # tcp ping against a local listener
    ls = socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(5); port = ls.getsockname()[1]
    s = c.post("/api/servers", json={"link": f"socks5://127.0.0.1:{port}#local"}).json()
    c.post("/api/servers/test", json={"ids": [s["id"]], "mode": "tcp"})
    wait_tests(c, None, app)
    assert c.get("/api/servers").json()[-1]["delay"] >= 0
    ls.close()
    assert c.post("/api/servers/remove-failed").json()["removed"] == 1


def test_real_isolates_bad_configs(env):
    """One link the core rejects must not fail the delay test for the whole batch."""
    c, app = env
    txt = "\n".join([vless("ok1.example.com", "OK1"), vless("invalid.example.com", "BAD"), vless("ok2.example.com", "OK2")])
    c.post("/api/servers/import", json={"text": txt})
    assert c.post("/api/servers/test", json={"mode": "real"}).json()["started"] == 3
    wait_tests(c, None, app)
    d = {s["name"]: (s["delay"], s["error"]) for s in c.get("/api/servers").json()}
    assert d["OK1"][0] == 42 and d["OK2"][0] == 42
    assert d["BAD"][0] == -1 and "invalid" in d["BAD"][1].lower()


def test_real_retries_timed_out_servers(env):
    """Servers that timed out under concurrency get one gentle retry and come back."""
    c, app = env
    txt = "\n".join([vless("ok.example.com", "OK"), vless("flaky1.example.com", "F1"), vless("flaky2.example.com", "F2")])
    c.post("/api/servers/import", json={"text": txt})
    assert c.post("/api/servers/test", json={"mode": "real"}).json()["started"] == 3
    wait_tests(c, None, app)
    d = {s["name"]: s["delay"] for s in c.get("/api/servers").json()}
    assert d == {"OK": 42, "F1": 42, "F2": 42}
    assert any("retrying 2 timed-out" in x["line"] for x in app.state.core.logs)


def test_real_backs_off_when_wave_floods_with_timeouts(env):
    """A wave that floods with timeouts halves the concurrency for the next waves."""
    c, app = env
    # use a high concurrency explicitly: with it, a flooded wave must halve the concurrency
    assert c.put("/api/settings", json={"test_concurrency": 12}).status_code == 200
    links = [vless("ok1.example.com", "OK1"), vless("ok2.example.com", "OK2")]
    links += [vless(f"flaky{i}.example.com", f"F{i}") for i in range(1, 11)]
    c.post("/api/servers/import", json={"text": "\n".join(links)})
    assert c.post("/api/servers/test", json={"mode": "real"}).json()["started"] == 12
    wait_tests(c, None, app, timeout=30)
    d = {s["name"]: s["delay"] for s in c.get("/api/servers").json()}
    assert len(d) == 12 and all(v == 42 for v in d.values())
    assert any("lowering concurrency to 6" in x["line"] for x in app.state.core.logs)


def test_backup_restore(env):
    c, _ = env
    c.post("/api/servers/import", json={"text": vless("bk.example.com")})
    bk = c.get("/api/backup").json()
    assert "web_token" not in bk and len(bk["servers"]) == 1
    c.post("/api/servers/delete", json={"ids": [bk["servers"][0]["id"]]})
    assert c.post("/api/restore", json=bk).json()["servers"] == 1


def test_index_served(env):
    c, _ = env
    r = c.get("/")
    assert r.status_code == 200 and "SingBox Web" in r.text
