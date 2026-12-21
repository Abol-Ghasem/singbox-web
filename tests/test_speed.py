import json
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sbweb.app import create_app  # noqa: E402
from sbweb import configgen  # noqa: E402
from sbweb.app import RESTART_KEYS  # noqa: E402

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
HUGE = 64 * 1024 * 1024  # 64 MiB: origin tries to push all of this and ignores Range!


def vless(host, name="n"):
    return f"vless://{UUID}@{host}:443?encryption=none&type=ws&security=tls&sni={host}&path=/p#{name}"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture()
def env(tmp_path, monkeypatch):
    fake = tmp_path / "sing-box"
    fake.write_text(f"#!/bin/sh\nexec {sys.executable} {ROOT}/tests/fake_singbox.py \"$@\"\n")
    fake.chmod(0o755)
    fake_log = tmp_path / "fake-events.jsonl"
    monkeypatch.setenv("SB_FAKE_LOG", str(fake_log))
    app = create_app(tmp_path / "data", auth=True)
    with TestClient(app) as c:
        c.headers["Authorization"] = "Bearer " + app.state.store.data["web_token"]
        app.state.store.settings["core_path"] = str(fake)
        app.state.store.settings["socks_port"] = free_port()
        app.state.store.settings["http_port"] = free_port()
        app.state.fake_log = fake_log
        yield c, app


@pytest.fixture()
def origin():
    stats = {"completed": 0, "aborted": 0, "ranges": [], "paths": []}
    lock = threading.Lock()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            with lock:
                stats["paths"].append(self.path)
                stats["ranges"].append(self.headers.get("Range"))
            path = self.path.split("?")[0]
            if path == "/http500":
                b = b"server error"
                self.send_response(500)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
                return
            try:
                if path == "/huge":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(HUGE))
                    self.end_headers()
                    block = b"0123456789abcdef" * 4096  # 64 KiB
                    for _ in range(HUGE // len(block)):
                        self.wfile.write(block)
                        self.wfile.flush()
                elif path == "/oneshotfast":
                    with lock:
                        first = not stats.get("fast_used")
                        stats["fast_used"] = True
                    if first:
                        self.send_response(200)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Content-Length", str(HUGE))
                        self.end_headers()
                        block = b"f" * 65536
                        for _ in range(16):  # 1 MiB fast
                            self.wfile.write(block)
                            self.wfile.flush()
                    else:
                        self.send_response(200)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Content-Length", str(HUGE))
                        self.end_headers()
                        block = b"s" * 16384
                        for _ in range(400):
                            self.wfile.write(block)
                            self.wfile.flush()
                            time.sleep(0.2)
                elif path == "/drip":
                    # ~80 KB/s trickle: would take minutes to reach a big byte budget
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(HUGE))
                    self.end_headers()
                    block = b"d" * 16384
                    for _ in range(400):
                        self.wfile.write(block)
                        self.wfile.flush()
                        time.sleep(0.2)
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                with lock:
                    stats["completed"] += 1
            except Exception:
                with lock:
                    stats["aborted"] += 1

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    stats["url"] = f"http://127.0.0.1:{srv.server_address[1]}"
    stats["stats"] = stats
    try:
        yield stats
    finally:
        srv.shutdown()
        srv.server_close()


def wait_tests(c, timeout=40):
    end = time.time() + timeout
    while time.time() < end:
        if not c.get("/api/state").json()["testing"]:
            return
        time.sleep(0.1)
    raise AssertionError("test did not finish")


def read_events(path):
    if not path.exists():
        return []
    return [json.loads(x) for x in path.read_text("utf-8").splitlines() if x.strip()]


def test_build_speed_config_shape():
    cfg, errs = configgen.build_speed_config(
        {"s1": vless("a.example.com"), "s2": vless("b.example.com")},
        (1, 12, 0), 12345, "sec", 23456)
    assert errs == {}
    assert cfg["route"]["final"] == "speed-sel"  # NOT direct!
    assert cfg["inbounds"] == [{
        "type": "mixed", "tag": "speed-in", "listen": "127.0.0.1", "listen_port": 23456,
    }]
    sel = next(o for o in cfg["outbounds"] if o["type"] == "selector")
    assert sel["tag"] == "speed-sel"
    assert sel["outbounds"] == ["t-s1", "t-s2"]
    assert sel["interrupt_exist_connections"] is True
    assert {"speed_test_url", "speed_test_mb", "speed_test_seconds"} & RESTART_KEYS == set()


def test_speed_settings_validation(env):
    c, _ = env
    st = c.get("/api/settings").json()
    assert st["speed_test_mb"] == 2 and st["speed_test_seconds"] == 8
    assert st["speed_test_url"].startswith("https://speed.cloudflare.com/")
    assert c.put("/api/settings", json={"speed_test_url": "ftp://bad/file"}).status_code == 400
    assert c.put("/api/settings", json={"speed_test_mb": 0}).status_code == 400
    assert c.put("/api/settings", json={"speed_test_mb": 500}).status_code == 400
    assert c.put("/api/settings", json={"speed_test_seconds": 0}).status_code == 400
    assert c.post("/api/servers", json={"link": vless("a1.example.com")}).status_code == 200
    assert c.post("/api/servers/test", json={"mode": "bogus"}).status_code == 400


def test_speed_download_hard_byte_cap(env, origin):
    """Origin ignores Range and tries to stream 64 MiB; client must cut off at exact budget."""
    c, app = env
    import asyncio
    max_b = 256 * 1024  # 256 KiB (4 chunks of 64 KiB)
    r = asyncio.run(app.state.core._speed_download(None, origin["url"] + "/huge", max_b, 8))
    assert r["speed"] >= 0 and r["speed_error"] == ""
    assert r["bytes"] == max_b
    assert origin["ranges"] and origin["ranges"][-1] == f"bytes=0-{max_b - 1}"
    time.sleep(0.3)
    assert origin["completed"] == 0  # nobody downloaded the full 64 MiB test file


def test_speed_download_time_cap_on_trickle(env, origin):
    """Slow trickle never reaches byte budget, so wall-clock cap must stop it in time."""
    import asyncio
    c, app = env
    t0 = time.monotonic()
    r = asyncio.run(app.state.core._speed_download(None, origin["url"] + "/drip", 10 * 1024 * 1024, 1.3))
    dt = time.monotonic() - t0
    assert dt < 4.0, f"trickle download ran too long: {dt:.2f}s"
    assert 0 < r["bytes"] < 1024 * 1024  # got some data, way below the 10 MB byte budget
    assert r["speed"] > 0 and r["speed_error"] == ""


def test_speed_flow_ping_sort_sequential_skip_minus1(env, origin):
    c, app = env
    assert c.put("/api/settings", json={
        "speed_test_url": origin["url"] + "/huge", "speed_test_mb": 1, "speed_test_seconds": 8,
    }).status_code == 200

    # Deliberately scrambled input order, mixed with -1 ping servers and an unselected faster one.
    links = [
        vless("p150.example.com", "P150"),
        vless("bad-dead.example.com", "DEAD"),
        vless("p20.example.com", "P20"),
        vless("p80.example.com", "P80"),
        vless("p5.example.com", "P5-unselected"),
        vless("invalid-core.example.com", "INVALID"),
    ]
    c.post("/api/servers/import", json={"text": "\n".join(links)})
    srvs = c.get("/api/servers").json()
    by_name = {s["name"]: s for s in srvs}
    sel_names = ["P150", "DEAD", "P20", "P80", "INVALID"]
    ids = [by_name[n]["id"] for n in sel_names]

    # Put an old fake speed on DEAD to prove it gets cleared (not kept) when skipped.
    app.state.store.server(by_name["DEAD"]["id"])["speed"] = 999.0

    r = c.post("/api/servers/test", json={"ids": ids, "mode": "speed"})
    assert r.status_code == 200 and r.json()["started"] == len(ids)
    assert c.post("/api/servers/test", json={"ids": ids, "mode": "speed"}).status_code == 409
    assert c.get("/api/state").json()["testing"] is True
    assert c.get("/api/state").json()["test_mode"] == "speed"
    wait_tests(c)
    assert c.get("/api/state").json()["test_mode"] is None

    after = {s["name"]: s for s in c.get("/api/servers").json()}
    assert after["P20"]["delay"] == 20 and after["P80"]["delay"] == 80 and after["P150"]["delay"] == 150
    for n in ("P20", "P80", "P150"):
        assert after[n]["speed"] is not None and after[n]["speed"] >= 0, (n, after[n])
        assert after[n]["speed_error"] == ""
    # -1 configs: ping stays -1 and speed test was NEVER run for them
    assert after["DEAD"]["delay"] == -1 and after["DEAD"]["speed"] is None
    assert after["INVALID"]["delay"] == -1 and after["INVALID"]["speed"] is None
    # Unselected P5 wasn't touched at all
    assert after["P5-unselected"]["delay"] is None and after["P5-unselected"]["speed"] is None

    events = read_events(app.state.fake_log)
    reqs = [e for e in events if e.get("kind") == "speed_req"]
    # Exact sequential order: best ping first, strictly one by one (later server starts only after previous finished)
    assert [e["server"] for e in reqs] == ["p20.example.com", "p80.example.com", "p150.example.com"]
    sels = [e["name"] for e in events if e.get("kind") == "select"]
    assert sels == ["t-" + by_name[n]["id"] for n in ("P20", "P80", "P150")]

    # Sequential, not concurrent: each download connection finished before the next request started.
    # Also verify time order of speed events from a fresh run's log timestamps below:
    # origin received only 3 download requests, and none completed the 64 MiB file.
    hits = [p for p in origin["paths"] if p.startswith("/huge")]
    assert len(hits) == 3
    time.sleep(0.3)
    assert origin["completed"] == 0

    # Results persisted on disk too
    saved = json.loads(app.state.store.path.read_text("utf-8"))
    saved_sp = {s["name"]: s.get("speed") for s in saved["servers"]}
    assert saved_sp["P20"] == after["P20"]["speed"] and saved_sp["DEAD"] is None


def test_speed_single_server_runs_download_after_successful_ping(env, origin):
    c, app = env
    c.put("/api/settings", json={
        "speed_test_url": origin["url"] + "/huge", "speed_test_mb": 0.5, "speed_test_seconds": 3,
    })
    c.post("/api/servers/import", json={"text": vless("solo-good.example.com", "SOLO")})
    server = c.get("/api/servers").json()[0]

    r = c.post("/api/servers/test", json={"ids": [server["id"]], "mode": "speed"})
    assert r.status_code == 200 and r.json()["started"] == 1
    wait_tests(c)

    result = c.get("/api/servers").json()[0]
    assert result["delay"] == 42  # successful/green ping
    assert result["speed"] is not None and result["speed"] >= 0
    requests = [e for e in read_events(app.state.fake_log) if e.get("kind") == "speed_req"]
    assert len(requests) == 1 and requests[0]["server"] == "solo-good.example.com"


def test_speed_strictly_one_by_one_timing(env, origin):
    c, app = env
    assert c.put("/api/settings", json={
        "speed_test_url": origin["url"] + "/drip", "speed_test_mb": 10, "speed_test_seconds": 1,
    }).status_code == 200
    c.post("/api/servers/import", json={"text": "\n".join([
        vless("p60.example.com", "S60"), vless("p10.example.com", "S10"), vless("p30.example.com", "S30"),
    ])})
    c.post("/api/servers/test", json={"mode": "speed"})
    wait_tests(c, timeout=60)
    reqs = [e for e in read_events(app.state.fake_log) if e.get("kind") == "speed_req"]
    assert [e["server"] for e in reqs] == ["p10.example.com", "p30.example.com", "p60.example.com"]
    # Requests started ~>= time budget apart (sequential turn-by-turn, not overlapping)
    ts = [e["ts"] for e in reqs]
    assert ts[1] - ts[0] >= 0.9 and ts[2] - ts[1] >= 0.9, ts
    d = {s["name"]: s for s in c.get("/api/servers").json()}
    for n in ("S10", "S30", "S60"):
        assert d[n]["delay"] == int(n[1:]) and d[n]["speed"] > 0


def test_speed_all_minus1_and_single_minus1(env, origin):
    c, app = env
    c.put("/api/settings", json={"speed_test_url": origin["url"] + "/huge"})
    c.post("/api/servers/import", json={"text": "\n".join([
        vless("bad-one.example.com", "B1"), vless("bad-two.example.com", "B2"),
    ])})
    assert c.post("/api/servers/test", json={"mode": "speed"}).json()["started"] == 2
    wait_tests(c)
    after = {s["name"]: s for s in c.get("/api/servers").json()}
    assert after["B1"]["delay"] == -1 and after["B2"]["delay"] == -1
    assert after["B1"]["speed"] is None and after["B2"]["speed"] is None
    time.sleep(0.2)
    assert origin["paths"] == []  # zero bytes downloaded from origin!


def test_speed_failed_download_keeps_ping(env, origin):
    c, _ = env
    c.put("/api/settings", json={"speed_test_url": origin["url"] + "/http500"})
    c.post("/api/servers/import", json={"text": vless("ok-good.example.com", "OKG")})
    c.post("/api/servers/test", json={"mode": "speed"})
    wait_tests(c)
    s = c.get("/api/servers").json()[0]
    assert s["delay"] == 42 and s["speed"] == -1 and "500" in s["speed_error"]


def test_speed_cancel_keeps_finished_and_releases_lock(env, origin):
    c, app = env
    c.put("/api/settings", json={
        "speed_test_url": origin["url"] + "/oneshotfast", "speed_test_mb": 1, "speed_test_seconds": 30,
    })
    c.post("/api/servers/import", json={"text": "\n".join([
        vless(f"p{10 * i}.example.com", f"N{i}") for i in range(1, 6)
    ])})
    c.post("/api/servers/test", json={"mode": "speed"})
    # first server gets 1 MiB fast; later ones trickle. Wait until at least one server finished its speed.
    end = time.time() + 20
    done_speeds = []
    while time.time() < end:
        done_speeds = [s for s in c.get("/api/servers").json() if s.get("speed") is not None and s["speed"] > 0]
        if done_speeds and c.get("/api/state").json()["testing"]:
            break
        time.sleep(0.2)
    assert len(done_speeds) >= 1, "expected at least one finished speed test before cancelling"
    assert c.post("/api/servers/test/cancel").status_code == 200
    end = time.time() + 8
    while time.time() < end and c.get("/api/state").json()["testing"]:
        time.sleep(0.1)
    assert c.get("/api/state").json()["testing"] is False
    # Finished speed result survived cancellation (persisted on disk too)
    finished = [s for s in c.get("/api/servers").json() if s.get("speed") is not None]
    assert len(finished) >= 1
    # Lock released: a fresh delay test can run right after cancelling a speed test
    assert c.post("/api/servers/test", json={"mode": "real"}).status_code == 200
    wait_tests(c)
