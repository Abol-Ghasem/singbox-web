from __future__ import annotations

import asyncio
import contextlib
import io
import json
import secrets
import time
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel

from . import VERSION, configgen, links as L, service
from .core import CoreError, CoreManager
from .store import DEFAULT_SETTINGS, Store, new_id

STATIC = Path(__file__).resolve().parent.parent / "static"
RESTART_KEYS = {"socks_port", "http_port", "allow_lan", "routing", "log_level", "tun", "tun_stack", "dns_remote",
                "dns_direct", "mode", "auto_group", "auto_interval", "test_url", "core_path"}


# ---- request models
class ImportBody(BaseModel):
    text: str
    sub: Optional[str] = None

class ServerBody(BaseModel):
    link: Optional[str] = None
    fields: Optional[dict] = None
    name: Optional[str] = None
    sub: Optional[str] = None

class IdsBody(BaseModel):
    ids: list[str] = []

class TestBody(BaseModel):
    ids: list[str] = []
    mode: str = "real"

class SubBody(BaseModel):
    name: str
    url: str
    enabled: bool = True
    auto_update_min: int = 0
    use_proxy: bool = False

class ActiveBody(BaseModel):
    id: Optional[str] = None
    connect: bool = False


def create_app(data_dir: str | Path = "data", auth: bool = True) -> FastAPI:
    data_dir = Path(data_dir)
    store = Store(data_dir / "config.json")
    core = CoreManager(store, data_dir)
    tests = {"task": None, "running": False, "mode": None}

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        core.bind_loop(asyncio.get_running_loop())
        bg = asyncio.create_task(sub_auto_updater())
        if store.settings.get("autostart_core") and (store.data.get("active") or store.settings.get("mode") == "auto"):
            try:
                await core.start()
            except Exception:  # noqa: BLE001
                pass
        yield
        bg.cancel()
        tt = tests.get("task")
        if tt and not tt.done():
            tt.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await tt
        await core.stop()
        await core.aclose()
        store.save()

    app = FastAPI(title="SingBox Web", version=VERSION, lifespan=lifespan)
    app.state.store, app.state.core = store, core

    # ------------------------------------------------------------------ auth
    def check_auth(authorization: Optional[str] = Header(None), token: Optional[str] = Query(None)):
        if not auth:
            return
        given = token or (authorization or "").removeprefix("Bearer ").strip()
        if not given or not secrets.compare_digest(given, store.data["web_token"]):
            raise HTTPException(401, "unauthorized")

    api = Depends(check_auth)

    def proxy_port() -> Optional[int]:
        return int(store.settings["http_port"]) if core.running else None

    async def sub_auto_updater():
        while True:
            await asyncio.sleep(60)
            if not store.settings.get("sub_auto_update"):
                continue
            for sub in list(store.subs):
                every = int(sub.get("auto_update_min") or 0)
                if sub.get("enabled", True) and every > 0 and time.time() - int(sub.get("updated") or 0) > every * 60:
                    try:
                        await service.update_subscription(store, sub["id"], proxy_port())
                        core.log(f"subscription '{sub['name']}' updated", "app")
                        core.emit({"t": "servers"})
                    except Exception as e:  # noqa: BLE001
                        core.log(f"subscription '{sub['name']}' update failed: {e}", "app")

    # ------------------------------------------------------------------ state
    @app.get("/api/state", dependencies=[api])
    async def state():
        return {
            "version": VERSION, "core": core.state(), "settings": store.settings, "active": store.data.get("active"),
            "subscriptions": store.subs, "counts": {"servers": len(store.servers)},
            "stats": store.data.get("stats"), "testing": tests["running"],
            "test_mode": tests["mode"] if tests["running"] else None,
        }

    @app.get("/api/servers", dependencies=[api])
    async def servers():
        return store.servers

    # ------------------------------------------------------------------ servers
    @app.post("/api/servers/import", dependencies=[api])
    async def import_servers(b: ImportBody):
        found = L.extract_links(b.text)
        if not found:
            raise HTTPException(400, "no supported links found")
        if b.sub and not store.sub(b.sub):
            raise HTTPException(404, "subscription not found")
        res = service.import_links(store, found, b.sub)
        core.emit({"t": "servers"})
        return res

    @app.post("/api/servers", dependencies=[api])
    async def add_server(b: ServerBody):
        try:
            link = L.build_link(b.fields) if b.fields else (b.link or "").strip()
            srv = service.make_server(link, b.sub, b.name or (b.fields or {}).get("name"))
            if b.name and not b.fields:
                srv["link"] = L.rename_link(link, b.name)
        except Exception as e:  # noqa: BLE001
            raise HTTPException(400, str(e))
        store.servers.append(srv)
        store.save()
        return srv

    @app.put("/api/servers/{sid}", dependencies=[api])
    async def edit_server(sid: str, b: ServerBody):
        s = store.server(sid)
        if not s:
            raise HTTPException(404, "not found")
        try:
            link = L.build_link(b.fields) if b.fields else (b.link or s["link"]).strip()
            if b.name and not b.fields:
                link = L.rename_link(link, b.name)
            meta = L.meta_from_link(link)
        except Exception as e:  # noqa: BLE001
            raise HTTPException(400, str(e))
        old_link = s["link"]
        s.update(link=link, key=L.dedupe_key(link), **meta)
        if link != old_link:
            s["speed"], s["speed_error"] = None, ""
        if b.sub is not None:
            s["sub"] = b.sub or None
        store.save()
        if core.running and store.data.get("active") == sid and store.settings["mode"] == "single":
            await core.start()
        return s

    @app.post("/api/servers/delete", dependencies=[api])
    async def delete_servers(b: IdsBody):
        ids = set(b.ids)
        before = len(store.servers)
        store.data["servers"] = [s for s in store.servers if s["id"] not in ids]
        if store.data.get("active") in ids:
            store.data["active"] = None
            if core.running and store.settings["mode"] == "single":
                await core.stop()
        store.save()
        return {"deleted": before - len(store.servers)}

    @app.post("/api/servers/{sid}/duplicate", dependencies=[api])
    async def duplicate(sid: str):
        s = store.server(sid)
        if not s:
            raise HTTPException(404, "not found")
        c = {**s, "id": new_id(), "name": s["name"] + " (copy)", "added": int(time.time()), "delay": None,
             "speed": None, "speed_error": ""}
        c["link"] = L.rename_link(s["link"], c["name"])
        # a copy must survive de-duplication: tweak the key
        c["key"] = s["key"] + "c"
        store.servers.append(c)
        store.save()
        return c

    @app.post("/api/servers/export", dependencies=[api])
    async def export_servers(b: IdsBody):
        ids = set(b.ids)
        pick = [s["link"] for s in store.servers if not ids or s["id"] in ids]
        return PlainTextResponse("\n".join(pick))

    @app.get("/api/servers/{sid}/qr", dependencies=[api])
    async def qr(sid: str):
        import qrcode
        import qrcode.image.svg
        s = store.server(sid)
        if not s:
            raise HTTPException(404, "not found")
        img = qrcode.make(s["link"], image_factory=qrcode.image.svg.SvgPathImage, box_size=10)
        buf = io.BytesIO()
        img.save(buf)
        return Response(buf.getvalue(), media_type="image/svg+xml")

    @app.post("/api/servers/dedupe", dependencies=[api])
    async def dedupe():
        seen, keep = set(), []
        for s in store.servers:
            k = (s.get("sub"), s["key"])
            if k in seen:
                continue
            seen.add(k)
            keep.append(s)
        n = len(store.servers) - len(keep)
        store.data["servers"] = keep
        store.save()
        return {"removed": n}

    @app.post("/api/servers/remove-failed", dependencies=[api])
    async def remove_failed():
        act = store.data.get("active")
        keep = [s for s in store.servers if not (s.get("delay") == -1 and s["id"] != act)]
        n = len(store.servers) - len(keep)
        store.data["servers"] = keep
        store.save()
        return {"removed": n}

    @app.post("/api/link/parse", dependencies=[api])
    async def parse_link_ep(b: ServerBody):
        try:
            return {"fields": L.fields_from_link(b.link or ""), "meta": L.meta_from_link(b.link or "")}
        except Exception as e:  # noqa: BLE001
            raise HTTPException(400, str(e))

    @app.post("/api/link/build", dependencies=[api])
    async def build_link_ep(b: ServerBody):
        try:
            return {"link": L.build_link(b.fields or {})}
        except Exception as e:  # noqa: BLE001
            raise HTTPException(400, str(e))

    # ------------------------------------------------------------------ tests
    @app.post("/api/servers/test", dependencies=[api])
    async def test_servers(b: TestBody):
        if tests["running"]:
            raise HTTPException(409, "a test is already running")
        if b.mode not in ("real", "tcp", "speed"):
            raise HTTPException(400, "invalid test mode")
        ids = set(b.ids)
        items = [s for s in store.servers if not ids or s["id"] in ids]
        if not items:
            raise HTTPException(400, "no servers")
        for s in items:
            s["delay"], s["error"] = None, ""
            if b.mode == "speed":
                s["speed"], s["speed_error"] = None, ""
        tests["running"], tests["mode"] = True, b.mode
        core.emit({"t": "servers"})

        async def runner():
            core.emit({"t": "state"})
            try:
                if b.mode == "speed":
                    # test_speed pings first, skips -1, then tests best-ping first one by one
                    # and persists every step itself (so cancelling keeps finished results).
                    await core.test_speed(items)
                else:
                    res = await (core.test_real(items) if b.mode == "real" else core.test_tcp(items))
                    for sid, r in res.items():
                        s = store.server(sid)
                        if s:
                            s.update(delay=r["delay"], error=r["error"], tested=int(time.time()))
                    store.save()
                core.emit({"t": "test_done", "ok": True})
            except asyncio.CancelledError:
                core.emit({"t": "test_done", "ok": False, "error": "cancelled"})
                raise
            except Exception as e:  # noqa: BLE001
                core.emit({"t": "test_done", "ok": False, "error": str(e)})
            finally:
                tests["running"], tests["mode"] = False, None
                store.save()
                core.emit({"t": "servers"})
                core.emit({"t": "state"})

        tests["task"] = asyncio.create_task(runner())
        return {"started": len(items)}

    @app.post("/api/servers/test/cancel", dependencies=[api])
    async def cancel_test():
        t = tests["task"]
        if t and not t.done():
            t.cancel()
        return {"ok": True}

    # ------------------------------------------------------------------ subscriptions
    def _sub_from(b: SubBody, sid: Optional[str] = None) -> dict:
        if not b.url.lower().startswith(("http://", "https://")):
            raise HTTPException(400, "subscription URL must be http(s)")
        return {"id": sid or new_id(), "name": b.name.strip() or "subscription", "url": b.url.strip(), "enabled": b.enabled,
                "auto_update_min": max(0, b.auto_update_min), "use_proxy": b.use_proxy}

    @app.post("/api/subs", dependencies=[api])
    async def add_sub(b: SubBody):
        sub = _sub_from(b)
        sub.update(updated=0, count=0, info={}, last_error="")
        store.subs.append(sub)
        store.save()
        try:
            res = await service.update_subscription(store, sub["id"], proxy_port())
        except Exception as e:  # noqa: BLE001
            res = {"error": str(e)}
        core.emit({"t": "servers"})
        return {"sub": sub, "update": res}

    @app.put("/api/subs/{sid}", dependencies=[api])
    async def edit_sub(sid: str, b: SubBody):
        sub = store.sub(sid)
        if not sub:
            raise HTTPException(404, "not found")
        sub.update(_sub_from(b, sid))
        store.save()
        return sub

    @app.delete("/api/subs/{sid}", dependencies=[api])
    async def del_sub(sid: str, keep_servers: bool = False):
        if not store.sub(sid):
            raise HTTPException(404, "not found")
        store.data["subscriptions"] = [s for s in store.subs if s["id"] != sid]
        if keep_servers:
            for s in store.servers:
                if s.get("sub") == sid:
                    s["sub"] = None
        else:
            gone = {s["id"] for s in store.servers if s.get("sub") == sid}
            store.data["servers"] = [s for s in store.servers if s.get("sub") != sid]
            if store.data.get("active") in gone:
                store.data["active"] = None
        store.save()
        return {"ok": True}

    @app.post("/api/subs/{sid}/update", dependencies=[api])
    async def update_sub(sid: str):
        try:
            res = await service.update_subscription(store, sid, proxy_port())
        except KeyError:
            raise HTTPException(404, "not found")
        except Exception as e:  # noqa: BLE001
            raise HTTPException(502, f"{type(e).__name__}: {e}")
        core.emit({"t": "servers"})
        return res

    @app.post("/api/subs/update-all", dependencies=[api])
    async def update_all():
        out = {}
        for sub in list(store.subs):
            if not sub.get("enabled", True):
                continue
            try:
                out[sub["id"]] = await service.update_subscription(store, sub["id"], proxy_port())
            except Exception as e:  # noqa: BLE001
                out[sub["id"]] = {"error": str(e)}
        core.emit({"t": "servers"})
        return out

    # ------------------------------------------------------------------ core control
    @app.post("/api/active", dependencies=[api])
    async def set_active(b: ActiveBody):
        if b.id and not store.server(b.id):
            raise HTTPException(404, "server not found")
        store.data["active"] = b.id
        store.save()
        if b.connect or (core.running and store.settings["mode"] == "single"):
            try:
                await core.start()
            except CoreError as e:
                raise HTTPException(400, str(e))
        core.emit({"t": "state"})
        return {"ok": True}

    @app.post("/api/core/start", dependencies=[api])
    async def core_start():
        try:
            await core.start()
        except CoreError as e:
            raise HTTPException(400, str(e))
        return core.state()

    @app.post("/api/core/stop", dependencies=[api])
    async def core_stop():
        await core.stop()
        return core.state()

    @app.post("/api/core/install", dependencies=[api])
    async def core_install():
        if core.installing:
            raise HTTPException(409, "installation already running")
        try:
            ver = await asyncio.to_thread(core.install_core)
        except Exception as e:  # noqa: BLE001
            raise HTTPException(500, f"install failed: {e}")
        core.emit({"t": "state"})
        return {"version": ver}

    @app.get("/api/core/ipcheck", dependencies=[api])
    async def ipcheck():
        try:
            return await core.ip_check()
        except CoreError as e:
            raise HTTPException(400, str(e))

    @app.get("/api/core/auto", dependencies=[api])
    async def auto_status():
        r = await core.clash("GET", "/proxies/proxy")
        j = r.json()
        names = {f"srv-{s['id']}": s["name"] for s in store.servers}
        return {"now": names.get(j.get("now"), j.get("now")), "type": j.get("type")}

    @app.get("/api/connections", dependencies=[api])
    async def connections():
        try:
            r = await core.clash("GET", "/connections")
        except CoreError as e:
            raise HTTPException(400, str(e))
        j = r.json()
        conns = []
        for c in j.get("connections", []):
            m = c.get("metadata", {})
            conns.append({"id": c["id"], "host": m.get("host") or m.get("destinationIP"), "port": m.get("destinationPort"),
                          "network": m.get("network"), "type": m.get("type"), "src": m.get("sourceIP"),
                          "chain": c.get("chains", []), "rule": c.get("rule"), "up": c.get("upload"), "down": c.get("download"),
                          "start": c.get("start")})
        return {"connections": conns, "up": j.get("uploadTotal"), "down": j.get("downloadTotal"), "memory": j.get("memory")}

    @app.delete("/api/connections", dependencies=[api])
    async def close_all():
        await core.clash("DELETE", "/connections")
        return {"ok": True}

    @app.delete("/api/connections/{cid}", dependencies=[api])
    async def close_one(cid: str):
        await core.clash("DELETE", f"/connections/{cid}")
        return {"ok": True}

    # ------------------------------------------------------------------ settings / rules
    @app.get("/api/settings", dependencies=[api])
    async def get_settings():
        return store.settings

    @app.put("/api/settings", dependencies=[api])
    async def put_settings(body: dict):
        new = {k: v for k, v in body.items() if k in DEFAULT_SETTINGS}
        merged = {**store.settings, **new}
        for k in ("socks_port", "http_port"):
            try:
                merged[k] = int(merged[k])
                assert 1 <= merged[k] <= 65535
            except Exception:
                raise HTTPException(400, f"invalid {k}")
        if merged["socks_port"] == merged["http_port"]:
            raise HTTPException(400, "socks and http ports must differ")
        if merged["routing"] not in ("global", "bypass_lan", "bypass_ir", "direct"):
            raise HTTPException(400, "invalid routing")
        if merged["system_proxy"] not in ("keep", "set", "clear"):
            raise HTTPException(400, "invalid system_proxy")
        if merged["mode"] not in ("single", "auto"):
            raise HTTPException(400, "invalid mode")
        # Speed-test budgets stay bounded so a bad value cannot eat the user's data allowance.
        try:
            mb = float(merged.get("speed_test_mb", 2))
            assert 0.5 <= mb <= 50
            merged["speed_test_mb"] = int(mb) if mb.is_integer() else round(mb, 2)
        except Exception:
            raise HTTPException(400, "speed_test_mb must be between 0.5 and 50 MB")
        try:
            secs = float(merged.get("speed_test_seconds", 8))
            assert 1 <= secs <= 60
            merged["speed_test_seconds"] = int(secs) if secs.is_integer() else round(secs, 1)
        except Exception:
            raise HTTPException(400, "speed_test_seconds must be between 1 and 60")
        surl = str(merged.get("speed_test_url") or "").strip()
        if not surl.lower().startswith(("http://", "https://")):
            raise HTTPException(400, "speed_test_url must be http(s)")
        merged["speed_test_url"] = surl
        changed = {k for k in new if store.settings.get(k) != merged[k]}
        store.settings.update(merged)
        store.save()
        if core.running:
            if changed & RESTART_KEYS:
                try:
                    await core.start()
                except CoreError as e:
                    raise HTTPException(400, f"settings saved but core restart failed: {e}")
            elif changed & {"system_proxy", "bypass_domains"}:
                await asyncio.to_thread(core.apply_system_proxy)
        elif "system_proxy" in changed and merged["system_proxy"] == "clear":
            await asyncio.to_thread(core.apply_system_proxy)
        core.emit({"t": "state"})
        return store.settings

    @app.get("/api/rules", dependencies=[api])
    async def get_rules():
        return store.rules

    @app.put("/api/rules", dependencies=[api])
    async def put_rules(rules: list[dict]):
        clean = []
        for r in rules:
            if r.get("type") not in configgen.RULE_FIELDS or configgen.RULE_FIELDS[r["type"]] is None:
                raise HTTPException(400, f"invalid rule type: {r.get('type')}")
            if r.get("outbound") not in ("proxy", "direct", "block"):
                raise HTTPException(400, "outbound must be proxy/direct/block")
            clean.append({"id": r.get("id") or new_id(), "type": r["type"], "value": str(r.get("value", "")).strip(),
                          "outbound": r["outbound"], "enabled": bool(r.get("enabled", True)), "remark": str(r.get("remark", ""))[:80]})
        store.data["rules"] = clean
        store.save()
        if core.running:
            try:
                await core.start()
            except CoreError as e:
                raise HTTPException(400, f"rules saved but core restart failed: {e}")
        return clean

    @app.get("/api/config/preview", dependencies=[api])
    async def config_preview():
        ver = core.version() if core.find_executable() else (1, 12, 0)
        try:
            cfg = configgen.build_main_config(store, ver, 9090, "<secret>", str(core.run_dir), core.rs_dir)
        except Exception as e:  # noqa: BLE001
            raise HTTPException(400, str(e))
        return JSONResponse(cfg)

    # ------------------------------------------------------------------ backup
    @app.get("/api/backup", dependencies=[api])
    async def backup():
        d = {k: v for k, v in store.data.items() if k != "web_token"}
        return Response(json.dumps(d, ensure_ascii=False, indent=1), media_type="application/json",
                        headers={"Content-Disposition": 'attachment; filename="singbox-web-backup.json"'})

    @app.post("/api/restore", dependencies=[api])
    async def restore(body: dict):
        if not isinstance(body.get("servers"), list):
            raise HTTPException(400, "not a backup file")
        for k in ("servers", "subscriptions", "rules", "active", "stats"):
            if k in body:
                store.data[k] = body[k]
        if isinstance(body.get("settings"), dict):
            store.settings.update({k: v for k, v in body["settings"].items() if k in DEFAULT_SETTINGS})
        store.save()
        core.emit({"t": "servers"})
        return {"servers": len(store.servers)}

    # ------------------------------------------------------------------ websocket
    @app.websocket("/api/ws")
    async def ws(sock: WebSocket, token: Optional[str] = None):
        if auth and not (token and secrets.compare_digest(token, store.data["web_token"])):
            await sock.close(code=4401)
            return
        await sock.accept()
        q: asyncio.Queue = asyncio.Queue(maxsize=500)
        core.subscribers.add(q)
        try:
            await sock.send_json({"t": "hello", "logs": list(core.logs)[-300:], "traffic": core.traffic,
                                  "session": core.session_totals})
            while True:
                try:
                    ev = await asyncio.wait_for(q.get(), 25)
                except asyncio.TimeoutError:
                    ev = {"t": "ping"}
                await sock.send_json(ev)
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            core.subscribers.discard(q)

    @app.get("/favicon.ico")
    async def favicon():
        return Response(status_code=204)

    @app.get("/")
    async def index():
        return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-store"})

    return app
