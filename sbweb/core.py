"""sing-box process management: start/stop, logs, live traffic (Clash API), delay tests, system proxy."""
from __future__ import annotations

import asyncio
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse as up
from collections import deque
from pathlib import Path
from typing import Optional

import httpx

from . import configgen
from .store import Store

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


class CoreError(RuntimeError):
    pass


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def port_in_use(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket() as s:
        s.settimeout(0.3)
        return s.connect_ex((host, port)) == 0


class CoreManager:
    def __init__(self, store: Store, data_dir: Path):
        self.store = store
        self.data_dir = Path(data_dir)
        self.run_dir = self.data_dir / "run"
        self.rs_dir = self.data_dir / "rulesets"
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.rs_dir.mkdir(parents=True, exist_ok=True)
        self.proc: Optional[subprocess.Popen] = None
        self.logs: deque = deque(maxlen=3000)
        self.subscribers: set[asyncio.Queue] = set()
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self.clash_port = 0
        self.secret = ""
        self.traffic = {"up": 0, "down": 0}
        self.session_totals = {"up": 0, "down": 0}
        self.started_at: Optional[float] = None
        self.last_error = ""
        self._stopping = False
        self._traffic_task: Optional[asyncio.Task] = None
        self._sysproxy = None
        self.sysproxy_applied = False
        self._lock = asyncio.Lock()
        self.installing = False
        self.warnings: list[str] = []

    # ------------------------------------------------------------------ events/logs
    def bind_loop(self, loop):
        self.loop = loop

    def emit(self, event: dict):
        for q in list(self.subscribers):
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                pass

    def _emit_threadsafe(self, event: dict):
        if self.loop and not self.loop.is_closed():
            self.loop.call_soon_threadsafe(self.emit, event)

    def log(self, line: str, src: str = "core"):
        line = line.rstrip("\r\n")
        if not line:
            return
        item = {"t": "log", "src": src, "line": line, "ts": time.time()}
        self.logs.append(item)
        self._emit_threadsafe(item)

    # ------------------------------------------------------------------ executable
    def find_executable(self) -> Optional[str]:
        p = (self.store.settings.get("core_path") or "").strip()
        if p and os.path.isfile(p):
            return p
        exe = "sing-box.exe" if os.name == "nt" else "sing-box"
        local = self.data_dir / "bin" / exe
        if local.is_file():
            return str(local)
        return shutil.which("sing-box")

    def version_text(self, exe: Optional[str] = None) -> Optional[str]:
        exe = exe or self.find_executable()
        if not exe:
            return None
        try:
            r = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=10, creationflags=CREATE_NO_WINDOW)
            return r.stdout.splitlines()[0].strip() if r.stdout else None
        except Exception:
            return None

    def version(self, exe: Optional[str] = None) -> tuple:
        return configgen.parse_version(self.version_text(exe))

    def install_core(self) -> str:
        """Use singbox2proxy's installer (install script / package managers). Blocking."""
        self.installing = True
        try:
            from singbox2proxy import SingBoxCore
            self.log("installing sing-box via singbox2proxy ...", "app")
            core = SingBoxCore()
            exe = core.executable
            if not exe or not self.find_executable() and not shutil.which(str(exe)):
                raise CoreError("automatic install failed; install sing-box manually or set its path in Settings")
            if os.path.isabs(str(exe)) and os.path.isfile(str(exe)):
                self.store.settings["core_path"] = str(exe)
                self.store.save()
            self.log(f"sing-box ready: {self.version_text()}", "app")
            return self.version_text() or "unknown"
        finally:
            self.installing = False

    # ------------------------------------------------------------------ state
    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def clash_url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.clash_port}{path}"

    def headers(self):
        return {"Authorization": f"Bearer {self.secret}"}

    def state(self) -> dict:
        exe = self.find_executable()
        return {
            "running": self.running,
            "available": bool(exe),
            "path": exe,
            "version": self.version_text(exe) if exe else None,
            "installing": self.installing,
            "error": self.last_error,
            "warnings": self.warnings,
            "uptime": int(time.time() - self.started_at) if self.running and self.started_at else 0,
            "system_proxy_applied": self.sysproxy_applied,
            "session": self.session_totals,
            "active": self.store.data.get("active"),
        }

    # ------------------------------------------------------------------ rulesets (Iran presets)
    async def ensure_rulesets(self):
        self.warnings = []
        if self.store.settings.get("routing") != "bypass_ir":
            return
        proxies = None
        if self.running:
            proxies = f"http://127.0.0.1:{self.store.settings['http_port']}"
        async with httpx.AsyncClient(timeout=20, proxy=proxies, follow_redirects=True) as c:
            for tag, url in configgen.IR_RULESETS.items():
                dest = self.rs_dir / f"{tag}.srs"
                if dest.exists() and time.time() - dest.stat().st_mtime < 7 * 86400:
                    continue
                try:
                    r = await c.get(url)
                    r.raise_for_status()
                    dest.write_bytes(r.content)
                except Exception as e:  # noqa: BLE001
                    if not dest.exists():
                        self.warnings.append(f"rule-set {tag} could not be downloaded ({type(e).__name__}); only the .ir suffix rule is active")
                    self.log(f"rule-set {tag}: download failed: {e}", "app")

    # ------------------------------------------------------------------ system proxy
    def _bypass_list(self):
        extra = configgen._split(self.store.settings.get("bypass_domains", ""))
        if not extra:
            return None
        base = ["localhost", "127.*", "10.*", "192.168.*"] + [f"172.{i}.*" for i in range(16, 32)]
        return base + extra

    def apply_system_proxy(self):
        from singbox2proxy.base import SystemProxyManager
        st = self.store.settings
        if self._sysproxy is None:
            self._sysproxy = SystemProxyManager()
        if self._sysproxy._enabled:
            self._sysproxy.restore_proxy()
        self.sysproxy_applied = False
        if st["system_proxy"] == "set" and self.running:
            ok = self._sysproxy.set_proxy(f"http://127.0.0.1:{st['http_port']}", f"socks5://127.0.0.1:{st['socks_port']}", self._bypass_list())
            self.sysproxy_applied = bool(ok)
            self.log("system proxy set" if ok else "failed to set system proxy", "app")
        elif st["system_proxy"] == "clear":
            self.log("system proxy cleared", "app")
        self.emit({"t": "state"})

    def restore_system_proxy(self):
        if self._sysproxy is not None and self._sysproxy._enabled:
            self._sysproxy.restore_proxy()
            self.log("system proxy restored", "app")
        self.sysproxy_applied = False

    # ------------------------------------------------------------------ run
    def _spawn(self, exe: str, cfg_path: str, workdir: str) -> subprocess.Popen:
        return subprocess.Popen(
            [exe, "run", "-c", cfg_path, "-D", workdir],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1, encoding="utf-8", errors="replace",
            creationflags=CREATE_NO_WINDOW,
        )

    def _reader(self, proc: subprocess.Popen):
        try:
            for line in proc.stdout:  # type: ignore[union-attr]
                self.log(line)
        except Exception:
            pass
        code = proc.wait()
        if proc is self.proc and not self._stopping:
            self.last_error = f"sing-box exited unexpectedly (code {code})"
            self.log(self.last_error, "app")
            self.restore_system_proxy()
            self._emit_threadsafe({"t": "state"})

    async def start(self):
        async with self._lock:
            if self.running:
                await self._stop_locked()
            self.last_error = ""
            try:
                await self._start_locked()
            except Exception as e:  # noqa: BLE001
                self.last_error = str(e)
                self.log(f"start failed: {e}", "app")
                await self._stop_locked()
                self.emit({"t": "state"})
                raise

    async def _start_locked(self):
        st = self.store.settings
        exe = self.find_executable()
        if not exe:
            raise CoreError("sing-box executable not found. Use 'Install core' or set its path in Settings.")
        ver = await asyncio.to_thread(self.version, exe)
        for p in (st["socks_port"], st["http_port"]):
            if port_in_use(int(p)):
                raise CoreError(f"port {p} is already in use")
        await self.ensure_rulesets()
        self.clash_port = free_port()
        self.secret = secrets.token_hex(16)
        try:
            cfg = configgen.build_main_config(self.store, ver, self.clash_port, self.secret, str(self.run_dir), self.rs_dir)
        except Exception as e:  # noqa: BLE001
            raise CoreError(str(e))
        cfg_path = self.run_dir / "config.json"
        cfg_path.write_text(json.dumps(cfg, indent=1, ensure_ascii=False), "utf-8")
        try:
            os.chmod(cfg_path, 0o600)
        except OSError:
            pass
        chk = await asyncio.to_thread(
            subprocess.run, [exe, "check", "-c", str(cfg_path)], capture_output=True, text=True, timeout=30, creationflags=CREATE_NO_WINDOW)
        if chk.returncode != 0:
            raise CoreError("config check failed: " + (chk.stderr or chk.stdout).strip()[-600:])
        self._stopping = False
        self.proc = await asyncio.to_thread(self._spawn, exe, str(cfg_path), str(self.run_dir))
        threading.Thread(target=self._reader, args=(self.proc,), daemon=True).start()
        self.log(f"core started (pid {self.proc.pid}, {self.version_text(exe)})", "app")
        await self._wait_ready(self.proc, self.clash_port, self.secret, 20)
        self.started_at = time.time()
        self.session_totals = {"up": 0, "down": 0}
        self.traffic = {"up": 0, "down": 0}
        self._traffic_task = asyncio.create_task(self._traffic_loop())
        await asyncio.to_thread(self.apply_system_proxy)
        self.emit({"t": "state"})

    async def _wait_ready(self, proc, port, secret, timeout):
        end = time.time() + timeout
        async with httpx.AsyncClient(timeout=1.5) as c:
            while time.time() < end:
                if proc.poll() is not None:
                    tail = " | ".join(x["line"] for x in list(self.logs)[-4:])
                    raise CoreError(f"sing-box exited during startup: {tail}")
                try:
                    r = await c.get(f"http://127.0.0.1:{port}/version", headers={"Authorization": f"Bearer {secret}"})
                    if r.status_code == 200:
                        return
                except httpx.HTTPError:
                    pass
                await asyncio.sleep(0.25)
        raise CoreError("sing-box did not become ready in time")

    async def stop(self):
        async with self._lock:
            await self._stop_locked()
            self.emit({"t": "state"})

    async def _stop_locked(self):
        self._stopping = True
        if self._traffic_task:
            self._traffic_task.cancel()
            self._traffic_task = None
        proc, self.proc = self.proc, None
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                await asyncio.to_thread(proc.wait, 5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if proc:
            self.log("core stopped", "app")
        await asyncio.to_thread(self.restore_system_proxy)
        self._flush_stats()
        self.traffic = {"up": 0, "down": 0}
        self.started_at = None

    def _flush_stats(self):
        s = self.store.data.setdefault("stats", {"up_total": 0, "down_total": 0})
        s["up_total"] += self.session_totals["up"]
        s["down_total"] += self.session_totals["down"]
        self.session_totals = {"up": 0, "down": 0}
        self.store.save()

    async def _traffic_loop(self):
        port, secret = self.clash_port, self.secret
        last_flush = time.time()
        while True:
            try:
                async with httpx.AsyncClient(timeout=None) as c:
                    async with c.stream("GET", f"http://127.0.0.1:{port}/traffic", headers={"Authorization": f"Bearer {secret}"}) as r:
                        async for line in r.aiter_lines():
                            if not line.strip():
                                continue
                            d = json.loads(line)
                            self.traffic = {"up": d.get("up", 0), "down": d.get("down", 0)}
                            self.session_totals["up"] += self.traffic["up"]
                            self.session_totals["down"] += self.traffic["down"]
                            self.emit({"t": "traffic", **self.traffic, "session": self.session_totals})
                            if time.time() - last_flush > 60:
                                last_flush = time.time()
                                self._flush_stats()
            except asyncio.CancelledError:
                raise
            except Exception:
                if not self.running:
                    return
                await asyncio.sleep(1)

    # ------------------------------------------------------------------ clash api passthrough
    async def clash(self, method: str, path: str, **kw):
        if not self.running:
            raise CoreError("core is not running")
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.request(method, self.clash_url(path), headers=self.headers(), **kw)
            return r

    async def ip_check(self) -> dict:
        if not self.running:
            raise CoreError("core is not running")
        proxy = f"http://127.0.0.1:{self.store.settings['http_port']}"
        async with httpx.AsyncClient(proxy=proxy, timeout=12) as c:
            for url in ("https://ipwho.is/", "https://api.ipify.org?format=json"):
                try:
                    t0 = time.time()
                    r = await c.get(url)
                    j = r.json()
                    return {"ip": j.get("ip"), "country": j.get("country"), "code": j.get("country_code"),
                            "city": j.get("city"), "isp": (j.get("connection") or {}).get("isp"),
                            "ms": int((time.time() - t0) * 1000)}
                except Exception as e:  # noqa: BLE001
                    err = str(e)
            raise CoreError(f"IP check failed: {err}")

    # ------------------------------------------------------------------ delay tests
    async def tcp_ping(self, host: str, port: int, timeout: float) -> int:
        t0 = time.time()
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
            w.close()
            return int((time.time() - t0) * 1000)
        except Exception:
            return -1

    async def test_tcp(self, items: list[dict]) -> dict:
        timeout = float(self.store.settings.get("test_timeout", 8))
        sem = asyncio.Semaphore(int(self.store.settings.get("test_concurrency", 12)) * 4)
        res = {}

        async def one(s):
            async with sem:
                ms = await self.tcp_ping(s["host"], s["port"], min(timeout, 5))
                res[s["id"]] = {"delay": ms, "error": "" if ms >= 0 else "tcp connect failed"}
                self.emit({"t": "delay", "id": s["id"], **res[s["id"]]})
        await asyncio.gather(*(one(s) for s in items))
        return res

    async def test_real(self, items: list[dict]) -> dict:
        """Real delay through sing-box (Clash API /proxies/{tag}/delay) using a temporary core."""
        exe = self.find_executable()
        if not exe:
            raise CoreError("sing-box executable not found (needed for real-delay tests); use TCP ping or install the core")
        st = self.store.settings
        ver = await asyncio.to_thread(self.version, exe)
        timeout_ms = int(float(st.get("test_timeout", 8)) * 1000)
        url = st.get("test_url") or "https://www.gstatic.com/generate_204"
        # Run real-delay tests in small batches (max 4 outbounds per temporary sing-box
        # process) so behavior matches testing 3-4 servers at a time and avoids one bad
        # outbound or large batch causing all configs to fail/time out together.
        conc = max(1, min(int(st.get("test_concurrency", 4)), 4))
        batch_size = conc
        results: dict = {}
        for i in range(0, len(items), batch_size):
            chunk = items[i:i + batch_size]
            port, secret = free_port(), secrets.token_hex(8)
            cfg, errors = configgen.build_test_config({s["id"]: s["link"] for s in chunk}, ver, port, secret)
            for sid, err in errors.items():
                results[sid] = {"delay": -1, "error": err}
                self.emit({"t": "delay", "id": sid, **results[sid]})
            valid = [s for s in chunk if s["id"] not in errors]
            if not valid:
                continue
            tmp = tempfile.mkdtemp(prefix="sbtest-")
            cfg_path = os.path.join(tmp, "c.json")
            Path(cfg_path).write_text(json.dumps(cfg), "utf-8")
            proc = await asyncio.to_thread(self._spawn, exe, cfg_path, tmp)
            out_lines: deque = deque(maxlen=20)

            def drain(p=proc, o=out_lines):
                for ln in p.stdout:  # type: ignore[union-attr]
                    o.append(ln.strip())
            threading.Thread(target=drain, daemon=True).start()
            try:
                try:
                    await self._wait_ready(proc, port, secret, 15)
                except CoreError as e:
                    tail = " | ".join(out_lines)
                    msg = f"{e}: {tail}" if tail else str(e)
                    self.log(f"real-delay batch failed to start: {msg}", "app")
                    for s in valid:
                        results[s["id"]] = {"delay": -1, "error": msg[:200]}
                        self.emit({"t": "delay", "id": s["id"], **results[s["id"]]})
                    continue
                sem = asyncio.Semaphore(conc)
                async with httpx.AsyncClient(timeout=timeout_ms / 1000 + 5) as c:
                    async def one(s):
                        async with sem:
                            tag = up.quote(f"t-{s['id']}", safe="")
                            try:
                                r = await c.get(f"http://127.0.0.1:{port}/proxies/{tag}/delay",
                                                params={"url": url, "timeout": timeout_ms},
                                                headers={"Authorization": f"Bearer {secret}"})
                                j = r.json()
                                if r.status_code == 200 and "delay" in j:
                                    results[s["id"]] = {"delay": int(j["delay"]), "error": ""}
                                else:
                                    results[s["id"]] = {"delay": -1, "error": str(j.get("message", "failed"))[:200]}
                            except Exception as e:  # noqa: BLE001
                                results[s["id"]] = {"delay": -1, "error": type(e).__name__}
                            self.emit({"t": "delay", "id": s["id"], **results[s["id"]]})
                    await asyncio.gather(*(one(s) for s in valid))
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        await asyncio.to_thread(proc.wait, 4)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                shutil.rmtree(tmp, ignore_errors=True)
        return results
