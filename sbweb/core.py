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
        self.logs: deque = deque(maxlen=1000)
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
        self._ver_cache: tuple = (None, None)
        self._http: Optional[httpx.AsyncClient] = None

    def local_http(self) -> httpx.AsyncClient:
        """One reused client for the local Clash API. Plain http://127.0.0.1 only, so no TLS
        context is needed (verify=False); never use it for remote URLs."""
        if self._http is None or self._http.is_closed:
            self._http = httpx.AsyncClient(trust_env=False, verify=False, timeout=10)
        return self._http

    async def aclose(self):
        if self._http is not None:
            await self._http.aclose()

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
        if self.subscribers and self.loop and not self.loop.is_closed():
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
            info = os.stat(exe)
            key = (exe, info.st_mtime_ns, info.st_size)
            if self._ver_cache[0] == key:
                return self._ver_cache[1]
            r = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=10, creationflags=CREATE_NO_WINDOW)
            text = r.stdout.splitlines()[0].strip() if r.stdout else None
            if text:
                self._ver_cache = (key, text)
            return text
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
        # trust_env=False: talks to localhost only, must never be hijacked by HTTP(S)_PROXY env vars
        c = self.local_http()
        while time.time() < end:
            if proc.poll() is not None:
                tail = " | ".join(x["line"] for x in list(self.logs)[-4:])
                raise CoreError(f"sing-box exited during startup: {tail}")
            try:
                r = await c.get(f"http://127.0.0.1:{port}/version", headers={"Authorization": f"Bearer {secret}"}, timeout=1.5)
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
        if not (self.session_totals["up"] or self.session_totals["down"]):
            return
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
                async with httpx.AsyncClient(timeout=None, trust_env=False) as c:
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
        return await self.local_http().request(method, self.clash_url(path), headers=self.headers(), **kw)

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

    @staticmethod
    def _is_timeout(res: dict) -> bool:
        """True when a delay result looks like a timeout (retry-worthy), not a definitive failure."""
        try:
            delay = int(res.get("delay", -1))
        except (TypeError, ValueError):
            delay = -1
        return delay < 0 and "timeout" in str(res.get("error") or "").lower()

    async def _run_check(self, exe: str, cfg: dict) -> str:
        """Run `sing-box check` on a throw-away config. Returns '' when OK, else the error text."""
        tmp = tempfile.mkdtemp(prefix="sbcheck-")
        try:
            cfg_path = os.path.join(tmp, "c.json")
            Path(cfg_path).write_text(json.dumps(cfg), "utf-8")
            chk = await asyncio.to_thread(
                subprocess.run, [exe, "check", "-c", cfg_path],
                capture_output=True, text=True, timeout=30, creationflags=CREATE_NO_WINDOW)
            if chk.returncode == 0:
                return ""
            return (chk.stderr or chk.stdout or "config check failed").strip()[-400:]
        except Exception as e:  # noqa: BLE001
            return f"config check failed: {e}"
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    async def _isolate_bad_outbounds(self, exe: str, items: list[dict], ver: tuple) -> tuple[list[dict], dict[str, str]]:
        """Find the outbounds the core refuses to load by bisecting the batch.

        A single bad link used to make the whole temporary core fail at startup, which
        marked EVERY server in the batch as failed ("timeout"). Returns (good, {id: error}).
        """
        async def check_group(group: list[dict]) -> str:
            cfg, errs = configgen.build_test_config({s["id"]: s["link"] for s in group}, ver, free_port(), secrets.token_hex(8))
            if errs:
                return next(iter(errs.values()))
            return await self._run_check(exe, cfg)

        err = await check_group(items)
        if not err:
            return list(items), {}
        # if even a trivial config fails, the checker itself is broken — don't blame the links
        control = {"log": {"level": "error"}, "outbounds": [{"type": "direct", "tag": "t-control"}], "route": {"final": "direct"}}
        if await self._run_check(exe, control):
            raise CoreError(f"config check failed: {err}")

        async def split(group: list[dict]) -> tuple[list[dict], dict[str, str]]:
            e = await check_group(group)
            if not e:
                return list(group), {}
            if len(group) == 1:
                return [], {group[0]["id"]: e}
            mid = len(group) // 2
            g1, b1 = await split(group[:mid])
            g2, b2 = await split(group[mid:])
            return g1 + g2, {**b1, **b2}

        return await split(items)

    async def _delay_waves(self, proc, port: int, secret: str, items: list[dict],
                           timeout_ms: int, url: str, conc: int, results: dict):
        """Run Clash-API delay tests in waves instead of one big burst.

        - staggered starts keep the connection/DNS/CPU spike small,
        - when a wave floods with timeouts the concurrency is halved for the next wave,
        - timeouts observed under higher concurrency get one gentle retry at low concurrency
          (3 or fewer), which is the range that reliably works even on weak machines/lines.
        """
        async def run_wave(batch: list[dict], c: int, stagger: float):
            client = self.local_http()
            async def one(idx: int, s: dict):
                if stagger and idx:
                    await asyncio.sleep(idx * stagger)
                tag = up.quote(f"t-{s['id']}", safe="")
                try:
                    r = await client.get(f"http://127.0.0.1:{port}/proxies/{tag}/delay",
                                         params={"url": url, "timeout": timeout_ms},
                                         timeout=timeout_ms / 1000 + 5,
                                         headers={"Authorization": f"Bearer {secret}"})
                    try:
                        j = r.json()
                    except Exception:  # noqa: BLE001
                        j = {}
                    if r.status_code == 200 and "delay" in j:
                        res = {"delay": int(j["delay"]), "error": ""}
                    else:
                        res = {"delay": -1, "error": str(j.get("message") or f"HTTP {r.status_code}")[:200]}
                except Exception as e:  # noqa: BLE001
                    err = type(e).__name__
                    if err == "ConnectError" and proc.poll() is not None:
                        err = "core exited during test"
                    res = {"delay": -1, "error": err}
                results[s["id"]] = res
                self.emit({"t": "delay", "id": s["id"], **res})
            await asyncio.gather(*(one(i, s) for i, s in enumerate(batch)))

        attempt_c: dict[str, int] = {}
        pending, c, timed_out = list(items), max(1, conc), []
        while pending:
            batch, pending = pending[:c], pending[c:]
            for s in batch:
                attempt_c[s["id"]] = c
            await run_wave(batch, c, 0.15 if c > 4 else 0)
            missed = [s for s in batch if self._is_timeout(results.get(s["id"], {}))]
            timed_out.extend(missed)
            if c > 1 and len(missed) * 4 >= len(batch) * 3:   # >= 75% of the wave timed out
                c = max(1, c // 2)
                self.log(f"delay test: wave mostly timed out, lowering concurrency to {c}", "app")
        retry = [s for s in timed_out if attempt_c.get(s["id"], 0) > 3]
        if retry:
            rc = max(1, min(c, 3))
            self.log(f"delay test: retrying {len(retry)} timed-out server(s) at concurrency {rc}", "app")
            pending = retry
            while pending:
                batch, pending = pending[:rc], pending[rc:]
                await run_wave(batch, rc, 0.2)

    async def test_real(self, items: list[dict]) -> dict:
        """Real delay through sing-box (Clash API /proxies/{tag}/delay) using a temporary core."""
        exe = self.find_executable()
        if not exe:
            raise CoreError("sing-box executable not found (needed for real-delay tests); use TCP ping or install the core")
        st = self.store.settings
        ver = await asyncio.to_thread(self.version, exe)
        timeout_ms = int(float(st.get("test_timeout", 8)) * 1000)
        url = st.get("test_url") or "https://www.gstatic.com/generate_204"
        conc = max(1, min(64, int(st.get("test_concurrency", 12))))
        results: dict = {}
        for i in range(0, len(items), 150):   # chunk so a single core never loads thousands of outbounds
            chunk = items[i:i + 150]
            port, secret = free_port(), secrets.token_hex(8)
            _, errors = configgen.build_test_config({s["id"]: s["link"] for s in chunk}, ver, port, secret)
            for sid, err in errors.items():
                results[sid] = {"delay": -1, "error": err}
                self.emit({"t": "delay", "id": sid, **results[sid]})
            valid = [s for s in chunk if s["id"] not in errors]
            if not valid:
                continue
            # cut out whatever the core refuses to load, so one bad link can't fail the whole batch
            good, bad = await self._isolate_bad_outbounds(exe, valid, ver)
            for sid, err in bad.items():
                results[sid] = {"delay": -1, "error": str(err)[:200]}
                self.emit({"t": "delay", "id": sid, **results[sid]})
            if bad:
                self.log(f"delay test: {len(bad)} config(s) rejected by the core; testing the rest", "app")
            if not good:
                continue
            cfg, _ = configgen.build_test_config({s["id"]: s["link"] for s in good}, ver, port, secret)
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
                    for s in good:
                        results[s["id"]] = {"delay": -1, "error": msg[:200]}
                        self.emit({"t": "delay", "id": s["id"], **results[s["id"]]})
                    continue
                await self._delay_waves(proc, port, secret, good, timeout_ms, url, conc, results)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        await asyncio.to_thread(proc.wait, 4)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                shutil.rmtree(tmp, ignore_errors=True)
        return results

    # ------------------------------------------------------------------ speed tests
    SPEED_SELECTOR_TAG = "speed-sel"

    async def test_speed(self, items: list[dict]) -> dict:
        """Speed test multiple configs:
        1) Real ping (through sing-box) on every requested config.
        2) Drop every config whose ping is -1 (failed) and sort the rest by best (lowest) ping first.
        3) Run the download test ONE BY ONE in that order, through a throw-away sing-box core
           (loopback-only mixed inbound -> selector -> tested outbound), so each download truly
           goes through that config. Per-server byte and duration budgets cap data usage, and
           results are persisted after every step so cancelling keeps what already finished.
        """
        exe = self.find_executable()
        if not exe:
            raise CoreError("sing-box executable not found (needed for speed tests); install the core in Settings")
        st = self.store.settings
        url_tpl = st.get("speed_test_url") or "https://speed.cloudflare.com/__down?bytes={bytes}"
        try:
            mb = min(50.0, max(0.5, float(st.get("speed_test_mb") or 2)))
        except (TypeError, ValueError):
            mb = 2.0
        try:
            secs = min(60.0, max(1.0, float(st.get("speed_test_seconds") or 8)))
        except (TypeError, ValueError):
            secs = 8.0
        max_bytes = int(round(mb * 1024 * 1024))

        for s in items:
            rec = self.store.server(s["id"])
            if rec is not None:
                rec["speed"], rec["speed_error"] = None, ""
        self.emit({"t": "test_phase", "phase": "ping"})
        ping = await self.test_real(items)
        now_ts = int(time.time())
        results: dict = {}
        ranked: list[tuple[float, int, dict]] = []
        for idx, s in enumerate(items):
            sid = s["id"]
            pr = ping.get(sid) or {"delay": -1, "error": "not tested"}
            d = pr.get("delay")
            rec = self.store.server(sid)
            if rec is not None:
                rec.update(delay=d, error=pr.get("error", ""), tested=now_ts)
            results[sid] = {"delay": d, "speed": None, "speed_error": ""}
            # -1 (and any negative/None) ping means failed: never spend traffic testing it.
            if isinstance(d, (int, float)) and not isinstance(d, bool) and d >= 0:
                ranked.append((d, idx, s))

        # Stable sort by ascending ping: lowest/best ping goes first; ties keep original order.
        ranked.sort(key=lambda x: (x[0], x[1]))
        queue = [s for _, _, s in ranked]
        self.store.save()
        self.emit({"t": "test_phase", "phase": "speed", "total": len(queue)})
        if not queue:
            self.log("speed test: no configs with a successful ping (all -1); skipped downloads", "app")
            return results

        self.log(f"speed test: {len(queue)} config(s) to test one by one (best ping first; -1 skipped)", "app")
        ver = await asyncio.to_thread(self.version, exe)
        clash_client = self.local_http()
        done_n = 0

        for off in range(0, len(queue), 150):  # bound outbounds per throw-away core
            chunk = queue[off:off + 150]
            port, in_port, secret = free_port(), free_port(), secrets.token_hex(8)
            while in_port == port:
                in_port = free_port()
            cfg, errors = configgen.build_speed_config(
                {s["id"]: s["link"] for s in chunk}, ver, port, secret, in_port, self.SPEED_SELECTOR_TAG)
            good_chunk = []
            for s in chunk:
                sid = s["id"]
                if sid in errors:
                    done_n += 1
                    err_txt = str(errors[sid])[:200]
                    self._save_speed(sid, -1, err_txt)
                    results[sid].update(speed=-1, speed_error=err_txt)
                    self.emit({"t": "speed", "id": sid, "speed": -1, "speed_error": err_txt})
                else:
                    good_chunk.append(s)
            if not good_chunk:
                continue

            tmp = tempfile.mkdtemp(prefix="sbspeed-")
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
                    msg = (f"{e}: {tail}" if tail else str(e))[:200]
                    self.log(f"speed test core failed to start: {msg}", "app")
                    for s in good_chunk:
                        done_n += 1
                        self._save_speed(s["id"], -1, msg)
                        results[s["id"]].update(speed=-1, speed_error=msg)
                        self.emit({"t": "speed", "id": s["id"], "speed": -1, "speed_error": msg})
                    continue

                for s in good_chunk:
                    sid = s["id"]
                    done_n += 1
                    self.emit({"t": "speed_start", "id": sid})
                    if proc.poll() is not None:
                        r = {"speed": -1, "speed_error": "core exited during speed test"}
                    else:
                        tag = f"t-{sid}"
                        try:
                            sr = await clash_client.put(
                                f"http://127.0.0.1:{port}/proxies/{up.quote(self.SPEED_SELECTOR_TAG, safe='')}",
                                json={"name": tag}, headers={"Authorization": f"Bearer {secret}"}, timeout=10)
                            if sr.status_code not in (200, 204):
                                r = {"speed": -1, "speed_error": f"selector switch failed (HTTP {sr.status_code})"}
                            else:
                                r = await self._speed_download(
                                    f"http://127.0.0.1:{in_port}", url_tpl, max_bytes, secs, sid=sid)
                        except Exception as e:  # noqa: BLE001 (CancelledError is BaseException -> propagates)
                            r = {"speed": -1, "speed_error": f"{type(e).__name__}: {e}"[:200]}

                    sp, err = r["speed"], r.get("speed_error", "")
                    self._save_speed(sid, sp, err)
                    results[sid].update(speed=sp, speed_error=err)
                    self.emit({"t": "speed", "id": sid, "speed": sp, "speed_error": err})
                    label = s.get("name") or sid
                    if sp is not None and sp >= 0:
                        self.log(f"speed {done_n}/{len(queue)}: {label} -> {sp:.2f} Mbps ({r.get('bytes', 0)} B)", "app")
                    else:
                        self.log(f"speed {done_n}/{len(queue)}: {label} -> failed ({err})", "app")
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        await asyncio.to_thread(proc.wait, 4)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                try:
                    if proc.stdout:
                        proc.stdout.close()
                except Exception:  # noqa: BLE001
                    pass
                shutil.rmtree(tmp, ignore_errors=True)
        return results

    def _save_speed(self, sid: str, speed, error: str):
        rec = self.store.server(sid)
        if rec is not None:
            rec.update(speed=speed, speed_error=error or "")
            self.store.save()

    async def _speed_download(self, proxy_url: Optional[str], url_template: str,
                              max_bytes: int, max_seconds: float, sid: Optional[str] = None) -> dict:
        """Stream at most `max_bytes` (and at most `max_seconds` wall-clock time) through `proxy_url`.

        Why each guard exists:
        - client-side byte cutoff + immediate close: protects the user's quota even if the origin
          ignores our `Range` header and keeps streaming a multi-GB file;
        - wall-clock deadline (not only read-idle timeout): a slow server dripping 1KB every 7s
          cannot keep downloading forever just to finish a file;
        - `Accept-Encoding: identity` + `aiter_raw`: prevents compressible zero-filled test files
          from being inflated by gzip/br decompression into fake 'thousands of Mbps' numbers;
        - fresh AsyncClient per call with `trust_env=False` and `Connection: close`: never reuses
          the previous server's HTTP CONNECT tunnel (which would measure the wrong proxy!) and
          never gets redirected through OS/system proxy env vars;
        - timing starts at first body byte (`t_first`), excluding proxy/TLS handshake so latency
          does not masquerade as bandwidth; on disk nothing is written.
        """
        max_bytes = max(1, int(max_bytes))
        max_seconds = max(0.2, float(max_seconds))
        url = url_template.replace("{bytes}", str(max_bytes)) if "{bytes}" in url_template else url_template
        if not url.lower().startswith(("http://", "https://")):
            return {"speed": -1, "speed_error": "speed_test_url must be http(s)", "bytes": 0}
        headers = {
            "Range": f"bytes=0-{max_bytes - 1}",
            "Accept-Encoding": "identity",
            "Connection": "close",
            "User-Agent": "SingBox-Web-SpeedTest",
        }
        try:
            async with httpx.AsyncClient(
                proxy=proxy_url, trust_env=False, verify=False, http2=False,
                timeout=httpx.Timeout(connect=min(15.0, max_seconds), read=max_seconds,
                                      write=max_seconds, pool=max_seconds),
            ) as client:
                t_req0 = time.perf_counter()
                async with client.stream("GET", url, headers=headers) as r:
                    if not (200 <= r.status_code < 300):
                        return {"speed": -1, "speed_error": f"HTTP {r.status_code}", "bytes": 0}
                    downloaded = 0
                    t_first = None
                    t_last = None
                    last_emit = t_req0
                    async for chunk in r.aiter_raw(chunk_size=65536):
                        if not chunk:
                            continue
                        t_now = time.perf_counter()
                        if t_first is None:
                            t_first = t_now
                        downloaded += min(len(chunk), max_bytes - downloaded)
                        t_last = time.perf_counter()
                        if downloaded >= max_bytes or (t_last - t_req0) >= max_seconds:
                            break
                        if sid and t_last - last_emit >= 0.25 and t_last > t_first:
                            last_emit = t_last
                            live = round(downloaded * 8.0 / max(t_last - t_first, 0.01) / 1_000_000, 2)
                            self.emit({"t": "speed_live", "id": sid, "speed": live})
                    if downloaded <= 0 or t_first is None or t_last is None:
                        return {"speed": -1, "speed_error": "no data received", "bytes": 0}
                    # Count only bytes up to the byte budget (never credit chunk overshoot)
                    counted = min(downloaded, max_bytes)
                    elapsed = max(t_last - t_first, 0.01)
                    mbps = round(counted * 8.0 / elapsed / 1_000_000, 2)
                    return {"speed": max(0.01, mbps), "speed_error": "", "bytes": counted}
        except Exception as e:  # noqa: BLE001
            err = type(e).__name__
            msg = str(e).strip()
            return {"speed": -1, "speed_error": (f"{err}: {msg}" if msg else err)[:200], "bytes": 0}
