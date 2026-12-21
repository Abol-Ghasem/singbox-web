"""Tiny thread-safe JSON store (atomic writes)."""
from __future__ import annotations

import copy
import json
import os
import secrets
import tempfile
import threading
import time
import uuid
from pathlib import Path

DEFAULT_SETTINGS = {
    "socks_port": 10808,
    "http_port": 10809,
    "allow_lan": False,
    "system_proxy": "keep",          # keep | set | clear   (applied when the core starts/stops)
    "routing": "bypass_lan",         # global | bypass_lan | bypass_ir | direct
    "mode": "single",                # single | auto (urltest over a group)
    "auto_group": "",                # "" = all servers, otherwise subscription id / "local"
    "auto_interval": "3m",
    "log_level": "warn",
    "tun": False,
    "tun_stack": "mixed",
    "dns_remote": "https://1.1.1.1/dns-query",
    "dns_direct": "local",
    "test_url": "https://www.gstatic.com/generate_204",
    "test_timeout": 8,
    "test_concurrency": 4,
    "speed_test_url": "https://speed.cloudflare.com/__down?bytes={bytes}",  # {bytes} = per-server byte budget
    "speed_test_mb": 2,            # max MB downloaded per server (hard client-side cap, even if Range is ignored)
    "speed_test_seconds": 8,       # max seconds spent on one server's download
    "core_path": "",
    "sub_auto_update": True,
    "sub_user_agent": "v2rayN/7.0",
    "autostart_core": False,
    "bypass_domains": "",            # extra domains for the OS proxy bypass list (newline/comma separated)
}

DEFAULT_RULES = []  # [{id, type, value, outbound, enabled, remark}]


def new_id() -> str:
    return uuid.uuid4().hex[:10]


class Store:
    def __init__(self, path: str | os.PathLike):
        self.path = Path(path)
        self.lock = threading.RLock()
        self.data = self._load()
        if not self.path.exists():
            self.save()   # persist the generated access token right away

    def _blank(self):
        return {
            "version": 1,
            "settings": copy.deepcopy(DEFAULT_SETTINGS),
            "subscriptions": [],
            "servers": [],
            "rules": copy.deepcopy(DEFAULT_RULES),
            "active": None,
            "web_token": secrets.token_urlsafe(18),
            "stats": {"up_total": 0, "down_total": 0},
        }

    def _load(self):
        base = self._blank()
        if self.path.exists():
            try:
                d = json.loads(self.path.read_text("utf-8"))
                base["settings"].update(d.get("settings", {}))
                for k in ("subscriptions", "servers", "rules", "active", "web_token", "stats"):
                    if k in d:
                        base[k] = d[k]
            except Exception:
                # keep a copy of the broken file, start fresh
                try:
                    self.path.rename(self.path.with_suffix(f".broken-{int(time.time())}"))
                except OSError:
                    pass
        return base

    def save(self):
        with self.lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".cfg-", suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(self.data, f, ensure_ascii=False, indent=1)
                os.replace(tmp, self.path)
                try:
                    os.chmod(self.path, 0o600)
                except OSError:
                    pass
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)

    # convenience accessors
    @property
    def settings(self):
        return self.data["settings"]

    @property
    def servers(self):
        return self.data["servers"]

    @property
    def subs(self):
        return self.data["subscriptions"]

    @property
    def rules(self):
        return self.data["rules"]

    def server(self, sid):
        return next((s for s in self.servers if s["id"] == sid), None)

    def sub(self, sid):
        return next((s for s in self.subs if s["id"] == sid), None)
