#!/usr/bin/env python3
"""SingBox Web launcher.  python run.py [--host 127.0.0.1] [--port 8787] [--data ./data]"""
import argparse
import os
import shutil
import subprocess
import sys
import threading
import webbrowser
from pathlib import Path

import uvicorn

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sbweb.app import create_app  # noqa: E402


def _open_in_chrome(target_url: str):
    chrome = shutil.which("chrome") or shutil.which("google-chrome")
    if not chrome and os.name == "nt":
        for p in (
            os.path.expandvars(r"%ProgramFiles%\Google\Chrome\Application\chrome.exe"),
            os.path.expandvars(r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe"),
            os.path.expandvars(r"%LocalAppData%\Google\Chrome\Application\chrome.exe"),
        ):
            if os.path.isfile(p):
                chrome = p
                break
    if chrome:
        try:
            subprocess.Popen([chrome, target_url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
        except OSError:
            pass
    webbrowser.open(target_url)


def main():
    ap = argparse.ArgumentParser(description="v2rayN-like web client for sing-box (built on singbox2proxy)")
    ap.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1; use 0.0.0.0 only behind a trusted network/proxy)")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--data", default=str(Path(__file__).resolve().parent / "data"), help="data directory")
    ap.add_argument("--no-auth", action="store_true", help="disable the access token (only safe on 127.0.0.1)")
    ap.add_argument("--open", action="store_true", help="open the browser")
    a = ap.parse_args()
    app = create_app(a.data, auth=not a.no_auth)
    token = app.state.store.data["web_token"]
    url = f"http://{'127.0.0.1' if a.host in ('0.0.0.0', '::') else a.host}:{a.port}/"
    print("\n  SingBox Web is running")
    print(f"  Open:  {url}" + ("" if a.no_auth else f"#token={token}"))
    if not a.no_auth:
        print(f"  Token: {token}")
    if a.host not in ("127.0.0.1", "localhost", "::1"):
        print("  WARNING: listening on a non-loopback address; protect it (token is required, but use HTTPS / a VPN / firewall).")
    print()
    if a.open:
        full_url = url + ("" if a.no_auth else f"#token={token}")
        threading.Timer(1.0, lambda: _open_in_chrome(full_url)).start()
    uvicorn.run(app, host=a.host, port=a.port, log_level="warning", access_log=False,
                ws_per_message_deflate=False)  # loopback UI: compression only costs RAM/CPU


if __name__ == "__main__":
    main()
