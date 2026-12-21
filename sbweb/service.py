"""Business logic: importing servers, subscriptions."""
from __future__ import annotations

import time
from typing import Optional

import httpx

from . import links as L
from .store import Store, new_id


def make_server(link: str, sub: Optional[str], name: Optional[str] = None) -> dict:
    meta = L.meta_from_link(link)   # raises ValueError for bad links
    if name:
        meta["name"] = name
    return {
        "id": new_id(), "link": link, "sub": sub, "key": L.dedupe_key(link), "added": int(time.time()),
        "delay": None, "error": "", "tested": None, "speed": None, "speed_error": "", **meta,
    }


def import_links(store: Store, text_links: list[str], sub: Optional[str] = None) -> dict:
    existing = {(s.get("sub"), s["key"]) for s in store.servers}
    added, dup, bad = 0, 0, []
    for link in text_links:
        try:
            srv = make_server(link, sub)
        except Exception as e:  # noqa: BLE001
            bad.append({"link": link[:80], "error": str(e)[:120]})
            continue
        k = (sub, srv["key"])
        if k in existing:
            dup += 1
            continue
        existing.add(k)
        store.servers.append(srv)
        added += 1
    store.save()
    return {"added": added, "duplicates": dup, "invalid": bad}


def parse_userinfo(h: str) -> dict:
    out = {}
    for part in (h or "").split(";"):
        if "=" in part:
            k, v = part.strip().split("=", 1)
            if v.strip().isdigit():
                out[k.strip()] = int(v)
    return out


async def fetch_subscription(store: Store, sub: dict, proxy_port: Optional[int]) -> tuple[list[str], dict]:
    ua = store.settings.get("sub_user_agent") or "v2rayN/7.0"
    proxy = f"http://127.0.0.1:{proxy_port}" if (sub.get("use_proxy") and proxy_port) else None
    async with httpx.AsyncClient(timeout=25, follow_redirects=True, proxy=proxy, headers={"User-Agent": ua}) as c:
        r = await c.get(sub["url"])
        r.raise_for_status()
    info = parse_userinfo(r.headers.get("subscription-userinfo", ""))
    return L.extract_links(r.text), info


async def update_subscription(store: Store, sub_id: str, proxy_port: Optional[int]) -> dict:
    sub = store.sub(sub_id)
    if not sub:
        raise KeyError("subscription not found")
    try:
        found, info = await fetch_subscription(store, sub, proxy_port)
    except Exception as e:  # noqa: BLE001
        sub["last_error"] = f"{type(e).__name__}: {e}"[:200]
        store.save()
        raise
    sub["last_error"] = ""
    if not found:
        sub["last_error"] = "no supported links found in the subscription"
        store.save()
        raise ValueError(sub["last_error"])
    old = {s["key"]: s for s in store.servers if s.get("sub") == sub_id}
    keep, new_list, bad = set(), [], 0
    for link in found:
        try:
            srv = make_server(link, sub_id)
        except Exception:  # noqa: BLE001
            bad += 1
            continue
        if srv["key"] in keep:
            continue
        keep.add(srv["key"])
        if srv["key"] in old:   # keep identity (active selection, delay) but refresh name/link
            o = old[srv["key"]]
            o.update(link=link, name=srv["name"], proto=srv["proto"], host=srv["host"], port=srv["port"],
                     network=srv["network"], security=srv["security"])
            new_list.append(o)
        else:
            new_list.append(srv)
    removed = [s for k, s in old.items() if k not in keep]
    store.data["servers"] = [s for s in store.servers if s.get("sub") != sub_id] + new_list
    if store.data.get("active") in {s["id"] for s in removed}:
        store.data["active"] = None
    sub.update(updated=int(time.time()), count=len(new_list), info=info)
    store.save()
    return {"count": len(new_list), "added": len([s for s in new_list if s["key"] not in old]),
            "removed": len(removed), "invalid": bad}
