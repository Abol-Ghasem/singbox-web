"""Helpers for proxy share-links: metadata extraction, building, parsing to form fields,
subscription payload decoding and de-duplication keys."""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import urllib.parse as up

from singbox2proxy.parsers import parse_link

SCHEMES = (
    "vmess://", "vless://", "ss://", "trojan://", "hy2://", "hysteria2://", "hysteria://",
    "tuic://", "wg://", "ssh://", "socks://", "socks4://", "socks5://", "naive+https://",
    "http://", "https://",
)
_LINK_RE = re.compile(r"(?:%s)[^\s\"'<>]+" % "|".join(re.escape(s) for s in SCHEMES), re.I)


def b64decode_loose(data: str) -> str:
    data = data.strip().replace("\n", "").replace("\r", "").replace(" ", "")
    data += "=" * (-len(data) % 4)
    try:
        raw = base64.b64decode(data, altchars=b"-_" if ("-" in data or "_" in data) else None)
    except (binascii.Error, ValueError) as e:
        raise ValueError(f"invalid base64: {e}")
    return raw.decode("utf-8", errors="replace")


def extract_links(text: str) -> list[str]:
    """Extract share links from arbitrary text. Handles a base64 encoded blob (subscription body)."""
    text = (text or "").strip()
    if not text:
        return []
    links = _LINK_RE.findall(text)
    if not links:
        try:
            decoded = b64decode_loose(text)
            links = _LINK_RE.findall(decoded)
        except ValueError:
            links = []
    seen, out = set(), []
    for l in links:
        l = l.strip().rstrip(",;")
        if l not in seen:
            seen.add(l)
            out.append(l)
    return out


def _fragment_name(link: str) -> str:
    if "#" in link:
        return up.unquote(link.split("#", 1)[1]).strip()
    return ""


def link_name(link: str) -> str:
    if link.lower().startswith("vmess://"):
        try:
            j = json.loads(b64decode_loose(up.unquote(link[8:])))
            return str(j.get("ps", "")).strip()
        except Exception:
            return ""
    return _fragment_name(link)


def rename_link(link: str, name: str) -> str:
    if link.lower().startswith("vmess://"):
        j = json.loads(b64decode_loose(up.unquote(link[8:])))
        j["ps"] = name
        return "vmess://" + base64.b64encode(json.dumps(j, ensure_ascii=False).encode()).decode()
    base = link.split("#", 1)[0]
    return f"{base}#{up.quote(name)}"


def meta_from_link(link: str) -> dict:
    """Return display metadata. Raises ValueError for unparsable links."""
    ob = parse_link(link)
    typ = ob.get("type", "")
    tls = ob.get("tls") or {}
    if (tls.get("reality") or {}).get("enabled"):
        sec = "reality"
    elif tls.get("enabled"):
        sec = "tls"
    else:
        sec = "none"
    if typ in ("hysteria", "hysteria2", "tuic", "wireguard", "naive"):
        sec = "quic" if typ != "wireguard" else "none"
    host = ob.get("server") or ""
    port = ob.get("server_port") or 0
    if typ == "wireguard" and not host:
        peers = ob.get("peers") or []
        if peers:
            host, port = peers[0].get("server", ""), peers[0].get("server_port", 0)
    name = link_name(link) or f"{host}:{port}"
    return {
        "name": name,
        "proto": typ,
        "host": host,
        "port": int(port or 0),
        "network": (ob.get("transport") or {}).get("type", "tcp"),
        "security": sec,
    }


def dedupe_key(link: str) -> str:
    try:
        ob = parse_link(link)
        ob.pop("tag", None)
        raw = json.dumps(ob, sort_keys=True, ensure_ascii=False)
    except Exception:
        raw = link.split("#", 1)[0]
    return hashlib.sha1(raw.encode()).hexdigest()[:16]


# --------------------------------------------------------------------------- building

def _q(params: dict) -> str:
    items = [(k, str(v)) for k, v in params.items() if v not in (None, "", False)]
    return up.urlencode(items, quote_via=up.quote, safe="/,")


def _host(h: str) -> str:
    return f"[{h}]" if ":" in h and not h.startswith("[") else h


def build_link(f: dict) -> str:
    """Build a share link from a flat form dict (the UI 'add server' form)."""
    proto = (f.get("protocol") or "").lower()
    addr, port = (f.get("address") or "").strip(), int(f.get("port") or 0)
    name = (f.get("name") or "").strip() or f"{addr}:{port}"
    if not addr or not (0 < port < 65536):
        raise ValueError("address/port required")
    ident = (f.get("id") or f.get("password") or "").strip()
    net = f.get("network") or "tcp"
    sec = f.get("security") or "none"

    transport = {}
    if net != "tcp":
        transport["type"] = net
        if net in ("ws", "httpupgrade", "http", "h2"):
            transport["path"] = f.get("path") or "/"
            transport["host"] = f.get("host")
        elif net == "grpc":
            transport["serviceName"] = f.get("path")
            transport["mode"] = f.get("grpc_mode")
    tlsq = {}
    if sec in ("tls", "reality"):
        tlsq = {"security": sec, "sni": f.get("sni"), "fp": f.get("fp"), "alpn": f.get("alpn"),
                "allowInsecure": 1 if f.get("insecure") else None}
        if sec == "reality":
            tlsq.update({"pbk": f.get("pbk"), "sid": f.get("sid"), "spx": f.get("spx")})

    if proto == "vmess":
        if not ident:
            raise ValueError("uuid required")
        j = {"v": "2", "ps": name, "add": addr, "port": str(port), "id": ident,
             "aid": str(f.get("alter_id") or 0), "scy": f.get("cipher") or "auto", "net": "ws" if net == "ws" else net,
             "type": "none", "host": f.get("host") or "", "path": f.get("path") or "",
             "tls": "tls" if sec == "tls" else "", "sni": f.get("sni") or "", "alpn": f.get("alpn") or "",
             "fp": f.get("fp") or ""}
        if f.get("insecure"):
            j["skip-cert-verify"] = "true"
        return "vmess://" + base64.b64encode(json.dumps(j, ensure_ascii=False).encode()).decode()
    if proto == "vless":
        if not ident:
            raise ValueError("uuid required")
        q = {"encryption": "none", "flow": f.get("flow"), "type": net, **tlsq}
        q.update({k: v for k, v in transport.items() if k != "type"})
        return f"vless://{up.quote(ident)}@{_host(addr)}:{port}?{_q(q)}#{up.quote(name)}"
    if proto == "trojan":
        if not ident:
            raise ValueError("password required")
        q = {"type": net, **(tlsq or {"security": "tls", "sni": f.get("sni")})}
        q.update({k: v for k, v in transport.items() if k != "type"})
        return f"trojan://{up.quote(ident)}@{_host(addr)}:{port}?{_q(q)}#{up.quote(name)}"
    if proto in ("ss", "shadowsocks"):
        method = f.get("cipher") or "aes-256-gcm"
        if not ident:
            raise ValueError("password required")
        userinfo = base64.urlsafe_b64encode(f"{method}:{ident}".encode()).decode().rstrip("=")
        q = {}
        if f.get("plugin"):
            q["plugin"] = f["plugin"]
        qs = f"?{_q(q)}" if q else ""
        return f"ss://{userinfo}@{_host(addr)}:{port}{qs}#{up.quote(name)}"
    if proto in ("hy2", "hysteria2"):
        q = {"sni": f.get("sni"), "insecure": 1 if f.get("insecure") else None,
             "obfs": "salamander" if f.get("obfs_password") else None, "obfs-password": f.get("obfs_password"),
             "alpn": f.get("alpn")}
        return f"hysteria2://{up.quote(ident)}@{_host(addr)}:{port}?{_q(q)}#{up.quote(name)}"
    if proto == "tuic":
        uuid, _, pw = ident.partition(":")
        pw = pw or f.get("tuic_password") or ""
        q = {"congestion_control": f.get("congestion") or "bbr", "udp_relay_mode": "native",
             "sni": f.get("sni"), "alpn": f.get("alpn") or "h3", "allow_insecure": 1 if f.get("insecure") else None}
        return f"tuic://{up.quote(uuid)}:{up.quote(pw)}@{_host(addr)}:{port}?{_q(q)}#{up.quote(name)}"
    if proto in ("socks", "socks5", "http", "https"):
        scheme = "socks5" if proto in ("socks", "socks5") else proto
        user = (f.get("username") or "").strip()
        auth = f"{up.quote(user)}:{up.quote(ident)}@" if user else ""
        return f"{scheme}://{auth}{_host(addr)}:{port}#{up.quote(name)}"
    raise ValueError(f"unsupported protocol: {proto}")


def fields_from_link(link: str) -> dict:
    """Best-effort reverse of build_link (used to pre-fill the edit form)."""
    low = link.lower()
    f: dict = {"name": link_name(link)}
    if low.startswith("vmess://"):
        j = json.loads(b64decode_loose(up.unquote(link[8:])))
        f.update(protocol="vmess", address=j.get("add", ""), port=int(j.get("port") or 443), id=j.get("id", ""),
                 alter_id=int(j.get("aid") or 0), cipher=j.get("scy") or "auto", network=j.get("net") or "tcp",
                 host=j.get("host", ""), path=j.get("path", ""), security="tls" if j.get("tls") == "tls" else "none",
                 sni=j.get("sni", ""), alpn=j.get("alpn", ""), fp=j.get("fp", ""),
                 insecure=str(j.get("skip-cert-verify", "")).lower() == "true")
        return f
    u = up.urlparse(link)
    q = {k: v[0] for k, v in up.parse_qs(u.query).items()}
    proto = u.scheme.lower()
    proto = {"hy2": "hysteria2", "socks": "socks5"}.get(proto, proto)
    f.update(protocol=proto, address=u.hostname or "", port=u.port or 443)
    if proto in ("vless", "trojan"):
        f["id"] = up.unquote(u.username or "")
        f["network"] = q.get("type", "tcp")
        f["security"] = q.get("security", "tls" if proto == "trojan" else "none")
        f.update(sni=q.get("sni", ""), fp=q.get("fp", ""), alpn=q.get("alpn", ""), flow=q.get("flow", ""),
                 pbk=q.get("pbk", ""), sid=q.get("sid", ""), spx=q.get("spx", ""),
                 host=q.get("host", ""), path=q.get("path") or q.get("serviceName", ""),
                 insecure=q.get("allowInsecure") in ("1", "true") or q.get("insecure") in ("1", "true"))
    elif proto == "ss":
        body = link[5:].split("#", 1)[0].split("?", 1)[0]
        if "@" in body:
            ui, hp = body.rsplit("@", 1)
            try:
                ui = b64decode_loose(ui) if ":" not in ui else up.unquote(ui)
            except ValueError:
                pass
        else:
            dec = b64decode_loose(body)
            ui, hp = dec.rsplit("@", 1)
        method, _, pw = ui.partition(":")
        h, _, p = hp.rpartition(":")
        f.update(address=h.strip("[]"), port=int(p), cipher=method, id=pw)
    elif proto == "hysteria2":
        f.update(id=up.unquote(u.username or ""), sni=q.get("sni", ""), insecure=q.get("insecure") in ("1", "true"),
                 obfs_password=q.get("obfs-password", ""), alpn=q.get("alpn", ""), security="quic")
    elif proto == "tuic":
        f.update(id=f"{up.unquote(u.username or '')}:{up.unquote(u.password or '')}", sni=q.get("sni", ""),
                 alpn=q.get("alpn", ""), congestion=q.get("congestion_control", "bbr"),
                 insecure=q.get("allow_insecure") in ("1", "true"), security="quic")
    elif proto in ("socks5", "http", "https"):
        f.update(username=up.unquote(u.username or ""), id=up.unquote(u.password or ""))
    return f
