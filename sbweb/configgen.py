"""Build sing-box configurations (main run config and throw-away test config)."""
from __future__ import annotations

import re
from typing import Optional

from singbox2proxy.parsers import parse_link

IR_RULESETS = {
    "geoip-ir": "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geoip-ir.srs",
    "geosite-ir": "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geosite-ir.srs",
}

RULE_FIELDS = {
    "domain": "domain",
    "domain_suffix": "domain_suffix",
    "domain_keyword": "domain_keyword",
    "domain_regex": "domain_regex",
    "ip_cidr": "ip_cidr",
    "port": "port",
    "process_name": "process_name",
    "geosite": None,   # not supported by modern sing-box, kept for validation message
}


def parse_version(text: Optional[str]) -> tuple:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(int(x) for x in m.groups()) if m else (1, 12, 0)


def outbound_from_link(link: str, tag: str) -> dict:
    ob = parse_link(link)
    ob["tag"] = tag
    return ob


def _split(value: str) -> list[str]:
    return [v.strip() for v in re.split(r"[\n,;]+", value or "") if v.strip()]


def _dns_block(settings: dict, ver: tuple, proxy_tag: str, ir_direct: bool) -> dict:
    remote = settings.get("dns_remote") or "https://1.1.1.1/dns-query"
    direct = settings.get("dns_direct") or "local"
    if ver >= (1, 12, 0):
        def server(tag, addr, detour=None):
            if addr == "local":
                return {"type": "local", "tag": tag}
            from urllib.parse import urlparse
            u = urlparse(addr if "://" in addr else f"udp://{addr}")
            typ = {"https": "https", "tls": "tls", "quic": "quic", "h3": "h3", "udp": "udp", "tcp": "tcp"}.get(u.scheme, "udp")
            s = {"type": typ, "tag": tag, "server": u.hostname or addr}
            if u.port:
                s["server_port"] = u.port
            if typ in ("https", "h3") and u.path and u.path != "/dns-query":
                s["path"] = u.path
            if detour:
                s["detour"] = detour
            return s
        d = {
            "servers": [server("dns-remote", remote, proxy_tag), server("dns-direct", direct)],
            "strategy": "prefer_ipv4",
            "final": "dns-remote",
        }
        rules = []
        if ir_direct:
            rules.append({"rule_set": ["geosite-ir"], "server": "dns-direct"})
            rules.append({"domain_suffix": [".ir"], "server": "dns-direct"})
        if rules:
            d["rules"] = rules
        return d
    # legacy format
    d = {
        "servers": [
            {"tag": "dns-remote", "address": remote, "detour": proxy_tag},
            {"tag": "dns-direct", "address": direct, "detour": "direct"},
        ],
        "rules": [{"outbound": "any", "server": "dns-direct"}],
        "strategy": "prefer_ipv4",
    }
    return d


def build_main_config(store, ver: tuple, clash_port: int, clash_secret: str, run_dir: str, rs_dir=None) -> dict:
    """Config for the long-running core: inbounds, routing, dns, clash api."""
    st = store.settings
    mode = st.get("mode", "single")
    servers = store.servers
    outbounds: list[dict] = []

    if mode == "auto":
        group = st.get("auto_group") or ""
        pool = [s for s in servers if not group or (s.get("sub") or "local") == group]
        tags = []
        for s in pool:
            try:
                outbounds.append(outbound_from_link(s["link"], f"srv-{s['id']}"))
                tags.append(f"srv-{s['id']}")
            except Exception:
                continue
        if not tags:
            raise ValueError("no usable servers for auto mode")
        outbounds.append({
            "type": "urltest", "tag": "proxy", "outbounds": tags, "url": st.get("test_url"),
            "interval": st.get("auto_interval", "3m"), "tolerance": 50,
        })
    else:
        active = store.server(store.data.get("active"))
        if not active:
            raise ValueError("no active server selected")
        outbounds.append(outbound_from_link(active["link"], "proxy"))

    outbounds.append({"type": "direct", "tag": "direct"})
    if ver < (1, 13, 0):
        outbounds.append({"type": "block", "tag": "block"})

    # WireGuard as the active outbound requires the endpoints format on >= 1.11; leave to sing-box checker.
    listen = "0.0.0.0" if st.get("allow_lan") else "127.0.0.1"
    inbounds = [
        {"type": "socks", "tag": "socks-in", "listen": listen, "listen_port": int(st["socks_port"])},
        {"type": "http", "tag": "http-in", "listen": listen, "listen_port": int(st["http_port"])},
    ]
    legacy_sniff = ver < (1, 13, 0)
    if legacy_sniff:
        for ib in inbounds:
            ib["sniff"] = True
            ib["sniff_override_destination"] = False

    routing = st.get("routing", "bypass_lan")
    rules: list[dict] = []
    if not legacy_sniff:
        rules.append({"action": "sniff"})
    if st.get("tun"):
        inbounds.append({
            "type": "tun", "tag": "tun-in", "interface_name": "sbweb0", "address": ["172.19.0.1/30"],
            "mtu": 9000, "auto_route": True, "strict_route": True, "stack": st.get("tun_stack", "mixed"),
            **({"sniff": True} if legacy_sniff else {}),
        })
        if ver >= (1, 11, 0):
            rules.append({"protocol": "dns", "action": "hijack-dns"})
        else:
            outbounds.append({"type": "dns", "tag": "dns-out"})
            rules.append({"protocol": "dns", "outbound": "dns-out"})

    def act(outbound):
        if outbound == "block":
            return {"action": "reject"} if ver >= (1, 11, 0) else {"outbound": "block"}
        return {"action": "route", "outbound": outbound} if ver >= (1, 11, 0) else {"outbound": outbound}

    # custom user rules first
    for r in store.rules:
        if not r.get("enabled", True):
            continue
        field = RULE_FIELDS.get(r.get("type"))
        vals = _split(r.get("value", ""))
        if not field or not vals:
            continue
        if field == "port":
            vals = [int(v) for v in vals if v.isdigit()]
            if not vals:
                continue
        rules.append({field: vals, **act(r.get("outbound", "proxy"))})

    route: dict = {"auto_detect_interface": bool(st.get("tun")), "rules": rules}
    rule_sets = []
    ir_direct = False
    if routing == "bypass_lan" or routing == "bypass_ir":
        rules.append({"ip_is_private": True, **act("direct")})
        rules.append({"domain_suffix": ["localhost", "local"], **act("direct")})
    if routing == "bypass_ir":
        from pathlib import Path
        available = []
        for tag in IR_RULESETS:
            f = Path(rs_dir or ".") / f"{tag}.srs"
            if f.is_file():
                rule_sets.append({"type": "local", "tag": tag, "format": "binary", "path": str(f)})
                available.append(tag)
        rules.append({"domain_suffix": [".ir"], **act("direct")})
        if available:
            rules.append({"rule_set": available, **act("direct")})
        ir_direct = "geosite-ir" in available
    route["final"] = "direct" if routing == "direct" else "proxy"
    if rule_sets:
        route["rule_set"] = rule_sets
    if ver >= (1, 12, 0):
        route["default_domain_resolver"] = "dns-direct"

    cfg = {
        "log": {"level": st.get("log_level", "warn"), "timestamp": True},
        "dns": _dns_block(st, ver, "proxy", ir_direct),
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route,
        "experimental": {
            "clash_api": {"external_controller": f"127.0.0.1:{clash_port}", "secret": clash_secret},
            "cache_file": {"enabled": True, "path": f"{run_dir}/cache.db"},
        },
    }
    return cfg


def build_test_config(links: dict[str, str], ver: tuple, clash_port: int, secret: str) -> tuple[dict, dict[str, str]]:
    """Config containing every link as an outbound, no inbounds. Returns (config, {server_id: error}) for unparsable ones."""
    outbounds, errors = [], {}
    for sid, link in links.items():
        try:
            outbounds.append(outbound_from_link(link, f"t-{sid}"))
        except Exception as e:  # noqa: BLE001
            errors[sid] = str(e)[:200]
    outbounds.append({"type": "direct", "tag": "direct"})
    cfg = {
        "log": {"level": "error"},
        "outbounds": outbounds,
        "route": {"final": "direct"},
        "experimental": {"clash_api": {"external_controller": f"127.0.0.1:{clash_port}", "secret": secret}},
    }
    if ver >= (1, 12, 0):
        cfg["route"]["default_domain_resolver"] = {"server": "local"}
        cfg["dns"] = {"servers": [{"type": "local", "tag": "local"}]}
    return cfg, errors


def build_speed_config(links: dict[str, str], ver: tuple, clash_port: int, secret: str,
                       inbound_port: int, selector_tag: str = "speed-sel") -> tuple[dict, dict[str, str]]:
    """Throw-away config for speed tests: a loopback-only mixed inbound routed ONLY to a
    selector over the given links. Switching the selector via the Clash API lets us measure
    each proxy one by one in one core, without touching the user's main core/system proxy."""
    cfg, errors = build_test_config(links, ver, clash_port, secret)
    tags = [f"t-{sid}" for sid in links if sid not in errors]
    sel_tags = tags or ["direct"]
    cfg["outbounds"].insert(0, {
        "type": "selector",
        "tag": selector_tag,
        "outbounds": sel_tags,
        "default": sel_tags[0],
        "interrupt_exist_connections": True,
    })
    cfg["inbounds"] = [{
        "type": "mixed",
        "tag": "speed-in",
        "listen": "127.0.0.1",
        "listen_port": int(inbound_port),
    }]
    cfg["route"]["final"] = selector_tag
    return cfg, errors
