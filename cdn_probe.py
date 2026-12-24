"""Reads each machine's traffic allowance from the server monitor the user already runs.

The kind of monitor is recognised from its public interface, so only the address has to be typed.
Every reader turns its answer into the same rows:
  id, name, used, limit (bytes, 0 = none), rx, tx, mode, cycle (does it start again every month),
  reset, expires (YYYY-MM-DD), online, mem (bytes), boot (unix time)
"""
import calendar
import functools
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

KINDS = {"jt": "极简探针", "komari": "Komari", "nezha": "哪吒", "cfsm": "CF-Server-Monitor", "cfvm": "cf-vps-monitor", "sstatus": "ServerStatus"}
PATHS = {"jt": "/api/nodes", "komari": "/api/nodes", "nezha": "/api/v1/service", "cfsm": "/api/servers",
         "cfvm": "/api/public/bootstrap", "sstatus": "/json/stats.json"}
MODES = {"sum": "收发合计", "max": "收发取较大值", "min": "收发取较小值", "up": "只算发出", "down": "只算接收"}
TIMEOUT, MAX_BYTES, MAX_NODES = 8, 4 << 20, 1000
CN = timezone(timedelta(hours=8))
INSIDE = [ipaddress.ip_network(n) for n in ("64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32")]  # can carry an internal IPv4 address


class ProbeError(ValueError):
    pass


# ---------- one careful request ----------
@functools.cache
def tls():
    """Reading the system's certificates is the slow part of a request, so it is done once."""
    return ssl.create_default_context()


def clean_url(raw):
    """Only scheme, host and port are kept."""
    text = str(raw or "").strip()
    if not text:
        raise ProbeError("请填写探针网址")
    try:
        u = urlsplit(text if "://" in text else "https://" + text)
        host, port = (u.hostname or "").encode("idna").decode(), u.port
    except (ValueError, UnicodeError):
        raise ProbeError("探针网址不对，例如 https://status.example.com") from None
    if u.scheme not in ("http", "https") or u.username or u.password or not re.fullmatch(r"[a-z0-9.:-]{1,253}", host):
        raise ProbeError("探针网址不对，例如 https://status.example.com")
    return f"{u.scheme}://{f'[{host}]' if ':' in host else host}" + (f":{port}" if port and port != {"http": 80, "https": 443}[u.scheme] else "")


def origin(url):
    try:
        return clean_url(url)
    except ProbeError:
        return None


def clean_token(raw, url):
    token = str(raw or "").strip()
    if token and not re.fullmatch(r"[\x21-\x7e]{6,512}", token):
        raise ProbeError("密钥格式不对")
    if token and not url.startswith("https:"):
        raise ProbeError("填写密钥时，探针网址必须是 https")
    return token


def public(ip):
    ip = ipaddress.ip_address(ip.split("%")[0])
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_global and not ip.is_multicast and not any(ip in n for n in INSIDE if n.version == ip.version)


def request(url, path, headers=(), body=None, private=False):
    """-> (status, parsed JSON or None, redirect target). Never follows redirects, never uses a proxy."""
    u, end = urlsplit(url), time.monotonic() + TIMEOUT
    port = u.port or (443 if u.scheme == "https" else 80)
    try:
        ips = list(dict.fromkeys(i[4][0] for i in socket.getaddrinfo(u.hostname, port, type=socket.SOCK_STREAM)))
    except OSError:
        raise ProbeError("探针域名解析不到，请检查拼写") from None
    if not private and not all(public(ip) for ip in ips):
        raise ProbeError("探针网址不能指向内网地址")
    conn = http.client.HTTPConnection(u.hostname, port, timeout=TIMEOUT)
    try:
        for i, ip in enumerate(ips[:3]):
            try:  # connect to the address that was just checked, not to a second lookup of the name
                sock = socket.create_connection((ip, port), max(.5, min(4, end - time.monotonic())))
                break
            except OSError:
                if i == len(ips[:3]) - 1:
                    raise
        sock.settimeout(TIMEOUT)
        conn.sock = tls().wrap_socket(sock, server_hostname=u.hostname) if u.scheme == "https" else sock
        conn.request("GET" if body is None else "POST", path, None if body is None else json.dumps(body),
                     {"User-Agent": "cdn-panel", "Accept": "application/json", "Host": u.netloc,
                      **({"Content-Type": "application/json"} if body is not None else {}), **dict(headers)})
        r = conn.getresponse()
        if 300 <= r.status < 400:
            return r.status, None, (r.getheader("Location") or "")[:200]
        parts, size = [], 0
        while part := r.read1(65536):
            size += len(part)
            if size > MAX_BYTES or time.monotonic() > end:
                raise ProbeError("探针返回太慢或内容太大")
            parts.append(part)
        try:
            return r.status, json.loads(b"".join(parts)), None
        except (ValueError, RecursionError):
            return r.status, None, None
    except ssl.SSLError:
        raise ProbeError("探针的 HTTPS 证书有问题") from None
    except (OSError, http.client.HTTPException):
        raise ProbeError("连不上探针") from None
    finally:
        conn.close()


# ---------- small conversions ----------
def num(v):
    try:
        return max(0, int(float(v or 0)))
    except (TypeError, ValueError, OverflowError):
        return 0


def text(v, n=60):
    return " ".join("".join(ch if ch.isprintable() else " " for ch in str(v if v is not None else "")).split())[:n]


def moment(v):
    """Unix time of an ISO date, or None. Go writes 0001-01-01 for "not set"."""
    try:
        t = datetime.fromisoformat(str(v).strip().replace("Z", "+00:00").replace("/", "-"))
        t = t if t.tzinfo else t.replace(tzinfo=CN)
        return int(t.timestamp()) if 2001 < t.year < 2200 else None
    except (ValueError, OverflowError):
        return None


def date(ts):
    return ts and datetime.fromtimestamp(ts, CN).strftime("%Y-%m-%d")


def on_day(y, m, day):
    return f"{y}-{m:02}-{min(max(1, day), calendar.monthrange(y, m)[1]):02}"


def next_reset(start, day):
    """The month after `start` (YYYY-MM...)."""
    try:
        y, m = (int(x) for x in start.split("-")[:2])
        return on_day(*((y + 1, 1) if m == 12 else (y, m + 1)), day)
    except (ValueError, AttributeError, TypeError):
        return None


def coming(day, now):
    """The next date with that day of the month."""
    t = datetime.fromtimestamp(now, CN)
    here = on_day(t.year, t.month, day)
    return here if here > t.strftime("%Y-%m-%d") else next_reset(here, day)


def count(mode, rx, tx):
    return {"max": max(rx, tx), "min": min(rx, tx), "up": tx, "down": rx}.get(mode, rx + tx)


def row(id, name, used, limit, **k):
    return {"id": text(id, 80), "name": text(name), "used": used, "limit": limit,
            **dict(rx=None, tx=None, mode="", cycle=True, reset=None, expires=None, online=None, mem=0, boot=None), **k}


# ---------- one reader per monitor ----------
def read_jt(data, ask, now):
    for x in data["nodes"]:
        m = x.get("metrics") or {}
        yield row(x["id"], x.get("name"), num(x.get("month_used")), num(x.get("traffic_limit")), rx=num(x.get("month_rx")), tx=num(x.get("month_tx")),
                  mode=MODES.get(x.get("traffic_mode"), ""), reset=next_reset(x.get("month_start"), num(x.get("traffic_reset_day"))), expires=date(moment(x.get("expires_at"))),
                  online=bool(x.get("online")), mem=num(x.get("mem_total")), boot=num(x.get("last_seen")) - num(m.get("uptime")) if m.get("uptime") else None)


def read_komari(data, ask, now):
    live = ask("/api/rpc2", {"jsonrpc": "2.0", "id": 1, "method": "common:getNodesLatestStatus"})
    live = live.get("result") if isinstance(live, dict) else None
    if not isinstance(live, dict):
        raise ProbeError("读不到 Komari 的实时流量，请升级到较新的版本")
    for x in data["data"]:
        s = live.get(x["uuid"]) or {}
        rx, tx, mode = num(s.get("net_total_down")), num(s.get("net_total_up")), x.get("traffic_limit_type") or "max"
        yield row(x["uuid"], x.get("name"), count(mode, rx, tx) if s else None, num(x.get("traffic_limit")), rx=rx, tx=tx, mode=MODES.get(mode, ""),
                  cycle=bool(moment(s.get("traffic_cycle_start"))), reset=date(moment(s.get("traffic_cycle_end"))), expires=date(moment(x.get("expired_at"))),
                  online=bool(s.get("online")), mem=num(x.get("mem_total")), boot=moment(s.get("time")) - num(s["uptime"]) if s.get("uptime") and moment(s.get("time")) else None)


def read_nezha(data, ask, now):
    rules = (data.get("data") or {}).get("cycle_transfer_stats")
    if not rules:
        raise ProbeError("已认出哪吒，但读不到流量：请在哪吒的告警规则里添加周期流量规则（如 transfer_all_cycle），并允许公开查看")
    best = {}
    for r in rules.values():
        for sid, used in (r.get("transfer") or {}).items():
            one = row(sid, (r.get("server_name") or {}).get(sid) or r.get("name"), num(used), num(r.get("max")), mode=text(r.get("name"), 30), reset=date(moment(r.get("to"))))
            old = best.get(sid)  # several rules for one machine: the one closest to its limit counts
            if not old or (one["used"] / one["limit"] if one["limit"] else 0) > (old["used"] / old["limit"] if old["limit"] else 0):
                best[sid] = one
    yield from best.values()


def read_cfsm(data, ask, now):
    for x in data["servers"]:
        rx, tx, day = num(x.get("net_rx_monthly")), num(x.get("net_tx_monthly")), num(x.get("reset_day"))
        mode = {"dl": "down", "ul": "up", "max": "max"}.get(x.get("traffic_calc_type"), "sum")
        limit = re.match(r"\s*(\d+(?:\.\d+)?)\s*([tm]?)", str(x.get("traffic_limit") or ""), re.I)  # GB unless it says otherwise
        limit = int(float(limit[1]) * 2 ** {"t": 40, "m": 20}.get(limit[2].lower(), 30)) if limit else 0
        seen = num(x.get("last_updated")) // 1000
        yield row(x["id"], x.get("name"), count(mode, rx, tx), limit, rx=rx, tx=tx, mode=MODES[mode], cycle=day > 0, reset=coming(day, now) if day else None,
                  expires=date(moment(x.get("expire_date"))), online=seen > now - 300, mem=num(x.get("ram_total")) << 20, boot=num(x.get("boot_time")) // 1000 or None)


def read_cfvm(data, ask, now):
    live = data.get("live") or {}
    last, up = {**(live.get("last_known") or {}), **(live.get("data") or {})}, set(live.get("online") or [])
    for x in data["clients"]:
        s, kind = last.get(x["uuid"]) or {}, str(x.get("traffic_limit_type") or "sum")
        rx, tx, mode = num(s.get("net_total_down")), num(s.get("net_total_up")), kind if kind in MODES else "sum"
        seen = num(s.get("lastReportTime")) // 1000
        yield row(x["uuid"], x.get("name"), count(mode, rx, tx) if s else None, 0 if kind not in MODES else num(x.get("traffic_limit")), rx=rx, tx=tx, mode=MODES[mode],
                  reset=coming(num(x.get("traffic_reset_day")) or 1, now), expires=date(moment(x.get("expired_at"))), online=x["uuid"] in up,
                  mem=num(x.get("mem_total")), boot=seen - num(s["uptime"]) if seen and s.get("uptime") else None)


def read_sstatus(data, ask, now):
    seen = set()
    for x in data["servers"]:
        name = text(x.get("name"))
        if not name or name in seen:
            continue
        seen.add(name)
        rx, tx = ((num(x[f"month_network_{k}"]) if x.get(f"month_network_{k}") is not None else max(0, num(x.get(f"network_{k}")) - int(x.get(f"last_network_{k}") or 0))) for k in ("in", "out"))
        yield row("n:" + name, name, rx + tx, 0, rx=rx, tx=tx, mode=MODES["sum"], online=bool(x.get("online4") or x.get("online6") or x.get("online")))


READERS = {"jt": read_jt, "komari": read_komari, "nezha": read_nezha, "cfsm": read_cfsm, "cfvm": read_cfvm, "sstatus": read_sstatus}


def recognise(kind, d):
    """Does this answer look like that monitor?"""
    if not isinstance(d, dict):
        return False
    rows = lambda key, *has: isinstance(d.get(key), list) and all(isinstance(x, dict) for x in d[key]) and (not d[key] or all(k in d[key][0] for k in has))
    return {"jt": lambda: rows("nodes", "id", "name"), "komari": lambda: d.get("status") == "success" and rows("data", "uuid"),
            "nezha": lambda: d.get("success") is True and isinstance(d.get("data"), dict), "cfsm": lambda: rows("servers", "id", "name"),
            "cfvm": lambda: rows("clients", "uuid") and "live" in d, "sstatus": lambda: rows("servers", "name")}[kind]()


def read(url, token="", kind=None, private=False, now=None):
    """-> (kind, [rows]). Without a kind every known interface is tried."""
    now = now or int(time.time())

    def ask(path, body=None, full=False):
        headers = [("X-App-Password" if path == PATHS["cfsm"] else "Authorization", token if path == PATHS["cfsm"] else "Bearer " + token)] if token else []
        got = request(url, path, headers, body, private)
        return got if full else got[1]

    def attempt(path):
        try:
            return ask(path, full=True)
        except ProbeError as exc:
            return exc
    kinds = [kind] if kind else list(KINDS)
    paths = list(dict.fromkeys(PATHS[k] for k in kinds))
    first = attempt(paths[0])  # an unreachable address is reported at once
    if isinstance(first, ProbeError):
        raise first
    with ThreadPoolExecutor(4) as pool:
        got = dict(zip(paths, [first, *pool.map(attempt, paths[1:])]))
    for k in kinds:
        reply = got[PATHS[k]]
        if isinstance(reply, tuple) and reply[0] == 200 and recognise(k, reply[1]):
            try:
                rows = list(READERS[k](reply[1], ask, now))[:MAX_NODES]
            except (KeyError, TypeError, AttributeError, IndexError):
                raise ProbeError(f"已认出{KINDS[k]}，但返回的数据不完整") from None
            for r in rows:
                ts = moment(r["expires"])
                r["expires_in"] = None if ts is None else round((ts - moment(date(now))) / 86400)
            return k, rows
    replies = [r for r in got.values() if isinstance(r, tuple)]
    denied = any(r[0] in (401, 403) or (isinstance(r[1], dict) and "nauthorized" in str(r[1].get("error"))) for r in replies)
    if denied:
        raise ProbeError("密钥不对，或者没有查看权限" if token else "探针需要登录才能查看：请填写密钥，或在探针里允许公开访问")
    moved = next((m for r in replies if r[2] and "://" in r[2] and (m := origin(r[2])) and m != url), None)
    if moved:
        raise ProbeError(f"这个网址会跳转到 {moved}，请直接填写那个网址")
    if kind:
        raise ProbeError(f"探针没有正常返回数据（{first[0]}）")
    raise ProbeError("没有认出这是哪种探针。支持" + "、".join(KINDS.values()))


# ---------- which row is which machine ----------
def same_machine(rows, mem, boot):
    """Same memory size and same boot time; None unless exactly one row fits."""
    fit = [p for p in rows if p["boot"] and p["mem"] and p["online"] is not False and abs(p["mem"] - mem) <= 1 << 20 and abs(p["boot"] - boot) <= 60]
    return fit[0] if len(fit) == 1 else None


def by_name(name, rows):
    """Only a suggestion: all words of one name appear in the other, or they share one distinctive word."""
    words = lambda v: set(re.findall(r"[a-z]+|\d+|[一-鿿]+", str(v).lower()))
    mine = words(name)
    if not mine:
        return None
    dull = {"vps", "cdn", "server", "node", "cloud", "the", "network", "host", "pro", "basic", "lite", "mini"}
    strong = lambda v: {w for w in words(v) if len(w) >= (2 if w[0] > "z" else 4) and not w.isdigit()} - dull
    for fits in (lambda p: words(p["name"]) == mine, lambda p: words(p["name"]) and (words(p["name"]) <= mine or mine <= words(p["name"])),
                 lambda p: strong(p["name"]) & strong(name)):
        near = [p for p in rows if fits(p)]
        if near:
            return near[0] if len(near) == 1 else None
    return None
