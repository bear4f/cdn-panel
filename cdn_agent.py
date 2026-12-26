#!/usr/bin/env python3
"""Node agent: pulls the desired configuration from the panel, applies it to
nginx (with rollback), and reports health and traffic. Runs as root."""
import ast
import base64
import calendar
import contextlib
import glob
import gzip
import hashlib
import http.client
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
import zlib
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit

import cdn_common as c

ROOT = os.environ.get("CDN_ROOT", "")
CONFIG = ROOT + "/etc/cdn-node/config.json"
CERTS = ROOT + "/etc/cdn-node/certs"
STATE = ROOT + "/var/lib/cdn-node/state.json"
SITES = ROOT + "/etc/nginx/sites-enabled"
HTTP_CONF = ROOT + "/etc/nginx/conf.d/cdn-http.conf"
LISTS = ROOT + "/etc/nginx/cdn-lists"
PAGES = ROOT + c.PAGES
LOG = ROOT + "/var/log/nginx/cdn-stats.log"
LIVE = ROOT + "/etc/letsencrypt/live"
CACHE = ROOT + "/var/cache/nginx/cdn"
NGINX_CONF = ROOT + "/etc/nginx/nginx.conf"
CATCH_ALL = SITES + "/cdn-0-catch-all.conf"
NODE = ROOT + "/opt/cdn-node"
UPDATE = ROOT + "/var/lib/cdn-node/update"
PROGRAM = ("cdn_agent.py", "cdn_common.py")
PROVE = 90  # seconds a new version has to start and reach the panel
MAX_LOG = 200 << 20  # a flood must not fill the disk: once read, a log this large is emptied
MAX_ROWS = 2000  # request details sent per sync; totals are always complete
MAX_ROW_BYTES = 3 << 20
INTERVAL = 20
MAX_LIST = 40 << 20
BACKUP = ROOT + "/var/lib/cdn-node/backup"
MAX_COPY, COPIES = 5 << 20, 7  # the panel's encrypted backups: the last one of each of the last 7 days


def log(*args):
    print(*args, flush=True)


def run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)


def read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return None


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp-{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


# ---------- traffic ----------
def collect_log(state, seen=None):
    try:
        st = os.stat(LOG)
    except FileNotFoundError:
        return
    if "inode" not in state:
        state.update(inode=st.st_ino, offset=0)
    if state["inode"] != st.st_ino:
        old = LOG + ".1"
        try:
            if os.stat(old).st_ino == state["inode"]:
                read_log(old, state, seen)
        except FileNotFoundError:
            pass
        state.update(inode=st.st_ino, offset=0)
    if st.st_size < state["offset"]:
        state["offset"] = 0
    read_log(LOG, state, seen)
    if state["offset"] > MAX_LOG:
        os.truncate(LOG, 0)  # nginx appends, so it simply carries on at the start
        state["offset"] = 0


SECRET = re.compile(r"tok|key|pass|pwd|secret|auth|sig|sess|code|jwt|credential", re.I)


def split_uri(uri):
    """Values of parameters that look like credentials never leave this machine."""
    path, _, query = uri.partition("?")
    if query and SECRET.search(unquote(query)):
        query = urlencode([(k, "***" if SECRET.search(k) else v) for k, v in parse_qsl(query, keep_blank_values=True)], safe="*/:")
    return path[:400], query[:400]


def request_row(r):
    """-> what the panel stores for one request"""
    act, up = r["x"], r["o"].strip("-, ")
    status = int(r["s"])
    refused = not up and (status == 403 and (act or not r["c"].strip("-")) or status == 503 and act in ("check", "stop"))
    if status == 429 and not up:
        act, refused = "rate", True
    elif refused and not act:
        act = "rule"
    path, query = split_uri(r["u"])
    return [round(float(r["t"]), 3), r["h"], r["i"], r["m"][:10], path, query, status, int(r["b"]), round(float(r["d"]) * 1000),
            r["c"].strip("-"), split_uri(r["r"])[0][:300], r["a"][:300], act, int(bool(refused)), r["p"]]


def read_log(path, state, seen=None):
    pending, rows = state.setdefault("pending", {}), state.setdefault("rows", [])
    with open(path, "rb") as f:
        f.seek(state["offset"])
        for line in f:
            if not line.endswith(b"\n"):
                break
            state["offset"] += len(line)
            try:
                if line.startswith(b"{"):
                    r = json.loads(line.decode("utf-8", "replace"))
                    if r["i"] == "127.0.0.1":
                        continue  # our own cache warming
                    ts, domain, status, size, cache = r["t"], r["h"], r["s"], r["b"], r["c"]
                    if seen:
                        seen(float(ts), domain, r["i"], int(status), int(size), r["x"], bool(r["o"].strip("-, ")))
                    if len(rows) < MAX_ROWS:
                        rows.append(request_row(r))
                    else:
                        state["skipped"] = state.get("skipped", 0) + 1
                else:  # lines written before the format changed
                    ts, domain, status, size, cache = line.decode().rstrip("\n").split("|")
                key = f"{domain}|{int(float(ts)) // 3600 * 3600}"
                size, status = int(size), int(status)
            except (ValueError, KeyError, TypeError, AttributeError):
                continue
            row = pending.setdefault(key, [0, 0, 0, 0, 0, 0])
            hit = cache in ("HIT", "STALE", "UPDATING", "REVALIDATED")
            row[0] += 1
            row[1] += size
            row[2] += hit
            row[3] += size if hit else 0
            row[4] += 400 <= status < 500
            row[5] += status >= 500


def net_bytes():
    try:
        dev = next(l.split()[0] for l in open("/proc/net/route") if l.split()[1] == "00000000")
        for line in open("/proc/net/dev"):
            if line.strip().startswith(dev + ":"):
                v = line.split(":")[1].split()
                return int(v[0]), int(v[8])
    except (OSError, StopIteration, ValueError, IndexError):
        pass
    return None


def nginx_pids():
    """-> the main process and its workers, or [] """
    try:
        main = int(read(ROOT + "/run/nginx.pid") or 0)
        with open(f"/proc/{main}/comm", encoding="utf-8") as f:
            if not main or f.read().strip() != "nginx":
                return []
        with open(f"/proc/{main}/task/{main}/children", encoding="utf-8") as f:
            return [main, *map(int, f.read().split())]
    except (OSError, ValueError):
        return []


def memory(pid):
    """Without counting shared pages twice."""
    with open(f"/proc/{pid}/smaps_rollup", encoding="utf-8") as f:
        return sum(int(line.split()[1]) for line in f if line.startswith(("Pss:", "SwapPss:"))) * 1024


def own_use(pids):
    """What the CDN itself takes from this machine. -> {agent, nginx: bytes; old: workers that only finish what they had open before a reload}"""
    out = {}
    try:
        out["agent"] = memory(os.getpid())
        out["nginx"], out["old"] = 0, 0
        for pid in pids:
            try:
                out["nginx"] += memory(pid)
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    out["old"] += b"shutting down" in f.read()
            except OSError:
                pass  # ended just now
    except (OSError, ValueError):
        pass
    return out


def system_stats(state):
    pids = nginx_pids()
    out = {"nginx": bool(pids) or run(["systemctl", "is-active", "nginx"])[1] == "active", "own": own_use(pids)}
    try:
        mem = {l.split(":")[0]: int(l.split()[1]) for l in open("/proc/meminfo")}
        out["mem_total"] = mem["MemTotal"] * 1024
        out["mem_used"] = (mem["MemTotal"] - mem["MemAvailable"]) * 1024
        out["load"] = float(open("/proc/loadavg").read().split()[0])
        out["uptime"] = int(float(open("/proc/uptime").read().split()[0]))
    except (OSError, KeyError, ValueError):
        pass
    out["cpus"] = os.cpu_count()
    disk = shutil.disk_usage("/")
    out["disk_total"], out["disk_used"] = disk.total, disk.used
    now = net_bytes()
    if now:
        last = state.get("net")
        if last:
            # a smaller counter means the machine rebooted
            delta = [n - l if n >= l else n for n, l in zip(now, last)]
            acc = state.setdefault("net_pending", {})
            row = acc.setdefault(str(int(time.time()) // 3600 * 3600), [0, 0])
            row[0] += delta[0]
            row[1] += delta[1]
        state["net"] = list(now)
    return out


# ---------- origin health ----------
def probe(site):
    """The main origin and any extra ones. The site counts as healthy while one of them answers."""
    first = probe_one(site, site["origin_host"], site["origin_port"])
    extra = site["options"]["origins"]
    if not extra:
        return first
    rows = [{"addr": f"{site['origin_host']}:{site['origin_port']}", **first}]
    rows += [{"addr": f"{x['host']}:{x['port']}", **probe_one(site, x["host"], x["port"])} for x in extra]
    best = next((r for r in rows if r["code"] and r["code"] < 500), rows[0])
    return {**{k: v for k, v in best.items() if k != "addr"}, "list": [{k: v for k, v in r.items() if k != "at"} for r in rows]}


def probe_one(site, host, port):
    start = time.monotonic()
    try:
        name = site["options"]["host_header"] or site["domain"]
        conn = http.client.HTTPConnection(host, port, timeout=8)
        if site["origin_scheme"] == "https":  # many servers refuse a connection that does not name the site
            plain = socket.create_connection((host, port), 8)
            try:
                conn.sock = ssl._create_unverified_context().wrap_socket(plain, server_hostname=name)
            except BaseException:
                plain.close()
                raise
        conn.request("GET", "/", headers={"Host": name, "X-Forwarded-Proto": "https",
                                          "User-Agent": "cdn-health-check"})
        code = conn.getresponse().status
        conn.close()
        return {"code": code, "ms": int((time.monotonic() - start) * 1000), "at": int(time.time())}
    except (OSError, http.client.HTTPException) as exc:
        text = "连接超时" if isinstance(exc, TimeoutError) else (str(exc) or type(exc).__name__)
        return {"code": 0, "error": text[:120], "at": int(time.time())}


class Health(threading.Thread):
    def __init__(self, record=lambda target, row: None):
        super().__init__(daemon=True)
        self.sites, self.result, self.record = [], {}, record

    def run(self):
        while True:
            sites = list(self.sites)
            result = {}

            def one(site):
                result[site["domain"]] = probe(site)
            workers = [threading.Thread(target=one, args=(s,), daemon=True) for s in sites]
            for w in workers:
                w.start()
            for w in workers:
                w.join(60)
            self.result = dict(result)
            for d, r in self.result.items():
                ok = bool(r["code"]) and r["code"] < 500
                self.record("o:" + d, [1, int(ok), r["ms"] if ok else 0])
            for _ in range(60):
                time.sleep(1)
                if {s["domain"] for s in self.sites} != {s["domain"] for s in sites}:
                    break


# ---------- floods ----------
STOP_TEXT = ("<!doctype html><html lang=zh><meta charset=utf-8><meta name=viewport content='width=device-width'><title>暂停访问</title>"
             "<body style='font:16px system-ui;text-align:center;padding:20vh 20px;color:#334155'>网站访问量异常，已暂时停止服务，请稍后再来。")
OVERHEAD = 700                    # headers and encryption of one answer, not part of the logged size


def bj_day(ts):
    return time.strftime("%Y-%m-%d", time.gmtime(ts + 28800))


class Guard:
    """Watches the request log. Blocks single addresses in the firewall, tightens a site while it is being flooded,
    and stops serving when the day's traffic budget is gone. All of it also works while the panel is unreachable."""
    KEEP = 6  # minutes

    def __init__(self, state):
        self.s = state.setdefault("guard", {})
        for k, v in (("days", {}), ("bans", {}), ("new", {}), ("usual", {}), ("attack", {}), ("conf", {})):
            self.s.setdefault(k, v)
        self.minutes, self.shown, self.fault, self.judged = {}, None, "", 0
        self.looked, self._tuned = 0, None

    @property
    def tuned(self):
        """The numbers set on the panel's page, checked again here."""
        raw = self.s["conf"].get("tune")
        if not self._tuned or self._tuned[0] != raw:
            self._tuned = raw, c.tune(raw, strict=False)
        return self._tuned[1]

    # -- what the log says
    def seen(self, ts, domain, ip, status, size, act, up):
        now, m = time.time(), int(ts // 60)
        day = bj_day(ts)
        self.s["days"][day] = self.s["days"].get(day, 0) + size + OVERHEAD
        if m <= now // 60 - self.KEEP or m > now // 60 + 1:
            return
        sites, ips = self.minutes.setdefault(m, ({}, {}))
        refused = not up and (status in (403, 429) or act in ("check", "stop"))
        row = sites.setdefault(domain, [0, 0, 0, 0])
        for i, v in enumerate((1, refused, status >= 500 and up, size + OVERHEAD)):
            row[i] += v
        who = ips.get(ip)
        if who is None:
            if len(ips) >= 10000:
                return
            who = ips[ip] = [0, 0, 0, 0, 0, domain]
        for i, v in enumerate((status == 429 and not up, act in ("waf-file", "waf-path", "waf-lfi", "waf-rce", "waf-scan", "waf-mine"),
                               status == 404, act in ("check", "stop"), size + OVERHEAD)):
            who[i] += v

    # -- what follows from it
    def judge(self, now=None):
        now = now or time.time()
        m = int(now // 60)
        for old in [k for k in self.minutes if k <= m - self.KEEP]:
            del self.minutes[old]
        for day in sorted(self.s["days"])[:-3]:
            del self.s["days"][day]
        conf = self.s["conf"]
        if conf.get("ban", True):
            self._judge_ips(now, m, conf)
        self._judge_sites(now, m, conf)
        self.s["bans"] = {ip: b for ip, b in self.s["bans"].items() if b["until"] > now}

    def _judge_ips(self, now, m, conf):
        total, free = {}, None
        for k, (_, ips) in self.minutes.items():
            for ip, row in ips.items():
                t = total.setdefault(ip, [0, 0, 0, 0, 0, row[5]])
                fresh = k >= m - 1
                for i, v in enumerate((row[0] * fresh, row[1], row[2], row[3] * fresh, row[4])):
                    t[i] += v
        t = self.tuned["ban"]
        most = t["down_gb"] and max(t["down_gb"] << 30, conf.get("day", 0) // 6)  # by default above what one 4K film needs in these minutes
        limits = (("请求太快", t["fast"], t["fast_min"]), ("扫描漏洞", t["scans"], t["scans_min"]), ("大量试探不存在的网址", t["missing"], t["missing_min"]),
                  ("一直不通过浏览器验证", t["checks"], t["checks_min"]), ("短时间下载过多", most, t["down_min"]))
        for ip, (*seen, domain) in total.items():
            why, first = next(((name, minutes * 60) for n, (name, limit, minutes) in zip(seen, limits) if limit and n >= limit), (None, 0))
            if not why or ip in self.s["bans"]:
                continue
            free = self._free() if free is None else free
            try:
                addr = ipaddress.IPv4Address(ip)
            except ValueError:
                continue
            if any(addr in n for n in free):
                continue
            again = conf.get("again", {}).get(ip, 0)  # how often it was blocked during the last day
            self.s["bans"][ip] = self.s["new"][ip] = {"until": int(now + min(t["max_h"] * 3600, first * t["grow"] ** min(again, 9))), "why": why, "domain": domain, "ts": int(now)}
            log("blocked", ip, why)
            for _, ips in self.minutes.values():  # judged once; after an early release it starts from zero
                ips.pop(ip, None)

    def _free(self):
        out = []
        for v in (*self.s["conf"].get("free", []), *c.CLOUDFLARE, *c.LOCAL):
            try:
                out += [ipaddress.IPv4Network(n) for n in c.nets(v)]
            except ValueError:
                pass
        return out

    def _judge_sites(self, now, m, conf):
        usual, attack, t = self.s["usual"], self.s["attack"], self.tuned["flood"]
        most = t["gb"] and max(t["gb"] << 30, conf.get("day", 0) // 4)
        last, new = self.minutes.get(m - 1, ({}, {}))[0], self.minutes.get(m, ({}, {}))[0]
        for d in set(last) | set(new) | set(attack):
            rows = [x.get(d, [0, 0, 0, 0]) for x in (last, new)]
            req, refused, broken = (max(r[i] for r in rows) for i in range(3))
            size = sum(ms[0].get(d, [0] * 4)[3] for ms in self.minutes.values())
            limit = max(t["req"], t["times"] * usual.get(d, 0))
            why = ("每分钟 %d 次请求" % req if req >= limit else "每分钟拒绝 %d 次请求" % refused if t["refused"] and refused >= t["refused"] else
                   "源站被压垮" if t["broken"] and broken >= t["broken"] and req >= 1000 else
                   "几分钟内用掉 %d GB 流量" % (size >> 30) if most and size >= most else "")
            if why:
                old = attack.get(d)
                attack[d] = {"since": old["since"] if old else int(now), "last": int(now), "why": old["why"] if old else why}
                if not old:
                    log("under attack", d, why)
            elif d in attack:
                if req >= limit / 2 or t["refused"] and refused >= t["refused"] / 2:
                    attack[d]["last"] = int(now)
                elif now - attack[d]["last"] > t["calm"] * 60:
                    del attack[d]
        if self.judged != m:  # once a minute: remember what is normal, slowly
            self.judged = m
            for d in set(usual) | set(last):
                if d not in attack:
                    usual[d] = round(usual.get(d, 0) * .98 + last.get(d, [0])[0] * .02, 2)

    def stop(self, now=None):
        """-> '' or why nothing is served"""
        conf, day = self.s["conf"], bj_day(now or time.time())
        if conf.get("month"):
            return "month"
        used = self.s["days"].get(day, 0)
        return "day" if conf.get("day") and conf.get("pass") != day and used >= conf["day"] else ""

    # -- the panel's side
    def report(self):
        day = bj_day(time.time())
        return {"new": self.s["new"], "stats": {"today": self.s["days"].get(day, 0), "stop": self.stop(), "attack": self.s["attack"], "blocked": len(self.s["bans"]), "fault": self.fault}}

    def accept(self, conf, sent):
        """The panel's list is the complete one: it holds what other machines found, minus what was released on the page."""
        now, old = int(time.time()), self.s["bans"]
        self.s["conf"] = {k: conf.get(k) for k in ("on", "ban", "day", "month", "pass", "free", "again", "secret", "tune", "waf", "graphs") if conf.get(k) is not None}
        self.s["new"] = {ip: b for ip, b in self.s["new"].items() if ip not in sent}
        bans = {}
        for ip, left in conf.get("bans", {}).items():
            until = now + int(left)  # time left instead of a moment, because clocks differ; small shifts are not a change
            if int(left) > 0:
                bans[ip] = old[ip] if ip in old and abs(old[ip]["until"] - until) < 60 else {"until": until, "why": "", "domain": "", "ts": now}
        self.s["bans"] = {**bans, **self.s["new"]}

    # -- firewall
    def firewall(self):
        """A table of our own; nobody else's rules are touched. Entries expire by themselves if this program ever stops."""
        now, free = time.time(), sorted({n for v in self.s["conf"].get("free", []) for n in c.nets(v)} | set(c.CLOUDFLARE + c.LOCAL))
        bans = {ip: b["until"] for ip, b in self.s["bans"].items() if b["until"] > now}
        want, t = (sorted(bans.items()), free, self.tuned["fw"]), self.tuned["fw"]
        if want == self.shown:  # once a minute: is it still there? Other firewall programs clear everything when they start
            if time.monotonic() - self.looked < 60:
                return
            self.looked = time.monotonic()
            if run(["nft", "list", "chain", "inet", "cdn_guard", "web"], 10)[0] == 0:
                return
        if not shutil.which("nft"):
            self.fault = "这台机器没有安装 nftables，不能封禁 IP"
            return
        rows = ", ".join(f"{ip} timeout {max(1, int(t - now))}s" for ip, t in bans.items())
        text = f"""table inet cdn_guard {{}}
delete table inet cdn_guard
table inet cdn_guard {{
  set free {{ type ipv4_addr; flags interval; auto-merge; elements = {{ {", ".join(free)} }} }}
  set ban {{ type ipv4_addr; flags timeout; {"elements = { " + rows + " }" if rows else ""} }}
  set opening {{ type ipv4_addr; size 65535; flags dynamic,timeout; timeout 1m; }}
  chain web {{
    ip saddr @free accept
    ip saddr @ban drop
    tcp flags & (syn | ack) == syn update @opening {{ ip saddr limit rate over {t['rate']}/second burst {t['burst']} packets }} drop
  }}
  chain input {{
    type filter hook input priority -150; policy accept;
    tcp dport {{ 80, 443 }} jump web
  }}
}}
"""
        try:
            p = subprocess.run(["nft", "-f", "-"], input=text, capture_output=True, text=True, timeout=20)
            self.fault = "防火墙没有接受规则：" + p.stderr.strip()[:120] if p.returncode else ""
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.fault = f"防火墙没有接受规则：{exc}"[:150]
        self.shown, self.looked = None if self.fault else want, time.monotonic()


def tune_nginx():
    """The stock limit of 768 connections is used up by a single small flood. Only the untouched stock line is changed.
    After a reload, workers with an open connection stay, each with a full copy of the settings in memory. A page left open could keep them for
    days, so they get two hours: long enough for a film."""
    old = text = read(NGINX_CONF) or ""
    if "worker_rlimit_nofile" not in text and re.search(r"^\s*worker_connections 768;$", text, re.M):
        new = re.sub(r"^(\s*)worker_connections 768;$", r"\1worker_connections 8192; # cdn-node: was 768", text, count=1, flags=re.M)
        new = re.sub(r"^events\s*\{", "worker_rlimit_nofile 20000; # cdn-node\nevents {", new, count=1, flags=re.M)
        text = new if "worker_rlimit_nofile" in new else text
    if "worker_shutdown_timeout" not in text:
        text = re.sub(r"^events\s*\{", "worker_shutdown_timeout 2h; # cdn-node\nevents {", text, count=1, flags=re.M)
    if text == old:
        return
    write(NGINX_CONF, text)
    if run(["nginx", "-t"])[0] or run(["systemctl", "reload", "nginx"])[0]:
        write(NGINX_CONF, old)
        log("nginx.conf was left as it was")


def catch_all_possible():
    """Refuse visitors who name no site of ours, unless something else on this machine answers on 443."""
    version = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", run(["nginx", "-v"])[1])
    if not version or tuple(map(int, version.groups())) < (1, 19, 4):
        return False
    code, text = run(["nginx", "-T"])
    if code:
        return False
    for part in re.split(r"^# configuration file ", text, flags=re.M)[1:]:
        if c.MARKER not in part and re.search(r"^\s*listen\s+(\S+:)?443\b", part, re.M):
            return False
    return True


# ---------- line quality ----------
def ping(ip):
    """-> [sent, received, total ms]"""
    _, out = run(["ping", "-n", "-q", "-c", "10", "-i", "0.3", "-W", "2", ip], 15)
    got, avg = re.search(r"(\d+) (?:packets )?received", out), re.search(r"= [\d.]+/([\d.]+)/", out)
    if not got:
        return None  # ping missing or not permitted: no data, not 100% loss
    n = int(got[1]) if avg else 0
    return [10, n, round(n * float(avg[1])) if n else 0]


class Quality(threading.Thread):
    """Every 5 minutes: 10 pings to each carrier address."""
    def __init__(self):
        super().__init__(daemon=True)
        self.rows, self.lock = [], threading.Lock()

    def add(self, target, row):
        if row:
            with self.lock:
                self.rows.append((f"{target}|{int(time.time()) // 3600 * 3600}", row))

    def take(self, state):
        with self.lock:
            rows, self.rows = self.rows, []
        for key, row in rows:
            old = state.setdefault("q_pending", {}).setdefault(key, [0, 0, 0])
            for i in range(3):
                old[i] += row[i]

    def run(self):
        while True:
            jobs = [threading.Thread(target=lambda t=f"{isp}/{ip}", ip=ip: self.add(t, ping(ip)), daemon=True)
                    for isp, ips in c.PING_TARGETS.items() for ip in ips]
            for j in jobs:
                j.start()
            for j in jobs:
                j.join(20)
            time.sleep(300)


# ---------- cache jobs ----------
WARM = ("warm", "fresh")  # asked for on the page, and after clearing
SETTLE = 2  # seconds until nginx surely uses a new configuration


def cache_key(path):
    """The key nginx wrote at the top of a cache file."""
    try:
        with open(path, "rb") as f:
            m = re.search(rb"\nKEY: ([^\n]*)\n", f.read(4096))
        return m[1].decode("utf-8", "replace") if m else ""
    except OSError:
        return ""


def purge(jobs):
    """Remove matching cache files. One pass over the cache covers all jobs."""
    count, wanted = {j["id"]: 0 for j in jobs}, []
    for j in jobs:
        for p in j["paths"]:
            wanted += [(j["id"], j["domain"], j["kind"], x) for x in {p, unquote(p), quote(unquote(p), safe="/~!@$&'()*+,;=:")}]
    pages = [(j["id"], j["domain"] + "/") for j in jobs if j["kind"] == "pages"]  # all pages of a WordPress site, none of its files
    for base, _, names in os.walk(CACHE):
        for name in names:
            path = os.path.join(base, name)
            group, _, key = cache_key(path).partition("|")
            if group.startswith("w") and (job := next((i for i, start in pages if key.startswith(start)), None)) is not None:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(path)
                    count[job] += 1
                continue
            for job, domain, kind, want in wanted:
                if key.startswith(domain + "/"):
                    have = key[len(domain):]
                    if have.startswith(want) if kind == "prefix" else have == want or have.startswith(want + "?"):
                        try:
                            os.unlink(path)
                            count[job] += 1
                        except FileNotFoundError:
                            pass
                        break
    return {j["id"]: {"n": count[j["id"]]} for j in jobs}


def drop_old(kept):
    """nginx shows an old page while it fetches a newer one, however old it is, and keeps doing so if the newer one may not be stored
    (the article is gone, or for members only). So remove pages that are long past their time. kept: {domain: seconds a page is valid}"""
    n = 0
    for base, _, names in os.walk(CACHE) if kept else ():
        for name in names:
            path = os.path.join(base, name)
            with contextlib.suppress(OSError):
                age = time.time() - os.stat(path).st_mtime  # nginx writes a new file each time
                if age > min(kept.values()) + c.WP_OLD:
                    group, _, key = cache_key(path).partition("|")
                    if group.startswith("w") and age > kept.get(key.split("/")[0], float("inf")) + c.WP_OLD:
                        os.unlink(path)
                        n += 1
    return n


def warm(job, port=443):
    """Fetch addresses through this machine's own nginx so that they are cached."""
    good, bad, auto = 0, "", job["kind"] == "fresh"
    end = time.monotonic() + (90 if auto else 7200)  # nobody asked for it, so it must not keep other jobs waiting
    if auto:
        time.sleep(SETTLE)
    ctx = ssl._create_unverified_context()  # connects to 127.0.0.1 only
    todo = [(p, "cdn-warm") for p in job["paths"]]
    while todo and time.monotonic() < end:
        path, ua = todo.pop(0)
        try:
            raw = socket.create_connection(("127.0.0.1", port), 10)
            raw.settimeout(20 if auto else 60)
            conn = http.client.HTTPConnection(job["domain"])
            conn.sock = ctx.wrap_socket(raw, server_hostname=job["domain"])
            conn.request("GET", quote(path, safe="/%?=&~!@$'()*+,;:"), headers={"User-Agent": ua})
            r = conn.getresponse()
            size = 0
            while (chunk := r.read(65536)) and size < 500 << 20:
                size += len(chunk)
            cache = r.getheader("X-Cache")
            conn.close()
            if r.status == 200 and cache not in (None, "DEV", "BYPASS"):
                good += ua == "cdn-warm"
                if ua == "cdn-warm" and re.search(c.WP_PAGE, path.split("?")[0]):
                    todo.insert(0, (path, "cdn-warm Mobile"))  # phones have a copy of their own
            elif not (auto and r.status in (200, 301, 302, 404, 410)):  # an article that was removed is no trouble
                bad = bad or f"{path} {'不在缓存范围内' if r.status == 200 else '返回 ' + str(r.status)}"
        except (OSError, http.client.HTTPException) as exc:
            bad = bad or f"{path} {exc}"
    return {"n": good, **({"error": bad[:200]} if bad else {})}


class Jobs(threading.Thread):
    """Runs cache jobs in order. A purge is repeated after a restart if its result was not delivered."""
    def __init__(self):
        super().__init__(daemon=True)
        self.queue, self.seen, self.results, self.lock, self.wake = [], set(), {}, threading.Lock(), threading.Event()
        self.kept, self.swept = dict, 0  # kept: which sites have pages in the cache, see drop_old

    def add(self, jobs):
        """-> True when something new was queued"""
        new = False
        with self.lock:
            for j in jobs:
                job = {"id": int(j["id"]), "domain": c.clean_domain(j["domain"]), "kind": j["kind"], "paths": [str(p) for p in j["paths"]][:100]}
                if job["id"] not in self.seen and job["kind"] in ("url", "prefix", "warm", "pages", "fresh"):
                    self.seen.add(job["id"])
                    self.queue.append(job)
                    new = True
        self.wake.set()
        return new

    def step(self):
        with self.lock:
            n = next((i for i, j in enumerate(self.queue) if j["kind"] in WARM), len(self.queue)) or min(1, len(self.queue))
            now, self.queue = self.queue[:n], self.queue[n:]
        if not now:
            return False
        done = {now[0]["id"]: warm(now[0])} if now[0]["kind"] in WARM else purge(now)
        with self.lock:
            self.results.update(done)
        return True

    def run(self):
        while True:
            self.wake.wait(600)
            self.wake.clear()
            try:
                while self.step():
                    pass
                if time.monotonic() - self.swept > 600:
                    self.swept = time.monotonic()
                    drop_old(self.kept())
            except (OSError, ValueError, KeyError) as exc:
                log("cache job failed:", exc)


# ---------- certificates ----------
INFO = {}  # what openssl said about the files read before
FILES = {}  # path: (stamp, fingerprint) of the certificates read before


def stamp(path):
    """Changes whenever the file does; None: there is none"""
    try:
        s = os.stat(path)
    except OSError:
        return None
    return s.st_ino, s.st_size, s.st_mtime_ns


def read_cert(path):
    """-> {fp, start, expires, issuer} of a certificate file"""
    now = stamp(path)
    if not now or not now[1]:
        return None
    if FILES.get(path, (None,))[0] != now:
        if len(FILES) > 1000:
            FILES.clear()
        FILES[path] = now, hashlib.sha256((read(path) or "").encode()).hexdigest()
    fp = FILES[path][1]
    if fp not in INFO:
        code, out = run(["openssl", "x509", "-noout", "-startdate", "-enddate", "-issuer", "-nameopt", "RFC2253,-esc_msb,utf8", "-in", path])
        said = dict(line.split("=", 1) for line in out.splitlines() if "=" in line) if code == 0 else {}
        info = {"fp": fp, "start": 0, "expires": 0, "issuer": ""}
        try:
            info["expires"] = int(ssl.cert_time_to_seconds(said["notAfter"].strip()))
            info["start"] = int(ssl.cert_time_to_seconds(said["notBefore"].strip()))
        except (KeyError, ValueError):
            return info
        parts = dict(re.findall(r"(?:^|,)\s*(O|CN)=((?:\\.|[^\\,])*)", said.get("issuer", "")))
        info["issuer"] = re.sub(r"\\(.)", r"\1", " ".join(parts[k] for k in ("O", "CN") if k in parts))[:80]
        if len(INFO) > 500:
            INFO.clear()
        INFO[fp] = info
    return dict(INFO[fp])


def cert_info(domain):
    return read_cert(f"{CERTS}/{domain}/fullchain.pem") if (stamp(f"{CERTS}/{domain}/privkey.pem") or (0, 0))[1] else None


def cert_due(info):
    """No usable certificate, or so close to its end that certbot should have replaced it by now."""
    return not info or info["expires"] - c.renew_before(info["start"], info["expires"]) < time.time()


def store_cert(domain, full, key):
    """Both files are replaced; returns True when something changed."""
    base = f"{CERTS}/{c.clean_domain(domain)}"
    if read(base + "/fullchain.pem") == full and read(base + "/privkey.pem") == key:
        return False
    os.makedirs(base, mode=0o700, exist_ok=True)
    write(base + "/new.key", key, 0o600)
    write(base + "/new.pem", full, 0o600)
    try:  # a mismatched pair would stop nginx from starting
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(base + "/new.pem", base + "/new.key")
    except (ssl.SSLError, ValueError) as exc:
        log("ignored unusable certificate for", domain, exc)
        return False
    finally:
        os.unlink(base + "/new.key")
        os.unlink(base + "/new.pem")
    write(base + "/privkey.pem", key, 0o600)
    write(base + "/fullchain.pem", full, 0o600)
    return True


def beijing(ts):
    return time.strftime("%m-%d %H:%M", time.gmtime(ts + 28800))


# what certbot or Let's Encrypt said -> what it means, first match wins
CERT_TROUBLE = [(re.compile(rx, re.I | re.S), why) for rx, why in (
    (r"another instance of certbot", "节点上的 certbot 正在忙"),
    (r"timed out after \d+ seconds", "certbot 运行太久，已停止"),
    (r"no such file or directory: '?certbot", "节点上没有安装 certbot"),
    (r"no space left on device", "节点的硬盘满了"),
    (r"too many certificates|exact set of (domains|identifiers)", "这个域名最近申请的证书太多，Let's Encrypt 暂时不再签发"),
    (r"too many failed authorizations", "最近失败的次数太多，Let's Encrypt 要求等一等"),
    (r"ratelimited|rate limit|too many (new|requests|registrations|currently)", "申请得太频繁，Let's Encrypt 要求等一等"),
    (r"error:caa|type:\s*caa|caa record", "域名的 CAA 记录不允许 Let's Encrypt 签发证书"),
    (r"no valid (a|aaaa|ip) |nxdomain|servfail|type:\s*dns|dns problem", "查不到域名的 DNS 记录，或者 DNS 服务商没有正常回答"),
    (r"rejectedidentifier|forbidden by policy", "Let's Encrypt 不给这个域名签发证书"),
    (r"type:\s*connection|timeout during connect|connection refused|connection reset", "Let's Encrypt 连不上域名的 80 端口，请检查节点的防火墙和域名的 AAAA 记录"),
    (r"type:\s*unauthorized|invalid response from", "验证请求没有到达节点。请检查域名是否只解析到节点、有没有多余的 AAAA 记录、Cloudflare 是不是“仅 DNS”"),
    (r"max retries exceeded|failed to establish a new connection|name or service not known|temporary failure in name resolution|network is unreachable|service busy|internal server error", "节点连不上 Let's Encrypt，或者对方正在维护"),
)]


def cert_reason(out):
    why = next((why for rx, why in CERT_TROUBLE if rx.search(out)), "certbot 没有成功")
    detail = re.search(r"Detail:\s*(.+)", out)
    if detail:
        return f"{why}（{detail[1].strip()[:140]}）"
    if why == "certbot 没有成功":
        lines = [x.strip() for x in out.splitlines() if x.strip() and not re.match(r"Saving debug log|Ask for help|- - -|See the logfile", x.strip())]
        return why + (f"（{lines[-1][:140]}）" if lines else "")
    return why


def made_here(domain, conf):
    """Whether certbot's notes on a certificate say it was made by Issuer.obtain, for this one domain and without anything added by hand."""
    top, _, hosts = conf.partition("[[webroot_map]]")
    top, hosts = (dict(re.findall(r"^[ \t]*([^\s#=]+)[ \t]*=[ \t]*(.*?)[ \t]*$", x, re.M)) for x in (top, hosts))
    paths = {p.rstrip(", /") for p in (top.get("webroot_path", ""), *hosts.values())} - {""}
    return (top.get("authenticator") == "webroot" and paths == {ROOT + "/var/www/acme"} and set(hosts) <= {domain}
            and not any(k.endswith("_hook") for k in top))


class Issuer:
    """Primary node only: certificates come from the certbot already on the machine.

    certbot's own timer renews them. This is the safety net for when it does not, and does what the panel asks for by hand.
    Only one certbot can run at a time, so everything goes through one queue."""
    WAIT = (1800, 3600, 3 * 3600, 6 * 3600, 12 * 3600)

    def __init__(self):
        self.busy, self.retry_at, self.fails, self.errors = set(), {}, {}, {}
        self.asked, self.results = {}, {}
        self.gone, self.later = {}, {}
        self.lock, self.turn = threading.Lock(), threading.Lock()

    def request(self, domains):
        for domain in domains:
            domain = c.clean_domain(domain)
            if domain in self.busy or time.time() < self.retry_at.get(domain, 0) or not cert_due(self.live(domain)):
                continue
            self.busy.add(domain)
            threading.Thread(target=self._issue, args=(domain,), daemon=True).start()

    def ask(self, asks):
        """Work the administrator asked for. Each request has its own number and is done once."""
        for a in asks:
            if a["id"] in self.asked or a["kind"] not in ("renew", "auto", "test"):
                continue
            self.asked[a["id"]] = time.time()
            threading.Thread(target=self._ask, args=(a["id"], c.clean_domain(a["domain"]), a["kind"]), daemon=True).start()
        for k in [k for k, at in self.asked.items() if at < time.time() - 86400]:
            del self.asked[k]

    @staticmethod
    def live(domain):
        return read_cert(f"{LIVE}/{domain}/fullchain.pem") if read(f"{LIVE}/{domain}/privkey.pem") else None

    def certbot(self, *args):
        os.makedirs(ROOT + "/var/www/acme", exist_ok=True)
        with self.turn:
            return run(["certbot", *args], timeout=240)

    def obtain(self, domain, *more):
        """Leaves a certificate alone that certbot thinks is still good, unless told otherwise."""
        return self.certbot("certonly", "-n", "--agree-tos", "--register-unsafely-without-email", "--webroot", "-w", ROOT + "/var/www/acme",
                            "--cert-name", domain, "-d", domain, *more)

    def _issue(self, domain):
        try:
            code, out = self.obtain(domain)
            if not code and cert_due(self.live(domain)):
                code, out = 1, "certbot 没有换新证书"
            log("certificate", domain, "ok" if code == 0 else "failed: " + out[-600:])
            self.note(domain, code, out)
        finally:
            self.busy.discard(domain)

    def note(self, domain, code, out):
        with self.lock:
            if not code:
                for x in (self.retry_at, self.fails, self.errors):
                    x.pop(domain, None)
                return ""
            n = self.fails[domain] = self.fails.get(domain, 0) + 1
            at = time.time() + (300 if "Another instance" in out else self.WAIT[min(n, len(self.WAIT)) - 1])
            if m := re.search(r"retry after (\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)", out, re.I):  # Let's Encrypt names the time itself
                at = max(at, calendar.timegm(time.strptime(f"{m[1]} {m[2]}", "%Y-%m-%d %H:%M:%S")) + 60)
            self.retry_at[domain] = at
            self.errors[domain] = f"证书申请失败：{(why := cert_reason(out))}。北京时间 {beijing(at)} 自动重试"
            return why

    def forget(self, domains):
        """Clears away what is left of deleted domains. Call it only once nginx runs without them.

        The machine may have other uses for certbot and nginx, and nginx does not start when a certificate it names is missing."""
        todo = [d for d in map(c.clean_domain, domains) if d not in self.busy and d not in self.gone and time.time() >= self.later.get(d, 0)]
        if not todo:
            return
        code, text = run(["nginx", "-T"])
        for domain in todo:
            self.later[domain] = time.time() + 1800
            if code:
                continue
            used = [p for p in (f"{CERTS}/{domain}/", f"{LIVE}/{domain}/", f"{ROOT}/etc/letsencrypt/archive/{domain}/") if p in text]
            conf = read(f"{ROOT}/etc/letsencrypt/renewal/{domain}.conf")
            if used or conf is not None and not made_here(domain, conf):
                self._gone(domain, "kept")
                continue
            shutil.rmtree(f"{CERTS}/{domain}", ignore_errors=True)
            if conf is None:
                self._gone(domain, "")
            else:
                self.busy.add(domain)
                threading.Thread(target=self._forget, args=(domain,), daemon=True).start()

    def _forget(self, domain):
        try:
            code, out = self.certbot("delete", "-n", "--cert-name", domain)
            good = not code and not os.path.exists(f"{ROOT}/etc/letsencrypt/renewal/{domain}.conf")
            log("certificate delete", domain, "ok" if good else "failed: " + out[-600:])
            if good:
                self._gone(domain, "del")
        finally:
            self.busy.discard(domain)

    def _gone(self, domain, how):
        with self.lock:
            for x in (self.retry_at, self.fails, self.errors, self.later):
                x.pop(domain, None)
            self.gone[domain] = how

    def _ask(self, number, domain, kind):
        said, good = "", False
        try:
            if kind == "test":  # against the test servers of Let's Encrypt: changes nothing and counts towards no limit
                if os.path.exists(f"{ROOT}/etc/letsencrypt/renewal/{domain}.conf"):
                    code, out = self.certbot("renew", "-n", "--cert-name", domain, "--dry-run", "--no-random-sleep-on-renew")
                else:
                    code, out = self.obtain(domain, "--dry-run")
                good, said = not code, cert_reason(out) if code else "测试通过，到期前会自动续期"
            elif kind == "auto" and not cert_due(self.live(domain)):
                good, said = True, "已换回自动证书"
            else:
                was = self.live(domain)
                code, out = self.obtain(domain, *(["--force-renewal"] if kind == "renew" and was else []))
                if not code and (cert_due(self.live(domain)) or kind == "renew" and was and self.live(domain)["fp"] == was["fp"]):
                    code, out = 1, "certbot 没有换新证书"
                why = self.note(domain, code, out)
                good, said = not code, why or ("已换回自动证书" if kind == "auto" else "已拿到新证书，约一分钟内到达全部节点")
            log("certificate", kind, domain, "ok" if good else "failed: " + out[-600:])
        except Exception as exc:
            log("certificate", kind, domain, "failed:", exc)
            said = f"节点出错：{exc}"
        with self.lock:
            self.results[number] = {"ok": good, "message": said[:300]}


# ---------- lists of countries and known attackers ----------
def list_file(name, want):
    """-> the file nginx should read: the wanted one, or the one from before while the new one is not here yet"""
    if not want:
        return None
    path = f"{LISTS}/{name}-{want[:16]}.conf"
    return path if os.path.exists(path) else max(glob.glob(f"{LISTS}/{name}-*.conf"), key=os.path.getmtime, default=None)


def fetch_lists(url, token, lists):
    """Both files together are a few MB and rarely change. A failure leaves everything as it is and is tried again with the next sync."""
    for name in ("country", "bad"):
        want = lists.get(name)
        if not want or not re.fullmatch("[0-9a-f]{64}", want) or os.path.exists(path := f"{LISTS}/{name}-{want[:16]}.conf"):
            continue
        try:
            req = urllib.request.Request(f"{url}/api/node/list/{name}", headers={"Authorization": "Bearer " + token, "User-Agent": "cdn-node"})
            with OPENER.open(req, timeout=60) as r:
                data = r.read(MAX_LIST + 1)
            if hashlib.sha256(data).hexdigest() != want:
                raise ValueError("not the expected file")
            os.makedirs(LISTS, exist_ok=True)
            try:
                with gzip.open(io.BytesIO(data), "rt", encoding="ascii", newline="\n") as f, open(path + ".new", "w", encoding="ascii") as out:
                    out.write(c.MARKER + "\n")
                    size = 0
                    for row in c.list_rows(name, iter(lambda: f.readline(100), "")):
                        size += len(row)
                        if size > MAX_LIST:
                            raise ValueError("too large")
                        out.write(row)
                os.replace(path + ".new", path)
            finally:
                if os.path.exists(path + ".new"):
                    os.unlink(path + ".new")
            log("new list:", name)
        except (OSError, ValueError, EOFError, zlib.error) as exc:
            log("list", name, "not updated:", exc)


class Copies:
    """Encrypted backups of the panel, kept here in case its server is lost. This machine cannot read them, and the panel cannot make it delete them."""
    NAME = re.compile(r"\d{8}-\d{6}\.cdnbak")

    def __init__(self):
        self.error, self.given = "", None
        self.look()

    def look(self):
        self.have = []
        for name in sorted(os.listdir(BACKUP) if os.path.isdir(BACKUP) else [], reverse=True):
            if self.NAME.fullmatch(name):
                with open(f"{BACKUP}/{name}", "rb") as f:
                    data = f.read(MAX_COPY + 1)
                self.have.append({"name": name, "sha": hashlib.sha256(data).hexdigest(), "size": len(data)})

    def report(self):
        return {"list": self.have, **({"error": self.error} if self.error else {})}

    def fetch(self, url, token, want):
        if not isinstance(want, dict) or any(x["sha"] == want.get("sha") for x in self.have):
            return
        try:
            name, sha = str(want.get("name")), str(want.get("sha"))
            if not self.NAME.fullmatch(name) or not re.fullmatch("[0-9a-f]{64}", sha):
                raise ValueError("面板给的备份信息不对")
            if shutil.disk_usage(ROOT or "/").free < 200 << 20:
                raise ValueError("磁盘剩余不到 200 MB，没有保存")
            req = urllib.request.Request(url + "/api/node/backup", headers={"Authorization": "Bearer " + token, "User-Agent": "cdn-node"})
            with OPENER.open(req, timeout=60) as r:
                data = r.read(MAX_COPY + 1)
            if len(data) > MAX_COPY or hashlib.sha256(data).hexdigest() != sha:
                raise ValueError("下载的备份不完整，稍后会再试")
            os.makedirs(BACKUP, mode=0o700, exist_ok=True)
            tmp = f"{BACKUP}/new.tmp"
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, f"{BACKUP}/{name}")
            days = []
            for old in sorted(filter(self.NAME.fullmatch, os.listdir(BACKUP)), reverse=True):
                if old[:8] in days or len(days) >= COPIES:
                    os.unlink(f"{BACKUP}/{old}")
                else:
                    days.append(old[:8])
            self.error = ""
            self.look()
            log("panel backup kept:", name)
        except (OSError, ValueError) as exc:
            self.error = (str(exc) if type(exc) is ValueError else "下载或保存失败：" + (getattr(exc, "strerror", None) or str(exc)))[:160]
            log("panel backup:", exc)

    def give(self, url, exc):
        """The panel does not know this machine and asks for a copy: its server was replaced. It still needs the recovery code to read it."""
        if not isinstance(exc, urllib.error.HTTPError) or exc.code != 401 or not self.have:
            return
        try:
            want = json.loads(exc.read(4096)).get("want_backup")
            if want and want != self.given:
                with open(f"{BACKUP}/{self.have[0]['name']}", "rb") as f:
                    data = f.read(MAX_COPY)
                post(url + "/api/node/rescue", {"id": want, "name": self.have[0]["name"], "data": base64.b64encode(data).decode()})
                self.given = want
                log("gave the panel its backup")
        except (OSError, ValueError, AttributeError) as err:
            log("panel backup not given:", err)


def drop_lists(lists):
    """Once nginx has reloaded: remove the files it no longer reads."""
    for path in glob.glob(f"{LISTS}/*.conf"):
        if path not in [list_file(n, lists.get(n)) for n in ("country", "bad")]:
            os.unlink(path)


# ---------- nginx ----------
def desired_files(resp, guard=None, catch_all=False):
    acme, conf = resp.get("acme_proxy"), guard.s["conf"] if guard else {}
    lists = resp.get("lists") or {}
    found = {n: path[len(ROOT):] for n in ("country", "bad") if (path := list_file(n, lists.get(n)))}
    on, stop, some = conf.get("on", True), guard.stop() if guard else "", False
    tuned, waf, graphs = c.tune(conf.get("tune"), strict=False), c.clean_waf(conf.get("waf"), strict=False), c.clean_graphs(conf.get("graphs") or [], strict=False)
    files = {HTTP_CONF: c.http_conf(conf.get("free", []), found, lists.get("mode"), graphs, waf)}
    for raw in resp["sites"]:
        site = c.clean_site(raw)
        if not on:
            site["options"]["guard"] = "off"
        files.update({f"{PAGES}/{name}": text for name, text in c.page_files(site).items()})
        has = cert_info(site["domain"]) is not None
        some |= has
        files[f"{SITES}/cdn-{site['domain']}.conf"] = c.render_site(site, has, acme, attack=bool(guard and site["domain"] in guard.s["attack"]),
                                                                  stop=STOP_TEXT if stop else "", secret=conf.get("secret", ""), tuned=tuned, waf=waf, graphs=graphs)
    if catch_all and some:
        files[CATCH_ALL] = c.CATCH_ALL
    return files


def apply_nginx(files, force_reload=False):
    """Write, test, reload. Restores the previous files if nginx rejects them."""
    managed = {p for p in glob.glob(SITES + "/cdn-*.conf") + glob.glob(PAGES + "/*.html") if c.MARKER in (read(p) or "")}
    changes = {}
    for path, text in files.items():
        current = read(path)
        if current == text:
            continue
        if current is not None and c.MARKER not in current:
            return f"{path} 不是由面板创建的，已停止修改"
        changes[path] = text
    for path in managed - set(files):
        changes[path] = None
    if not changes and not force_reload:
        return None
    backup = {p: (os.readlink(p) if os.path.islink(p) else None, read(p)) for p in changes}
    os.makedirs(ROOT + "/var/cache/nginx", exist_ok=True)
    for path, text in changes.items():
        if text is None:
            os.unlink(path)
        else:
            write(path, text)
    code, out = run(["nginx", "-t"])
    if code == 0:
        code, out = run(["systemctl", "reload", "nginx"])
        if code == 0:
            log("applied", len(changes), "change(s)")
            return None
    for path, (link, text) in backup.items():
        if os.path.lexists(path):
            os.unlink(path)
        if link is not None:
            os.symlink(link, path)
        elif text is not None:
            write(path, text)
    log("rejected by nginx, restored:", out[-600:])
    return "Nginx 拒绝了新配置，已恢复原配置：" + out[-300:]


# ---------- main loop ----------
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None  # never carry the node token to another address


# reading the system's certificates takes longer than everything else in a report, so it is done once
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def check_url(url):
    p = urlsplit(url)
    if p.scheme != "https" and p.hostname not in ("127.0.0.1", "localhost"):
        raise SystemExit("panel url must use https")
    return url.rstrip("/")


def post(url, body, token=None):
    headers = {"Content-Type": "application/json", "User-Agent": "cdn-node"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, json.dumps(body).encode(), headers)
    with OPENER.open(req, timeout=30) as r:
        return json.loads(r.read(8 << 20))


# ---------- updating itself ----------
def read_json(path):
    try:
        return json.loads(read(path) or "{}")
    except (OSError, ValueError):
        return {}


def told(plan, state, message=""):
    write(f"{UPDATE}/status.json", json.dumps({"id": plan["id"], "state": state, "message": message[:200]}), 0o600)


def start_update(url, plan, error):
    """Fetch the new version and hand over to a separate unit, because this process is about to be restarted."""
    log("updating to", plan["build"])
    try:
        told(plan, "applying", "正在下载")
        for d in ("new", "old"):
            shutil.rmtree(f"{UPDATE}/{d}", ignore_errors=True)
        for name in PROGRAM:
            with OPENER.open(urllib.request.Request(f"{url}/{name}", headers={"User-Agent": "cdn-node"}), timeout=30) as r:
                data = r.read(4 << 20)
            if hashlib.sha256(data).hexdigest() != plan["files"][name]:
                raise ValueError("下载的程序和面板上的不一致")
            ast.parse(data)
            write(f"{UPDATE}/new/{name}", data.decode(), 0o600)
            write(f"{UPDATE}/old/{name}", read(f"{NODE}/{name}"), 0o600)
        write(f"{UPDATE}/plan.json", json.dumps({"id": plan["id"], "build": plan["build"], "error": error}), 0o600)
        told(plan, "applying", "正在重启节点程序")
        # the version that works now does the swap, so a broken new one can always be taken back
        code, out = run(["systemd-run", "--collect", "--unit=cdn-node-update", "/usr/bin/python3", "-B", f"{UPDATE}/old/cdn_agent.py", "swap"])
        if code:
            raise ValueError("更新没有启动：" + out)
    except (OSError, ValueError, SyntaxError, KeyError, TypeError) as exc:
        log("update failed:", exc)
        told(plan, "failed", f"{exc}，节点程序没有改动")


def prove(plan, error):
    """The new version has reached the panel and applied the configuration."""
    write(f"{UPDATE}/proof.json", json.dumps({"id": plan["id"], "error": error}), 0o600)


def swap():
    plan, why = read_json(f"{UPDATE}/plan.json"), ""

    def put(which):
        for name in PROGRAM:
            write(f"{NODE}/{name}", read(f"{UPDATE}/{which}/{name}"))
        return run(["systemctl", "restart", "cdn-node"])
    code, out = put("new")
    end = time.monotonic() + PROVE
    while not code:
        proof = read_json(f"{UPDATE}/proof.json")
        if proof.get("id") == plan["id"]:
            why = "" if proof["error"] in (None, plan["error"]) else "新版不能更新 Nginx 配置：" + proof["error"]
            break
        if run(["systemctl", "show", "-p", "NRestarts", "--value", "cdn-node"])[1] not in ("", "0"):
            why = "新版没有正常启动"
        elif time.monotonic() > end:
            why = "新版启动后没能和面板同步"
        if why:
            break
        time.sleep(2)
    if code:
        why = "节点程序没有重启成功：" + out
    if why:
        put("old")
    os.remove(f"{UPDATE}/plan.json")
    told(plan, "failed" if why else "done", why and why[:160] + "。已恢复旧版")


class Agent:
    def __init__(self):
        self.cfg = json.loads(read(CONFIG))
        self.url = check_url(self.cfg["url"])
        self.state = json.loads(read(STATE) or "{}")
        self.quality = Quality()
        self.health, self.issuer, self.jobs = Health(self.quality.add), Issuer(), Jobs()
        self.jobs.kept = self.kept
        self.domains, self.own, self.applied, self.error, self.upload = [], set(), None, None, []
        self.reload_due, self.guard, self.catch_all = False, Guard(self.state), None
        self.copies, self.done = Copies(), None  # done: what the configuration in use was made from
        here = os.path.dirname(os.path.abspath(__file__))
        self.build = hashlib.sha256("".join(read(f"{here}/{f}") for f in PROGRAM).encode()).hexdigest()[:12]

    def sync(self):
        s = self.state
        collect_log(s, self.guard.seen)
        self.guard.judge()
        self.guard.firewall()  # before talking to the panel, which may be slow or down
        report = self.guard.report()
        stats = {**system_stats(s), "build": self.build, "version": c.VERSION, "guard": report["stats"], "copies": self.copies.report()}
        self.quality.take(s)
        # a flood of very long requests must never make the report too large for the panel to accept
        while len(s.get("rows", [])) > 200 and len(json.dumps(s["rows"])) > MAX_ROW_BYTES:
            s["skipped"] = s.get("skipped", 0) + len(s["rows"]) // 2
            s["rows"] = s["rows"][::2]
        if not s.get("batch") and (s.get("pending") or s.get("net_pending") or s.get("q_pending")):
            s["batch"] = {"id": uuid.uuid4().hex, "sites": s.pop("pending", {}), "net": s.pop("net_pending", {}),
                          "quality": s.pop("q_pending", {}), "rows": s.pop("rows", []), "skipped": s.pop("skipped", 0)}
        write(STATE, json.dumps(s), 0o600)
        certs = {d: i for d in self.domains if (i := cert_info(d))}
        with self.jobs.lock:
            done = dict(self.jobs.results)
        with self.issuer.lock:
            asked, gone = dict(self.issuer.results), dict(self.issuer.gone)
            troubles = {d: e for d, e in self.issuer.errors.items() if d in self.domains and d not in self.own and cert_due(certs.get(d))}
        body = {"jobs": done, "stats": stats, "applied": self.applied, "error": self.error, "batch": s.get("batch"),
                "health": self.health.result, "certs": certs, "cert_errors": troubles, "cert_done": asked, "gone_done": gone, "bans": report["new"],
                "update": read_json(f"{UPDATE}/status.json")}
        if self.upload:
            body["cert_files"] = {d: {"fullchain": read(f"{CERTS}/{d}/fullchain.pem"),
                                      "privkey": read(f"{CERTS}/{d}/privkey.pem")} for d in self.upload if d in certs}
        resp = post(self.url + "/api/node/sync", body, self.cfg["token"])
        s["batch"] = None
        if "guard" in resp:
            self.guard.accept(resp.pop("guard"), report["new"])
            self.guard.firewall()
        with self.jobs.lock:
            for k in done:
                self.jobs.results.pop(k, None)
        with self.issuer.lock:
            for k in asked:
                self.issuer.results.pop(k, None)
            for k in gone:
                self.issuer.gone.pop(k, None)
        self.upload = resp.get("want_certs", [])
        s["last"] = {k: v for k, v in resp.items() if k not in ("certs", "want_certs", "issue", "cert_asks", "gone", "jobs", "update", "backup")}
        write(STATE, json.dumps(s), 0o600)
        fetch_lists(self.url, self.cfg["token"], resp.get("lists") or {})
        self.copies.fetch(self.url, self.cfg["token"], resp.get("backup"))
        again = self.apply(resp) or bool(self.upload)
        if not self.error:
            self.issuer.forget([d for d in resp.get("gone", []) if d not in self.domains])
        plan, new = read_json(f"{UPDATE}/plan.json"), resp.get("update")
        if plan and plan["build"] == self.build:
            prove(plan, self.error)
        elif new and new["id"] != body["update"].get("id"):
            start_update(self.url, new, self.error)
            again = True
        return self.jobs.add(resp.get("jobs", [])) or again

    def apply(self, resp):
        primary, before = not resp.get("acme_proxy"), (self.applied, self.error)
        if self.done and not self.reload_due and not resp.get("certs") and self.done == (self.basis(resp), self.live()):
            self.applied = resp["version"]  # nothing here depends on what else has changed on the panel
            self.certbot(resp, primary)
            return before != (self.applied, self.error)
        sites = [c.clean_site(x) for x in resp["sites"]]
        self.domains = [x["domain"] for x in sites]
        self.own = set(resp.get("own", []))  # uploaded by the administrator: certbot has no say in these
        changed, live = self.reload_due, self.live()  # looked at before reading: a renewal in this very moment is found the next time
        if primary:
            for d in self.domains:
                if d in self.own:
                    continue
                full, key = read(f"{LIVE}/{d}/fullchain.pem"), read(f"{LIVE}/{d}/privkey.pem")
                if full and key:
                    changed |= store_cert(d, full, key)
        for d, pair in resp.get("certs", {}).items():
            if not primary or d in self.own:
                changed |= store_cert(d, pair["fullchain"], pair["privkey"])
        self.reload_due = changed  # stays set until nginx has really reloaded
        if self.catch_all is None:
            self.catch_all = catch_all_possible()
        self.error = apply_nginx(desired_files(resp, self.guard, self.catch_all), changed)
        if self.error and self.catch_all:  # an extra; it must never keep the websites from being updated
            self.catch_all = False
            self.error = apply_nginx(desired_files(resp, self.guard), changed)
        if not self.error:
            self.applied, self.reload_due = resp["version"], False
            drop_lists(resp.get("lists") or {})
        self.done = None if self.error else (self.basis(resp), live)
        self.health.sites = sites
        self.certbot(resp, primary)
        return before != (self.applied, self.error)

    def kept(self):
        """While the origin is down, old pages are all there is, so those sites are left out."""
        fine = {d for d, r in self.health.result.items() if r["code"] and r["code"] < 500}
        return {x["domain"]: x["options"]["wp_page"] for x in self.health.sites if x["options"]["wp_page"] and x["domain"] in fine}

    def live(self):
        return {p: stamp(p) for d in self.domains for p in (f"{LIVE}/{d}/fullchain.pem", f"{LIVE}/{d}/privkey.pem")}

    def basis(self, resp):
        """Everything the files for nginx are made from, and the state of those files: while this stays the same there is nothing to do."""
        conf = self.guard.s["conf"]
        files = [HTTP_CONF, *glob.glob(SITES + "/cdn-*.conf"), *glob.glob(PAGES + "/*.html"), *glob.glob(LISTS + "/*.conf")]
        files += [f"{CERTS}/{d}/{name}.pem" for d in self.domains for name in ("fullchain", "privkey")]
        return (json.dumps([resp["sites"], resp.get("acme_proxy"), resp.get("lists"), resp.get("own"), [conf.get(k) for k in ("on", "free", "tune", "waf", "graphs", "secret")]]),
                bool(self.guard.stop()), sorted(self.guard.s["attack"]), self.catch_all, {p: stamp(p) for p in files})

    def certbot(self, resp, primary):
        if primary:
            self.issuer.request(resp.get("issue", []))
            self.issuer.ask(resp.get("cert_asks", []))

    def offline(self):
        """Panel unreachable: keep serving, and still pick up renewed certificates."""
        try:
            if self.state.get("last"):
                self.apply(self.state["last"])
        except (OSError, ValueError, KeyError) as exc:
            log("offline apply failed:", exc)

    def watch(self):
        """Between two reports: react to a flood within seconds."""
        g = self.guard.s
        bans, mode = set(g["bans"]), (set(g["attack"]), self.guard.stop())
        collect_log(self.state, self.guard.seen)
        self.guard.judge()
        if set(g["bans"]) != bans:
            self.guard.firewall()
        if (set(g["attack"]), self.guard.stop()) != mode:
            self.offline()

    def rest(self, seconds):
        end = time.monotonic() + seconds
        while (left := end - time.monotonic()) > 0:
            time.sleep(min(5, left))
            if left > 5:
                self.watch()

    def loop(self):
        tune_nginx()
        self.health.start()
        self.quality.start()
        self.jobs.start()
        while True:
            again = False
            try:
                again = self.sync()
            except (OSError, urllib.error.URLError, ValueError, KeyError) as exc:
                log("sync failed:", exc)
                self.copies.give(self.url, exc)
                self.offline()
            self.rest(1 if again else INTERVAL)


def join(url, code):
    url = check_url(url)
    for left in range(8, -1, -1):  # a new domain name may not resolve everywhere yet
        try:
            resp = post(url + "/api/node/join", {"code": code})
            break
        except urllib.error.HTTPError as exc:
            raise SystemExit(f"接入被拒绝（{exc.code}），请在面板重新生成接入命令")
        except urllib.error.URLError as exc:
            if not left or not isinstance(exc.reason, socket.gaierror):
                raise SystemExit(f"连不上面板 {url}：{exc.reason}") from None
            time.sleep(2)
    os.makedirs(os.path.dirname(CONFIG), mode=0o700, exist_ok=True)
    write(CONFIG, json.dumps({"url": url, "token": resp["token"]}), 0o600)
    log("已加入：" + resp["name"])


if __name__ == "__main__":
    os.umask(0o022)
    if len(sys.argv) == 4 and sys.argv[1] == "join":
        join(sys.argv[2], sys.argv[3])
    elif sys.argv[1:] == ["swap"]:
        swap()
    else:
        Agent().loop()
