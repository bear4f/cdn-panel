"""Who is asking: a person with a browser or an app, or a program that calls by itself.

The `bot` column of the request log: 0 person, 1 program by its name or by the administrator's own rule, 2 program by the way it behaves.
"""
import functools
import ipaddress
import json
import re
import sqlite3
import threading
import time

import cdn_common as c

RULE = 2  # raise when the rules below change: everything still in the log is then sorted again
BOT = re.compile(r"(?<!cu)bot|spider|crawl|slurp|curl|wget|python|aiohttp|httpx|go-http|go-resty|java/|okhttp|scan|httpclient|headless|axios|node-fetch|undici|^node\b|^got\b|^bun/|^deno/|php|ruby|perl|guzzle|"
                 r"reqwest|libwww|winhttp|powershell|restsharp|postman|insomnia|jetpack|wordpress|monitor|uptime|komari|nezha|zabbix|prometheus|grafana|telegraf|zgrab|masscan|nmap|nuclei|nikto|sqlmap|"
                 r"check|probe|feed|^-?$|^mozilla/5\.0$", re.I)
NOT_PAGE = re.compile(r"\.(" + c.STATIC_EXT.strip("()") + r"|map|json|xml|txt|mp4|mp3|pdf|zip)$|^/(api|wp-json|xmlrpc\.php|wp-cron\.php|wp-admin/admin-ajax\.php)", re.I)
BOTH = 100  # most entries in each of the administrator's lists
HOUR = "cast(ts/3600 AS INT)*3600"


def clean(raw):
    """-> {"bot": [...], "human": [...]}: an address, a range, or words from the browser identification"""
    out = {}
    for k in ("bot", "human"):
        rows = raw.get(k, [])
        if not isinstance(rows, list) or len(rows) > BOTH:
            raise ValueError(f"每一栏最多 {BOTH} 条")
        out[k] = []
        for v in rows:
            v = str(v).strip()
            if not v:
                continue
            if re.fullmatch(r"[0-9.]+(/\d+)?|[0-9a-fA-F]*:[0-9a-fA-F:.]*(/\d+)?", v):
                try:
                    v = str(ipaddress.ip_network(v, strict=False))
                except ValueError:
                    raise ValueError(f"{v} 不是正确的 IP 或网段") from None
                v = re.sub(r"/(32|128)$", "", v) if "/32" in v or ":" in v and v.endswith("/128") else v
            elif not 3 <= len(v) <= 120 or re.search(r"[\x00-\x1f\x7f]", v):
                raise ValueError("浏览器标识的关键词要有 3 到 120 个字")
            if v not in out[k]:
                out[k].append(v)
    if both := set(map(str.lower, out["bot"])) & set(map(str.lower, out["human"])):
        raise ValueError(f"{sorted(both)[0]} 同时出现在两栏里")
    return out


def judge(conf):
    """-> function(ip, ua): 1 program, 0 person, None the administrator said this is a person, whatever it does"""
    def split(rows):
        nets, words = [], []
        for v in rows:
            try:
                nets.append(ipaddress.ip_network(v))
            except ValueError:
                words.append(v.lower())
        return nets, words
    human, bot = split(conf["human"]), split(conf["bot"])

    def fits(ip, ua, rule):
        nets, words = rule
        if words and any(w in ua.lower() for w in words):
            return True
        if not nets:
            return False
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a.version == n.version and a in n for n in nets)

    @functools.lru_cache(8192)
    def tell(ip, ua):
        if fits(ip, ua, human):
            return None
        return int(fits(ip, ua, bot) or bool(BOT.search(ua)))
    return tell


def machine(r):
    """One caller during one hour. Asking for the same few addresses over and over is not what a person does.
    Players are left alone: they fetch one address many times too, but get a lot of data."""
    if r["pages"]:
        return False
    if r["n"] >= 100 and r["bad"] >= r["n"] * .95:
        return True
    return r["n"] >= 30 and r["paths"] <= 3 and r["bytes"] < 4096 * r["n"] and not r["ua"].startswith("Mozilla/")


class Visits:
    KEEP = 7 * 86400

    def __init__(self, store):
        self.s, self.known, self.view, self._tell, self.lock = store, set(), {}, None, threading.Lock()

    def conf(self):
        try:
            raw = json.loads(self.s.get("who") or "{}")
            return clean(raw if isinstance(raw, dict) else {})
        except ValueError:
            return {"bot": [], "human": []}

    def save(self, raw, actor):
        old = self.conf()
        conf = clean({**old, **{k: raw[k] for k in ("bot", "human") if k in raw}})
        self.s.set("who", json.dumps(conf, ensure_ascii=False))
        self.s.event(actor, f"修改访客识别规则（算作程序 {len(conf['bot'])} 条，算作访客 {len(conf['human'])} 条）")
        threading.Thread(target=self.run, daemon=True).start()

    def tell(self):
        raw = self.s.get("who") or ""
        if not self._tell or self._tell[0] != raw:
            self._tell = (raw, judge(self.conf()))
        return self._tell[1]

    def sort(self, domain, ip, ua):
        """For a request that has just come in."""
        got = self.tell()(ip, ua)
        return 0 if got is None else got or (2 if (domain, ip, ua) in self.known else 0)

    def tick(self, full=True):
        """Looks at the last two hours, or after a change of the rules at everything there is. full: also count the last day, which reads far more."""
        with self.lock:
            return self._tick(full)

    def _tick(self, full):
        t, mark = int(time.time()), f"{RULE}|{self.s.get('who') or ''}"
        again = self.s.get("who_mark") != mark
        since = (t - self.KEEP if again else t - 7200) // 3600 * 3600
        tell, known = self.tell(), set()
        with self.s.reader() as read:
            rows = read(f"SELECT {HOUR} t, domain, ip, ua, count(*) n, sum(page) pages, sum(status>=400) bad, count(DISTINCT path) paths, sum(bytes) bytes, min(bot) low, max(bot) high "
                        "FROM requests WHERE ts>=? GROUP BY t, domain, ip, ua", since)
        change = []
        for r in rows:
            got = tell(r["ip"], r["ua"])
            kind = 0 if got is None else got or (2 if machine(r) else 0)
            if kind == 2 and r["t"] >= t - 7200:
                known.add((r["domain"], r["ip"], r["ua"]))
            if not r["low"] == r["high"] == kind:
                change.append((kind, r["domain"], r["t"], r["t"] + 3600, r["ip"], r["ua"], kind))
        for i in range(0, len(change), 200):  # in small steps: the nodes report in between
            self.s.many("UPDATE requests SET bot=? WHERE domain=? AND ts>=? AND ts<? AND ip=? AND ua=? AND bot<>?", change[i:i + 200])
        self.known = known
        if again:
            self.s.set("who_mark", mark)
        if full or again or not self.view:
            self.view = self.sums(t)
        return len(change)

    def sums(self, t):
        """The last 24 hours per domain, for the first page."""
        out = {}
        with self.s.reader() as read:
            for r in read("SELECT domain, sum(bot=0 AND blocked=0) people, sum(bot>0 AND blocked=0) programs, sum(blocked) blocked, count(DISTINCT CASE WHEN page AND bot=0 THEN ip||ua END) uv, "
                          "sum(page AND bot=0) pv FROM requests WHERE ts>? GROUP BY domain", t - 86400):
                out[r.pop("domain")] = {**r, "top": []}
            for r in read("SELECT domain, ua, count(*) n, count(DISTINCT ip) ips FROM requests WHERE ts>? AND bot>0 AND blocked=0 GROUP BY domain, ua ORDER BY n DESC LIMIT 500", t - 86400):
                if r["domain"] in out and len(out[r["domain"]]["top"]) < 3:
                    out[r["domain"]]["top"].append({"ua": r["ua"][:80], "n": r["n"], "ips": r["ips"]})
        return out

    def run(self, full=True):  # called by the check that runs every few minutes
        try:
            self.tick(full)
        except sqlite3.Error as exc:
            print("visits:", exc, flush=True)
