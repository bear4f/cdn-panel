#!/usr/bin/env python3
"""CDN control panel: web UI + API + node sync. Python standard library only."""
import calendar
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import sqlite3
import sys
import threading
import time
from contextlib import contextmanager
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

import cdn_common as c
import cdn_probe
import cdn_rules as rules

HERE = os.path.dirname(os.path.abspath(__file__))
DB = os.environ.get("CDN_DB", "/var/lib/cdn-panel/panel.db")
LISTEN = os.environ.get("CDN_LISTEN", "127.0.0.1:9400")
PUBLIC_URL = os.environ.get("CDN_URL", "").rstrip("/")
DEV = os.environ.get("CDN_DEV") == "1"
OFFLINE_AFTER = 90
SESSION_DAYS = 7
LOCK = threading.RLock()
SITE_FIELDS = ("domain", "origin_scheme", "origin_host", "origin_port", "cache_profile", "cache_days",
               "max_upload_mb", "buffering", "enabled", "cache_version", "options")
OPTION_NAMES = {
    "hsts_days": "HSTS", "upgrade_insecure": "自动升级 HTTPS", "ignore_query": "忽略参数", "browser_ttl": "浏览器缓存", "dev_until": "开发模式",
    "ip_allow": "IP 白名单", "ip_deny": "IP 黑名单", "ua_deny": "浏览器标识黑名单", "hotlink": "防盗链", "hotlink_allow": "防盗链",
    "hotlink_empty": "防盗链", "waf": "攻击拦截", "waf_skip": "攻击拦截", "limits": "限速", "rules": "页面规则", "res_headers": "响应头",
    "req_headers": "请求头", "sec_headers": "安全响应头", "hide_origin": "隐藏源站信息", "host_header": "回源域名", "origin_verify": "源站证书校验",
    "origins": "其他源站", "sticky": "固定源站"}
KEEP_LOGS, MAX_LOGS = 7 * 86400, 500_000
BOT = re.compile(r"bot|spider|crawl|slurp|curl|wget|python|go-http|java/|okhttp|scan|httpclient|headless|axios|node-fetch|php|ruby|jetpack|wordpress|monitor|check|probe|feed|"
                 r"^-?$|^mozilla/5\.0$", re.I)
NOT_PAGE = re.compile(r"\.(" + c.STATIC_EXT.strip("()") + r"|map|json|xml|txt|mp4|mp3|pdf|zip)$|^/(api|wp-json|xmlrpc\.php|wp-cron\.php|wp-admin/admin-ajax\.php)", re.I)

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY, expires INT);
CREATE TABLE IF NOT EXISTS sites(domain TEXT PRIMARY KEY, origin_scheme TEXT, origin_host TEXT, origin_port INT,
  cache_profile TEXT, cache_days INT, max_upload_mb INT, buffering INT, enabled INT, cache_version INT, created INT, options TEXT);
CREATE TABLE IF NOT EXISTS nodes(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, region TEXT, ip TEXT UNIQUE,
  is_primary INT DEFAULT 0, token_hash TEXT, join_hash TEXT, join_expires INT, last_seen INT DEFAULT 0,
  applied TEXT, error TEXT, stats TEXT, health TEXT, certs TEXT, cert_errors TEXT, last_batch TEXT, created INT);
CREATE TABLE IF NOT EXISTS certs(domain TEXT PRIMARY KEY, fp TEXT, fullchain TEXT, privkey TEXT);
CREATE TABLE IF NOT EXISTS traffic(ts INT, node INT, domain TEXT, req INT, bytes INT, hits INT, hit_bytes INT,
  e4 INT, e5 INT, PRIMARY KEY(ts, node, domain));
CREATE TABLE IF NOT EXISTS net(ts INT, node INT, rx INT, tx INT, PRIMARY KEY(ts, node));
CREATE TABLE IF NOT EXISTS quality(ts INT, node INT, target TEXT, sent INT, recv INT, ms INT, PRIMARY KEY(ts, node, target));
CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INT, domain TEXT, kind TEXT, paths TEXT, done TEXT);
CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, node INT, domain TEXT, ip TEXT, method TEXT, path TEXT, query TEXT,
  status INT, bytes INT, ms INT, cache TEXT, ref TEXT, ua TEXT, act TEXT, blocked INT, proto TEXT, bot INT, page INT);
CREATE INDEX IF NOT EXISTS requests_by_site ON requests(domain, ts);
CREATE INDEX IF NOT EXISTS requests_by_time ON requests(ts);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INT, actor TEXT, text TEXT);
"""


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def now():
    return int(time.time())


def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


class Store:
    def __init__(self, path=None):
        self.path = path = path or DB
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=15, isolation_level=None)
        os.chmod(path, 0o600)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("PRAGMA journal_mode=WAL;" + SCHEMA)
        if not any(r["name"] == "limit_gb" for r in self.db.execute("PRAGMA table_info(nodes)")):
            self.db.execute("ALTER TABLE nodes ADD COLUMN limit_gb INT DEFAULT 0")
        # NULL: find the matching probe entry, 0: do not use one
        if not any(r["name"] == "probe_id" for r in self.db.execute("PRAGMA table_info(nodes)")):
            self.db.execute("ALTER TABLE nodes ADD COLUMN probe_id INT")
        # cut: when to stop using the machine; over: '' or the day a spent machine gets its traffic back ('-' if unknown)
        if not any(r["name"] == "cut" for r in self.db.execute("PRAGMA table_info(nodes)")):
            self.db.execute("ALTER TABLE nodes ADD COLUMN cut TEXT")
        if not any(r["name"] == "over" for r in self.db.execute("PRAGMA table_info(nodes)")):
            self.db.execute("ALTER TABLE nodes ADD COLUMN over TEXT")
        if not any(r["name"] == "options" for r in self.db.execute("PRAGMA table_info(sites)")):
            self.db.execute("ALTER TABLE sites ADD COLUMN options TEXT")

    def all(self, sql, *args):
        with LOCK:
            return [dict(r) for r in self.db.execute(sql, args)]

    @contextmanager
    def reader(self):
        """A second connection, so that a long report never holds up the nodes."""
        db = sqlite3.connect(f"file:{quote(self.path)}?mode=ro", uri=True, timeout=15)
        db.row_factory = sqlite3.Row
        try:
            yield lambda sql, *args: [dict(r) for r in db.execute(sql, args)]
        finally:
            db.close()

    def sites(self, where="1", *args):
        rows = self.all(f"SELECT * FROM sites WHERE {where} ORDER BY created, domain", *args)
        return [{**r, "options": c.clean_options(json.loads(r["options"] or "{}"))} for r in rows]

    def one(self, sql, *args):
        rows = self.all(sql, *args)
        return rows[0] if rows else None

    def run(self, sql, *args):
        with LOCK:
            return self.db.execute(sql, args)

    def get(self, key, default=None):
        row = self.one("SELECT value FROM settings WHERE key=?", key)
        return row["value"] if row else default

    def set(self, key, value):
        self.run("INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, str(value))

    def bump(self):
        with LOCK:
            self.set("version", int(self.get("version", 0)) + 1)

    def event(self, actor, text):
        self.run("INSERT INTO events(ts,actor,text) VALUES(?,?,?)", now(), actor, text)


# ---------- password and sessions ----------
def hash_password(password):
    if len(password) < 10:
        raise ValueError("密码至少 10 位")
    if len(password) > 200:
        raise ValueError("密码太长")
    salt = secrets.token_bytes(16)
    return salt.hex() + ":" + hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1).hex()


def check_password(stored, password):
    if not stored or len(password) > 200:
        return False
    salt, digest = stored.split(":")
    got = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1).hex()
    return hmac.compare_digest(got, digest)


class Limiter:
    """Failed logins: 5 per address and 60 overall in 15 minutes."""
    def __init__(self):
        self.fails, self.lock = [], threading.Lock()

    def attempt(self, ip):
        # counted before the password is checked, so parallel guesses cannot slip through
        with self.lock:
            cutoff = time.time() - 900
            self.fails = [f for f in self.fails if f[0] > cutoff]
            if sum(f[1] == ip for f in self.fails) >= 5 or len(self.fails) >= 60:
                raise ApiError(429, "尝试次数过多，请 15 分钟后再试")
            entry = (time.time(), ip)
            self.fails.append(entry)
            return entry

    def clear(self, ip):
        with self.lock:
            self.fails = [f for f in self.fails if f[1] != ip]


# ---------- DNS watcher ----------
class Dns(threading.Thread):
    def __init__(self, store):
        super().__init__(daemon=True)
        self.store, self.result, self.wake = store, {}, threading.Event()

    def lookup(self, domain):
        try:
            return sorted({a[4][0] for a in socket.getaddrinfo(domain, 443, socket.AF_INET, socket.SOCK_STREAM)})
        except OSError:
            return []

    def run(self):
        while True:
            try:
                domains = [s["domain"] for s in self.store.all("SELECT domain FROM sites")]
                self.result = {d: self.lookup(d) for d in domains}
                cutoff = now() - 100 * 86400
                self.store.run("DELETE FROM traffic WHERE ts<?", cutoff)
                self.store.run("DELETE FROM net WHERE ts<?", cutoff)
                self.store.run("DELETE FROM quality WHERE ts<?", now() - 14 * 86400)
                self.store.run("DELETE FROM requests WHERE ts<?", now() - KEEP_LOGS)
                self.store.run("DELETE FROM requests WHERE id<=(SELECT max(id) FROM requests)-?", MAX_LOGS)
                self.store.run("DELETE FROM jobs WHERE ts<?", now() - 30 * 86400)
                self.store.run("DELETE FROM sessions WHERE expires<?", now())
                self.store.run("DELETE FROM events WHERE ts<?", now() - 365 * 86400)
            except (sqlite3.Error, UnicodeError) as exc:
                print("dns watcher:", exc, flush=True)
            self.wake.wait(120)
            self.wake.clear()


# ---------- traffic allowance from the monitoring site ----------
class Probe(threading.Thread):
    """Keeps the figures of the user's own server monitor at hand (see cdn_probe for the supported ones)."""
    EVERY, STALE = 60, 6 * 3600

    def __init__(self, store):
        super().__init__(daemon=True)
        self.store, self.nodes, self.at, self.error = store, {}, 0, None

    def saved(self):
        url, kind = self.store.get("probe_url") or "", self.store.get("probe_kind") or None
        # an address without a kind was set on the server itself by an earlier version
        return {"url": url, "kind": kind, "token": self.store.get("probe_token") or "", "private": self.store.get("probe_private", "0" if kind else "1") == "1"}

    def save(self, url="", kind="", token="", private=False):
        for k, v in (("url", url), ("kind", kind), ("token", token), ("private", int(private))):
            self.store.set("probe_" + k, v)

    def fetch(self):
        s = self.saved()
        if not s["url"]:
            self.nodes, self.at, self.error = {}, 0, None
            return
        try:
            kind, rows = cdn_probe.read(s["url"], s["token"], s["kind"], s["private"])
        except cdn_probe.ProbeError as exc:
            self.error = str(exc)
            return
        with LOCK:
            if self.saved() == s:  # not changed on the page meanwhile
                if not s["kind"]:
                    self.save(s["url"], kind, s["token"], s["private"])
                self.accept(rows)

    def accept(self, rows, fresh=True):
        with LOCK:
            self.nodes = {r["id"]: r for r in rows}
            if fresh:
                self.at, self.error = now(), None
            self.match()
            for n in self.store.all("SELECT id,name,probe_id,limit_gb,cut,over FROM nodes"):
                p = self.nodes.get(str(n["probe_id"])) if n["probe_id"] else None
                if p and p["used"] is not None:
                    spent = rules.used_up(p["used"], p["limit"] or (n["limit_gb"] or 0) * 2**30, read_cut(n["cut"]))
                    state = (p["reset"] or "-") if spent else ""
                    if state != (n["over"] or ""):
                        self.store.run("UPDATE nodes SET over=? WHERE id=?", state, n["id"])
                    if bool(state) != bool(n["over"]):
                        self.store.event("探针", f"节点 {n['name']} 流量用到了设定值，不再分配访问" if state else f"节点 {n['name']} 流量已恢复，可以重新使用")

    def match(self):
        """Link machines that are certainly the same one. A name alone is not enough for that."""
        nodes = self.store.all("SELECT id,name,stats,last_seen,probe_id FROM nodes")
        taken = {str(n["probe_id"]) for n in nodes if n["probe_id"]}
        for n in nodes:
            p = None if n["probe_id"] is not None else self.same(n, self.nodes.values())
            if p and p["id"] not in taken:
                taken.add(p["id"])
                self.store.run("UPDATE nodes SET probe_id=?, over='' WHERE id=?", p["id"], n["id"])
                self.store.event("探针", f"节点 {n['name']} 自动关联到 {p['name']}")

    @staticmethod
    def same(node, rows):
        s = json.loads(node["stats"] or "{}")
        if not s.get("uptime") or not s.get("mem_total") or (node["last_seen"] or 0) < now() - OFFLINE_AFTER:
            return None
        return cdn_probe.same_machine(rows, s["mem_total"], node["last_seen"] - s["uptime"])

    def guess(self, rows, keep):
        """What to preselect on the page: {node: {id, by}}. A name match is only a suggestion the user confirms by saving."""
        nodes, ids, out = self.store.all("SELECT id,name,stats,last_seen,probe_id FROM nodes ORDER BY id"), {r["id"] for r in rows}, {}
        for by in ("saved", "same", "name"):
            free = [r for r in rows if r["id"] not in {o["id"] for o in out.values()}]
            found = {}
            for n in nodes:
                if n["id"] in out:
                    continue
                if n["probe_id"] == 0:
                    out[n["id"]] = {"id": "0", "by": "saved"}
                elif by == "saved":
                    if keep and n["probe_id"] and str(n["probe_id"]) in ids:
                        out[n["id"]] = {"id": str(n["probe_id"]), "by": by}
                elif p := self.same(n, free) if by == "same" else cdn_probe.by_name(n["name"], free):
                    found.setdefault(p["id"], []).append(n["id"])
            out.update({who[0]: {"id": pid, "by": by} for pid, who in found.items() if len(who) == 1})
        return out

    def view(self, probe_id):
        p = self.nodes.get(str(probe_id)) if probe_id and self.at > now() - self.STALE else None
        return p and {**{k: v for k, v in p.items() if k not in ("mem", "boot")}, "at": self.at,
                      "left": max(0, p["limit"] - p["used"]) if p["limit"] and p["used"] is not None else None}

    def run(self):
        while True:
            try:
                self.fetch()
            except sqlite3.Error as exc:
                print("probe:", exc, flush=True)
            time.sleep(self.EVERY)


def read_cut(value):
    """Stored as "90%" or "800GB"."""
    m = re.fullmatch(r"(\d+)(%|GB)", value or "")
    return {"n": int(m[1]), "unit": m[2]} if m else dict(rules.CUT)


def clean_cut(raw):
    n, unit = raw.get("n"), raw.get("unit")
    if n in ("", None):
        return "90%"
    if unit not in ("%", "GB"):
        raise ApiError(400, "切走流量的单位不对")
    return f"{c.clean_int(n, 1, 100 if unit == '%' else 10**6, '切走流量')}{unit}"


# ---------- business logic ----------
class Panel:
    def __init__(self, store):
        self.s, self.dns, self.limiter, self.probe = store, Dns(store), Limiter(), Probe(store)

    # sites
    def site(self, domain):
        rows = self.s.sites("domain=?", domain)
        if not rows:
            raise ApiError(404, "没有这个域名")
        return rows[0]

    def save_site(self, raw, actor, domain=None):
        with LOCK:
            old = self.site(domain) if domain else None
            merged = {**(old or {}), **{k: raw[k] for k in SITE_FIELDS if k in raw and k != "cache_version"}}
            before = old["options"] if old else c.clean_options({})
            if "options" in raw:
                if not isinstance(raw["options"], dict):
                    raise ApiError(400, "设置格式不对")
                merged["options"] = {**before, **raw["options"], "dev_until": before["dev_until"]}
            if old:
                merged["domain"] = domain
            site = c.clean_site({k: v for k, v in merged.items() if k in SITE_FIELDS})
            if not old and self.s.one("SELECT 1 FROM sites WHERE domain=?", site["domain"]):
                raise ApiError(409, "这个域名已经添加过了")
            if PUBLIC_URL and site["domain"] == urlsplit(PUBLIC_URL).hostname:
                raise ApiError(400, "不能把面板自己的域名加进来")
            origins = [(site["origin_host"], site["origin_port"])] + [(x["host"], x["port"]) for x in site["options"]["origins"]]
            if len(set(origins)) < len(origins):
                raise ApiError(400, "源站地址重复了")
            for host in {h for h, _ in origins}:
                ips = [host] if re.fullmatch(r"[0-9.]+", host) else self.dns.lookup(host)
                if not ips:
                    raise ApiError(400, f"源站域名 {host} 解析不到 IP，请检查拼写")
                for ip in ips:
                    c.clean_origin_host(ip)
                if self.s.one(f"SELECT 1 FROM nodes WHERE ip IN ({','.join('?' * len(ips))})", *ips):
                    raise ApiError(400, "源站不能是 CDN 节点自己，否则会循环访问")
            values = [json.dumps(v) if isinstance(v, dict) else int(v) if isinstance(v, bool) else v for v in (site[k] for k in SITE_FIELDS)]
            self.s.run(f"INSERT OR REPLACE INTO sites({','.join(SITE_FIELDS)},created) VALUES({','.join('?' * (len(SITE_FIELDS) + 1))})",
                       *values, old["created"] if old else now())
            self.s.bump()
            changed = list(dict.fromkeys(OPTION_NAMES[k] for k in before if before[k] != site["options"][k]))
            self.s.event(actor, f"{'修改' if old else '添加'}域名 {site['domain']}" + (f"（{'、'.join(changed)}）" if changed else ""))
        self.dns.wake.set()
        return site

    def delete_site(self, domain, actor):
        with LOCK:
            self.site(domain)
            self.s.run("DELETE FROM sites WHERE domain=?", domain)
            for table in ("certs", "jobs", "requests"):
                self.s.run(f"DELETE FROM {table} WHERE domain=?", domain)
            self.s.bump()
            self.s.event(actor, f"删除域名 {domain}")

    def purge(self, domain, actor):
        with LOCK:
            self.site(domain)
            self.s.run("UPDATE sites SET cache_version=cache_version+1 WHERE domain=?", domain)
            self.s.run("INSERT INTO jobs(ts,domain,kind,paths,done) VALUES(?,?,'all','[]','{}')", now(), domain)
            self.s.bump()
            self.s.event(actor, f"清除全部缓存 {domain}")

    def add_job(self, domain, raw, actor):
        """Clear single addresses or a directory, or fetch addresses in advance."""
        kind, paths = raw.get("kind"), raw.get("paths")
        if kind not in ("url", "prefix", "warm"):
            raise ApiError(400, "操作类型不对")
        self.site(domain)

        def item(v):
            v = re.sub(rf"^https?://{re.escape(domain)}(?=/|$)", "", v, flags=re.I) or "/"
            v = v.split("#")[0]
            if not v.startswith("/") or len(v) > 1000 or re.search(r"[\x00-\x20\x7f]", v):
                raise ApiError(400, f"网址不对：{v[:60]}（要属于 {domain}，或以 / 开头）")
            if kind == "prefix":
                v = v.split("?")[0]
                if v == "/":
                    raise ApiError(400, "要清除整个网站，请用“清除全部缓存”")
            return v
        paths = c.clean_list(paths, item, 50, "网址")
        if not paths:
            raise ApiError(400, "请至少填一个网址")
        name = {"url": "按网址清除缓存", "prefix": "按目录清除缓存", "warm": "预热"}[kind]
        self.s.run("INSERT INTO jobs(ts,domain,kind,paths,done) VALUES(?,?,?,?,'{}')", now(), domain, kind, json.dumps(paths))
        self.s.event(actor, f"{name} {domain}（{len(paths)} 条）")

    def jobs(self, domain):
        self.site(domain)
        nodes = {str(n["id"]): n for n in self.s.all("SELECT * FROM nodes")}
        return [{"ts": j["ts"], "kind": j["kind"], "paths": json.loads(j["paths"]),
                 "done": [{"node": nodes[i]["name"], **r} for i, r in json.loads(j["done"]).items() if i in nodes],
                 "waiting": [] if j["kind"] == "all" else [n["name"] for i, n in nodes.items() if n["token_hash"] and n["created"] <= j["ts"] and i not in json.loads(j["done"])]}
                for j in self.s.all("SELECT * FROM jobs WHERE domain=? ORDER BY id DESC LIMIT 20", domain)]

    def dev_mode(self, domain, on, actor):
        with LOCK:
            options = {**self.site(domain)["options"], "dev_until": now() + 3 * 3600 if on else 0}
            self.s.run("UPDATE sites SET options=? WHERE domain=?", json.dumps(options), domain)
            self.s.bump()
            self.s.event(actor, f"{'开启' if on else '关闭'}开发模式 {domain}")

    # nodes
    def node(self, node_id):
        row = self.s.one("SELECT * FROM nodes WHERE id=?", node_id)
        if not row:
            raise ApiError(404, "没有这个节点")
        return row

    @staticmethod
    def label(value, name, required=True):
        value = " ".join(str(value or "").split())
        if (required and not value) or len(value) > 40:
            raise ApiError(400, f"{name}需要 1 到 40 个字")
        return value

    @staticmethod
    def limit(value):
        try:
            value = int(value or 0)
        except (TypeError, ValueError):
            value = -1
        if not 0 <= value <= 10**6:
            raise ApiError(400, "每月流量请填 0 到 1000000 之间的整数")
        return value

    def add_node(self, raw, actor):
        name, region = self.label(raw.get("name"), "名称"), self.label(raw.get("region"), "地区", False)
        limit, cut = self.limit(raw.get("limit_gb")), clean_cut({"n": raw.get("cut_n"), "unit": raw.get("cut_unit")})
        with LOCK:
            ip = self.free_ip(raw.get("ip"))
            first = not self.s.one("SELECT 1 FROM nodes")
            cur = self.s.run("INSERT INTO nodes(name,region,ip,is_primary,created,limit_gb,cut) VALUES(?,?,?,?,?,?,?)",
                             name, region, ip, int(first), now(), limit, cut)
            self.s.bump()
            self.s.event(actor, f"添加节点 {name}（{ip}）")
            return self.join_code(cur.lastrowid, actor, quiet=True)

    def free_ip(self, raw):
        ip = c.clean_ip(raw)
        if self.s.one("SELECT 1 FROM nodes WHERE ip=?", ip):
            raise ApiError(409, "这个 IP 已经是节点了")
        if any(ip in [s["origin_host"]] + [x["host"] for x in s["options"]["origins"]] for s in self.s.sites()):
            raise ApiError(400, "这个 IP 是某个网站的源站，不能同时当节点")
        return ip

    def join_code(self, node_id, actor, quiet=False):
        node, code = self.node(node_id), secrets.token_urlsafe(24)
        self.s.run("UPDATE nodes SET join_hash=?, join_expires=? WHERE id=?", sha(code), now() + 3600, node_id)
        if not quiet:
            self.s.event(actor, f"重新生成节点 {node['name']} 的接入命令")
        base = PUBLIC_URL or "https://面板网址"
        return {"id": node_id, "code": code, "command": f"curl -fsSL {base}/install.sh | bash -s -- {code}"}

    def edit_node(self, node_id, raw, actor):
        with LOCK:
            node = self.node(node_id)
            name = self.label(raw.get("name", node["name"]), "名称")
            region = self.label(raw.get("region", node["region"]), "地区", False)
            limit, probe = self.limit(raw.get("limit_gb", node["limit_gb"])), node["probe_id"]
            cut = clean_cut({"n": raw["cut_n"], "unit": raw.get("cut_unit")}) if "cut_n" in raw else node["cut"]
            if "probe_id" in raw:
                probe = self.pick_probe(raw["probe_id"], self.probe.nodes, node)
                if probe and self.s.one("SELECT 1 FROM nodes WHERE CAST(probe_id AS TEXT)=? AND id<>?", str(probe), node_id):
                    raise ApiError(409, "探针里的这台机器已经关联了别的节点")
            ip = node["ip"] if raw.get("ip", node["ip"]) == node["ip"] else self.free_ip(raw["ip"])
            self.s.run("UPDATE nodes SET name=?, region=?, limit_gb=?, probe_id=?, cut=?, ip=?, over=? WHERE id=?", name, region, limit, probe, cut, ip,
                       node["over"] if str(probe) == str(node["probe_id"]) else "", node_id)
            if ip != node["ip"]:  # another line, so the old measurements say nothing about it
                self.s.run("DELETE FROM quality WHERE node=?", node_id)
                self.s.bump()
            self.s.event(actor, f"修改节点 {name}" + (f"（IP 从 {node['ip']} 换成 {ip}）" if ip != node["ip"] else ""))
            if self.probe.nodes:
                self.probe.accept(self.probe.nodes.values(), fresh=False)

    @staticmethod
    def pick_probe(value, rows, node):
        """'' = find it automatically (NULL), '0' = none, otherwise an entry the monitor really has."""
        value = str(value if value is not None else "")
        if value in ("", "0"):
            return None if not value else 0
        if value not in rows and value != str(node["probe_id"]):
            raise ApiError(400, "探针里没有这台机器")
        return value

    # the user's own server monitor
    def probe_info(self):
        s, pr = self.probe.saved(), self.probe
        return {"url": s["url"], "kind": cdn_probe.KINDS.get(s["kind"], ""), "token_set": bool(s["token"]), "at": pr.at, "error": pr.error,
                "nodes": [self.probe_row(r) for r in pr.nodes.values()], "guess": pr.guess(list(pr.nodes.values()), True)}

    @staticmethod
    def probe_row(r):
        return {k: r[k] for k in ("id", "name", "used", "limit", "mode", "cycle", "reset", "expires", "expires_in", "online")}

    def probe_target(self, raw):
        """A saved key only ever goes back to the address it was saved for."""
        old, url = self.probe.saved(), cdn_probe.clean_url(raw.get("url"))
        same, typed = url == old["url"], cdn_probe.clean_token(raw.get("token"), url)
        return {"url": url, "token": typed or (old["token"] if same else ""), "private": DEV or (same and old["private"])}, same, same and not typed

    def probe_read(self, raw):
        target, same, _ = self.probe_target(raw)
        kind, rows = cdn_probe.read(**target)
        return {"url": target["url"], "kind": cdn_probe.KINDS[kind], "token_set": bool(target["token"]), "nodes": [self.probe_row(r) for r in rows], "guess": self.probe.guess(rows, same)}

    def probe_save(self, raw, actor):
        target, same, unchanged = self.probe_target(raw)
        links, cuts = raw.get("links") or {}, {int(k): clean_cut(v) for k, v in (raw.get("cuts") or {}).items()}
        if unchanged and self.probe.nodes:  # only links or limits changed: works even while the monitor is down
            kind, rows, fresh = self.probe.saved()["kind"], list(self.probe.nodes.values()), False
        else:
            (kind, rows), fresh = cdn_probe.read(**target), True
        with LOCK:
            by_id, chosen = {r["id"]: r for r in rows}, {}
            for n in self.s.all("SELECT * FROM nodes"):
                was = n["probe_id"] if same or n["probe_id"] == 0 else None
                chosen[n["id"]] = self.pick_probe(links[str(n["id"])], by_id, {"probe_id": was}) if str(n["id"]) in links else was
            used = [str(v) for v in chosen.values() if v]
            if len(set(used)) < len(used):
                raise ApiError(409, "探针里的同一台机器不能对应两个节点")
            self.probe.save(kind=kind or "", **target)
            for node_id, probe_id in chosen.items():
                self.s.run("UPDATE nodes SET over=CASE WHEN probe_id IS ? THEN over ELSE '' END, probe_id=?, cut=coalesce(?,cut) WHERE id=?", probe_id, probe_id, cuts.get(node_id), node_id)
            self.probe.accept(rows, fresh)
            self.s.event(actor, f"{'修改' if same else '接入'}探针 {urlsplit(target['url']).netloc}（{cdn_probe.KINDS.get(kind, '')}）")

    def probe_off(self, actor):
        with LOCK:
            self.probe.save()
            self.s.run("UPDATE nodes SET probe_id=CASE WHEN probe_id=0 THEN 0 END, over=''")
            self.probe.nodes, self.probe.at, self.probe.error = {}, 0, None
            self.s.event(actor, "停用探针")

    def make_primary(self, node_id, actor):
        with LOCK:
            node = self.node(node_id)
            if not self.online(node):
                raise ApiError(400, "节点不在线，不能设为主节点")
            self.s.run("UPDATE nodes SET is_primary=(id=?)", node_id)
            self.s.bump()
            self.s.event(actor, f"把 {node['name']} 设为主节点")

    def delete_node(self, node_id, actor):
        with LOCK:
            node = self.node(node_id)
            if node["is_primary"] and self.s.one("SELECT 1 FROM nodes WHERE id<>?", node_id):
                raise ApiError(400, "请先把另一台设为主节点，再删除这台")
            self.s.run("DELETE FROM nodes WHERE id=?", node_id)
            self.s.run("DELETE FROM quality WHERE node=?", node_id)
            if self.s.one("SELECT count(*) n FROM nodes")["n"] < 2:
                self.s.run("DELETE FROM certs")
            self.s.bump()
            self.s.event(actor, f"删除节点 {node['name']}（{node['ip']}）")

    @staticmethod
    def online(node):
        return bool(node["token_hash"]) and now() - (node["last_seen"] or 0) < OFFLINE_AFTER

    # node protocol
    def join(self, code):
        with LOCK:
            node = self.s.one("SELECT * FROM nodes WHERE join_hash=? AND join_expires>?", sha(str(code)), now())
            if not node:
                raise ApiError(403, "接入码无效或已过期，请在面板重新生成")
            token = secrets.token_urlsafe(32)
            self.s.run("UPDATE nodes SET token_hash=?, join_hash=NULL, last_batch=NULL WHERE id=?", sha(token), node["id"])
            self.s.event(node["name"], "节点接入成功")
            return {"token": token, "name": node["name"]}

    def sync(self, token, body):
        with LOCK:
            node = self.s.one("SELECT * FROM nodes WHERE token_hash=?", sha(token)) if token else None
            if not node:
                raise ApiError(401, "节点凭证无效")
            if not self.online(node):
                self.s.event(node["name"], "节点上线")
            self.s.db.execute("BEGIN")
            try:
                resp = self._sync(node, body)
                self.s.db.execute("COMMIT")
                return resp
            except BaseException:
                self.s.db.execute("ROLLBACK")
                raise

    def _sync(self, node, body):
        sites = self.s.sites("enabled=1")
        names = {s["domain"] for s in sites}
        known = {s["domain"] for s in self.s.all("SELECT domain FROM sites")}
        nodes = self.s.all("SELECT * FROM nodes")
        batch = body.get("batch")
        if batch and batch["id"] != node["last_batch"]:
            self._traffic(node["id"], batch, known)
            self.s.run("UPDATE nodes SET last_batch=? WHERE id=?", str(batch["id"])[:64], node["id"])
        certs = {d: {"fp": str(i["fp"])[:64], "expires": int(i["expires"])}
                 for d, i in body.get("certs", {}).items() if d in known}
        health = {d: {k: v for k, v in h.items() if k in ("code", "ms", "error", "at", "list")}
                  for d, h in body.get("health", {}).items() if d in known}
        error = str(body["error"])[:500] if body.get("error") else None
        if error and error != node["error"]:
            self.s.event(node["name"], "配置未生效：" + error[:200])
        self.s.run("UPDATE nodes SET last_seen=?, applied=?, error=?, stats=?, health=?, certs=?, cert_errors=? WHERE id=?",
                   now(), str(body.get("applied")), error, json.dumps(body.get("stats", {})), json.dumps(health),
                   json.dumps(certs), json.dumps({d: str(e)[:200] for d, e in body.get("cert_errors", {}).items() if d in known}),
                   node["id"])
        primary = next((n for n in nodes if n["is_primary"]), None)
        resp = {"version": self.s.get("version", "0"), "sites": [{k: s[k] for k in SITE_FIELDS} for s in sites],
                "acme_proxy": None if node["is_primary"] else primary["ip"]}
        self._job_results(node, body.get("jobs") or {})
        resp["jobs"] = [{"id": j["id"], "domain": j["domain"], "kind": j["kind"], "paths": json.loads(j["paths"])} for j in
                        self.s.all("SELECT * FROM jobs WHERE kind<>'all' AND ts>=? AND ts>? ORDER BY id", node["created"], now() - 14 * 86400)
                        if str(node["id"]) not in json.loads(j["done"])][:20]
        stored = {r["domain"]: r for r in self.s.all("SELECT * FROM certs")}
        if node["is_primary"]:
            for d, pair in body.get("cert_files", {}).items():
                if d in names and d in certs and len(nodes) > 1:
                    full, key = str(pair["fullchain"]), str(pair["privkey"])
                    if sha(full) == certs[d]["fp"]:
                        self.s.run("INSERT OR REPLACE INTO certs VALUES(?,?,?,?)", d, certs[d]["fp"], full, key)
                        stored[d] = {"fp": certs[d]["fp"]}
            if len(nodes) > 1:
                resp["want_certs"] = [d for d in names if d in certs and
                                      (d not in stored or stored[d]["fp"] != certs[d]["fp"])]
            ips = {n["ip"] for n in nodes}
            # ask for a certificate only once DNS really points here, to stay clear of issuance limits
            resp["issue"] = [d for d in names if (d not in certs or certs[d]["expires"] < now() + 20 * 86400)
                             and self.dns.result.get(d) and set(self.dns.result[d]) <= ips]
        else:
            resp["certs"] = {d: {"fullchain": r["fullchain"], "privkey": r["privkey"]} for d, r in stored.items()
                             if d in names and certs.get(d, {}).get("fp") != r["fp"]}
        return resp

    def _job_results(self, node, results):
        for job_id, r in results.items():
            job = self.s.one("SELECT done FROM jobs WHERE id=?", int(job_id))
            if job:
                row = {"n": max(0, int(r["n"])), **({"error": str(r["error"])[:200]} if r.get("error") else {})}
                self.s.run("UPDATE jobs SET done=? WHERE id=?", json.dumps({**json.loads(job["done"]), str(node["id"]): row}), int(job_id))

    def _requests(self, node_id, rows, known):
        out = []
        for r in rows[:5000]:
            try:
                ts, domain, ip, method, path, query, status, size, ms, cache, ref, ua, act, blocked, proto = r
                ts, status = float(ts), int(status)
                if domain not in known or not now() - KEEP_LOGS < ts < now() + 3600:
                    continue
                path, ua = str(path)[:400], str(ua)[:300]
                page = method == "GET" and status < 400 and status != 101 and not NOT_PAGE.search(path)
                out.append((ts, node_id, domain, str(ip)[:45], str(method)[:10], path, str(query)[:400], status, max(0, int(size)), max(0, int(ms)),
                            str(cache)[:12], str(ref)[:300], ua, str(act)[:20], int(bool(blocked)), str(proto)[:10], int(bool(BOT.search(ua))), int(page)))
            except (TypeError, ValueError):
                continue
        self.s.db.executemany("INSERT INTO requests(ts,node,domain,ip,method,path,query,status,bytes,ms,cache,ref,ua,act,blocked,proto,bot,page) "
                              f"VALUES({','.join('?' * 18)})", out)

    def _traffic(self, node_id, batch, known):
        self._requests(node_id, batch.get("rows") or [], known)

        def sane(ts):
            ts = int(ts)
            return ts % 3600 == 0 and now() - 40 * 86400 < ts < now() + 7200
        for key, row in batch.get("sites", {}).items():
            domain, ts = key.rsplit("|", 1)
            if domain in known and sane(ts):
                self.s.run("INSERT INTO traffic VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(ts,node,domain) DO UPDATE SET "
                           "req=req+excluded.req, bytes=bytes+excluded.bytes, hits=hits+excluded.hits, "
                           "hit_bytes=hit_bytes+excluded.hit_bytes, e4=e4+excluded.e4, e5=e5+excluded.e5",
                           int(ts), node_id, domain, *[max(0, int(v)) for v in row])
        for ts, row in batch.get("net", {}).items():
            if sane(ts):
                self.s.run("INSERT INTO net VALUES(?,?,?,?) ON CONFLICT(ts,node) DO UPDATE SET rx=rx+excluded.rx, "
                           "tx=tx+excluded.tx", int(ts), node_id, *[max(0, int(v)) for v in row])

        targets = {f"{isp}/{ip}" for isp, ips in c.PING_TARGETS.items() for ip in ips} | {"o:" + d for d in known}
        for key, row in batch.get("quality", {}).items():
            target, ts = key.rsplit("|", 1)
            sent, recv, ms = (max(0, int(v)) for v in row)
            if target in targets and sane(ts) and recv <= sent:
                self.s.run("INSERT INTO quality VALUES(?,?,?,?,?,?) ON CONFLICT(ts,node,target) DO UPDATE SET "
                           "sent=sent+excluded.sent, recv=recv+excluded.recv, ms=ms+excluded.ms", int(ts), node_id, target, sent, recv, ms)

    # read side
    def nodes_view(self):
        version, out, today = self.s.get("version", "0"), [], cdn_probe.date(now())
        # month boundaries in Beijing time
        t = time.gmtime(now() + 28800)
        month = calendar.timegm((t.tm_year, t.tm_mon, 1, 0, 0, 0)) - 28800
        quality = rules.quality(self.s.all("SELECT * FROM quality WHERE ts>?", now() - rules.WINDOW), now())
        for n in self.s.all("SELECT * FROM nodes ORDER BY is_primary DESC, id"):
            net = self.s.one("SELECT coalesce(sum(rx),0) rx, coalesce(sum(tx),0) tx FROM net WHERE node=? AND ts>=?", n["id"], month)
            joined = bool(n["token_hash"])
            out.append({**{k: n[k] for k in ("id", "name", "region", "ip", "last_seen", "error", "limit_gb")}, "probe": self.probe.view(n["probe_id"]),
                        "probe_id": None if n["probe_id"] is None else str(n["probe_id"]), "cut": read_cut(n["cut"]), "over": bool(n["over"]) and (n["over"] == "-" or n["over"] > today),
                        "primary": bool(n["is_primary"]), "joined": joined, "online": self.online(n),
                        "synced": n["applied"] == version, "stats": json.loads(n["stats"] or "{}"),
                        "quality": quality.get(n["id"]), "month": net, "health": json.loads(n["health"] or "{}"), "certs": json.loads(n["certs"] or "{}"),
                        "cert_errors": json.loads(n["cert_errors"] or "{}")})
            out[-1]["spent"] = rules.over_limit(out[-1])
        return out

    def overview(self, span, domain=None):
        hours = {"24h": 24, "7d": 168, "30d": 720}.get(span)
        if not hours:
            raise ApiError(400, "时间范围不对")
        step = 3600 if hours <= 168 else 86400
        offset = 28800 if step == 86400 else 0
        start = now() // 3600 * 3600 - (hours - 1) * 3600
        start = (start + offset) // step * step - offset
        cols = "sum(req) req, sum(bytes) bytes, sum(hits) hits, sum(hit_bytes) hit_bytes, sum(e4) e4, sum(e5) e5"
        where, args = "ts>=?", [start]
        if domain:
            self.site(domain)
            where, args = where + " AND domain=?", args + [domain]
        rows = {r["t"]: r for r in self.s.all(
            f"SELECT (ts+{offset})/{step}*{step}-{offset} t, {cols} FROM traffic WHERE {where} GROUP BY t", *args)}
        empty = dict(req=0, bytes=0, hits=0, hit_bytes=0, e4=0, e5=0)
        series = [rows.get(t) or {"t": t, **empty} for t in range(start, now() + 1, step)]
        nodes = self.nodes_view()
        ips = {n["ip"] for n in nodes}
        per = {r["domain"]: r for r in self.s.all(f"SELECT domain, {cols} FROM traffic WHERE ts>=? GROUP BY domain", start)}
        sites = []
        for s in self.s.sites():
            d = s["domain"]
            found = self.dns.result.get(d)
            dns = "unknown" if found is None else "none" if not found else "ok" if set(found) <= ips else \
                "partial" if set(found) & ips else "other"
            certs = [n["certs"][d]["expires"] for n in nodes if n["joined"] and d in n["certs"]]
            sites.append({**{k: s[k] for k in SITE_FIELDS}, "enabled": bool(s["enabled"]), "buffering": bool(s["buffering"]),
                          "dns": dns, "dns_ips": found or [],
                          "plan": rules.plan(d, found, nodes) if s["enabled"] and found is not None else None, "cert_expires": min(certs) if certs else None,
                          "cert_error": next((n["cert_errors"][d] for n in nodes if d in n["cert_errors"]), None),
                          "health": [{"node": n["name"], **n["health"][d]} for n in nodes if n["online"] and d in n["health"]],
                          "traffic": {k: v for k, v in per.get(d, empty).items() if k != "domain"}})
        return {"now": now(), "step": step, "series": series, "nodes": nodes, "sites": sites,
                "probe": {"on": bool(self.s.get("probe_url")), "at": self.probe.at, "error": self.probe.error, "kind": cdn_probe.KINDS.get(self.probe.saved()["kind"], "探针"),
                          "list": [{"id": p["id"], "name": p["name"]} for p in self.probe.nodes.values()]}}

    def logs(self, domain, q):
        """Single requests, newest first."""
        self.site(domain)
        where, args = ["domain=?", "ts>?"], [domain, now() - 60 * c.clean_int(q.get("minutes", 60), 1, 10080, "时间")]
        for key, col in (("ip", "ip=?"), ("method", "method=?"), ("cache", "cache=?")):
            if q.get(key):
                where, args = where + [col], args + [q[key].strip()]
        if q.get("path"):
            where, args = where + ["instr(lower(path||'?'||query),lower(?))"], args + [q["path"].strip()]
        if q.get("status"):
            if re.fullmatch(r"[1-5]xx", q["status"]):
                where, args = where + ["status/100=?"], args + [int(q["status"][0])]
            else:
                where, args = where + ["status=?"], args + [c.clean_int(q["status"], 100, 999, "状态码")]
        if q.get("act") in ("blocked", "logged", "bot", "human"):
            where.append({"blocked": "blocked=1", "logged": "act<>'' AND blocked=0", "bot": "bot=1", "human": "bot=0"}[q["act"]])
        skip = c.clean_int(q.get("skip", 0), 0, 100000, "页数")
        with self.s.reader() as read:
            rows = read(f"SELECT *, (SELECT name FROM nodes WHERE nodes.id=requests.node) node_name FROM requests WHERE {' AND '.join(where)} "
                        "ORDER BY ts DESC, id DESC LIMIT 101 OFFSET ?", *args, skip)
        return {"rows": [{k: v for k, v in r.items() if k not in ("domain", "page", "node")} for r in rows[:100]], "more": len(rows) > 100}

    def stats(self, domain, span):
        """Visitors, popular pages and refused requests, from the request log."""
        hours = {"24h": 24, "7d": 168}.get(span)
        if not hours:
            raise ApiError(400, "时间范围不对")
        self.site(domain)
        start = now() // 3600 * 3600 - (hours - 1) * 3600
        base, args = "FROM requests WHERE domain=? AND ts>=?", (domain, start)
        with self.s.reader() as read:
            total = read("SELECT count(*) req, coalesce(sum(bytes),0) bytes, coalesce(sum(blocked),0) blocked, coalesce(sum(act<>'' AND blocked=0),0) logged, "
                         f"coalesce(sum(bot),0) bots, coalesce(sum(page AND NOT bot),0) pv, count(DISTINCT CASE WHEN page AND NOT bot THEN ip||ua END) uv, min(ts) since {base}", *args)[0]
            online = read(f"SELECT count(DISTINCT ip||ua) n {base} AND NOT bot AND status<400", domain, now() - 300)[0]["n"]
            hourly = {r["t"]: r for r in read(f"SELECT cast(ts/3600 AS INT)*3600 t, sum(NOT bot) a, sum(bot) b {base} GROUP BY t", *args)}
            top = lambda key, cond, n=10, extra="": read(f"SELECT {key} k, count(*) n, count(DISTINCT ip) ips{extra} {base} AND {cond} GROUP BY k ORDER BY n DESC, k LIMIT {n}", *args)
            agents = read(f"SELECT ua, count(*) n, count(DISTINCT ip) ips {base} AND NOT bot GROUP BY ua ORDER BY n DESC LIMIT 5000", *args)
            refs = read(f"SELECT ref, count(*) n {base} AND page AND NOT bot GROUP BY ref ORDER BY n DESC LIMIT 5000", *args)
            out = {**total, "online": online, "hours": hours, "series": [hourly.get(t) or {"t": t, "a": 0, "b": 0} for t in range(start, now() + 1, 3600)],
                   "pages": top("path", "page AND NOT bot"), "errors": top("status||' '||path", "status>=400 AND blocked=0"),
                   "ips": top("ip", "1", 15, ", sum(blocked) blocked, sum(status>=400) bad, max(ua) ua, max(bot) bot"),
                   "acts": top("act||CASE WHEN blocked THEN '|1' ELSE '|0' END", "act<>''"),
                   "bot_uas": top("ua", "bot"), "status": top("status/100", "1")}
        browsers, devices, sources = {}, {}, {}
        for r in agents:
            u = r["ua"]
            b = next((n for k, n in (("MicroMessenger", "微信"), ("Edg", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"), ("SamsungBrowser", "三星浏览器"),
                                     ("Chrome/", "Chrome"), ("CriOS/", "Chrome"), ("Safari/", "Safari")) if k in u), "其他")
            m = "平板" if "iPad" in u else "手机" if re.search("Mobile|Android|iPhone", u) else "电脑" if re.search("Windows|Macintosh|X11|CrOS", u) else "其他"
            browsers[b], devices[m] = browsers.get(b, 0) + r["n"], devices.get(m, 0) + r["n"]
        for r in refs:
            m = re.match(r"https?://(?:www\.)?([^/:?#]+)", r["ref"], re.I)
            host = m[1].lower() if m else ""
            if host != re.sub(r"^www\.", "", domain):
                sources[host or "直接访问"] = sources.get(host or "直接访问", 0) + r["n"]
        rank = lambda d: [{"k": k, "n": n} for k, n in sorted(d.items(), key=lambda x: -x[1])[:10]]
        return {**out, "browsers": rank(browsers), "devices": rank(devices), "refs": rank(sources), "now": now(), "keep_days": KEEP_LOGS // 86400}


# ---------- HTTP ----------
STATIC = {"/": ("web/index.html", "text/html"), "/app.js": ("web/app.js", "text/javascript"),
          "/style.css": ("web/style.css", "text/css"), "/icon.svg": ("web/icon.svg", "image/svg+xml"),
          "/cdn_agent.py": ("cdn_agent.py", "text/plain"), "/cdn_common.py": ("cdn_common.py", "text/plain"),
          "/cdn-panel.sh": ("install.sh", "text/plain")}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


class Handler(BaseHTTPRequestHandler):
    protocol_version, server_version, sys_version, timeout = "HTTP/1.1", "cdn-panel", "", 30
    panel = None

    def log_message(self, *args):
        pass

    def send(self, status, body, ctype="application/json", headers=()):
        data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
        self.send_response(status)
        base = [("Content-Type", ctype + "; charset=utf-8"), ("Content-Length", str(len(data))), ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"), ("X-Frame-Options", "DENY"),
                ("Content-Security-Policy", CSP)]
        for k, v in base + list(headers):
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def ip(self):
        # only the reverse proxy can reach this port, and it always sets X-Real-IP itself
        return self.headers.get("X-Real-IP") or self.client_address[0]

    def body(self, limit):
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = -1
        if not 0 <= length <= limit or self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            raise ApiError(413, "请求内容过大")
        raw = self.rfile.read(length)
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            raise ApiError(415, "请求格式不对")
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            raise ApiError(400, "请求格式不对") from None
        if not isinstance(data, dict):
            raise ApiError(400, "请求格式不对")
        return data

    def session(self):
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get("cdn_session")
        except CookieError:
            cookie = None
        if cookie and self.panel.s.one("SELECT 1 FROM sessions WHERE hash=? AND expires>?", sha(cookie.value), now()):
            return cookie.value
        return None

    def cookie(self, value, age):
        secure = "" if DEV else " Secure;"
        return ("Set-Cookie", f"cdn_session={value}; Path=/; HttpOnly;{secure} SameSite=Strict; Max-Age={age}")

    def handle_all(self):
        try:
            url = urlsplit(self.path)
            self.route(url.path, parse_qs(url.query))
        except ApiError as exc:
            self.send(exc.status, {"error": str(exc)})
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            known = type(exc) in (ValueError, cdn_probe.ProbeError) and re.search("[一-龥]", str(exc))
            self.send(400, {"error": str(exc) if known else "提交的内容不完整或格式不对"})
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True
        except Exception as exc:  # keep serving; details go to the journal only
            print("error:", self.command, self.path.split("?")[0], repr(exc), flush=True)
            self.send(500, {"error": "面板内部错误"})

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = handle_all

    def route(self, path, query):
        p, method = self.panel, self.command
        if method in ("GET", "HEAD"):
            if path in STATIC:
                name, ctype = STATIC[path]
                with open(os.path.join(HERE, name), "rb") as f:
                    return self.send(200, f.read(), ctype)
            if path == "/install.sh":
                with open(os.path.join(HERE, "install-node.sh"), encoding="utf-8") as f:
                    return self.send(200, f.read().replace("@PANEL_URL@", PUBLIC_URL).encode(), "text/plain")
            if path == "/healthz":
                return self.send(200, {"ok": True})
        if path == "/api/node/join" and method == "POST":
            data = self.body(4096)
            entry = p.limiter.attempt("join:" + self.ip())
            result = p.join(data.get("code", ""))
            p.limiter.clear(entry[1])
            return self.send(200, result)
        if path == "/api/node/sync" and method == "POST":
            auth = self.headers.get("Authorization", "")
            token = auth[7:] if auth.startswith("Bearer ") else ""
            if not token or not p.s.one("SELECT 1 FROM nodes WHERE token_hash=?", sha(token)):
                self.close_connection = True
                raise ApiError(401, "节点凭证无效")
            return self.send(200, p.sync(token, self.body(8 << 20)))
        if not path.startswith("/api/"):
            raise ApiError(404, "页面不存在")

        if method not in ("GET", "HEAD"):
            origin = self.headers.get("Origin")
            if self.headers.get("X-CDN-Panel") != "1" or (origin and urlsplit(origin).netloc != self.headers.get("Host")):
                self.close_connection = True
                raise ApiError(403, "请求来源不对")
        if path == "/api/login" and method == "POST":
            data = self.body(4096)
            stored = p.s.get("password")
            if not stored:
                raise ApiError(409, "还没有设置密码，请先在服务器上运行 cdnctl passwd")
            ip = self.ip()
            p.limiter.attempt(ip)
            if not check_password(stored, str(data.get("password", ""))):
                raise ApiError(401, "密码不对")
            p.limiter.clear(ip)
            token = secrets.token_urlsafe(32)
            p.s.run("INSERT INTO sessions VALUES(?,?)", sha(token), now() + SESSION_DAYS * 86400)
            p.s.event("管理员", f"登录面板（{ip}）")
            return self.send(200, {"ok": True}, headers=[self.cookie(token, SESSION_DAYS * 86400)])

        session = self.session()
        if not session:
            self.close_connection = True
            raise ApiError(401, "请先登录")
        self.authed(path, method, query, session)

    def authed(self, path, method, query, session):
        p, actor = self.panel, "管理员"
        data = self.body(65536) if method in ("POST", "PUT", "DELETE") else {}
        parts = [unquote(x) for x in path.split("/")[2:]]
        ok = {"ok": True}
        match (method, *parts):
            case ("GET", "overview"):
                domain = query.get("domain", [None])[0]
                return self.send(200, p.overview(query.get("range", ["24h"])[0], domain))
            case ("GET", "events"):
                return self.send(200, p.s.all("SELECT ts,actor,text FROM events ORDER BY id DESC LIMIT 200"))
            case ("POST", "logout"):
                p.s.run("DELETE FROM sessions WHERE hash=?", sha(session))
                return self.send(200, ok, headers=[self.cookie("", 0)])
            case ("POST", "password"):
                p.limiter.attempt(self.ip())
                if not check_password(p.s.get("password"), str(data.get("old", ""))):
                    raise ApiError(403, "当前密码不对")
                p.limiter.clear(self.ip())
                p.s.set("password", hash_password(str(data.get("new", ""))))
                p.s.run("DELETE FROM sessions WHERE hash<>?", sha(session))
                p.s.event(actor, "修改登录密码")
            case ("POST", "sites"):
                p.save_site(data, actor)
            case ("PUT", "sites", domain):
                p.save_site(data, actor, domain)
            case ("DELETE", "sites", domain):
                p.delete_site(domain, actor)
            case ("POST", "sites", domain, "purge"):
                p.purge(domain, actor)
            case ("GET", "sites", domain, "logs"):
                return self.send(200, p.logs(domain, {k: v[0] for k, v in query.items()}))
            case ("GET", "sites", domain, "stats"):
                return self.send(200, p.stats(domain, query.get("range", ["24h"])[0]))
            case ("GET", "sites", domain, "jobs"):
                return self.send(200, p.jobs(domain))
            case ("POST", "sites", domain, "jobs"):
                p.add_job(domain, data, actor)
            case ("POST", "sites", domain, "dev"):
                p.dev_mode(domain, c.clean_bool(data.get("on")), actor)
            case ("GET", "probe"):
                return self.send(200, p.probe_info())
            case ("POST", "probe", "read"):
                return self.send(200, p.probe_read(data))
            case ("PUT", "probe"):
                p.probe_save(data, actor)
            case ("DELETE", "probe"):
                p.probe_off(actor)
            case ("POST", "nodes"):
                return self.send(200, p.add_node(data, actor))
            case ("PUT", "nodes", node_id):
                p.edit_node(int(node_id), data, actor)
            case ("DELETE", "nodes", node_id):
                p.delete_node(int(node_id), actor)
            case ("POST", "nodes", node_id, "code"):
                return self.send(200, p.join_code(int(node_id), actor))
            case ("POST", "nodes", node_id, "primary"):
                p.make_primary(int(node_id), actor)
            case _:
                raise ApiError(404, "接口不存在")
        self.send(200, ok)


def serve():
    store = Store()
    Handler.panel = Panel(store)
    Handler.panel.dns.start()
    Handler.panel.probe.start()
    host, port = LISTEN.rsplit(":", 1)
    ThreadingHTTPServer.request_queue_size = 64
    server = ThreadingHTTPServer((host, int(port)), Handler)
    server.daemon_threads = True
    print("listening on", LISTEN, flush=True)
    server.serve_forever()


USAGE = """cdnctl passwd [-]                 设置网页登录密码（- 表示从标准输入读取）
cdnctl list                       节点和域名一览
cdnctl status                     节点和域名的完整数据（JSON）
cdnctl site-set '<json>'          添加或修改域名
cdnctl site-del <域名>
cdnctl purge <域名> [网址...]     清除全部缓存，或只清除几个网址
cdnctl warm <域名> <网址...>       预热
cdnctl node-add <名称> <IP> [地区] 添加节点，输出接入命令
cdnctl node-code <编号>           重新生成接入命令
cdnctl node-primary <编号>
cdnctl probe <探针网址|off>       从探针读取每台机器的剩余流量"""


def cli(args):
    p, actor = Panel(Store()), "命令行"

    def save(new, ask=False):
        if ask and new != getpass.getpass("再输入一次："):
            raise SystemExit("两次输入不一样，没有修改")
        p.s.set("password", hash_password(new))
        p.s.run("DELETE FROM sessions")
        p.s.event(actor, "设置登录密码")
        print("密码已设置，可以登录了")

    match args:
        case ["passwd"]:
            save(getpass.getpass("新密码（至少 10 位，输入时不显示）："), ask=True)
        case ["passwd", "-"]:
            save(sys.stdin.readline().rstrip("\n"))
        case ["list"]:
            view = p.overview("24h")
            for n in view["nodes"]:
                state = "在线" if n["online"] else "离线" if n["joined"] else "等待接入"
                left = (n["probe"] or {}).get("left")
                print(f"节点  {n['id']}  {n['name']}  {n['ip']}  {state}" + (f"  剩余 {left / 2**30:.0f} GB" if left is not None else "")
                      + ("  主节点" if n["primary"] else "") + (f"  {n['error']}" if n["error"] else ""))
            for s in view["sites"]:
                print(f"域名  {s['domain']}  →  {s['origin_host']}:{s['origin_port']}" + ("" if s["enabled"] else "  已停用"))
        case ["status"]:
            p.dns.result = {s["domain"]: p.dns.lookup(s["domain"]) for s in p.s.all("SELECT domain FROM sites")}
            p.probe.fetch()
            view = p.overview("24h")
            view.pop("series")
            print(json.dumps(view, ensure_ascii=False, indent=1))
        case ["site-set", raw]:
            data = json.loads(raw)
            exists = p.s.one("SELECT 1 FROM sites WHERE domain=?", data.get("domain"))
            print(p.save_site(data, actor, data["domain"] if exists else None))
        case ["site-del", domain]:
            p.delete_site(domain, actor)
        case ["purge", domain]:
            p.purge(domain, actor)
        case ["purge" | "warm" as what, domain, *paths]:
            p.add_job(domain, {"kind": "url" if what == "purge" else "warm", "paths": paths}, actor)
        case ["node-add", name, ip, *region]:
            print(p.add_node({"name": name, "ip": ip, "region": " ".join(region)}, actor)["command"])
        case ["node-code", node_id]:
            print(p.join_code(int(node_id), actor)["command"])
        case ["node-primary", node_id]:
            p.make_primary(int(node_id), actor)
        case ["probe", "off"]:
            p.probe_off(actor)
            print("已停用")
        case ["probe", url]:
            url, private = cdn_probe.clean_url(url), False
            p.probe.fetch()
            before = p.probe.nodes
            try:
                kind, rows = cdn_probe.read(url)
            except cdn_probe.ProbeError:  # someone with root here may also use an internal address
                (kind, rows), private = cdn_probe.read(url, private=True), True
            now_there = {r["id"]: r["name"] for r in rows}
            with LOCK:
                p.probe.save(url, kind, "", private)
                for n in p.s.all("SELECT id, probe_id FROM nodes WHERE probe_id<>0"):  # keep links that still mean the same machine
                    k = str(n["probe_id"])
                    if k not in before or now_there.get(k) != before[k]["name"]:
                        p.s.run("UPDATE nodes SET probe_id=NULL, over='' WHERE id=?", n["id"])
                p.probe.accept(rows)
                p.s.event(actor, f"接入探针 {urlsplit(url).netloc}（{cdn_probe.KINDS[kind]}）")
            print(f"已识别为{cdn_probe.KINDS[kind]}，{len(rows)} 台机器")
        case _:
            print(USAGE)


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) > 1:
        try:
            cli(sys.argv[1:])
        except (ApiError, ValueError) as exc:
            raise SystemExit(str(exc)) from None
    else:
        serve()
