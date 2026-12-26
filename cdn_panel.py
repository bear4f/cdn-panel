#!/usr/bin/env python3
"""CDN control panel: web UI + API + node sync. Python standard library only."""
import base64
import calendar
import getpass
import gzip
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

import cdn_backup
import cdn_certs
import cdn_cf
import cdn_common as c
import cdn_graph
import cdn_health
import cdn_history
import cdn_lists
import cdn_offsite
import cdn_probe
import cdn_rules as rules
import cdn_speed
import cdn_totp
import cdn_visits

HERE = os.path.dirname(os.path.abspath(__file__))
DB = os.environ.get("CDN_DB", "/var/lib/cdn-panel/panel.db")
LISTEN = os.environ.get("CDN_LISTEN", "127.0.0.1:9400")
PUBLIC_URL = os.environ.get("CDN_URL", "").rstrip("/")
DEV = os.environ.get("CDN_DEV") == "1"
UPDATES = os.environ.get("CDN_UPDATES", "/var/lib/cdn-panel-update")  # written by root only: what the update unit is doing
REPO, BRANCH = os.environ.get("CDN_REPO") or "bear4f/cdn-panel", os.environ.get("CDN_BRANCH") or "main"
STARTED = int(time.time())
OFFLINE_AFTER = 90
SESSION_DAYS = 7
LOCK = threading.RLock()
SITE_FIELDS = ("domain", "origin_scheme", "origin_host", "origin_port", "cache_profile", "cache_days",
               "max_upload_mb", "buffering", "enabled", "cache_version", "options")
OPTION_NAMES = {
    "hsts_days": "HSTS", "upgrade_insecure": "自动升级 HTTPS", "ignore_query": "忽略参数", "browser_ttl": "浏览器缓存", "wp_page": "WordPress 网页缓存", "dev_until": "开发模式",
    "ip_allow": "IP 白名单", "ip_deny": "IP 黑名单", "ua_deny": "浏览器标识黑名单", "hotlink": "防盗链", "hotlink_allow": "防盗链",
    "hotlink_empty": "防盗链", "waf": "WAF 防火墙", "waf_skip": "WAF 防火墙", "limits": "限速", "rules": "页面规则", "res_headers": "响应头",
    "req_headers": "请求头", "sec_headers": "安全响应头", "hide_origin": "隐藏源站信息", "host_header": "回源域名", "origin_verify": "源站证书校验",
    "origins": "其他源站", "sticky": "固定源站", "guard": "防刷模式",
    "xmlrpc_off": "登录保护", "login_limit": "登录保护", "geo_mode": "国家和地区", "geo_list": "国家和地区", "geo_act": "国家和地区", "lists": "恶意 IP 名单",
    "err_page": "错误页", "err_title": "错误页", "err_text": "错误页", "err_html": "错误页", "maint": "维护模式", "maint_title": "维护页", "maint_text": "维护页", "maint_html": "维护页",
    "rate_kb": "下载限速", "rate_after": "下载限速", "rate_conn": "下载限速"}
# day_gb: what one machine may send out per day, None = worked out from its monthly allowance; month: stop before the allowance is gone
GUARD = {"on": True, "ban": True, "day_gb": None, "month": True, "allow": []}
GONE = {"del": "已清理 {} 的证书", "kept": "{} 的证书不是面板申请的，或者这台机器上还有别的程序在用，已保留"}
WP_JOBS = (1, 11, 0)  # first version of the node program that caches pages of WordPress
WP_FRESH = (1, 13, 0)  # ... that fetches them again after clearing
FRESH_FOR = 3600  # later than that, visitors have done it
# What an editor sends when something visible changes. The answer 2xx of the API is proof enough that it was allowed.
WP_API = re.compile(r"(/wp-json|(^|&)rest_route=)/(wp/v2/(?!users|settings|search|media|block-renderer|plugins)[a-z_-]+(/[0-9A-Za-z_%/-]+)?|wc/v\d/products(/\d+)?)/?(&|$)")
WP_FORM = re.compile(r"/wp-admin/(post|edit|edit-tags|term|nav-menus|widgets|options|options-[a-z]+|themes|customize|comment|edit-comments|plugins|upload)\.php$")
KEEP_LOGS, MAX_LOGS = 7 * 86400, 500_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY, expires INT);
CREATE TABLE IF NOT EXISTS sites(domain TEXT PRIMARY KEY, origin_scheme TEXT, origin_host TEXT, origin_port INT,
  cache_profile TEXT, cache_days INT, max_upload_mb INT, buffering INT, enabled INT, cache_version INT, created INT, options TEXT);
CREATE TABLE IF NOT EXISTS nodes(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, region TEXT, ip TEXT UNIQUE,
  is_primary INT DEFAULT 0, token_hash TEXT, join_hash TEXT, join_expires INT, last_seen INT DEFAULT 0,
  applied TEXT, error TEXT, stats TEXT, health TEXT, certs TEXT, cert_errors TEXT, last_batch TEXT, created INT);
CREATE TABLE IF NOT EXISTS certs(domain TEXT PRIMARY KEY, fp TEXT, fullchain TEXT, privkey TEXT);
CREATE TABLE IF NOT EXISTS own_certs(domain TEXT PRIMARY KEY, fp TEXT, fullchain TEXT, privkey TEXT, info TEXT, created INT);
CREATE TABLE IF NOT EXISTS cert_asks(domain TEXT PRIMARY KEY, id TEXT, kind TEXT, ts INT, state TEXT, message TEXT, done INT);
CREATE TABLE IF NOT EXISTS gone(domain TEXT, node INT, PRIMARY KEY(domain, node));
CREATE TABLE IF NOT EXISTS traffic(ts INT, node INT, domain TEXT, req INT, bytes INT, hits INT, hit_bytes INT,
  e4 INT, e5 INT, PRIMARY KEY(ts, node, domain));
CREATE TABLE IF NOT EXISTS net(ts INT, node INT, rx INT, tx INT, PRIMARY KEY(ts, node));
CREATE TABLE IF NOT EXISTS quality(ts INT, node INT, target TEXT, sent INT, recv INT, ms INT, PRIMARY KEY(ts, node, target));
CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INT, domain TEXT, kind TEXT, paths TEXT, done TEXT);
CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INT, domain TEXT, actor TEXT, site TEXT, changes TEXT);
CREATE INDEX IF NOT EXISTS history_by_site ON history(domain, id);
CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, node INT, domain TEXT, ip TEXT, method TEXT, path TEXT, query TEXT,
  status INT, bytes INT, ms INT, cache TEXT, ref TEXT, ua TEXT, act TEXT, blocked INT, proto TEXT, bot INT, page INT);
CREATE INDEX IF NOT EXISTS requests_by_site ON requests(domain, ts);
CREATE INDEX IF NOT EXISTS requests_by_time ON requests(ts);
CREATE TABLE IF NOT EXISTS bans(id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT, ts INT, until INT, why TEXT, domain TEXT, node INT);
CREATE INDEX IF NOT EXISTS bans_by_ip ON bans(ip, ts);
CREATE INDEX IF NOT EXISTS bans_by_until ON bans(until);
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
        new = not self.db.execute("SELECT 1 FROM sqlite_master WHERE name='gone'").fetchone()
        self.db.executescript("PRAGMA journal_mode=WAL;" + SCHEMA)
        if new:  # gone: which nodes still have to clear away the certificate of a deleted domain; earlier versions left them all behind
            self.db.execute("INSERT INTO gone SELECT DISTINCT substr(e.text,6), n.id FROM events e, nodes n WHERE e.text LIKE '删除域名 %'")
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
        if not any(r["name"] == "upd" for r in self.db.execute("PRAGMA table_info(nodes)")):
            self.db.execute("ALTER TABLE nodes ADD COLUMN upd TEXT")
        if not any(r["name"] == "options" for r in self.db.execute("PRAGMA table_info(sites)")):
            self.db.execute("ALTER TABLE sites ADD COLUMN options TEXT")

    def all(self, sql, *args):
        with LOCK:
            return [dict(r) for r in self.db.execute(sql, args)]

    country = staticmethod(lambda ip: "ZZ")  # replaced by the panel; usable as cc(ip) in reports

    @contextmanager
    def reader(self):
        """A second connection, so that a long report never holds up the nodes."""
        db = sqlite3.connect(f"file:{quote(self.path)}?mode=ro", uri=True, timeout=15)
        db.row_factory = sqlite3.Row
        db.create_function("cc", 1, self.country, deterministic=True)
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

    def many(self, sql, rows):
        with LOCK:
            self.db.execute("BEGIN")
            try:
                self.db.executemany(sql, rows)
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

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
DNS_WAIT = 900  # longer than the usual lifetime of a record
class Dns(threading.Thread):
    def __init__(self, store):
        super().__init__(daemon=True)
        self.store, self.result, self.extra, self.wake, self.changed = store, {}, {}, threading.Event(), {}

    def lookup(self, domain):
        try:
            return sorted({a[4][0] for a in socket.getaddrinfo(domain, 443, socket.AF_INET, socket.SOCK_STREAM)})
        except OSError:
            return []

    def expect(self, domain, ips):
        """The panel just changed these records; until resolvers have forgotten the old ones, show the new ones."""
        self.changed[domain] = (now(), sorted(ips))

    def view(self, domain):
        """-> (addresses, still waiting for the change to be seen everywhere)"""
        found, (at, want) = self.result.get(domain), self.changed.get(domain) or (0, None)
        if want is None or found is None or found == want or now() - at > DNS_WAIT:
            self.changed.pop(domain, None)
            return found, False
        return want, True

    def run(self):
        while True:
            try:
                domains = [s["domain"] for s in self.store.all("SELECT domain FROM sites")]
                self.result = {d: self.lookup(d) for d in domains}
                hosts = {urlsplit(PUBLIC_URL).hostname} | {h for s in self.store.sites() for h in [s["origin_host"], *(o["host"] for o in s["options"]["origins"])]}
                self.extra = {h: self.lookup(h) for h in hosts if h}
                cutoff = now() - 100 * 86400
                self.store.run("DELETE FROM traffic WHERE ts<?", cutoff)
                self.store.run("DELETE FROM net WHERE ts<?", cutoff)
                self.store.run("DELETE FROM quality WHERE ts<?", now() - 14 * 86400)
                self.store.run("DELETE FROM requests WHERE ts<?", now() - KEEP_LOGS)
                self.store.run("DELETE FROM requests WHERE id<=(SELECT max(id) FROM requests)-?", MAX_LOGS)
                self.store.run("DELETE FROM jobs WHERE ts<?", now() - 30 * 86400)
                self.store.run("DELETE FROM sessions WHERE expires<?", now())
                self.store.run("DELETE FROM bans WHERE until<?", now() - 30 * 86400)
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


# ---------- updates ----------
def node_files():
    files = {}
    for name in ("cdn_agent.py", "cdn_common.py"):
        with open(os.path.join(HERE, name), "rb") as f:
            files[name] = f.read()
    return files


def node_build():
    """What a node with the current program reports about itself."""
    return hashlib.sha256(b"".join(node_files().values())).hexdigest()[:12]


def read_text(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read(4096).strip()
    except (OSError, ValueError):
        return ""


def numbers(version):
    return [int(x) for x in re.findall(r"\d+", version)[:3]]


class Updater:
    """This process may not touch its own program. It leaves an empty request file; a root unit
    that can do nothing but the official update picks it up and reports in UPDATES."""
    CHECK = 1800

    def __init__(self, store):
        self.s, self.latest, self.lock = store, {"at": 0}, threading.Lock()
        self.request = os.path.join(os.path.dirname(store.path) or ".", "update-request")

    def fetch(self, url, accept="*/*"):
        req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "cdn-panel"})
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.read(300).decode("utf-8", "replace").strip()

    def check(self, again=False):
        """The newest version on GitHub, asked for at most every half hour."""
        with self.lock:
            if now() - self.latest["at"] > (60 if again or self.latest.get("error") else self.CHECK):
                try:
                    sha1 = self.fetch(f"https://api.github.com/repos/{REPO}/commits/{BRANCH}", "application/vnd.github.sha")
                    version = self.fetch(f"https://raw.githubusercontent.com/{REPO}/{sha1}/VERSION") if re.fullmatch(r"[0-9a-f]{40}", sha1) else ""
                    if not re.fullmatch(r"\d+(\.\d+){1,2}", version):
                        raise ValueError("GitHub 返回的内容不对")
                    self.latest = {"at": now(), "commit": sha1, "version": version}
                except urllib.error.HTTPError as exc:
                    why = f"看不到 GitHub 仓库 {REPO}，它可能还是私有的" if exc.code == 404 else "GitHub 限制了查询次数，请稍后再试" if exc.code in (403, 429) else f"GitHub 返回 {exc.code}"
                    self.latest = {"at": now(), "error": why}
                except (OSError, ValueError) as exc:
                    self.latest = {"at": now(), "error": str(exc) if re.search("[一-龥]", str(exc)) else "这台服务器现在连不上 GitHub"}
            return self.latest

    def status(self):
        """-> state ('', 'wait', 'applying', 'done', 'failed'), message"""
        try:
            asked = os.stat(self.request).st_mtime
        except OSError:
            asked = 0
        if asked:
            if now() - asked < 120:
                return "wait", "等待服务器开始更新"
            try:
                os.remove(self.request)  # must not start by itself much later
            except OSError:
                return "wait", "等待服务器开始更新"
            return "failed", "服务器没有开始更新，请用 SSH 登录后运行 cdn-panel update"
        try:
            last = json.loads(read_text(f"{UPDATES}/status.json") or "{}")
            state, message, at = str(last.get("state", "")), str(last.get("message", ""))[:300], int(last.get("at", 0))
        except (ValueError, TypeError, AttributeError):
            return "", ""
        if state == "applying" and now() - at > 1800:
            return "failed", "更新中断了，请用 SSH 登录后运行 cdn-panel update"
        return (state, message) if state in ("applying", "done", "failed") else ("", "")

    def view(self, again=False, ask=True):
        state, message = self.status()
        latest, commit = self.check(again) if ask else self.latest, read_text(f"{HERE}/COMMIT")
        new, mine = numbers(latest.get("version", "0")), numbers(c.VERSION)
        return {"version": c.VERSION, "commit": commit, "latest": latest, "state": state, "message": message, "started": STARTED,
                "ready": os.path.exists(f"{UPDATES}/ready"), "older": "commit" in latest and new < mine,
                "available": "commit" in latest and (new > mine or new == mine and bool(commit) and commit != latest["commit"])}

    def start(self, nodes):
        if not os.path.exists(f"{UPDATES}/ready"):
            raise ApiError(409, "请先用 SSH 登录面板服务器，运行一次 cdn-panel update，之后就可以在这里更新")
        if self.status()[0] in ("wait", "applying"):
            raise ApiError(409, "正在更新，请稍等")
        latest = self.check(again=True)
        if latest.get("error"):
            raise ApiError(409, latest["error"])
        if numbers(latest["version"]) < numbers(c.VERSION):
            raise ApiError(409, f"GitHub 上的版本（{latest['version']}）比现在用的（{c.VERSION}）还旧，没有更新")
        self.s.set("update_nodes", "1" if nodes else "")
        with open(self.request, "w"):
            pass


# ---------- business logic ----------


class Panel:
    def __init__(self, store):
        self.s, self.dns, self.limiter, self.probe, self.updater = store, Dns(store), Limiter(), Probe(store), Updater(store)
        self.lists, self.certs, self.graphs = cdn_lists.Lists(store), cdn_certs.Certs(self, ApiError), cdn_graph.Graphs(self, ApiError)
        self.lists.asked = lambda: self.graphs.wants()[1]
        self.history = cdn_history.History(store, OPTION_NAMES)
        self.visits, self.url = cdn_visits.Visits(store), lambda: PUBLIC_URL
        store.country = lambda ip: self.lists.country.find(ip)
        self.cf, self.backup, self.totp_new = cdn_cf.Failover(self), cdn_backup.Backup(self, LOCK), None
        self.offsite, self.health = cdn_offsite.Offsite(self), cdn_health.Health(self)

    # login
    def confirm(self, ip, password):
        """The login password again, before something that could be misused in an open browser."""
        self.limiter.attempt(ip)
        if not check_password(self.s.get("password"), str(password or "")):
            raise ApiError(403, "登录密码不对")
        self.limiter.clear(ip)

    def second(self, given):
        """Checks a code from the app, or a recovery code, which then is used up."""
        given = re.sub(r"[\s-]", "", str(given or ""))
        with LOCK:
            if re.fullmatch(r"[0-9]{6}", given):
                step = cdn_totp.verify(self.s.get("totp"), given, int(self.s.get("totp_last") or 0))
                if step:
                    self.s.set("totp_last", step)
                return bool(step)
            left = json.loads(self.s.get("totp_codes") or "[]")
            if re.fullmatch(r"[0-9]{10}", given) and sha(given) in left:
                left.remove(sha(given))
                self.s.set("totp_codes", json.dumps(left))
                self.s.event("管理员", f"用掉一个恢复码，还剩 {len(left)} 个")
                return True
        return False

    def totp_start(self, session):
        if self.s.get("totp"):
            raise ApiError(409, "两步验证已经开启")
        secret = cdn_totp.new_secret()
        self.totp_new = {"secret": secret, "session": session, "until": now() + 600}
        return {"secret": secret, "qr": cdn_totp.qr(cdn_totp.uri(secret, urlsplit(PUBLIC_URL).hostname or "panel"))}

    def totp_on(self, given, session, actor):
        new = self.totp_new
        if not new or new["session"] != session or new["until"] < now():
            raise ApiError(400, "时间太久了，请重新开始")
        step = cdn_totp.verify(new["secret"], re.sub(r"\s", "", str(given or "")))
        if not step:
            raise ApiError(400, "验证码不对。请确认手机时间准确，再输入最新的 6 位数字")
        codes = [f"{secrets.randbelow(10**10):010d}" for _ in range(8)]
        with LOCK:
            for k, v in (("totp", new["secret"]), ("totp_last", step), ("totp_codes", json.dumps([sha(x) for x in codes]))):
                self.s.set(k, v)
            self.s.run("DELETE FROM sessions WHERE hash<>?", sha(session))
            self.s.event(actor, "开启两步验证")
        self.totp_new = None
        return {"codes": codes}

    def totp_off(self, actor):
        with LOCK:
            for k in ("totp", "totp_last", "totp_codes"):
                self.s.run("DELETE FROM settings WHERE key=?", k)
            self.s.event(actor, "关闭两步验证")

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
            if old:
                self.history.keep(old, site, actor)
            self.s.bump()
            changed = list(dict.fromkeys(OPTION_NAMES[k] for k in before if before[k] != site["options"][k]))
            changed += [cdn_history.FIELDS[k] for k in cdn_history.FIELDS if old and old[k] != site[k]]
            self.s.event(actor, f"{'修改' if old else '添加'}域名 {site['domain']}" + (f"（{'、'.join(changed)}）" if changed else ""))
        self.dns.wake.set()
        return site

    # which nodes a domain uses: only the panel needs to know, so nodes are not told
    def ways(self):
        return json.loads(self.s.get("ways") or "{}")

    def way(self, domain):
        return self.ways().get(domain) or rules.AUTO

    def way_view(self, domain):
        """The choices for one domain and where each of them leads now."""
        self.site(domain)
        nodes, rule, found = self.nodes_view(), self.rules()[0]["plan"], self.dns.view(domain)[0] or []
        plans = {m: rules.plan(domain, found, nodes, rule, {"mode": m, "nodes": []}) for m in ("auto", "near")}
        costs = {m: {r["id"]: r["cost"] for r in p["rows"]} for m, p in plans.items()}
        role = {r["id"]: r for r in plans["auto"]["rows"]}
        return {**self.way(domain), "dns": bool(self.s.get("cf_token")), "want": {m: p["want"] for m, p in plans.items()},
                "nodes_all": [{"id": n["id"], "name": n["name"], "ip": n["ip"], "auto": costs["auto"].get(n["id"]), "near": costs["near"].get(n["id"]), "open": role[n["id"]]["open"],
                               "new": role[n["id"]]["role"] == "new",
                               "why": role[n["id"]]["why"] if role[n["id"]]["role"] == "off" else None} for n in nodes]}

    def way_save(self, domain, raw, actor):
        """-> what became of the DNS records: changed, or why not"""
        with LOCK:
            self.site(domain)
            nodes = {n["id"]: n["name"] for n in self.s.all("SELECT id,name FROM nodes")}
            new, all_ = rules.clean_way(raw, nodes), self.ways()
            if new != self.way(domain):
                all_.pop(domain, None)
                if new["mode"] != "auto":
                    all_[domain] = new
                self.s.set("ways", json.dumps(all_))
                self.s.event(actor, f"{domain} 的节点方案改为：{rules.WAYS[new['mode']]}" + (f"（{'、'.join(nodes[i] for i in new['nodes'])}）" if new["nodes"] else ""))
        return self.point(domain, actor) if raw.get("dns") is True else {"changed": False, "error": ""}

    def point(self, domain, actor):
        if not self.site(domain)["enabled"]:
            return {"changed": False, "error": "这个域名已停用，解析没有修改"}
        try:
            return {"changed": self.cf.point(domain, actor), "error": ""}
        except ValueError as exc:
            return {"changed": False, "error": str(exc)}

    BATCH = ("guard", "waf", "lists", "xmlrpc_off", "login_limit", "browser_ttl", "rate_kb", "err_page", "maint", "sec_headers", "hide_origin")

    def batch(self, raw, actor):
        """The same change for several sites. Everything is checked before anything is stored."""
        domains, action = raw.get("domains"), raw.get("action")
        if not isinstance(domains, list) or not 0 < len(domains) <= 500 or not all(isinstance(d, str) for d in domains):
            raise ApiError(400, "请先选择域名")
        domains = list(dict.fromkeys(domains))
        with LOCK:
            sites = [self.site(d) for d in domains]
            if action == "purge":
                for d in domains:
                    self.purge(d, actor)
                return {"count": len(domains)}
            new = raw.get("set")
            if action != "set" or not isinstance(new, dict) or not new or not set(new) <= set(self.BATCH):
                raise ApiError(400, "请选择要修改的内容")
            changes = [(s["domain"], o) for s in sites if (o := c.clean_options({**s["options"], **new})) != s["options"]]
            olds = {s["domain"]: s for s in sites}
            for d, o in changes:
                self.history.keep(olds[d], {**olds[d], "options": o}, actor)
                self.s.run("UPDATE sites SET options=? WHERE domain=?", json.dumps(o), d)
            if changes:
                self.s.bump()
                names = "、".join(dict.fromkeys(OPTION_NAMES[k] for k in self.BATCH if k in new))
                self.s.event(actor, f"批量修改 {len(changes)} 个域名（{names}）：" + "、".join(d for d, _ in changes[:10]) + (" 等" if len(changes) > 10 else ""))
            return {"count": len(changes)}

    def delete_site(self, domain, actor):
        with LOCK:
            self.site(domain)
            self.s.run("DELETE FROM sites WHERE domain=?", domain)
            for table in ("certs", "own_certs", "cert_asks", "jobs", "requests", "history"):
                self.s.run(f"DELETE FROM {table} WHERE domain=?", domain)
            self.s.run("INSERT OR IGNORE INTO gone SELECT ?, id FROM nodes", domain)
            self.graphs.forget(domain)
            self.certs.note(domain, "")
            self.s.set("ways", json.dumps({d: w for d, w in self.ways().items() if d != domain}))
            self.s.bump()
            self.s.event(actor, f"删除域名 {domain}")
        self.cf.drop(domain)

    def undo(self, domain, raw, actor):
        """Back to the settings before one change. This is a change like any other, so it can be taken back too."""
        number = c.clean_int(raw.get("id"), 1, 2**60, "记录编号")
        with LOCK:
            self.site(domain)
            old = self.history.before(domain, number)
            if not old:
                raise ApiError(404, "这条记录已经没有了，请刷新页面")
            return self.save_site(old, actor, domain)

    def speed(self, domain, span, kind):
        hours = {"24h": 24, "7d": 168}.get(span)
        if not hours or kind not in cdn_speed.KINDS:
            raise ApiError(400, "时间范围不对")
        self.site(domain)
        names = {n["id"]: n["name"] for n in self.s.all("SELECT id,name FROM nodes")}
        with self.s.reader() as read:
            return {**cdn_speed.view(read, domain, hours, kind, names), "now": now(), "keep_days": KEEP_LOGS // 86400}

    def wp(self, domain):
        """What the card about WordPress shows: whether this looks like one, and how much the cache does"""
        site = self.site(domain)
        with self.s.reader() as read:
            found = read("SELECT 1 FROM requests WHERE domain=? AND ts>=? AND status<400 AND path LIKE '/wp-%' LIMIT 1", domain, now() - KEEP_LOGS)
            pages = cdn_speed.share(read, domain)
        old = [n["name"] for n in self.s.all("SELECT * FROM nodes WHERE token_hash IS NOT NULL") if cdn_graph.Graphs.version(n) < WP_JOBS]
        return {"wordpress": bool(found), "on": site["options"]["wp_page"], "pages": pages["n"], "hits": pages["h"], "old": old}

    def purge(self, domain, actor):
        with LOCK:
            self.site(domain)
            self.s.run("UPDATE sites SET cache_version=cache_version+1 WHERE domain=?", domain)
            self.s.run("INSERT INTO jobs(ts,domain,kind,paths,done) VALUES(?,?,'all','[]','{}')", now(), domain)
            self.s.bump()
            self.s.event(actor, f"清除全部缓存 {domain}")
            self._fresh(domain)

    def _fresh(self, domain):
        """After clearing: have the start page and the most read ones fetched again, so that no visitor has to wait for them."""
        if not self.site(domain)["options"]["wp_page"]:
            return
        rows = self.s.all("SELECT path FROM requests WHERE domain=? AND ts>? AND page AND NOT bot AND status=200 AND query='' GROUP BY path ORDER BY count(*) DESC, path LIMIT 60", domain, now() - KEEP_LOGS)
        top = [r["path"] for r in rows if r["path"] != "/" and len(r["path"]) < 400 and re.search(c.WP_PAGE, unquote(r["path"]))][:9]
        self.s.run("DELETE FROM jobs WHERE domain=? AND kind='fresh' AND done='{}'", domain)  # saved twice in a row: once is enough
        self.s.run("INSERT INTO jobs(ts,domain,kind,paths,done) VALUES(?,?,'fresh',?,'{}')", now(), domain, json.dumps(["/", *top]))

    def _takes(self, node, job, nodes):
        """Whether this job is for this node"""
        if job["kind"] == "fresh":  # only where visitors are; behind a proxy of Cloudflare that could be any
            here = {n["ip"] for n in nodes} & set(self.dns.view(job["domain"])[0] or [])
            return cdn_graph.Graphs.version(node) >= WP_FRESH and job["ts"] > now() - FRESH_FOR and (not here or node["ip"] in here)
        return job["kind"] != "pages" or cdn_graph.Graphs.version(node) >= WP_JOBS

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
                 "waiting": [] if j["kind"] == "all" else [n["name"] for i, n in nodes.items() if self._takes(n, j, nodes.values()) and n["token_hash"] and n["created"] <= j["ts"] and i not in json.loads(j["done"])]}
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
            self.s.run("DELETE FROM gone WHERE node=?", node_id)
            left = {d: {**w, "nodes": [i for i in w["nodes"] if i != node_id]} for d, w in self.ways().items()}
            self.s.set("ways", json.dumps({d: w for d, w in left.items() if w["nodes"] or w["mode"] != "pick"}))
            if self.s.one("SELECT count(*) n FROM nodes")["n"] < 2:
                self.s.run("DELETE FROM certs")
            self.s.bump()
            self.s.event(actor, f"删除节点 {node['name']}（{node['ip']}）")

    @staticmethod
    def online(node):
        return bool(node["token_hash"]) and now() - (node["last_seen"] or 0) < OFFLINE_AFTER

    # program updates on the nodes, one machine at a time; the first failure stops the rest
    def update_nodes(self, actor, node_id=None):
        with LOCK:
            chosen = [n for n in self.nodes_view() if n["can_update"] and n["update"].get("state") not in ("wait", "go") and node_id in (None, n["id"])]
            if not chosen:
                raise ApiError(409, "这台节点现在不需要更新，或者不在线" if node_id else "没有可以更新的在线节点")
            for n in chosen:
                self._upd(n["id"], {"id": secrets.token_hex(8), "state": "wait", "at": now()})
            self.s.event(actor, "更新节点程序：" + "、".join(n["name"] for n in chosen))
            return {"count": len(chosen)}

    def _upd(self, node_id, value):
        self.s.run("UPDATE nodes SET upd=? WHERE id=?", json.dumps(value), node_id)

    def _upd_end(self, node, job, why=""):
        self._upd(node["id"], {**job, "state": "failed" if why else "done", "message": why, "at": now()})
        self.s.event(node["name"], f"节点程序更新失败：{why}" if why else f"节点程序已更新到 {c.VERSION}")
        if why:
            for n, other in self._upds():
                if other["state"] == "wait":
                    self._upd(n["id"], {**other, "state": "failed", "message": f"{node['name']} 更新失败，后面的节点没有继续", "at": now()})

    def _upds(self):
        rows = self.s.all("SELECT id, name, last_seen, token_hash, stats, upd FROM nodes WHERE upd IS NOT NULL ORDER BY is_primary, id")
        return [(n, json.loads(n["upd"])) for n in rows]

    def _upd_late(self):
        for n, job in self._upds():
            if job["state"] == "go" and now() - job["at"] > 600:
                self._upd_end(n, job, "" if json.loads(n["stats"] or "{}").get("build") == node_build() else "10 分钟内没有完成")
            elif job["state"] == "wait" and now() - job["at"] > 3600:
                self._upd_end(n, job, "节点一直不在线")

    def _update(self, node, body):
        """-> the update this node should start now, if any"""
        self._upd_late()
        jobs = {n["id"]: (n, job) for n, job in self._upds()}
        mine = jobs.get(node["id"], (0, {}))[1]
        if mine.get("state") not in ("wait", "go"):
            return None
        told, files = body.get("update") or {}, node_files()
        if told.get("id") == mine["id"] and told.get("state") in ("done", "failed"):
            self._upd_end(node, mine, str(told.get("message") or "没有说明原因")[:200] if told["state"] == "failed" else "")
            return None
        if body.get("stats", {}).get("build") == node_build() and told.get("id") != mine["id"]:
            self._upd_end(node, mine)  # updated by hand; in our own update the new version is still on trial
            return None
        if mine["state"] == "wait":
            if any(job["state"] == "go" for _, job in jobs.values()):
                return None
            first = next(i for i, (n, job) in jobs.items() if job["state"] == "wait" and (i == node["id"] or self.online(n)))
            if first != node["id"]:
                return None
            self._upd(node["id"], {**mine, "state": "go", "at": now()})
        return {"id": mine["id"], "build": node_build(), "files": {k: hashlib.sha256(v).hexdigest() for k, v in files.items()}}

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
        certs = {d: {"fp": str(i["fp"])[:64], "expires": int(i["expires"]), "start": int(i.get("start") or 0), "issuer": str(i.get("issuer") or "")[:80]}
                 for d, i in body.get("certs", {}).items() if d in known}
        health = {d: {k: v for k, v in h.items() if k in ("code", "ms", "error", "at", "list")}
                  for d, h in body.get("health", {}).items() if d in known}
        self._bans(node, body.get("bans") or {})
        self._floods(node, body.get("stats", {}).get("guard") or {}, names)
        error = str(body["error"])[:500] if body.get("error") else None
        if error and error != node["error"]:
            self.s.event(node["name"], "配置未生效：" + error[:200])
        self.s.run("UPDATE nodes SET last_seen=?, applied=?, error=?, stats=?, health=?, certs=?, cert_errors=? WHERE id=?",
                   now(), str(body.get("applied")), error, json.dumps(body.get("stats", {})), json.dumps(health),
                   json.dumps(certs), json.dumps({d: str(e)[:400] for d, e in body.get("cert_errors", {}).items() if d in known}),
                   node["id"])
        primary, need = next((n for n in nodes if n["is_primary"]), None), self.graphs.wants()
        resp = {"version": self.s.get("version", "0"), "sites": [{k: s[k] for k in SITE_FIELDS} for s in sites],
                "acme_proxy": None if node["is_primary"] else primary["ip"], "guard": self.guard_for(node),
                "lists": self.lists.for_node(need[0] or any(s["options"]["geo_mode"] != "off" for s in sites), bool(need[1]))}
        if copy := self.offsite.for_node(node, body.get("stats") or {}):
            resp["backup"] = copy
        if update := self._update(node, body):
            resp["update"] = update
        self._job_results(node, body.get("jobs") or {})
        resp["jobs"] = [{"id": j["id"], "domain": j["domain"], "kind": j["kind"], "paths": json.loads(j["paths"])} for j in
                        self.s.all("SELECT * FROM jobs WHERE kind<>'all' AND ts>=? AND ts>? ORDER BY id", node["created"], now() - 14 * 86400)
                        if str(node["id"]) not in json.loads(j["done"]) and self._takes(node, j, nodes)][:20]
        for d, how in (body.get("gone_done") or {}).items():
            if self.s.one("SELECT 1 FROM gone WHERE domain=? AND node=?", str(d), node["id"]):
                self.s.run("DELETE FROM gone WHERE domain=? AND node=?", str(d), node["id"])
                if how in GONE:
                    self.s.event(node["name"], GONE[how].format(d))
        resp["gone"] = [r["domain"] for r in self.s.all("SELECT domain FROM gone WHERE node=? AND domain NOT IN (SELECT domain FROM sites) ORDER BY domain LIMIT 20", node["id"])]
        if node["is_primary"]:
            self.certs.take(node, body.get("cert_done") or {})
        own = self.certs.own()
        stored = {r["domain"]: r for r in self.s.all("SELECT * FROM certs")}
        given = {**stored, **own}
        if node["is_primary"]:
            resp["own"] = sorted(own)
            resp["cert_asks"] = self.certs.waiting(names)
            for d, pair in body.get("cert_files", {}).items():
                if d in names and d in certs and d not in own and len(nodes) > 1:
                    full, key = str(pair["fullchain"]), str(pair["privkey"])
                    if sha(full) == certs[d]["fp"]:
                        self.s.run("INSERT OR REPLACE INTO certs VALUES(?,?,?,?)", d, certs[d]["fp"], full, key)
                        stored[d] = {"fp": certs[d]["fp"]}
            if len(nodes) > 1:
                resp["want_certs"] = [d for d in names if d in certs and d not in own and
                                      (d not in stored or stored[d]["fp"] != certs[d]["fp"])]
            ips = {n["ip"] for n in nodes}
            resp["issue"] = [d for d in names if d not in own and self.certs.due(certs.get(d)) and self.certs.pointed(d, ips)]
            given = own
        resp["certs"] = {d: {"fullchain": r["fullchain"], "privkey": r["privkey"]} for d, r in given.items()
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
                page = method == "GET" and status < 400 and status != 101 and not cdn_visits.NOT_PAGE.search(path)
                out.append((ts, node_id, domain, str(ip)[:45], str(method)[:10], path, str(query)[:400], status, max(0, int(size)), max(0, int(ms)),
                            str(cache)[:12], str(ref)[:300], ua, str(act)[:20], int(bool(blocked)), str(proto)[:10], self.visits.sort(domain, str(ip)[:45], ua), int(page)))
            except (TypeError, ValueError):
                continue
        self.s.db.executemany("INSERT INTO requests(ts,node,domain,ip,method,path,query,status,bytes,ms,cache,ref,ua,act,blocked,proto,bot,page) "
                              f"VALUES({','.join('?' * 18)})", out)
        self._wp_changed(out)

    def _wp_changed(self, rows):
        """Someone saved something in WordPress: its pages leave the cache of every node, its files stay."""
        cached = None
        for domain in {r[2] for r in rows if r[4] in ("POST", "PUT", "PATCH", "DELETE") or "/wp-admin/" in r[5]}:
            if cached is None:
                cached = {s["domain"] for s in self.s.sites() if s["options"]["wp_page"]}
            if domain in cached and any(self._wp_edit(r) for r in rows if r[2] == domain):
                self.s.run("INSERT INTO jobs(ts,domain,kind,paths,done) VALUES(?,?,'pages','[]','{}')", now(), domain)
                self._fresh(domain)

    def _wp_edit(self, row):
        _, _, domain, ip, method, path, query, status = row[:8]
        if method == "GET":  # links in the list of posts: move to the bin, take back, several at once
            if not (status == 302 and WP_FORM.search(path) and re.search(r"(^|&)action2?=(trash|untrash|delete|edit)(&|$)", query)):
                return False
        elif method not in ("POST", "PUT", "PATCH", "DELETE"):
            return False
        if method != "GET" and 200 <= status < 300 and WP_API.search(path if "/wp-json/" in path else query):
            return not re.search(r"/autosaves/?(&|$)", path + "&" + query)
        # forms answer 302 to everybody, also to strangers who are sent to the login page: only count people who could open the back office
        return bool(200 <= status < 400 and (WP_FORM.search(path) or path.endswith("/wp-admin/admin-ajax.php") and status == 200) and self.s.one(
            "SELECT 1 FROM requests WHERE domain=? AND ts>=? AND ip=? AND method='GET' AND status=200 AND "
            + ("(path LIKE '%/wp-admin/post.php' OR path LIKE '%/wp-admin/post-new.php' OR path LIKE '%/wp-admin/edit.php' OR path LIKE '%/wp-admin/nav-menus.php' "
               "OR path LIKE '%/wp-admin/themes.php' OR path LIKE '%/wp-admin/widgets.php' OR path LIKE '%/wp-admin/options-%.php' OR path LIKE '%/wp-admin/')" if WP_FORM.search(path) else "path LIKE '%/wp-admin/customize.php'")
            + " LIMIT 1", domain, now() - (86400 if WP_FORM.search(path) else 900), ip))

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

    # floods
    def guard(self):
        return {**GUARD, **json.loads(self.s.get("guard") or "{}")}

    def rules(self):
        """-> (all numbers, settings of the request check shared by all sites)"""
        return c.tune(json.loads(self.s.get("tune") or "{}"), strict=False), c.clean_waf(json.loads(self.s.get("waf") or "{}"), strict=False)

    def rules_view(self):
        tuned, waf = self.rules()
        groups = [{"id": g, "title": title, "hint": hint, "rows": [
            {"k": k, "default": d, "low": low, "high": high, "unit": unit, "name": name, "hint": text, "floor": floor[0] if floor else 0}
            for k, (d, low, high, unit, name, text, *floor) in rows.items()]} for g, (title, hint, rows) in c.TUNE.items()]
        return {"groups": groups, "values": tuned, "waf": waf, "scanners": list(c.SCANNERS),
                "classes": [{"id": k, "name": name, "hint": hint} for k, (name, hint) in c.WAF_NAMES.items()],
                "presets": [{"id": k, "name": name, "hint": hint, "values": {g: {r: {**{x: v[0] for x, v in c.TUNE[g][2].items()}, **sets.get(g, {})}[r] for r in c.TUNE[g][2]}
                             for g in ("auto", "strict", "ban", "flood", "fw")}} for k, (name, hint, sets) in c.PRESETS.items()]}

    def rules_save(self, raw, actor):
        """raw: {values: {group: {key: number}}, waf: {...}}; what is not sent stays as it is."""
        with LOCK:
            (old, waf), said = self.rules(), []
            given = raw.get("values") or {}
            if not isinstance(given, dict) or not all(g in c.TUNE and isinstance(v, dict) and set(v) <= set(c.TUNE[g][2]) for g, v in given.items()):
                raise ApiError(400, "规则的名称不对")
            new = c.tune({g: {**v, **given.get(g, {})} for g, v in old.items()})
            if "waf" in raw and not isinstance(raw["waf"], dict):
                raise ApiError(400, "WAF 防火墙的设置格式不对")
            fresh = c.clean_waf({**waf, **raw.get("waf", {})})  # everything is checked before anything is stored
            for g, (title, _, rows) in c.TUNE.items():
                said += [f"{title}·{row[4]} {old[g][k]} → {new[g][k]}" for k, row in rows.items() if new[g][k] != old[g][k]]
            # only differences are kept, so that better defaults in a later version reach everybody who never changed them
            self.s.set("tune", json.dumps({g: diff for g, v in new.items() if (diff := {k: n for k, n in v.items() if n != c.TUNE[g][2][k][0]})}))
            said += [text for k, text in (("off", "攻击类型"), ("own", "自定义拦截规则"), ("scan", "扫描工具名单")) if fresh[k] != waf[k]]
            self.s.set("waf", json.dumps(fresh))
            if said:
                self.s.event(actor, "修改规则：" + "；".join(said[:12]) + (f" 等 {len(said)} 项" if len(said) > 12 else ""))

    def guard_save(self, raw, actor):
        new = self.guard()
        for k in ("on", "ban", "month"):
            if k in raw:
                new[k] = c.clean_bool(raw[k])
        if "day_gb" in raw:
            new["day_gb"] = None if raw["day_gb"] in (None, "") else c.clean_int(raw["day_gb"], 0, 10**6, "每天流量上限")
        if "allow" in raw:
            if not isinstance(raw["allow"], list) or len(raw["allow"]) > 200:
                raise ApiError(400, "白名单最多 200 条")
            new["allow"] = list(dict.fromkeys(c.clean_net(str(v).strip()) for v in raw["allow"] if str(v).strip()))
        self.s.set("guard", json.dumps(new))
        self.s.event(actor, "修改防护设置")

    def seen_admin(self, ip):
        """The administrator's own address must never end up blocked."""
        try:
            ip = str(ipaddress.IPv4Address(ip))
        except ValueError:
            return
        with LOCK:
            known = json.loads(self.s.get("admins") or "{}")
            if known.get(ip, 0) < now() - 6 * 3600:
                known[ip] = now()
                recent = sorted(known.items(), key=lambda x: -x[1])[:20]
                self.s.set("admins", json.dumps({k: t for k, t in recent if t > now() - 14 * 86400}))

    def free_ips(self):
        ips = {n["ip"] for n in self.s.all("SELECT ip FROM nodes")} | {ip for found in list(self.dns.extra.values()) for ip in found}
        ips |= {k for k, t in json.loads(self.s.get("admins") or "{}").items() if t > now() - 14 * 86400}
        for s in self.s.sites():
            ips |= {h for h in [s["origin_host"], *(o["host"] for o in s["options"]["origins"])] if re.fullmatch(r"[0-9.]+", h)}
        return sorted(ips) + self.guard()["allow"]

    @staticmethod
    def checker(free):
        """-> function telling whether an address is on the list. Built once, used for thousands of addresses."""
        nets = [ipaddress.IPv4Network(n) for v in (*free, *c.CLOUDFLARE, *c.LOCAL) for n in c.nets(v)]
        return lambda ip: (lambda addr: any(addr in n for n in nets))(ipaddress.IPv4Address(ip))

    def day_cap(self, conf, limit, cap):
        if conf["day_gb"] is not None:
            return conf["day_gb"] * 2**30
        return int(max(cap["least"] * 2**30, limit * cap["share"] / 100)) if limit else 0

    def guard_for(self, node):
        conf, free, (tuned, waf) = self.guard(), self.free_ips(), self.rules()
        used, limit = rules.usage({**node, "probe": self.probe.view(node["probe_id"]), "month": self.month_net(node["id"])})
        if not self.s.get("guard_secret"):
            self.s.set("guard_secret", secrets.token_hex(16))
        if cdn_graph.Graphs.version(node) < cdn_graph.NEEDS:  # an older program throws all settings away when it sees a word it does not know
            waf = {**waf, "off": [k for k in waf["off"] if k in ("file", "path", "sqli", "xss", "rce")]}
        ban, is_free = conf["on"] and conf["ban"], self.checker(free)
        rows = self.s.all("SELECT ip,max(until) until FROM bans WHERE until>? GROUP BY ip ORDER BY 2 DESC LIMIT 5000", now()) if conf["on"] else []
        again = self.s.all("SELECT ip,count(*) n FROM bans WHERE until>? AND node IS NOT NULL GROUP BY ip LIMIT 5000", now() - 86400) if ban else []
        return {"on": conf["on"], "ban": ban, "day": self.day_cap(conf, limit, tuned["cap"]) if conf["on"] else 0, "tune": tuned, "waf": waf, "graphs": self.graphs.active(),
                "month": bool(conf["on"] and conf["month"] and limit and used >= limit * tuned["cap"]["stop"] / 100), "pass": json.loads(self.s.get("guard_pass") or "{}").get(str(node["id"]), ""),
                "free": free, "secret": self.s.get("guard_secret"), "again": {r["ip"]: r["n"] for r in again},
                "bans": {r["ip"]: r["until"] - now() for r in rows if not is_free(r["ip"])}}

    def _bans(self, node, new):
        is_free = self.checker(self.free_ips() if new else [])
        for ip, b in list(new.items())[:2000]:
            try:
                ip, ts, until = str(ipaddress.IPv4Address(ip)), int(b["ts"]), int(b["until"])
                # the answer to an earlier report may have been lost, and another machine may have been quicker
                if is_free(ip) or not now() < until < now() + 8 * 86400 or self.s.one("SELECT 1 FROM bans WHERE ip=? AND (until>? OR (ts=? AND node=?))", ip, now(), ts, node["id"]):
                    continue
                self.s.run("INSERT INTO bans(ip,ts,until,why,domain,node) VALUES(?,?,?,?,?,?)", ip, ts, until, str(b.get("why", ""))[:40], str(b.get("domain", ""))[:253], node["id"])
            except (KeyError, TypeError, ValueError):
                continue

    def _floods(self, node, new, names):
        old = json.loads(node["stats"] or "{}").get("guard") or {}
        was, has = old.get("attack") or {}, new.get("attack") or {}
        for d in names & set(has) - set(was):
            self.s.event(node["name"], f"{d} 正在被大量访问（{str(has[d].get('why', ''))[:60]}），已自动收紧防护")
        for d in names & set(was) - set(has):
            self.s.event(node["name"], f"{d} 已恢复平静，防护回到平时的设置")
        if new.get("stop") != old.get("stop"):
            say = {"day": "今天的流量用到了上限，已暂停服务，北京时间 0 点恢复", "month": "本月流量快用完，已暂停服务"}
            if new.get("stop") or old.get("stop"):
                self.s.event(node["name"], say.get(new.get("stop"), "流量上限已解除，恢复服务"))

    def guard_view(self):
        names = {n["id"]: n["name"] for n in self.s.all("SELECT id,name FROM nodes")}
        rows = self.s.all("SELECT ip,ts,until,why,domain,node FROM bans WHERE until>? ORDER BY ts DESC, id DESC LIMIT 500", now())
        day = self.s.one("SELECT count(*) n, count(DISTINCT ip) ips FROM bans WHERE ts>?", now() - 86400)
        return {"now": now(), "conf": self.guard(), "bans": [{**r, "cc": self.s.country(r["ip"]), "node": names.get(r["node"], "手动" if r["node"] is None else "—")} for r in rows], "day": day,
                "active": self.s.one("SELECT count(DISTINCT ip) n FROM bans WHERE until>?", now())["n"], "free": self.free_ips()}

    def ban(self, raw, actor):
        try:
            ip = str(ipaddress.IPv4Address(str(raw.get("ip", "")).strip()))
        except ValueError:
            raise ApiError(400, "请填写一个 IPv4 地址") from None
        if self.checker(self.free_ips())(ip):
            raise ApiError(400, "这个 IP 在白名单里，或者是你自己、节点、源站、Cloudflare 或内网的地址，不能封禁")
        hours = c.clean_int(raw.get("hours", 24), 1, 720, "封禁时长")
        self.s.run("INSERT INTO bans(ip,ts,until,why,domain,node) VALUES(?,?,?,?,'',NULL)", ip, now(), now() + hours * 3600, "手动封禁")
        self.s.event(actor, f"封禁 {ip} {hours} 小时")

    def unban(self, ip, actor):
        if ip == "all":
            self.s.run("DELETE FROM bans WHERE until>?", now())
        elif not self.s.run("DELETE FROM bans WHERE ip=?", ip).rowcount:
            raise ApiError(404, "这个 IP 没有被封禁")
        self.s.event(actor, "解封全部 IP" if ip == "all" else f"解封 {ip}")

    def day_pass(self, node_id, on, actor):
        node = self.node(node_id)
        with LOCK:
            saved = {k: v for k, v in json.loads(self.s.get("guard_pass") or "{}").items() if v >= cdn_probe.date(now()) and k != str(node_id)}
            if on:
                saved[str(node_id)] = cdn_probe.date(now())
            self.s.set("guard_pass", json.dumps(saved))
        self.s.event(actor, f"节点 {node['name']} 今天{'不限制流量' if on else '恢复流量上限'}")

    def month_net(self, node_id):
        t = time.gmtime(now() + 28800)  # month boundaries in Beijing time
        month = calendar.timegm((t.tm_year, t.tm_mon, 1, 0, 0, 0)) - 28800
        return self.s.one("SELECT coalesce(sum(rx),0) rx, coalesce(sum(tx),0) tx FROM net WHERE node=? AND ts>=?", node_id, month)

    # read side
    def nodes_view(self):
        with LOCK:
            self._upd_late()
        version, out, today = self.s.get("version", "0"), [], cdn_probe.date(now())
        conf, tuned, build, passed = self.guard(), self.rules()[0], node_build(), json.loads(self.s.get("guard_pass") or "{}")
        quality = rules.quality(self.s.all("SELECT * FROM quality WHERE ts>?", now() - tuned["plan"]["window"] * 3600), now(), tuned["plan"])
        for n in self.s.all("SELECT * FROM nodes ORDER BY is_primary DESC, id"):
            net = self.month_net(n["id"])
            joined = bool(n["token_hash"])
            out.append({**{k: n[k] for k in ("id", "name", "region", "ip", "last_seen", "error", "limit_gb")}, "probe": self.probe.view(n["probe_id"]),
                        "probe_id": None if n["probe_id"] is None else str(n["probe_id"]), "cut": read_cut(n["cut"]), "over": bool(n["over"]) and (n["over"] == "-" or n["over"] > today),
                        "primary": bool(n["is_primary"]), "joined": joined, "online": self.online(n),
                        "synced": n["applied"] == version, "stats": json.loads(n["stats"] or "{}"),
                        "quality": quality.get(n["id"]), "month": net, "health": json.loads(n["health"] or "{}"), "certs": json.loads(n["certs"] or "{}"),
                        "cert_errors": json.loads(n["cert_errors"] or "{}")})
            out[-1]["spent"] = rules.over_limit(out[-1])
            out[-1].update(cap=self.day_cap(conf, rules.usage(out[-1])[1], tuned["cap"]) if conf["on"] else 0, passed=passed.get(str(n["id"])) == today,
                           old=joined and self.online(n) and out[-1]["stats"].get("build") != build, update=json.loads(n["upd"] or "{}"))
            out[-1]["can_update"] = out[-1]["old"] and "version" in out[-1]["stats"]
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
        nodes, conf, rule = self.nodes_view(), self.guard(), self.rules()[0]["plan"]
        ips = {n["ip"] for n in nodes}
        per = {r["domain"]: r for r in self.s.all(f"SELECT domain, {cols} FROM traffic WHERE ts>=? GROUP BY domain", start)}
        sites, own, ways = [], self.certs.own(), self.ways()
        for s in self.s.sites():
            d = s["domain"]
            found, wait = self.dns.view(d)
            dns = "unknown" if found is None else "none" if not found else "ok" if set(found) <= ips else \
                "partial" if set(found) & ips else "other"
            certs = [n["certs"][d]["expires"] for n in nodes if n["joined"] and d in n["certs"]]
            sites.append({**{k: s[k] for k in SITE_FIELDS}, "enabled": bool(s["enabled"]), "buffering": bool(s["buffering"]),
                          "dns": dns, "dns_ips": found or [], "dns_wait": wait,
                          "way": ways.get(d) or rules.AUTO,
                          "plan": rules.plan(d, found, nodes, rule, ways.get(d) or rules.AUTO) if s["enabled"] and found is not None else None, "cert_expires": min(certs) if certs else None,
                          "cert_error": None if d in own else next((n["cert_errors"][d] for n in nodes if d in n["cert_errors"]), None), "cert_own": d in own,
                          "cert_start": next((n["certs"][d].get("start") for n in nodes if d in n["certs"]), 0),
                          "health": [{"node": n["name"], **n["health"][d]} for n in nodes if n["online"] and d in n["health"]],
                          "traffic": {k: v for k, v in per.get(d, empty).items() if k != "domain"}})
        return {"now": now(), "version": c.VERSION, "step": step, "series": series, "nodes": nodes, "sites": sites, "rule": rule, "moved": self.cf.moved(), "failover": self.cf.active(), "due": self.cf.due(), "auto": self.cf.auto(), "can_dns": bool(self.s.get("cf_token")), "visits": self.visits.view, "health": self.health.view(nodes),
                "guard": {"on": conf["on"], "active": self.s.one("SELECT count(DISTINCT ip) n FROM bans WHERE until>?", now())["n"]},
                "probe": {"on": bool(self.s.get("probe_url")), "at": self.probe.at, "error": self.probe.error, "kind": cdn_probe.KINDS.get(self.probe.saved()["kind"], "探针"),
                          "list": [{"id": p["id"], "name": p["name"]} for p in self.probe.nodes.values()]}}

    def flow(self, domain=None):
        """What each check of a request did in the last 24 hours, and the settings that belong to no single domain."""
        if domain:
            self.site(domain)
        since, conf, waf = now() - 86400, self.guard(), self.rules()[1]
        only, args = (" AND domain=?", (domain,)) if domain else ("", ())
        with self.s.reader() as read:
            acts = {r["act"]: {"n": r["n"], "seen": r["seen"]} for r in read(
                f"SELECT act, sum(blocked) n, sum(blocked=0) seen FROM requests WHERE ts>?{only} AND act<>'' GROUP BY act", since, *args)}
            total = read(f"SELECT coalesce(sum(req),0) n FROM traffic WHERE ts>?{only}", since, *args)[0]["n"]
            bans = read(f"SELECT count(DISTINCT ip) n FROM bans WHERE ts>? AND node IS NOT NULL{only}", since, *args)[0]["n"]
        return {"acts": acts, "total": total, "bans": bans, "guard": conf["on"], "ban": conf["on"] and conf["ban"],
                "lists": {k: v for k, v in self.lists.modes().items()}, "waf_types": len(c.WAF_NAMES) - len(waf["off"]), "waf_own": len(waf["own"]),
                "graphs": [{"id": g["id"], "name": g["name"], "mode": g["mode"]} for g in self.graphs.active() if (domain in g["sites"] if domain else g["sites"]) or g["all"]]}

    def logs(self, domain, q):
        """Single requests, newest first."""
        self.site(domain)
        where, args = ["domain=?", "ts>?"], [domain, now() - 60 * c.clean_int(q.get("minutes", 60), 1, 10080, "时间")]
        for key, col in (("ip", "ip=?"), ("method", "method=?"), ("cache", "cache=?")):
            if q.get(key):
                where, args = where + [col], args + [q[key].strip()]
        if q.get("cc"):
            where, args = where + ["cc(ip)=?"], args + ["ZZ" if q["cc"] == "ZZ" else c.clean_country(q["cc"])]
        if q.get("path"):
            where, args = where + ["instr(lower(path||'?'||query),lower(?))"], args + [q["path"].strip()]
        if q.get("status"):
            if re.fullmatch(r"[1-5]xx", q["status"]):
                where, args = where + ["status/100=?"], args + [int(q["status"][0])]
            else:
                where, args = where + ["status=?"], args + [c.clean_int(q["status"], 100, 999, "状态码")]
        if q.get("act") in ("blocked", "logged", "bot", "human"):
            where.append({"blocked": "blocked=1", "logged": "act<>'' AND blocked=0", "bot": "bot>0", "human": "bot=0"}[q["act"]])
        who = q.get("who") if q.get("who") in ("bot", "human") else ""
        only = {"bot": " AND bot>0", "human": " AND bot=0"}.get(who, "")
        skip = c.clean_int(q.get("skip", 0), 0, 100000, "页数")
        with self.s.reader() as read:
            other = read(f"SELECT count(*) n FROM requests WHERE {' AND '.join(where)} AND {'bot>0' if who == 'human' else 'bot=0'}", *args)[0]["n"] if who and not skip else 0
            rows = read(f"SELECT *, cc(ip) cc, (SELECT name FROM nodes WHERE nodes.id=requests.node) node_name FROM requests WHERE {' AND '.join(where)}{only} "
                        "ORDER BY ts DESC, id DESC LIMIT 101 OFFSET ?", *args, skip)
        return {"rows": [{k: v for k, v in r.items() if k not in ("domain", "page", "node")} for r in rows[:100]], "more": len(rows) > 100, "other": other, "graphs": self.graphs.names()}

    def stats(self, domain, span, who="all"):
        """Visitors, popular pages and refused requests, from the request log. `who`: the lists that fit both may leave programs out."""
        hours = {"24h": 24, "7d": 168}.get(span)
        if not hours:
            raise ApiError(400, "时间范围不对")
        self.site(domain)
        start = now() // 3600 * 3600 - (hours - 1) * 3600
        base, args = "FROM requests WHERE domain=? AND ts>=?", (domain, start)
        some = "NOT bot" if who == "human" else "1"
        with self.s.reader() as read:
            total = read("SELECT count(*) req, coalesce(sum(bytes),0) bytes, coalesce(sum(blocked),0) blocked, coalesce(sum(act<>'' AND blocked=0),0) logged, "
                         f"coalesce(sum(bot>0),0) bots, coalesce(sum(bot=2),0) habit, coalesce(sum(page AND NOT bot),0) pv, count(DISTINCT CASE WHEN page AND NOT bot THEN ip||ua END) uv, min(ts) since {base}", *args)[0]
            online = read(f"SELECT count(DISTINCT ip||ua) n {base} AND NOT bot AND status<400", domain, now() - 300)[0]["n"]
            hourly = {r["t"]: r for r in read(f"SELECT cast(ts/3600 AS INT)*3600 t, sum(NOT bot) a, sum(bot>0) b {base} GROUP BY t", *args)}
            top = lambda key, cond, n=10, extra="": read(f"SELECT {key} k, count(*) n, count(DISTINCT ip) ips{extra} {base} AND {cond} GROUP BY k ORDER BY n DESC, k LIMIT {n}", *args)
            agents = read(f"SELECT ua, count(*) n, count(DISTINCT ip) ips {base} AND NOT bot GROUP BY ua ORDER BY n DESC LIMIT 5000", *args)
            refs = read(f"SELECT ref, count(*) n {base} AND page AND NOT bot GROUP BY ref ORDER BY n DESC LIMIT 5000", *args)
            out = {**total, "online": online, "hours": hours, "series": [hourly.get(t) or {"t": t, "a": 0, "b": 0} for t in range(start, now() + 1, 3600)],
                   "pages": top("path", "page AND NOT bot"), "errors": top("status||' '||path", f"status>=400 AND blocked=0 AND {some}"),
                   "ips": top("ip", some, 15, ", cc(ip) cc, sum(blocked) blocked, sum(status>=400) bad, max(ua) ua, max(bot) bot"),
                   "countries": read(f"SELECT cc(ip) k, sum(n) n, count(*) ips, sum(blocked) blocked FROM (SELECT ip, count(*) n, sum(blocked) blocked {base} AND {some} GROUP BY ip) GROUP BY k ORDER BY n DESC, k LIMIT 300", *args),
                   "acts": top("act||CASE WHEN blocked THEN '|1' ELSE '|0' END", "act<>''"),
                   "bot_uas": top("ua", "bot", 10, ", max(bot) bot, min(path) path, count(DISTINCT path) paths"), "status": top("status/100", some)}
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
        return {**out, "browsers": rank(browsers), "devices": rank(devices), "refs": rank(sources), "now": now(), "keep_days": KEEP_LOGS // 86400, "who": who, "rules": self.visits.conf(), "graphs": self.graphs.names()}


# ---------- HTTP ----------
STATIC = {"/": ("web/index.html", "text/html"), "/app.js": ("web/app.js", "text/javascript"), "/canvas.js": ("web/canvas.js", "text/javascript"), "/theme.js": ("web/theme.js", "text/javascript"),
          "/style.css": ("web/style.css", "text/css"), "/sw.js": ("web/sw.js", "text/javascript"), "/icon.svg": ("web/icon.svg", "image/svg+xml"),
          "/cdn_agent.py": ("cdn_agent.py", "text/plain"), "/cdn_common.py": ("cdn_common.py", "text/plain"),
          "/cdn-panel.sh": ("install.sh", "text/plain")}
STATIC |= {f"/{f}": (f"web/{f}", "image/webp") for f in sorted(os.listdir(os.path.join(HERE, "web"))) if re.fullmatch(r"guide-[a-z0-9-]+\.webp", f)}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


PAGE = ("/canvas.js", "/theme.js", "/app.js", "/style.css", "/icon.svg")  # index.html asks for these by content, so browsers may keep them


class Files:
    """The files of the page, read and compressed once until they change on disk."""
    def __init__(self):
        self.kept = {}

    def get(self, path):
        """-> (bytes, compressed bytes or None, tag of the content)"""
        name, ctype = STATIC[path]
        full = os.path.join(HERE, name)
        st = os.stat(full)
        mark = (st.st_mtime_ns, st.st_size) if path != "/" else tuple(self.get(p)[2] for p in PAGE) + (st.st_mtime_ns, st.st_size)
        old = self.kept.get(path)
        if old and old[0] == mark:
            return old[1]
        with open(full, "rb") as f:
            data = f.read()
        if path == "/":
            for p in PAGE:
                data = data.replace(f'"{p}"'.encode(), f'"{p}?v={self.get(p)[2]}"'.encode())
            data = data.replace(b'data-build=""', f'data-build="{hashlib.sha256(data).hexdigest()[:16]}"'.encode())
        new = data, gzip.compress(data, 9, mtime=0) if ctype != "image/webp" else None, hashlib.sha256(data).hexdigest()[:16]
        self.kept[path] = (mark, new)
        return new


    def build(self):
        """Names the page as it is now, so that one opened before an update can tell."""
        return re.search(rb'data-build="(\w*)"', self.get("/")[0])[1].decode()


class Handler(BaseHTTPRequestHandler):
    wbufsize = 1 << 16  # head and body of an answer leave together: to a browser far away that saves a whole round trip
    protocol_version, server_version, sys_version, timeout = "HTTP/1.1", "cdn-panel", "", 30
    panel, files = None, Files()

    def log_message(self, *args):
        pass

    def handle_expect_100(self):
        done = super().handle_expect_100()
        self.wfile.flush()  # the other side waits for this before it sends the rest
        return done

    def zips(self):
        """Does the other side take compressed answers? Nodes and curl do not ask for them."""
        return any(part.split(";")[0].strip() == "gzip" and not re.search(r";\s*q=0(\.0*)?\s*$", part) for part in self.headers.get("Accept-Encoding", "").lower().split(","))

    def send(self, status, body, ctype="application/json", headers=(), policy=None, keep="no-store"):
        data, headers = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode(), list(headers)
        if not isinstance(body, bytes) and len(data) > 1400 and self.zips():
            data = gzip.compress(data, 5)
            headers += [("Content-Encoding", "gzip"), ("Vary", "Accept-Encoding")]
        self.send_response(status)
        base = [("Content-Type", ctype + "; charset=utf-8"), *([("Content-Length", str(len(data)))] if status != 304 else []), ("Cache-Control", keep),
                ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"), ("X-Frame-Options", "DENY"),
                ("Content-Security-Policy", policy or CSP)]
        for k, v in base + headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def file(self, path, version):
        """A file of the page. Under the address with its version it never changes; otherwise the browser asks whether its copy is still right."""
        data, small, tag = self.files.get(path)
        ctype, headers = STATIC[path][1], []
        if not (path in PAGE or path == "/" or ctype == "image/webp"):  # programs for the nodes are always fetched whole
            return self.send(200, data, ctype)
        keep = "public, max-age=31536000, immutable" if version == tag else "no-cache"
        if small:
            headers.append(("Vary", "Accept-Encoding"))
        zipped = small and self.zips()
        etag = f'"{tag}{"-z" if zipped else ""}"'
        headers.append(("ETag", etag))
        if etag in [x.strip().removeprefix("W/") for x in self.headers.get("If-None-Match", "").split(",")]:
            return self.send(304, b"", ctype, headers, keep=keep)
        if zipped:
            data, headers = small, headers + [("Content-Encoding", "gzip")]
        self.send(200, data, ctype, headers, keep=keep)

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
            known = type(exc) in (ValueError, cdn_probe.ProbeError, cdn_cf.CfError) and re.search("[一-龥]", str(exc))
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
                return self.file(path, query.get("v", [""])[0])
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
                if wanted := p.offsite.wanted():  # perhaps a node of the panel that was here before
                    return self.send(401, {"error": "节点凭证无效", "want_backup": wanted})
                raise ApiError(401, "节点凭证无效")
            return self.send(200, p.sync(token, self.body(8 << 20)))
        if path == "/api/node/rescue" and method == "POST":
            if not p.offsite.wanted():
                self.close_connection = True
                raise ApiError(404, "页面不存在")
            p.offsite.give(self.body(8 << 20), self.ip())
            return self.send(200, {"ok": True})
        if path == "/api/node/backup" and method == "GET":
            auth, data = self.headers.get("Authorization", ""), p.offsite.file()
            if not auth.startswith("Bearer ") or not p.s.one("SELECT 1 FROM nodes WHERE token_hash=?", sha(auth[7:])):
                raise ApiError(401, "节点凭证无效")
            if not data:
                raise ApiError(404, "还没有备份")
            return self.send(200, data, "application/octet-stream")
        if path in ("/api/node/list/country", "/api/node/list/bad") and method == "GET":
            auth, data = self.headers.get("Authorization", ""), p.lists.packed.get(path.rsplit("/", 1)[1])
            if not auth.startswith("Bearer ") or not p.s.one("SELECT 1 FROM nodes WHERE token_hash=?", sha(auth[7:])):
                raise ApiError(401, "节点凭证无效")
            if not data:
                raise ApiError(404, "还没有这份名单")
            return self.send(200, data, "application/gzip")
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
            if p.s.get("totp"):  # the try stays counted until the code is right as well
                if not str(data.get("code") or "").strip():
                    return self.send(200, {"ok": False, "need": "code"})
                if not p.second(data["code"]):
                    raise ApiError(401, "验证码不对，或者已经用过")
            p.limiter.clear(ip)
            p.seen_admin(ip)
            token = secrets.token_urlsafe(32)
            p.s.run("INSERT INTO sessions VALUES(?,?)", sha(token), now() + SESSION_DAYS * 86400)
            p.s.event("管理员", f"登录面板（{ip}）")
            return self.send(200, {"ok": True}, headers=[self.cookie(token, SESSION_DAYS * 86400)])

        session = self.session()
        if not session:
            self.close_connection = True
            raise ApiError(401, "请先登录")
        p.seen_admin(self.ip())
        self.authed(path, method, query, session)

    def authed(self, path, method, query, session):
        p, actor = self.panel, "管理员"
        most = cdn_backup.PACKED * 3 // 2 if path == "/api/backup/restore" else 1 << 18 if path.startswith("/api/sites/") else 65536
        data = self.body(most) if method in ("POST", "PUT", "DELETE") else {}
        parts = [unquote(x) for x in path.split("/")[2:]]
        ok = {"ok": True}
        match (method, *parts):
            case ("GET", "overview"):
                domain = query.get("domain", [None])[0]
                return self.send(200, {**p.overview(query.get("range", ["24h"])[0], domain), "build": self.files.build()})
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
            case ("GET", "totp"):
                return self.send(200, {"on": bool(p.s.get("totp")), "left": len(json.loads(p.s.get("totp_codes") or "[]"))})
            case ("POST", "totp", "start"):
                p.confirm(self.ip(), data.get("password"))
                return self.send(200, p.totp_start(session))
            case ("POST", "totp", "on"):
                return self.send(200, p.totp_on(data.get("code"), session, actor))
            case ("DELETE", "totp"):
                ip = self.ip()
                p.limiter.attempt(ip)
                if not check_password(p.s.get("password"), str(data.get("password", ""))) or p.s.get("totp") and not p.second(data.get("code")):
                    raise ApiError(403, "密码或验证码不对")
                p.limiter.clear(ip)
                p.totp_off(actor)
            case ("GET", "backup"):
                return self.send(200, p.backup.view())
            case ("POST", "backup"):
                p.backup.make("hand")
                p.s.event(actor, "手动备份")
                p.offsite.refresh()
            case ("POST", "backup", "file"):
                p.confirm(self.ip(), data.get("password"))
                content = p.backup.read(data.get("name"))
                p.s.event(actor, f"下载备份 {data['name']}")
                return self.send(200, content, "application/gzip")
            case ("POST", "backup", "restore"):
                p.confirm(self.ip(), data.get("password"))
                if data.get("name"):
                    return self.send(200, p.backup.restore(p.backup.read(data["name"]), actor, trusted=True))
                if data.get("found"):
                    done = p.backup.restore(cdn_offsite.unseal(p.offsite.take(data["found"]), data.get("code")), actor, trusted=True)
                    p.offsite.call = None
                    p.offsite.noted()
                    return self.send(200, done)
                try:
                    content = base64.b64decode(str(data.get("data") or ""), validate=True)
                except ValueError:
                    raise ApiError(400, "文件没有完整上传，请再试一次") from None
                if cdn_offsite.sealed(content):  # only someone with the code can have made it
                    done = p.backup.restore(cdn_offsite.unseal(content, data.get("code")), actor, trusted=True)
                    p.offsite.noted()
                    return self.send(200, done)
                return self.send(200, p.backup.restore(content, actor))
            case ("GET", "offsite"):
                return self.send(200, p.offsite.view())
            case ("POST", "offsite", "start"):
                p.confirm(self.ip(), data.get("password"))
                return self.send(200, {"code": p.offsite.start(actor)})
            case ("POST", "offsite", "code"):
                p.confirm(self.ip(), data.get("password"))
                p.s.event(actor, "查看异地备份的恢复码")
                return self.send(200, {"code": p.offsite.conf()["code"]})
            case ("POST", "offsite", "saved"):
                p.offsite.noted()
            case ("POST", "offsite", "find"):
                p.offsite.find()
            case ("DELETE", "offsite"):
                p.offsite.stop(actor)
            case ("GET", "health"):
                return self.send(200, p.health.view() if p.health.result["at"] else p.health.look())
            case ("POST", "health", "check"):
                return self.send(200, p.health.look())
            case ("POST", "health", "ignore"):
                p.health.ignore(data.get("keys"), data.get("days", 0), actor)
                return self.send(200, p.health.result)
            case ("POST", "health", "restore"):
                p.health.restore(actor)
                return self.send(200, p.health.result)
            case ("GET", "visits"):
                return self.send(200, p.visits.conf())
            case ("PUT", "visits"):
                p.visits.save(data, actor)
            case ("DELETE", "backup", name):
                p.backup.delete(name, actor)
            case ("GET", "cf"):
                return self.send(200, p.cf.view())
            case ("PUT", "cf"):
                p.cf.save(data, actor)
            case ("DELETE", "cf"):
                p.cf.off(actor)
            case ("POST", "cf", "check"):
                return self.send(200, p.cf.check())
            case ("POST", "cf", "back"):
                p.cf.back(str(data.get("domain", "")), actor)
            case ("POST", "batch"):
                return self.send(200, p.batch(data, actor))
            case ("GET", "update"):
                return self.send(200, p.updater.view("again" in query))
            case ("POST", "update"):
                p.confirm(self.ip(), data.get("password"))
                p.updater.start(c.clean_bool(data.get("nodes")))
                p.s.event(actor, "更新面板")
            case ("POST", "nodes", "update"):
                return self.send(200, p.update_nodes(actor))
            case ("POST", "nodes", node_id, "update"):
                return self.send(200, p.update_nodes(actor, int(node_id)))
            case ("POST", "sites"):
                site = p.save_site(data, actor)
                if data.get("failover") is True and p.cf.active():
                    return self.send(200, {"ok": True, "failover": p.cf.join(site["domain"], actor)})
            case ("PUT", "sites", domain):
                p.save_site(data, actor, domain)
            case ("DELETE", "sites", domain):
                p.delete_site(domain, actor)
            case ("GET", "sites", domain, "way"):
                return self.send(200, p.way_view(domain))
            case ("PUT", "sites", domain, "way"):
                return self.send(200, p.way_save(domain, data, actor))
            case ("POST", "sites", domain, "dns"):
                return self.send(200, p.point(domain, actor))
            case ("POST", "sites", domain, "purge"):
                p.purge(domain, actor)
            case ("GET", "sites", domain, "logs"):
                return self.send(200, p.logs(domain, {k: v[0] for k, v in query.items()}))
            case ("GET", "sites", domain, "stats"):
                return self.send(200, p.stats(domain, query.get("range", ["24h"])[0], query.get("who", ["all"])[0]))
            case ("GET", "sites", domain, "speed"):
                return self.send(200, p.speed(domain, query.get("range", ["24h"])[0], query.get("kind", ["page"])[0]))
            case ("GET", "sites", domain, "wp"):
                return self.send(200, p.wp(domain))
            case ("GET", "sites", domain, "history"):
                p.site(domain)
                return self.send(200, p.history.view(domain))
            case ("POST", "sites", domain, "undo"):
                p.undo(domain, data, actor)
            case ("GET", "sites", domain, "jobs"):
                return self.send(200, p.jobs(domain))
            case ("POST", "sites", domain, "jobs"):
                p.add_job(domain, data, actor)
            case ("POST", "sites", domain, "dev"):
                p.dev_mode(domain, c.clean_bool(data.get("on")), actor)
            case ("GET", "sites", domain, "page", kind) if kind in ("down", "maint"):
                # the page as visitors get it, kept away from everything that belongs to the panel
                return self.send(200, c.page(p.site(domain), kind).encode(), "text/html", policy="sandbox; default-src https: data: 'unsafe-inline'")
            case ("GET", "flow"):
                return self.send(200, p.flow(query.get("domain", [None])[0]))
            case ("GET", "graphs"):
                return self.send(200, p.graphs.view())
            case ("POST", "graphs"):
                with LOCK:
                    return self.send(200, p.graphs.save(data, actor))
            case ("POST", "graphs", "try"):
                return self.send(200, p.graphs.attempt(data))
            case ("PUT", "graphs", number) if number.isdecimal():
                with LOCK:
                    return self.send(200, p.graphs.save(data, actor, int(number)))
            case ("DELETE", "graphs", number) if number.isdecimal():
                with LOCK:
                    p.graphs.delete(int(number), actor)
            case ("GET", "certs"):
                return self.send(200, p.certs.view())
            case ("POST", "certs"):
                with LOCK:
                    return self.send(200, p.certs.spread(data, actor))
            case ("POST", "certs", "fits"):
                return self.send(200, p.certs.fits(data))
            case ("GET", "certs", domain):
                return self.send(200, p.certs.detail(domain))
            case ("PUT", "certs", domain, "note"):
                p.site(domain)
                with LOCK:
                    p.certs.note(domain, data.get("note"))
            case ("POST", "certs", "test"):
                return self.send(200, p.certs.ask("", "test", actor))
            case ("POST", "certs", domain, "check"):
                got = p.certs.check(domain, data)
                return self.send(200, {k: got[k] for k in ("names", "start", "expires", "issuer", "trusted", "why")})
            case ("PUT", "certs", domain):
                p.certs.upload(domain, data, actor)
            case ("POST", "certs", domain, kind):
                return self.send(200, p.certs.ask(domain, kind, actor))
            case ("GET", "lists"):
                return self.send(200, p.lists.view())
            case ("PUT", "lists"):
                if said := p.lists.save(data):
                    p.s.event(actor, "修改恶意 IP 名单：" + "；".join(said))
            case ("POST", "lists", "refresh"):
                p.lists.refresh()
            case ("POST", "lists", "find"):
                return self.send(200, p.lists.find(data.get("ip")))
            case ("GET", "guard"):
                return self.send(200, p.guard_view())
            case ("GET", "rules"):
                return self.send(200, p.rules_view())
            case ("PUT", "rules"):
                p.rules_save(data, actor)
            case ("PUT", "guard"):
                p.guard_save(data, actor)
            case ("POST", "guard", "bans"):
                p.ban(data, actor)
            case ("DELETE", "guard", "bans", ip):
                p.unban(ip, actor)
            case ("POST", "nodes", node_id, "pass"):
                p.day_pass(int(node_id), c.clean_bool(data.get("on")), actor)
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
    if store.get("update_nodes"):  # asked for together with the update that has just restarted us
        store.set("update_nodes", "")
        try:
            Handler.panel.update_nodes("面板更新")
        except ApiError:
            pass
    Handler.panel.dns.start()
    Handler.panel.probe.start()
    Handler.panel.backup.start()
    Handler.panel.lists.start()
    Handler.panel.health.start()
    Handler.panel.cf.start()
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
cdnctl node-update [编号]         更新全部节点或一台节点的程序
cdnctl probe <探针网址|off>       从探针读取每台机器的剩余流量
cdnctl backup [文件|-]            备份域名、节点、证书和设置（- 表示写到标准输出）
cdnctl restore <文件|->           恢复备份（也可以是节点上的 .cdnbak 文件），恢复前会自动备份现在的设置
cdnctl totp-off                   关闭两步验证（手机丢失时用）"""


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
        case ["node-update", *node_id]:
            print(f"已安排 {p.update_nodes(actor, int(node_id[0]) if node_id else None)['count']} 台节点逐台更新，进度见面板“自建节点”页")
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
        case ["backup"]:
            print("已备份到", os.path.join(p.backup.dir, p.backup.make("hand")))
        case ["backup", "-"]:
            sys.stdout.buffer.write(p.backup.pack())
        case ["backup", path]:
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
                f.write(p.backup.pack())
            print("已备份到", path)
        case ["restore", path]:
            if path == "-":
                content = sys.stdin.buffer.read(cdn_backup.PACKED + 1)
            else:
                with open(path, "rb") as f:
                    content = f.read(cdn_backup.PACKED + 1)
            if cdn_offsite.sealed(content):
                content = cdn_offsite.unseal(content, input("异地备份的恢复码：") if path != "-" else "")
            done = p.backup.restore(content, actor, trusted=True)
            print(f"已恢复 {done['sites']} 个域名、{done['nodes']} 个节点。恢复前的设置存为 {done['saved']}" + ("。故障切换已暂停，需要时在面板里重新打开" if done["cf"] else ""))
        case ["totp-off"]:
            p.totp_off(actor)
            print("两步验证已关闭，现在只用密码登录")
        case _:
            print(USAGE)


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) > 1:
        try:
            cli(sys.argv[1:])
        except (ApiError, ValueError) as exc:
            raise SystemExit(str(exc)) from None
        except OSError as exc:
            raise SystemExit(f"打不开文件 {exc.filename}：{exc.strerror}") from None
    else:
        serve()
