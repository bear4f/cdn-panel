"""Daily copies of everything needed to set the panel up again: sites, nodes, certificates and settings.

Not included: logs, traffic history, the login password and two-step login. A backup holds private keys and tokens.
"""
import calendar
import gzip
import hashlib
import json
import os
import re
import sqlite3
import threading
import time
import zlib
from urllib.parse import urlsplit

import cdn_certs
import cdn_cf
import cdn_common as c
import cdn_lists
import cdn_probe
import cdn_rules
import cdn_visits

FORMAT, PACKED, OPEN = 1, 6 << 20, 40 << 20
KEEP = {"auto": 14, "hand": 10, "before": 5}
NAME = re.compile(r"(auto|hand|before)-(\d{8}-\d{6})\.json\.gz")
SITE = ("domain", "origin_scheme", "origin_host", "origin_port", "cache_profile", "cache_days", "max_upload_mb", "buffering", "enabled", "cache_version", "options", "created")
NODE = ("id", "name", "region", "ip", "is_primary", "token_hash", "limit_gb", "probe_id", "cut", "created")
CERT = ("domain", "fp", "fullchain", "privkey")
OWN = (*CERT, "info", "created")
KEYS = ("lists", "guard", "guard_secret", "tune", "waf", "graphs", "cert_notes", "ways", "probe_url", "probe_kind", "probe_token", "probe_private", "cf", "cf_token", "who", "offsite")


class Backup(threading.Thread):
    def __init__(self, panel, lock):
        super().__init__(daemon=True)
        self.p, self.s, self.db_lock, self.lock, self.error = panel, panel.s, lock, threading.Lock(), ""
        self.checked = (None, "")  # the newest backup, and why it could not be restored
        self.dir = os.path.join(os.path.dirname(os.path.abspath(self.s.path)), "backups")

    # ---------- files ----------
    def pack(self):
        with self.db_lock:  # one moment for all tables
            rows = {name: self.s.all(f"SELECT {','.join(cols)} FROM {name}") for name, cols in (("sites", SITE), ("nodes", NODE), ("certs", CERT), ("own_certs", OWN))}
            rows["settings"] = {k: v for k in KEYS if (v := self.s.get(k)) is not None}
            rev = int(self.s.get("version", 0))
        return gzip.compress(json.dumps({"app": "cdn-panel", "format": FORMAT, "version": c.VERSION, "at": int(time.time()), "rev": rev, "tables": rows}, ensure_ascii=False).encode(), mtime=0)

    def make(self, kind):
        data = self.pack()
        with self.lock:
            os.makedirs(self.dir, mode=0o700, exist_ok=True)
            at = time.time()
            while os.path.exists(path := os.path.join(self.dir, f"{kind}-{time.strftime('%Y%m%d-%H%M%S', time.gmtime(at + 28800))}.json.gz")):
                at += 1
            with os.fdopen(os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(path + ".new", path)
            for old in [x["name"] for x in self.files() if x["kind"] == kind][KEEP[kind]:]:
                os.unlink(os.path.join(self.dir, old))
        return os.path.basename(path)

    def mark(self, name):
        """Tells a backup from an earlier one that had the same name."""
        try:
            s = os.stat(os.path.join(self.dir, name))
        except OSError:
            return name, 0, 0
        return name, s.st_ino, s.st_mtime_ns

    def files(self):
        out = []
        for name in os.listdir(self.dir) if os.path.isdir(self.dir) else []:
            if m := NAME.fullmatch(name):
                out.append({"name": name, "kind": m[1], "at": calendar.timegm(time.strptime(m[2], "%Y%m%d-%H%M%S")) - 28800,
                            "size": os.path.getsize(os.path.join(self.dir, name))})
        return sorted(out, key=lambda x: (x["at"], x["name"]), reverse=True)

    def path(self, name):
        if not NAME.fullmatch(str(name)) or not os.path.isfile(path := os.path.join(self.dir, name)):
            raise ValueError("没有这份备份")
        return path

    def read(self, name):
        with open(self.path(name), "rb") as f:
            return f.read()

    def delete(self, name, actor):
        os.unlink(self.path(name))
        self.s.event(actor, f"删除备份 {name}")

    def view(self):
        files = self.files()
        mark = files and self.mark(files[0]["name"])
        if files and mark != self.checked[0]:
            try:
                self.parse(self.read(files[0]["name"]), True)
                fault = ""
            except (ValueError, OSError) as exc:
                fault = f"最新的一份备份没有通过检查，可能无法恢复：{exc}"
            self.checked = (mark, fault)
        return {"files": files, "error": self.error or files and self.checked[1] or "", "keep": KEEP}

    # ---------- restoring ----------
    @staticmethod
    def unpack(data):
        try:
            if len(data) > PACKED:
                raise ValueError
            z = zlib.decompressobj(31)
            text = z.decompress(data, OPEN)
            if not z.eof:
                raise ValueError
            raw = json.loads(text)
            t = raw["tables"]
            if raw["app"] != "cdn-panel" or not all(isinstance(t[k], list) and all(isinstance(x, dict) for x in t[k]) for k in ("sites", "nodes", "certs")) or not isinstance(t["settings"], dict):
                raise ValueError
        except (ValueError, KeyError, TypeError, zlib.error):
            raise ValueError("这不是面板的备份文件，或者文件已经损坏") from None
        if raw.get("format") != FORMAT:
            raise ValueError("这份备份来自更新版本的面板，请先更新面板")
        return raw

    @staticmethod
    def clean(t, trusted):
        """Everything from the file goes through the same checks as input on the page."""
        text = lambda v, n: str(v or "")[:n]
        sites, nodes, certs, own = [], [], [], []
        for r in t["sites"]:
            options = r.get("options") or "{}"
            s = c.clean_site({**{k: r[k] for k in SITE if k in r and k not in ("created", "options")}, "options": c.clean_options(json.loads(options) if isinstance(options, str) else options)})
            sites.append({**{k: json.dumps(v) if isinstance(v, dict) else int(v) if isinstance(v, bool) else v for k, v in s.items() if k in SITE},
                          "created": int(r.get("created") or time.time())})
        for r in t["nodes"]:
            token, cut, probe = r.get("token_hash"), r.get("cut"), r.get("probe_id")
            if token is not None and not re.fullmatch(r"[0-9a-f]{64}", str(token)) or probe is not None and not (isinstance(probe, (int, str)) and str(probe) == cdn_probe.text(probe, 80)) or cut and not re.fullmatch(r"\d{1,7}(%|GB)", str(cut)):
                raise ValueError("备份里的节点信息不对")
            nodes.append({"id": c.clean_int(r["id"], 1, 2**31, "节点编号"), "name": text(r["name"], 40), "region": text(r.get("region"), 40), "ip": c.clean_ip(r["ip"]),
                          "is_primary": int(bool(r.get("is_primary"))), "token_hash": token, "limit_gb": c.clean_int(r.get("limit_gb") or 0, 0, 10**6, "每月流量"),
                          "probe_id": probe, "cut": cut, "created": int(r.get("created") or time.time())})
        names, ips = [s["domain"] for s in sites], [n["ip"] for n in nodes]
        if len(set(names)) < len(names) or len(set(ips)) < len(ips) or len({n["id"] for n in nodes}) < len(nodes):
            raise ValueError("备份里有重复的域名或节点")
        if set(ips) & {h for s in sites for h in [s["origin_host"], *(o["host"] for o in json.loads(s["options"])["origins"])]}:
            raise ValueError("备份里有源站和节点是同一台机器")
        if nodes and sum(n["is_primary"] for n in nodes) != 1:
            for i, n in enumerate(nodes):
                n["is_primary"] = int(not i)
        for r in t["certs"]:
            if r.get("domain") in names:
                if not re.fullmatch(r"[0-9A-Za-z:]{8,128}", str(r["fp"])) or not all(str(r[k]).startswith("-----BEGIN ") and len(r[k]) < 65536 for k in ("fullchain", "privkey")):
                    raise ValueError(f"备份里 {r['domain']} 的证书不对")
                certs.append({k: r[k] for k in CERT})
        for r in t.get("own_certs") or []:  # not there in backups made before 1.6.0
            if r.get("domain") in names:
                try:
                    got = cdn_certs.inspect(r["fullchain"], r["privkey"], r["domain"])
                except ValueError as exc:
                    if "过期" in str(exc):
                        continue  # of no use any more; the automatic one takes over
                    raise ValueError(f"备份里 {r['domain']} 的证书不对：{exc}") from None
                own.append({"domain": r["domain"], "fp": hashlib.sha256(got["fullchain"].encode()).hexdigest(), "fullchain": got["fullchain"], "privkey": got["privkey"],
                            "info": json.dumps({k: got[k] for k in ("names", "start", "expires", "issuer", "trusted", "why")}), "created": int(r.get("created") or time.time())})
        got = {k: str(v) for k, v in t["settings"].items() if k in KEYS}
        for k in ("lists", "guard", "tune", "waf", "cf", "graphs", "cert_notes", "ways", "who", "offsite"):
            if got.get(k) and not isinstance(json.loads(got[k]), dict):
                raise ValueError("备份里的设置不对")
        cdn_lists.clean_modes(json.loads(got.get("lists") or "{}"))
        c.tune(json.loads(got.get("tune") or "{}"), strict=False)
        c.clean_waf(json.loads(got.get("waf") or "{}"), strict=False)
        charts = json.loads(got.get("graphs") or "{}")
        charts = {"next": c.clean_int(charts.get("next") or 1, 1, 9999, "规则流程编号"), "list": c.clean_graphs(charts.get("list") or [])}
        for x in charts["list"]:
            x["sites"] = [d for d in x["sites"] if d in names]
        got["graphs"] = json.dumps(charts, ensure_ascii=False)
        got["cert_notes"] = json.dumps({d: c.clean_words(v, 100, "备注") for d, v in json.loads(got.get("cert_notes") or "{}").items() if d in names}, ensure_ascii=False)
        ids = {n["id"] for n in nodes}
        got["ways"] = json.dumps({d: cdn_rules.clean_way(w, ids) for d, w in json.loads(got.get("ways") or "{}").items() if d in names})
        if got.get("who"):
            got["who"] = json.dumps(cdn_visits.clean(json.loads(got["who"])), ensure_ascii=False)
        if got.get("offsite"):  # the same recovery code goes on working after the move
            o = json.loads(got["offsite"])
            if o.get("on") is not True or not re.fullmatch(r"([0-9A-HJKMNP-TV-Z]{5}-){4}[0-9A-HJKMNP-TV-Z]{5}", str(o.get("code"))):
                raise ValueError("备份里的设置不对")
            got["offsite"] = json.dumps({"on": True, "saved": bool(o.get("saved")), "code": o["code"]})
        g = json.loads(got.get("guard") or "{}")
        g = {**{k: c.clean_bool(g[k]) for k in ("on", "ban", "month") if k in g}, **({"day_gb": g["day_gb"] and c.clean_int(g["day_gb"], 0, 10**6, "每天流量上限")} if "day_gb" in g else {}),
             "allow": [c.clean_net(v) for v in g.get("allow", [])]}
        got["guard"] = json.dumps(g)
        cf = {**cdn_cf.CONF, **json.loads(got.get("cf") or "{}")}
        got["cf"] = json.dumps({"on": False, "wait": c.clean_int(cf["wait"], 2, 60, "等待时间"), "back": c.clean_bool(cf["back"]), "spent": c.clean_bool(cf["spent"]), "follow": c.clean_bool(cf["follow"]),
                                "sites": sorted(set(map(str, cf["sites"])) & set(names))})
        if got.get("cf_token") and not re.fullmatch(r"[A-Za-z0-9_-]{20,200}", got["cf_token"]) or got.get("guard_secret") and not re.fullmatch(r"[0-9a-f]{32}", got["guard_secret"]):
            raise ValueError("备份里的设置不对")
        if got.get("probe_url"):
            if got.get("probe_kind") and got["probe_kind"] not in cdn_probe.KINDS or urlsplit(got["probe_url"]).scheme not in ("http", "https"):
                raise ValueError("备份里的探针设置不对")
            if not trusted:  # only the command line may point the monitor at an internal address
                got["probe_private"] = "0"
        return sites, nodes, certs, own, got

    def parse(self, data, trusted):
        raw = self.unpack(data)
        try:
            return raw, self.clean(raw["tables"], trusted)
        except (KeyError, TypeError, AttributeError, json.JSONDecodeError):
            raise ValueError("备份的内容不完整") from None

    def restore(self, data, actor, trusted=False):
        raw, (sites, nodes, certs, own, got) = self.parse(data, trusted)
        saved = self.make("before")
        if self.s.get("offsite"):  # never go back to an earlier recovery code
            got["offsite"] = self.s.get("offsite")
        put = lambda table, row: self.s.run(f"INSERT INTO {table}({','.join(row)}) VALUES({','.join('?' * len(row))})", *row.values())
        with self.db_lock:
            self.s.run("BEGIN IMMEDIATE")
            try:
                was = {n["ip"]: n for n in self.s.all("SELECT * FROM nodes")}
                seen = {s["domain"]: s["cache_version"] for s in self.s.all("SELECT domain,cache_version FROM sites")}
                have = {r["domain"]: r for r in self.s.all("SELECT * FROM certs")}
                have_own = {r["domain"]: r for r in self.s.all("SELECT * FROM own_certs")}
                for table in ("sites", "nodes", "certs", "own_certs", "cert_asks"):
                    self.s.run(f"DELETE FROM {table}")
                for s in sites:  # never go back to an older cache number, nodes would show old pages
                    put("sites", {**s, "cache_version": max(s["cache_version"], seen.get(s["domain"], 0))})
                for n in nodes:
                    old = was.get(n["ip"]) or {}
                    put("nodes", {**{k: v for k, v in old.items() if k not in NODE}, **n, "token_hash": old.get("token_hash") or n["token_hash"]})
                    if old.get("id") != n["id"]:
                        self.s.run("DELETE FROM quality WHERE node=?", n["id"])
                for r in certs:  # the one in use is at least as fresh as the one in the backup
                    if r["domain"] not in {x["domain"] for x in own}:
                        put("certs", have.get(r["domain"], r))
                for r in own:
                    now = have_own.get(r["domain"])
                    put("own_certs", now if now and json.loads(now["info"])["expires"] > json.loads(r["info"])["expires"] else r)
                for d in set(seen) - {s["domain"] for s in sites}:
                    for table in ("jobs", "requests"):
                        self.s.run(f"DELETE FROM {table} WHERE domain=?", d)
                for k in KEYS:
                    self.s.run("DELETE FROM settings WHERE key=?", k)
                for k, v in got.items():
                    self.s.set(k, v)
                self.s.set("cf_state", "")
                self.s.set("offsite_last", "")
                self.s.set("version", max(int(self.s.get("version", 0)), c.clean_int(raw.get("rev", 0), 0, 2**40, "备份编号")) + 1)
                self.s.event(actor, f"恢复备份（{time.strftime('%Y-%m-%d %H:%M', time.gmtime(int(raw['at']) + 28800))}，{len(sites)} 个域名、{len(nodes)} 个节点）。恢复前的设置存为 {saved}")
                self.s.run("COMMIT")
            except BaseException:
                self.s.run("ROLLBACK")
                raise
        self.p.dns.wake.set()
        return {"sites": len(sites), "nodes": len(nodes), "cf": bool(got.get("cf_token")), "saved": saved}

    def run(self):
        while True:
            try:
                today = time.strftime("auto-%Y%m%d-", time.gmtime(time.time() + 28800))
                if not any(f["name"].startswith(today) for f in self.files()) and self.s.one("SELECT 1 FROM sites UNION SELECT 1 FROM nodes"):
                    self.make("auto")
                self.error = ""
                self.p.offsite.refresh()
            except (OSError, sqlite3.Error) as exc:
                self.error = "自动备份失败：" + (exc.strerror or "" if isinstance(exc, OSError) else "数据库忙")
                print("backup:", exc, flush=True)
            time.sleep(600)
