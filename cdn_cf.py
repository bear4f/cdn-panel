"""Moves a domain's A records at Cloudflare away from a node that stopped working, and back once it has recovered.

Careful on purpose: a record is only touched when every A record of the domain points at one of our nodes, the panel has
seen the trouble for a few minutes, the panel itself cannot open the site through the old node and can through the new one.
When the user switches it on, it also follows the advice of cdn_rules: only after the same advice has stood for hours, and
at most once a day for each domain.
"""
import http.client
import json
import re
import secrets
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import quote

import cdn_common as c
import cdn_rules as rules

API = "https://api.cloudflare.com/client/v4/"
CONF = {"on": False, "wait": 3, "back": True, "spent": True, "follow": False, "sites": []}
SETTLE, STEADY, RETURN = 180, 120, 900  # seconds: after the panel starts; before a node may take over; before moving back
DAILY = 6  # moves per domain in 24 hours, so that a node that keeps failing does not keep the records moving
HOLD, REST, AGAIN = 6 * 3600, 86400, 3600  # following advice: how long it must stand; between two changes; after a failed try
STOPPED = "流量到上限，已暂停服务"


class CfError(ValueError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):  # the token must never follow a redirect to another host
        return None


def call(token, method, path, body=None):
    req = urllib.request.Request(API + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/json", "User-Agent": "cdn-panel"})
    try:
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=15) as r:
            data = json.loads(r.read(4 << 20))
    except urllib.error.HTTPError as exc:
        if exc.code in (400, 401, 403):
            raise CfError("Cloudflare 不接受这个令牌，请检查令牌是否正确、有没有“区域 读取”和“DNS 编辑”权限") from None
        raise CfError("Cloudflare 请求太频繁，稍后会再试" if exc.code == 429 else f"Cloudflare 返回错误 {exc.code}") from None
    except (OSError, ValueError, http.client.HTTPException):
        raise CfError("连不上 Cloudflare 的接口") from None
    if not isinstance(data, dict) or not data.get("success"):
        raise CfError("Cloudflare 没有接受这次操作")
    return data


def reach(ip, domain, port=443):
    """Does the site open through this node? Asked for an address that is not in the cache and never needs the browser check."""
    try:
        with socket.create_connection((ip, port), timeout=6) as raw, ssl.create_default_context().wrap_socket(raw, server_hostname=domain) as s:
            s.settimeout(12)
            s.sendall(f"GET /favicon.ico?cdn-check={secrets.token_hex(6)} HTTP/1.1\r\nHost: {domain}\r\nUser-Agent: cdn-panel\r\nConnection: close\r\n\r\n".encode())
            m = re.match(rb"HTTP/1\.[01] (\d{3})", s.recv(64))
            return bool(m) and int(m[1]) not in (502, 503, 504)
    except (OSError, ValueError):
        return False


class Failover(threading.Thread):
    call, reach = staticmethod(call), staticmethod(reach)

    def __init__(self, panel):
        super().__init__(daemon=True)
        self.p, self.s = panel, panel.s
        self.lock, self.wake, self.started = threading.Lock(), threading.Event(), time.time()
        self.edit = threading.Lock()  # only around the stored settings; `lock` is also held while Cloudflare and the nodes are asked
        self.zones, self.since, self.notes, self.error = (0, []), {}, {}, ""
        self.advice = json.loads(self.s.get("cf_advice") or "{}")  # domain -> [advised addresses, time from which they count, why the last try failed]

    # ---------- settings ----------
    def conf(self):
        return {**CONF, **json.loads(self.s.get("cf") or "{}")}

    def state(self):
        return json.loads(self.s.get("cf_state") or "{}")

    def keep(self, domain, value):
        state = self.state()
        state.pop(domain, None)
        if value:
            state[domain] = value
        self.s.set("cf_state", json.dumps(state))

    def save(self, raw, actor):
        with self.lock:
            token = str(raw.get("token") or "").strip()
            if token:
                if not re.fullmatch(r"[A-Za-z0-9_-]{20,200}", token):
                    raise ValueError("令牌格式不对，请完整复制，不要带空格")
                self.zones = (0, [])
                if not self.zone_list(token):
                    raise CfError("这个令牌看不到任何域名，请在 Cloudflare 里给它加上要管理的域名")
            was = self.conf()["follow"]
            with self.edit:
                self._save(raw, token)
            new = self.conf()["follow"]
            self.s.event(actor, "修改故障切换设置" + ("（更换令牌）" if token else "（开启自动换节点）" if new > was else "（关闭自动换节点）" if new < was else ""))
            self.error, self.notes = "", {}
        self.wake.set()

    def _save(self, raw, token):
        conf = self.conf()
        for k in ("on", "back", "spent", "follow"):
            if k in raw:
                conf[k] = c.clean_bool(raw[k])
        if "wait" in raw:
            conf["wait"] = c.clean_int(raw["wait"], 2, 60, "等待时间")
        if "sites" in raw:
            known = {s["domain"] for s in self.s.all("SELECT domain FROM sites")}
            if not isinstance(raw["sites"], list) or not set(map(str, raw["sites"])) <= known:
                raise ValueError("选择的域名不对")
            conf["sites"] = sorted(set(raw["sites"]))
        if conf["on"] and not (token or self.s.get("cf_token")):
            raise ValueError("请先填写 Cloudflare 令牌")
        if conf["on"] and not conf["sites"]:
            raise ValueError("请至少选择一个域名")
        if token:
            self.s.set("cf_token", token)
        self.s.set("cf", json.dumps(conf))

    def active(self):
        return bool(self.conf()["on"] and self.s.get("cf_token"))

    def join(self, domain, actor):
        """Look after a domain that was just added. Returns why that has no effect yet, if so."""
        if not self.active():
            raise ValueError("故障切换没有开启")
        with self.edit:
            conf = self.conf()
            self.s.set("cf", json.dumps({**conf, "sites": sorted({*conf["sites"], domain})}))
        self.s.event(actor, f"{domain} 加入故障切换")
        try:
            self.zone(self.s.get("cf_token"), domain)
        except CfError as exc:
            return str(exc)
        return ""

    def drop(self, domain):
        """A deleted domain is not looked after again when somebody adds it anew."""
        with self.edit:
            conf = self.conf()
            if domain in conf["sites"]:
                self.s.set("cf", json.dumps({**conf, "sites": [d for d in conf["sites"] if d != domain]}))

    def off(self, actor):
        with self.lock:
            self.advice = {}
            for k in ("cf_token", "cf_state", "cf_advice"):
                self.s.set(k, "")
            with self.edit:
                self.s.set("cf", json.dumps({**self.conf(), "on": False}))
            self.zones, self.notes, self.error = (0, []), {}, ""
            self.s.event(actor, "删除 Cloudflare 令牌，停用故障切换")

    def due(self):
        """When the records of a domain will follow the advice, for those that do so by themselves."""
        conf, state = self.conf(), self.state()
        if not (conf["follow"] and self.active()):
            return {}
        return {d: int(max(x[1] + HOLD, (state.get(d) or {}).get("tuned", 0) + REST)) for d, x in list(self.advice.items()) if d in conf["sites"]}

    def auto(self):
        """The domains that follow the advice by themselves, and why that did not work the last time."""
        conf = self.conf()
        sites = conf["sites"] if conf["follow"] and self.active() else []
        return {"on": bool(conf["follow"] and self.active()), "sites": sites, "failed": {d: x[2] for d, x in list(self.advice.items()) if x[2] and d in sites}}

    def remember(self):
        """The hours that advice has stood count on after the panel was restarted or updated."""
        text = json.dumps(self.advice, sort_keys=True)
        if text != (self.s.get("cf_advice") or "{}"):
            self.s.set("cf_advice", text)

    def moved(self):
        return {d: {"at": m["at"], "from": sorted(r["content"] for r in m["from"]), "to": m["to"], "why": m["why"]}
                 for d, x in self.state().items() if (m := x.get("moved"))}

    def view(self):
        return {"conf": self.conf(), "token_set": bool(self.s.get("cf_token")), "moved": self.moved(), "notes": self.notes, "error": self.error,
                "sites": [s["domain"] for s in self.s.all("SELECT domain FROM sites ORDER BY created, domain")]}

    # ---------- Cloudflare ----------
    def zone_list(self, token):
        if self.zones[0] < time.time() - 600:
            found = []
            for page in range(1, 21):
                rows = self.call(token, "GET", f"zones?per_page=50&page={page}")["result"]
                found += [(z["name"], z["id"]) for z in rows if re.fullmatch(r"[0-9a-f]{32}", str(z["id"]))]
                if len(rows) < 50:
                    break
            self.zones = (time.time(), found)
        return self.zones[1]

    def zone(self, token, domain):
        fits = [z for z in self.zone_list(token) if domain == z[0] or domain.endswith("." + z[0])]
        if not fits:
            raise CfError("令牌管不到这个域名")
        return max(fits, key=lambda z: len(z[0]))[1]

    def records(self, token, domain):
        path = f"zones/{self.zone(token, domain)}/dns_records"
        rows = self.call(token, "GET", f"{path}?type=A&per_page=100&name={quote(domain)}")["result"]
        return path, [r for r in rows if r["type"] == "A" and r["name"] == domain and re.fullmatch(r"[0-9a-f]{32}", str(r["id"]))]

    def check(self):
        """What the token can see for every site, to show before anything is switched on."""
        token, names, out = self.s.get("cf_token"), {n["ip"]: n["name"] for n in self.s.all("SELECT ip,name FROM nodes")}, []
        if not token:
            raise ValueError("请先填写 Cloudflare 令牌")
        for s in self.s.all("SELECT domain FROM sites ORDER BY created, domain"):
            row = {"domain": s["domain"], "records": [], "ok": False, "why": ""}
            try:
                found = self.records(token, s["domain"])[1]
                row["records"] = [{"ip": r["content"], "node": names.get(r["content"]), "proxied": bool(r.get("proxied"))} for r in found]
                row["why"] = "没有 A 记录" if not found else "" if all(x["node"] for x in row["records"]) else "解析没有全部指向自己的节点，不会自动修改"
                row["ok"] = not row["why"]
            except CfError as exc:
                row["why"] = str(exc)
            out.append(row)
        return out

    # ---------- deciding ----------
    @staticmethod
    def trouble(node, domain, any_cert, any_origin, spent):
        """Why visitors cannot use this node. A rejected new configuration is not a reason: the old one still works."""
        why = rules.blocked({**node, "error": ""}, domain, any_cert, any_origin)
        if (node["stats"].get("guard") or {}).get("stop"):
            why = why or STOPPED
        return why if spent or why not in (rules.SPENT, STOPPED) else None

    def round(self):
        conf, token = self.conf(), self.s.get("cf_token")
        if not (conf["on"] and token):
            self.since, self.advice = {}, {}
            self.remember()
            return
        nodes, at, known = self.p.nodes_view(), time.time(), {}
        sites = {s["domain"] for s in self.s.all("SELECT domain FROM sites WHERE enabled=1")} & set(conf["sites"])
        for d in sites:
            any_cert = any(d in n["certs"] for n in nodes if n["online"])
            any_origin = any(rules.origin_ok(n["health"][d]) for n in nodes if n["online"] and d in n["health"])
            for n in nodes:
                why = self.trouble(n, d, any_cert, any_origin, conf["spent"])
                old = self.since.get((d, n["ip"]))
                known[d, n["ip"]] = (why, old[1] if old and bool(old[0]) == bool(why) else at)
        self.since, self.error = known, ""
        for d in set(self.state()) - {s["domain"] for s in self.s.all("SELECT domain FROM sites")}:
            self.keep(d, None)
        if at < self.started + SETTLE:  # nodes are still reporting in after a restart
            return
        for d in sorted(sites):
            try:
                self.notes[d] = self.site(token, d, nodes, conf, at) or ""
            except CfError as exc:
                self.notes[d] = str(exc)
        self.notes = {d: v for d, v in self.notes.items() if v and d in sites}
        self.advice = {d: v for d, v in self.advice.items() if d in sites}
        self.remember()

    def site(self, token, domain, nodes, conf, at):
        mine = {n["ip"]: n for n in nodes}
        bad = {ip for ip in mine if (x := self.since[domain, ip])[0] and at - x[1] >= conf["wait"] * 60}
        entry = self.state().get(domain) or {}
        moved = entry.get("moved")
        home = {r["content"] for r in moved["from"]} if moved else set()
        rested = moved and all(ip not in mine or not (x := self.since[domain, ip])[0] and at - x[1] >= RETURN for ip in home)
        if not bad and not moved:
            return self.follow(token, domain, nodes, conf, at, entry)
        self.advice.pop(domain, None)
        if not bad and not (rested and conf["back"]):
            return
        path, now = self.records(token, domain)
        ips = {r["content"] for r in now}
        if not now or not ips <= set(mine):
            return "解析没有全部指向自己的节点，没有自动修改"
        if moved and ips != set(moved["to"]) and not (ips & bad):
            self.keep(domain, {**entry, "moved": None})
            if ips != home:
                self.s.event("自动切换", f"{domain} 的解析已被手动改过，不再自动切回")
            return
        down = [r for r in now if r["content"] in bad]
        if not down:
            if rested and conf["back"]:
                return self.home(token, domain, "自动切换")
            return
        down = [r for r in down if self.since[domain, r["content"]][0] in (rules.SPENT, STOPPED) or not self.reach(r["content"], domain)]
        if not down:
            return "节点状态异常，但网站还能正常打开，暂不切换"
        times = [t for t in entry.get("times", []) if t > at - 86400]
        if len(times) >= DAILY:
            return f"今天已经切换 {DAILY} 次，暂停自动切换，请检查节点"
        fine = {ip for ip in mine if not (x := self.since[domain, ip])[0] and at - x[1] >= STEADY}
        stay = {r["content"] for r in now if r not in down}
        steady = {ip for ip in stay if ip in fine and self.reach(ip, domain)}
        if steady:
            swap = []  # another record already works, taking the broken ones out is enough
        else:
            tuned = self.p.rules()[0]["plan"]
            plan = rules.plan(domain, sorted(ips), nodes, tuned, self.p.way(domain))
            order = plan["want"] + [r["ip"] for r in plan["rows"] if r["ip"] not in plan["want"]]
            swap = [ip for ip in order if ip in fine and ip not in stay and self.reach(ip, domain)][:max(1, min(len(down), len(plan["want"])))]
            if not swap:
                return "节点出问题了，但没有别的节点能打开这个网站"
        why = "、".join(dict.fromkeys(f"{mine[r['content']]['name']} {self.since[domain, r['content']][0]}" for r in down))
        keep = ("content", "ttl", "proxied", "comment")
        first = moved["from"] if moved and ips == set(moved["to"]) else [{k: r[k] for k in keep if r.get(k) is not None} for r in now]
        to = sorted(stay | set(swap))
        self.keep(domain, {**entry, "times": times + [int(at)], "moved": {"at": int(at), "from": first, "to": to, "why": why}})
        self.apply(token, path, down, [{"content": ip} for ip in swap])
        self.seen(domain, to, now)
        name = lambda ip: mine[ip]["name"] if ip in mine else ip
        self.s.event("自动切换", f"{domain}：{why}，解析改为 {'、'.join(name(ip) for ip in to)}")
        self.p.dns.wake.set()

    def follow(self, token, domain, nodes, conf, at, entry):
        """No node is in trouble: point the domain at the faster nodes once the advice has proved steady."""
        found, way, plan = self.p.dns.view(domain)[0] or [], self.p.way(domain), None
        if conf["follow"] and way["mode"] != "pick" and found and set(found) <= {n["ip"] for n in nodes}:
            plan = rules.plan(domain, found, nodes, self.p.rules()[0]["plan"], way)
        # a node that is out of use is the business of the failover above, with its own settings
        if not plan or plan["status"] != "change" or any(r["role"] == "off" and r["ip"] in found for r in plan["rows"]):
            self.advice.pop(domain, None)
            return
        want = sorted(plan["want"])
        if self.advice.get(domain, [None])[0] != want:
            self.advice[domain] = [want, at, ""]
        since, note = self.advice[domain][1:]
        if at - since < HOLD or at - entry.get("tuned", 0) < REST:
            return note
        try:
            if self._point(token, domain, "自动调整"):
                self.keep(domain, {**(self.state().get(domain) or {}), "tuned": int(at)})
            self.advice.pop(domain, None)
        except CfError as exc:
            self.advice[domain] = [want, at - HOLD + AGAIN, f"自动调整没有成功：{exc}"]
            return self.advice[domain][2]

    def apply(self, token, path, old, new):
        """Turn the records `old` into `new`; changing one in place leaves no moment without an answer."""
        for r, n in zip(old, new):
            self.call(token, "PATCH", f"{path}/{r['id']}", n)
        for n in new[len(old):]:
            self.call(token, "POST", path, n)
        for r in old[len(new):]:
            self.call(token, "DELETE", f"{path}/{r['id']}")

    def seen(self, domain, ips, records):
        """Behind Cloudflare's proxy the addresses of the nodes never show up in DNS, so there is nothing to wait for."""
        if not any(r.get("proxied") for r in records):
            self.p.dns.expect(domain, ips)

    def home(self, token, domain, actor):
        entry = self.state().get(domain) or {}
        moved = entry.get("moved")
        if not moved:
            raise CfError("这个域名没有被切换过")
        names = {n["ip"]: n["name"] for n in self.s.all("SELECT ip,name FROM nodes")}
        want = {r["content"]: r for r in moved["from"] if r["content"] in names}
        path, now = self.records(token, domain)
        if not want or {r["content"] for r in now} != set(moved["to"]):
            self.keep(domain, {**entry, "moved": None})
            raise CfError("原来的节点已删除，或解析已被手动改过，不再切回")
        for ip in want:
            if not self.reach(ip, domain):
                raise CfError(f"{names[ip]} 还打不开这个网站，暂不切回")
        gone = [r for r in now if r["content"] not in want]
        have = {r["content"] for r in now}
        self.apply(token, path, gone, [{"type": "A", "name": domain, **r} for ip, r in want.items() if ip not in have])
        self.keep(domain, {**entry, "moved": None})
        self.seen(domain, want, list(want.values()))
        self.s.event(actor, f"{domain}：解析切回 {'、'.join(names[ip] for ip in want)}")
        self.p.dns.wake.set()

    def point(self, domain, actor):
        """The user asks for it: point the A records at the nodes that the domain should use now. -> did anything change"""
        token = self.s.get("cf_token")
        if not token:
            raise ValueError("还没有填写 Cloudflare 令牌，请到“防护规则 → 故障切换”里填写")
        with self.lock:
            return self._point(token, domain, actor)

    def _point(self, token, domain, actor):
        path, now = self.records(token, domain)
        nodes = self.p.nodes_view()
        names, ips = {n["ip"]: n["name"] for n in nodes}, {r["content"] for r in now}
        if not now:
            raise CfError("Cloudflare 里没有这个域名的 A 记录，请先手动添加")
        if not ips <= set(names):
            raise CfError(f"解析现在指向别的服务器（{'、'.join(sorted(ips - set(names)))}）。为避免误改，第一次请在 Cloudflare 手动改到节点")
        way = self.p.way(domain)
        plan = rules.plan(domain, sorted(ips), nodes, self.p.rules()[0]["plan"], way)
        want = plan["want"]
        if not want:
            raise CfError("现在没有可用的节点")
        if plan["lost"]:
            raise CfError("你指定的节点现在都不能用，解析没有修改")
        bad = [names[ip] for ip in want if ip not in ips and not self.reach(ip, domain)]
        if bad:
            raise CfError(f"{'、'.join(bad)} 现在打不开这个网站，解析没有修改")
        entry = self.state().get(domain) or {}
        settle = lambda: entry.get("moved") and self.keep(domain, {**entry, "moved": None})
        if set(want) == ips:
            if way["mode"] == "pick":  # chosen by hand, so an earlier automatic move is not undone later
                settle()
            return False
        like = {k: now[0][k] for k in ("ttl", "proxied") if now[0].get(k) is not None}
        self.apply(token, path, [r for r in now if r["content"] not in want],
                   [{"type": "A", "name": domain, **like, "content": ip} for ip in want if ip not in ips])
        settle()
        self.seen(domain, want, now)
        self.s.event(actor, f"{domain}：解析从 {'、'.join(sorted(names[ip] for ip in ips))} 改为 {'、'.join(names[ip] for ip in want)}")
        self.p.dns.wake.set()
        return True

    def back(self, domain, actor):
        with self.lock:
            self.home(self.s.get("cf_token") or "", domain, actor)

    def run(self):
        while True:
            try:
                with self.lock:
                    self.round()
            except Exception as exc:  # this thread must survive anything; the journal gets the kind of error only
                self.error = "检查时出错"
                print("failover:", type(exc).__name__, flush=True)
            self.wake.wait(30)
            self.wake.clear()
