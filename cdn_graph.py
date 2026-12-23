"""Rules drawn on the canvas: saving them, trying them out, and how often each step was hit.

What a chart means is defined in cdn_common (clean_graph checks it, graph_conf and _graph turn it into nginx maps).
`walk` follows the same lines for one made-up request, so that a chart can be tried before it is used.
"""
import ipaddress
import json
import re
import time
from urllib.parse import unquote

import cdn_common as c

NEEDS = (1, 7, 0)  # first version of the node program that knows these charts


def _step(i, kind, x, y, name="", yes=0, no=0, **more):
    return {"id": i, "type": kind, "name": name or c.STEPS[kind][0], "x": x, "y": y, **{k: v for k, v in (("yes", yes), ("no", no)) if k in c.STEPS[kind][1]}, **more}


# Starting points. They are only ever copied; what is saved is the copy.
TEMPLATES = (
    {"id": "login", "name": "后台只让指定国家打开", "hint": "登录页和后台目录只放行选中的国家和地区，其他全部阻止",
     "nodes": [_step(1, "start", 0, 120, yes=2), _step(2, "path", 220, 120, "登录页和后台", yes=3, paths=["/wp-login.php", "/wp-admin/*"], methods=[]),
               _step(3, "path", 460, 40, "前台要用的接口", yes=0, no=4, paths=["/wp-admin/admin-ajax.php"], methods=[]),
               _step(4, "geo", 700, 120, "允许的国家", no=5, countries=["CN"]), _step(5, "block", 940, 200)]},
    {"id": "attack", "name": "有攻击特征就阻止", "hint": "网址、参数或浏览器标识里带攻击写法的请求直接挡掉",
     "nodes": [_step(1, "start", 0, 120, yes=2), _step(2, "waf", 220, 120, "攻击特征", yes=3, kinds=["file", "path", "sqli", "xss", "lfi", "ssrf", "crlf", "upload", "xxe", "rce", "scan"]), _step(3, "block", 460, 60)]},
    {"id": "doubt", "name": "可疑访客先验证", "hint": "名单上的 IP 和没有浏览器标识的访客，先通过浏览器验证才能打开网页",
     "nodes": [_step(1, "start", 0, 120, yes=2), _step(2, "bad", 220, 120, yes=4, no=3, kinds=["drop", "ipsum"]),
               _step(3, "ua", 460, 220, "没有标识", yes=4, words=[], empty=True), _step(4, "check", 700, 120)]},
    {"id": "tools", "name": "不让程序抓网页", "hint": "拦下 curl、python 等抓取程序，接口路径不受影响",
     "nodes": [_step(1, "start", 0, 120, yes=2), _step(2, "path", 220, 120, "接口", no=3, paths=["/api/*", "/wp-json/*"], methods=[]),
               _step(3, "ua", 460, 180, "抓取程序", yes=4, words=["curl/", "python-requests", "scrapy", "go-http-client", "wget/"], empty=False), _step(4, "block", 700, 120)]},
    {"id": "full", "name": "完整防护", "hint": "攻击特征直接阻止，名单上的 IP 要验证，指定国家之外的后台访问也阻止",
     "nodes": [_step(1, "start", 0, 160, yes=2), _step(2, "waf", 220, 160, "攻击特征", yes=7, no=3, kinds=["file", "path", "sqli", "xss", "lfi", "ssrf", "crlf", "upload", "xxe", "rce", "scan"]),
               _step(3, "path", 440, 220, "后台", yes=4, no=5, paths=["/wp-login.php", "/admin/*"], methods=[]), _step(4, "geo", 660, 160, "允许的国家", yes=5, no=7, countries=["CN"]),
               _step(5, "bad", 880, 260, yes=6, kinds=["drop", "ipsum"]), _step(6, "check", 1100, 240), _step(7, "block", 880, 60)]},
)


def _is(n, ask, waf):
    """Does this request meet the condition of the step? The same question that graph_conf asks in nginx."""
    kind = n["type"]
    if kind == "ip":
        ip = ipaddress.IPv4Address(ask["ip"])
        return any(ip in ipaddress.IPv4Network(x) for v in n["ips"] for x in c.nets(v))
    if kind == "geo":
        return ask["cc"] in n["countries"]
    if kind == "bad":
        return bool(set(n["kinds"]) & set(ask["bad"]))
    if kind == "ua":
        return n["empty"] if not ask["ua"] else any(re.search(".*".join(re.escape(p) for p in v.split("*")), ask["ua"], re.I) for v in n["words"])
    if kind == "path":
        return (not n["methods"] or ask["method"] in n["methods"]) and any(re.match(c.wildcard(p)[:-2] + r"\Z", ask["path"]) for p in n["paths"] or ["/*"])
    if "scan" in n["kinds"] and any(t in ask["ua"].lower() for t in (c.SCANNERS if waf["scan"] is None else waf["scan"])):
        return True
    return any(k in n["kinds"] and re.search(p, ask["uri"], re.I) for k, p in c.WAF)


def walk(graph, ask, waf):
    """-> (steps passed as [id, exit], what happens: pass|check|block)"""
    by, at, way = {n["id"]: n for n in graph["nodes"]}, next(n for n in graph["nodes"] if n["type"] == "start"), []
    while True:
        kind = at["type"]
        if kind == "block":
            return way + [[at["id"], ""]], "block"
        if kind == "check" and ask["page"] and not ask["passed"]:
            return way + [[at["id"], ""]], "check"
        way.append([at["id"], "yes" if kind in ("start", "check") or _is(at, ask, waf) else "no"])
        if not (to := at[way[-1][1]]):
            return way, "pass"
        at = by[to]


class Graphs:
    def __init__(self, panel, error):
        self.p, self.s, self.Error = panel, panel.s, error

    def saved(self):
        try:
            raw = json.loads(self.s.get("graphs") or "{}")
        except ValueError:
            raw = {}
        return {"next": int(raw.get("next") or 1), "list": c.clean_graphs(raw.get("list") or [], strict=False)}

    def _store(self, saved):
        self.s.set("graphs", json.dumps(saved, ensure_ascii=False))

    def active(self):
        return [g for g in self.saved()["list"] if g["mode"] != "off"]

    def wants(self):
        """Which public lists the nodes need for these charts. -> (countries, names of lists of attackers)"""
        steps = [n for g in self.active() if g["all"] or g["sites"] for n in c.reached(g)]
        return any(n["type"] == "geo" for n in steps), {k for n in steps if n["type"] == "bad" for k in n["kinds"]}

    def names(self):
        """For the pages that show what stopped a request."""
        return {str(g["id"]): {"name": g["name"], "nodes": {str(n["id"]): n["name"] for n in g["nodes"] if n["type"] in ("block", "check")}} for g in self.saved()["list"]}

    def forget(self, domain):
        saved = self.saved()
        for g in saved["list"]:
            g["sites"] = [d for d in g["sites"] if d != domain]
        self._store(saved)

    def view(self):
        hits = {}
        with self.s.reader() as read:
            for r in read("SELECT act, sum(blocked) n, sum(blocked=0) seen FROM requests WHERE ts>? AND act GLOB 'flow-*' GROUP BY act", int(time.time()) - 86400):
                hits[r["act"][5:]] = {"n": r["n"], "seen": r["seen"]}
        lists = self.p.lists
        old = [n["name"] for n in self.s.all("SELECT * FROM nodes WHERE token_hash IS NOT NULL") if self.version(n) < NEEDS]
        return {"list": self.saved()["list"], "hits": hits, "sites": [s["domain"] for s in self.s.sites()], "old": old, "most": [c.MOST_GRAPHS, c.MOST_STEPS],
                "templates": TEMPLATES, "methods": c.METHODS, "codes": sorted(lists.country.names), "bad": [{"id": b["id"], "name": b["name"], "hint": b["hint"]} for b in lists.view()["bad"]],
                "classes": [{"id": k, "name": name, "hint": hint} for k, (name, hint) in c.WAF_NAMES.items()] + [{"id": "scan", "name": "扫描工具", "hint": "浏览器标识里带 sqlmap、nikto 等扫描工具的名字"}]}

    @staticmethod
    def version(node):
        m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", str(json.loads(node["stats"] or "{}").get("version")))
        return tuple(int(x) for x in m.groups()) if m else (0,)

    def save(self, raw, actor, number=None):
        saved = self.saved()
        old = next((g for g in saved["list"] if g["id"] == number), None)
        if number and not old:
            raise self.Error(404, "没有这个规则流程")
        if not old and len(saved["list"]) >= c.MOST_GRAPHS:
            raise self.Error(400, f"最多 {c.MOST_GRAPHS} 个规则流程")
        new = c.clean_graph({**raw, "id": number or saved["next"]})
        have = {s["domain"] for s in self.s.sites()}
        new["sites"] = [d for d in new["sites"] if d in have]
        if new["mode"] != "off" and not new["all"] and not new["sites"]:
            raise self.Error(400, "请先选择用在哪些域名")
        if old:
            saved["list"][saved["list"].index(old)] = new
        else:
            saved["list"].append(new)
            saved["next"] += 1
        self._store(saved)
        self.s.bump()
        self.p.lists.wake.set()  # a list nobody needed until now has to be fetched first
        mode, where = {"off": "停用", "log": "只记录", "block": "生效"}[new["mode"]], "全部域名" if new["all"] else f"{len(new['sites'])} 个域名"
        self.s.event(actor, f"{'修改' if old else '新建'}规则流程“{new['name']}”（{mode}，{where}）")
        return {"id": new["id"]}

    def delete(self, number, actor):
        saved = self.saved()
        old = next((g for g in saved["list"] if g["id"] == number), None)
        if not old:
            raise self.Error(404, "没有这个规则流程")
        saved["list"].remove(old)
        self._store(saved)
        self.s.bump()
        self.s.event(actor, f"删除规则流程“{old['name']}”")

    def attempt(self, raw):
        """Send one made-up request through a chart, which need not be saved."""
        graph = c.clean_graph({**(raw.get("graph") or {}), "id": 1, "mode": "block"})
        found = self.p.lists.find(raw.get("ip"))
        uri = c.clean_words(raw.get("url"), 2000, "网址") or "/"
        uri = re.sub(r"^https?://[^/?#]+", "", uri).partition("#")[0]
        uri = uri if uri.startswith("/") else "/" + uri
        uri = re.sub(r"[^\x21-\x7e]", lambda m: "".join(f"%{b:02X}" for b in m[0].encode()), uri)
        method = str(raw.get("method") or "GET")
        if method not in c.METHODS:
            raise self.Error(400, "请求方法不对")
        path = c.plain_path(uri)
        ask = {"ip": found["ip"], "cc": found["cc"], "bad": [k for k, name in ((b["id"], b["name"]) for b in self.p.lists.view()["bad"]) if name in found["on"]],
               "ua": c.clean_words(raw.get("ua"), 500, "浏览器标识"), "method": method, "uri": uri, "path": path, "passed": raw.get("passed") is True,
               "page": method in ("GET", "HEAD") and not c.NO_CHECK.search(path)}
        way, end = walk(graph, ask, self.p.rules()[1])
        return {"way": way, "end": end, "cc": ask["cc"], "on": found["on"], "free": any(ipaddress.IPv4Address(ask["ip"]) in ipaddress.IPv4Network(n) for v in self.p.free_ips() for n in c.nets(v)), "page": ask["page"]}
