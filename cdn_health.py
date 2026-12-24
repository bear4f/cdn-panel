"""A check-up every few minutes: things that work but could be safer or better, each with the reason and what to do about it.

What needs attention this very moment (a node that is offline, a certificate that failed) is shown by the page itself and not repeated here.
"""
import ipaddress
import itertools
import json
import re
import sqlite3
import threading
import time

import cdn_rules as rules

DAY = 86400
NAMES = {"flood": "一直失败的请求", "errors": "源站报错", "slow": "源站速度", "plain": "回源加密", "totp": "两步验证", "guard": "防刷总开关", "waf": "WAF 防火墙", "copies": "异地备份",
         "failover": "故障切换", "room": "节点内存和磁盘", "quota": "流量额度", "update": "面板版本"}
LOGS = ("flood", "errors", "slow")  # these read a whole day of the log; all others only compare settings and are cheap
CODES = {500: "源站程序内部出错", 502: "节点连不上源站，或者连接被源站中断", 503: "源站暂时不接受请求，多半是同时来的请求太多", 504: "源站太久没有回应"}
KNOWN = ((r"^/api/clients/", "Komari 监控客户端"), (r"^/proto\.NezhaService|^/api/v1/(server|service)", "哪吒监控客户端"))


def outside(host):
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return True


def listed(names, most=3):
    return "、".join(names[:most]) + (f" 等 {len(names)} 个" if len(names) > most else "")


class Health(threading.Thread):
    EVERY, FULL = 300, 3  # programs are told from people every 5 minutes; whatever reads the whole last day runs every third time

    def __init__(self, panel):
        super().__init__(daemon=True)
        self.p, self.s, self.lock, self.result, self.asked = panel, panel.s, threading.Lock(), {"at": 0, "found": []}, 0
        self.logs, self.checked, self.seen = [], [], {}

    # ---------- what the administrator does not want to see ----------
    def hidden(self):
        try:
            return {k: v for k, v in json.loads(self.s.get("health_off") or "{}").items() if not v or v > time.time()}
        except (ValueError, AttributeError):
            return {}

    def ignore(self, keys, days, actor):
        now = {k: x for x in self.result["found"] for k in x["keys"]}
        if not isinstance(keys, list) or not keys or not set(map(str, keys)) <= set(now) or days not in (0, 7, 30):
            raise ValueError("这一项已经变了，请刷新后再试")
        self.s.set("health_off", json.dumps({**self.hidden(), **{k: int(time.time() + days * DAY) if days else 0 for k in keys}}))
        self.s.event(actor, f"体检：不再提醒“{now[keys[0]]['title'][:60]}”" + (f"（{days} 天）" if days else ""))
        self.look()

    def restore(self, actor):
        self.s.set("health_off", "")
        self.s.event(actor, "体检：恢复全部提醒")
        self.look()

    # ---------- the checks ----------
    def look(self):
        with self.lock:
            off, sites, nodes = self.hidden(), self._sites(), self.p.nodes_view()
            with self.s.reader() as read:
                self.read = read
                try:
                    self.seen = {r["domain"]: r["n"] for r in read("SELECT domain, count(*) n FROM requests WHERE ts>? AND act LIKE 'waf%' AND blocked=0 GROUP BY domain", time.time() - 7 * DAY)}
                except sqlite3.Error as exc:
                    print("health: waf", exc, flush=True)
                self.logs, self.checked = self._check(LOGS, sites, nodes, off)
            return self._publish(sites, nodes, off, int(time.time()))

    def view(self, nodes=None):
        """The last check-up with everything that only depends on settings looked at again, so that a problem just solved is gone at once."""
        if not self.result["at"] or not self.lock.acquire(blocking=False):  # a check-up is running: do not make the page wait for it
            return self.result
        try:
            return self._publish(self._sites(), nodes or self.p.nodes_view(), self.hidden(), self.result["at"])
        finally:
            self.lock.release()

    def _sites(self):
        return [s for s in self.s.sites("enabled=1") if not s["options"]["maint"]]

    def _check(self, kinds, sites, nodes, off):
        found, checked, nodes = [], [], [n for n in nodes if n["joined"]]
        for kind in kinds:
            try:
                rows = getattr(self, "_" + kind)(sites, nodes, lambda k, kind=kind: f"{kind}:{k}" in off)
            except sqlite3.Error as exc:
                print("health:", kind, exc, flush=True)
                continue
            if rows is not None:
                checked.append(kind)
                found += [{"kind": kind, **r, "keys": [f"{kind}:{k}" for k in r["keys"]]} for r in rows]
        return found, checked

    def _publish(self, sites, nodes, off, at):
        denied = {s["domain"]: s["options"]["ip_deny"] for s in sites}

        def still(r):  # the site is still in use, and the address was not blocked meanwhile
            d, _, ip = r["keys"][0].split(":", 1)[1].partition("|")
            return r["keys"][0] not in off and d in denied and ip not in denied[d]
        found, checked = self._check([k for k in NAMES if k not in LOGS], sites, nodes, off)
        found, checked = [r for r in self.logs if still(r)] + found, self.checked + checked
        found.sort(key=lambda r: ("bad", "warn", "tip").index(r["level"]))
        bad = {r["kind"] for r in found}
        self.result = {"at": at, "found": found, "good": [n for k, n in NAMES.items() if k in checked and k not in bad], "hidden": len(off)}
        return self.result

    def _flood(self, sites, nodes, off):
        """One address whose requests nearly all fail, hour after hour: usually something forgotten on a server."""
        t, out = time.time(), []
        opts = {s["domain"]: s["options"] for s in sites}
        own, mine = self.p.checker(self.p.free_ips()), {n["ip"]: n["name"] for n in nodes}
        for r in self.read("SELECT domain, ip, count(*) n, sum(status>=400) bad, max(ts) last, min(ts) first FROM requests WHERE ts>? AND blocked=0 GROUP BY domain, ip HAVING n>=1000 AND bad>=n*0.9 AND last>? "
                           "ORDER BY n DESC LIMIT 20", t - DAY, t - 1800):
            d, ip = r["domain"], r["ip"]
            if d not in opts or off(f"{d}|{ip}") or ip in opts[d]["ip_deny"]:
                continue
            top = self.read("SELECT path, status, ua, count(*) n FROM requests WHERE domain=? AND ts>? AND ip=? AND status>=400 GROUP BY path, status, ua ORDER BY n DESC LIMIT 1", d, t - DAY, ip)[0]
            total = self.read("SELECT count(*) n FROM requests WHERE domain=? AND ts>?", d, t - DAY)[0]["n"]
            known = next((name for rule, name in KNOWN if re.search(rule, top["path"])), None)
            is_mine = ":" not in ip and own(ip)
            hours = max(1, (r["last"] - r["first"]) / 3600)
            out.append({"level": "warn", "keys": [f"{d}|{ip}"], "title": f"{ip}{f'（{mine[ip]}）' if ip in mine else ''} 一直在请求 {d}，但几乎全部失败",
                        "why": f"近 24 小时 {r['n']:,} 次（每小时约 {r['n'] / hours:,.0f} 次），占这个域名请求的 {r['n'] / total:.0%}。主要是 {top['path'][:80]}，返回 {top['status']}。"
                               + (f"像是没有卸载干净的{known}，" if known else f"标识是 {top['ua'][:40] or '空'}，多半是某台机器上的程序设置不对，")
                               + ("这是你自己的机器，请登录上去停掉它。" if is_mine else "如果是你的机器，请登录上去停掉它。不认识的话可以直接拉黑。"),
                        "do": [{"t": "看日志", "log": d, "q": {"ip": ip, "minutes": "1440"}}] + ([] if is_mine else [{"t": "拉黑这个 IP", "ban": d, "ip": ip}])})
        return out

    def _errors(self, sites, nodes, off):
        t, out = time.time(), []
        names = {s["domain"] for s in sites}
        for r in self.read("SELECT domain, count(*) n, sum(status>=500) bad, max(CASE WHEN status>=500 THEN ts END) last FROM requests WHERE ts>? AND blocked=0 GROUP BY domain HAVING bad>=20 AND last>?", t - DAY, t - 6 * 3600):
            d = r["domain"]
            if d not in names or off(d):
                continue
            top = self.read("SELECT path, status, count(*) n FROM requests WHERE domain=? AND ts>? AND blocked=0 AND status>=500 GROUP BY path, status ORDER BY n DESC LIMIT 1", d, t - DAY)[0]
            out.append({"level": "bad" if r["bad"] >= 50 and r["bad"] >= r["n"] * .05 else "warn", "keys": [d], "title": f"{d} 的源站在报错",
                        "why": f"近 24 小时有 {r['bad']:,} 次服务器错误，占 {r['bad'] / r['n']:.1%}。最多的是 {top['path'][:80]}，返回 {top['status']}：{CODES.get(top['status'], '源站返回的错误')}。请检查源站上的程序。",
                        "do": [{"t": "看日志", "log": d, "q": {"status": "5xx", "minutes": "1440"}}]})
        return out

    def _slow(self, sites, nodes, off):
        """The middle one of all answers from the origin. Left out: open connections, which count as one very long request, and downloads."""
        t, out = time.time(), []
        where = "domain=? AND ts>? AND status BETWEEN 200 AND 299 AND blocked=0 AND cache NOT IN ('HIT','STALE','UPDATING','REVALIDATED') AND bytes<1048576"
        for s in sites:
            d = s["domain"]
            n = self.read(f"SELECT count(*) n FROM requests WHERE {where}", d, t - DAY)[0]["n"]
            if n < 200 or off(d):
                continue
            ms = self.read(f"SELECT ms FROM requests WHERE {where} ORDER BY ms LIMIT 1 OFFSET ?", d, t - DAY, n // 2)[0]["ms"]
            if ms >= 1500:
                out.append({"level": "warn", "keys": [d], "title": f"{d} 的源站响应慢", "why": f"近 24 小时，一半以上的请求要等 {ms / 1000:.1f} 秒以上。这是源站处理和传输的时间，换节点或加缓存只能解决一部分，先看源站的负载。",
                            "do": [{"t": "看源站设置", "to": f"#/site/{d}/origin"}]})
        return out

    def _plain(self, sites, nodes, off):
        hit = [s["domain"] for s in sites if s["origin_scheme"] == "http" and outside(s["origin_host"]) and not off(s["domain"])]
        return hit and [{"level": "warn", "keys": hit, "title": f"{len(hit)} 个域名回源没有加密", "why": f"{listed(hit)}：访客到节点是 HTTPS，但节点到源站走公网 HTTP，登录密码和内容可能在路上被看到。"
                         "源站能用 HTTPS 的话，把回源协议改成 HTTPS，端口一般是 443。改之前先确认源站的 HTTPS 能打开。", "do": [{"t": d, "to": f"#/site/{d}/origin"} for d in hit[:4]]}] or []

    def _totp(self, sites, nodes, off):
        return [] if self.s.get("totp") or off("") else [{"level": "warn", "keys": [""], "title": "登录没有开两步验证", "why": "面板能改全部网站的设置。现在只要有人知道密码就能登录，开启后还需要你手机上的验证码。",
                                                         "do": [{"t": "去开启", "to": "#/account"}]}]

    def _guard(self, sites, nodes, off):
        g = self.p.guard()
        if off("") or not sites or g["on"] and g["ban"]:
            return []
        return [{"level": "warn", "keys": [""], "title": "自动封禁没有开" if g["on"] else "防刷总开关是关的", "why": "有人大量刷流量时，节点不会自动拦截，可能用光当月流量。", "do": [{"t": "去开启", "to": "#/guard/limits"}]}]

    def _waf(self, sites, nodes, off):
        t, out = time.time(), []
        old = lambda s: s["created"] < t - 3 * DAY
        none = [s["domain"] for s in sites if s["options"]["waf"] == "off" and not off(s["domain"])]
        if none:
            out.append({"level": "tip", "keys": none, "title": f"{len(none)} 个域名没有开 WAF", "why": f"{listed(none)}：扫描漏洞、注入一类的请求会直接到达源站。可以先设为“只记录”，看几天日志再决定要不要拦截。", "do": [{"t": "去设置", "to": f"#/site/{none[0]}/security"}]})
        seen = self.seen
        hit = [s["domain"] for s in sites if s["options"]["waf"] == "log" and old(s) and seen.get(s["domain"], 0) >= 20 and not off(s["domain"])]
        if hit:
            out.append({"level": "tip", "keys": hit, "title": f"{len(hit)} 个域名的 WAF 只记录，不拦截", "why": f"近 7 天在 {listed(hit)} 发现 {sum(seen[d] for d in hit):,} 次可疑请求，都放行了。先看日志里有没有正常的请求被误认，没有的话可以改成拦截。",
                        "do": [{"t": "看日志", "log": max(hit, key=seen.get), "q": {"act": "logged", "minutes": "10080"}}, {"t": "去设置", "to": f"#/site/{max(hit, key=seen.get)}/security"}]})
        return out

    def _copies(self, sites, nodes, off):
        if not nodes or off(""):
            return []
        v, go = self.p.offsite.view(), [{"t": "去设置", "to": "#/account"}]
        row = lambda level, title, why: [{"level": level, "keys": [""], "title": title, "why": why, "do": go}]
        if not v["on"]:
            return row("warn", "备份只存在面板服务器上", "这台服务器坏了，备份也会一起丢失。开启异地备份后，每天加密存一份到各节点。")
        if not v["saved"]:
            return row("warn", "异地备份的恢复码还没有保存", "没有恢复码，节点上的备份打不开。请把它存到面板以外的地方。")
        if v["error"]:
            return row("bad", "异地备份没有成功", v["error"] + "。")
        if v["last"] and v["last"]["at"] < time.time() - 2 * 3600 and not any(n["state"] == "ok" for n in v["nodes"]):
            return row("bad", "没有一台节点存有最新的备份", "可能是节点程序还是旧版、离线，或者磁盘满了。各节点的情况在“账户安全”页面。")
        return []

    def _failover(self, sites, nodes, off):
        if len(nodes) < 2 or not sites or off("") or self.p.cf.conf()["on"]:
            return []
        return [{"level": "tip", "keys": [""], "title": "节点坏了不会自动切换", "why": f"现有 {len(nodes)} 台节点。正在用的那台离线时，要你自己去改 DNS。域名在 Cloudflare 的话，可以让面板自动换到备用节点。", "do": [{"t": "去设置", "to": "#/guard/switch"}]}]

    def _room(self, sites, nodes, off):
        out = []
        for n in nodes:
            v = n["stats"]
            if not n["online"]:
                continue
            for key, name, used, total, warn, bad, why in (("disk", "磁盘", "disk_used", "disk_total", .85, .95, "磁盘满了以后，缓存、日志和证书都写不进去，网站可能打不开。请清理这台机器上不用的文件。"),
                                                           ("mem", "内存", "mem_used", "mem_total", .92, .97, "内存用完时系统会强行结束程序，可能中断网站。请看看上面还跑着什么，或者换大一点的机器。")):
                part = v[used] / v[total] if v.get(total) and v.get(used) else 0
                if part >= warn and not off(f"{n['ip']}|{key}"):
                    out.append({"level": "bad" if part >= bad else "warn", "keys": [f"{n['ip']}|{key}"], "title": f"节点 {n['name']} 的{name}用了 {part:.0%}", "why": why, "do": [{"t": "看节点", "to": "#/nodes"}]})
        return out

    def _quota(self, sites, nodes, off):
        if self.s.get("probe_url") and not self.p.probe.at and not self.p.probe.error:
            return None  # just started: the monitor, which may know the figures, has not answered yet
        hit = [n for n in nodes if not rules.usage(n)[1] and not off(n["ip"])]
        return [{"level": "tip", "keys": [n["ip"] for n in hit], "title": f"{len(hit)} 台节点没有填每月流量", "why": f"{listed([n['name'] for n in hit])}：面板不知道额度，快用完时不能提醒，也不会自动停用。流量不限的机器可以忽略这条。",
                 "do": [{"t": "去填写", "to": "#/nodes"}]}] if hit else []

    def _update(self, sites, nodes, off):
        v = self.p.updater.latest
        if "version" not in v:
            return None  # not looked up yet, or GitHub cannot be reached
        new = self.p.updater.view(ask=False)  # a page must never wait for GitHub
        if not new["available"] or off(v["version"]):
            return []
        return [{"level": "tip", "keys": [v["version"]], "title": f"面板可以更新到 {v['version']}", "why": f"现在用的是 {new['version']}。更新时网站照常访问。", "do": [{"t": "去更新", "to": "#/account"}]}]

    def run(self):
        for n in itertools.count():
            try:
                self.p.visits.run(n % self.FULL == 0)
                if time.time() - self.asked > DAY / 2:  # twice a day is enough to notice a new version
                    self.asked = time.time()
                    self.p.updater.check()
                if n % self.FULL == 0:
                    self.look()
            except Exception as exc:  # a check-up that fails must not end the ones after it
                print("health:", repr(exc), flush=True)
            time.sleep(self.EVERY)
