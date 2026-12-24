"""Local preview with made-up data. Never used on a server."""
import json, os, random, sys, tempfile, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
d = tempfile.mkdtemp()
os.environ.update(CDN_DB=d + "/demo.db", CDN_DEV="1", CDN_LISTEN="127.0.0.1:9455", CDN_URL="https://panel.example.com")
import cdn_panel as P, cdn_lists as L
s = P.Store(); p = P.Panel(s)
# small made-up lists: nothing is downloaded here
num = L.number
p.lists.store("country", "".join(f"{num(f'203.0.113.{a}')} {num(f'203.0.113.{b}')} {cc}\n" for a, b, cc in ((0, 39, "CN"), (40, 52, "US"), (53, 60, "HK"), (61, 66, "TW"), (67, 74, "SG"), (75, 80, "RU"), (81, 85, "DE"))) + "".join(f"{4 * 10**9 + i} {4 * 10**9 + i} {cc}\n" for i, cc in enumerate("JP KR GB FR IN BR CA AU VN TH MY ID NL MO".split())))
import ipaddress
p.lists.store("bad", L.merge_bad({"drop": {ipaddress.IPv4Network("203.0.113.76/30")}, "ipsum": {ipaddress.IPv4Network("203.0.113.44/32")}}))
p.lists.state = {k: dict(at=P.now() - ago, tried=P.now(), count=n, error="") for k, ago, n in (("country", 90000, 308221), ("drop", 7200, 1767), ("ipsum", 7200, 3866))}
def no_net(url): raise OSError("demo")
p.lists.fetch = no_net; s.set("password", P.hash_password("demo-preview-only"))
for n, ip, r in (("新加坡 1", "192.0.2.1", "新加坡"), ("东京 1", "192.0.2.2", "日本"), ("香港 1", "192.0.2.3", "香港")): p.add_node(dict(name=n, ip=ip, region=r), "管理员")
for x, h, port, prof in (("shop.example.com", "198.51.100.5", 8080, "wordpress"), ("app.example.com", "198.51.100.6", 80, "app"), ("chat.example.com", "198.51.100.6", 12889, "app")): p.save_site(dict(domain=x, origin_host=h, origin_port=port, cache_profile=prof), "管理员")
now = P.now(); v = s.get("version"); random.seed(4)
g = 1 << 30
for i, seen in ((1, now + 86400), (2, now - 1000)):
    s.run("UPDATE nodes SET token_hash=?,last_seen=?,applied=?,stats=?,health=?,certs=? WHERE id=?", P.sha(str(i)), seen, v, json.dumps(dict(load=.32, cpus=2, mem_total=g, mem_used=.8 * g, disk_total=40 * g, disk_used=9 * g, nginx=True, own=dict(agent=31 << 20, nginx=44 << 20, old=i - 1))),
          json.dumps({"shop.example.com": dict(code=200, ms=412), "app.example.com": dict(code=200, ms=530), "chat.example.com": dict(code=0, error="连接超时")}), json.dumps({x: dict(fp="x", expires=now + 80 * 86400) for x in ("shop.example.com", "app.example.com")}), i)
for hour in range(720):
    t = now // 3600 * 3600 - hour * 3600
    s.run("INSERT INTO net VALUES(?,?,?,?)", t, 1, 4 << 20, 9 << 20)
    for x, k in (("shop.example.com", 300), ("app.example.com", 90)):
        q = int(k * random.uniform(.3, 1.6)); b = q * 21000; s.run("INSERT INTO traffic VALUES(?,?,?,?,?,?,?,?,?)", t, 1, x, q, b, int(q * .55), int(b * .7), 2, hour % 9 == 0)
import cdn_common as C
for hour in range(40):
    t = now // 3600 * 3600 - hour * 3600
    for n, base, lost in ((1, 52, 0), (2, 88, 4), (3, 38, 0)):
        if n == 3 and hour > 6: continue
        for i, (isp, ips) in enumerate(C.PING_TARGETS.items()):
            for ip in ips: s.run("INSERT INTO quality VALUES(?,?,?,?,?,?)", t, n, f"{isp}/{ip}", 120, 120 - lost, (120 - lost) * (base + 9 * i))
        for x in ("shop.example.com", "app.example.com"): s.run("INSERT INTO quality VALUES(?,?,?,?,?,?)", t, n, "o:" + x, 60, 60, 60 * (300 + 40 * n))
s.run("UPDATE nodes SET token_hash=printf('%064d',3),last_seen=?,applied=?,limit_gb=500,stats=(SELECT stats FROM nodes WHERE id=1),health=(SELECT health FROM nodes WHERE id=1),certs=(SELECT certs FROM nodes WHERE id=1) WHERE id=3", now + 86400, v)
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
day = lambda n: time.strftime("%Y-%m-%d", time.localtime(now + n * 86400))
mk = lambda i, name, used, limit, exp: dict(id=i, name=name, mem_total=i << 30, month_used=used * g, month_rx=used * g // 2, month_tx=used * g // 2, traffic_limit=limit * g, traffic_mode="sum", traffic_reset_day=5, month_start=day(-20), expires_at=day(exp), online=True, last_seen=now, metrics=dict(uptime=9000 * i))
class Hub(BaseHTTPRequestHandler):
    """Stands in for the user's own server monitor."""
    def do_GET(self):
        ok = self.path == "/api/nodes"; self.send_response(200 if ok else 404); self.end_headers()
        if ok: self.wfile.write(json.dumps(dict(nodes=[mk(1, "Alpha Cloud SG CN2", 13, 1024, 1020), mk(2, "Tokyo", 470, 500, 5), mk(3, "香港 1", 210, 1024, 200), mk(9, "Other", 1, 0, 90)])).encode())
    def log_message(self, *a): pass
hub = ThreadingHTTPServer(("127.0.0.1", 9456), Hub); threading.Thread(target=hub.serve_forever, daemon=True).start()
s.set("probe_url", "http://127.0.0.1:9456"); s.run("UPDATE nodes SET probe_id=id WHERE id<3"); p.probe.fetch(); P.Panel = lambda store: p
dom = "shop.example.com"; rows = []
s.run("UPDATE sites SET options=? WHERE domain=?", json.dumps(C.clean_options(dict(waf="block", geo_mode="deny", geo_list=["RU"], rate_kb=5120, rate_conn=4, ip_deny=["203.0.113.80"], hotlink=True, hotlink_allow=["example.com"], limits=[dict(path="/wp-login.php", n=10)], rules=[dict(path="/old/*", action="redirect301", value="/new/$1"), dict(path="/about", action="cache", value=2)],
    res_headers=[dict(name="X-Robots-Tag", value="noarchive")], origins=[dict(host="198.51.100.7", port=8080, backup=True)]))), dom)
h = json.loads(s.one("SELECT health FROM nodes WHERE id=1")["health"]); h[dom]["list"] = [dict(addr="198.51.100.5:8080", code=0, error="连接超时"), dict(addr="198.51.100.7:8080", code=200, ms=412)]; s.run("UPDATE nodes SET health=? WHERE id=1", json.dumps(h))
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0 Safari/537.36", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0) Version/18.0 Mobile Safari/604.1", "Mozilla/5.0 (Linux; Android 14) Mobile MicroMessenger/8.0", "Mozilla/5.0 (Macintosh) Version/17 Safari/605.1.15")
for i in range(6000):
    t = now - random.random() ** 1.5 * 6.5 * 86400; ip = f"203.0.113.{random.randrange(1, 90)}"; u = random.choice(UA); r = random.random()
    if r < .55: row = ("GET", random.choice(("/", "/", "/about", "/shop/", "/blog/hello-world/", "/2026/一篇标题很长很长的中文文章/")), "", 200, 24000, *random.choice(((random.randrange(8, 90), "HIT"), (random.randrange(8, 90), "HIT"), (random.randrange(300, 2600), "MISS"))), random.choice(("", "https://www.google.com/", "https://www.baidu.com/", "https://shop.example.com/")), u, "", 0)
    elif r < .85: row = ("GET", "/wp-content/themes/a/style.css", "ver=6.4", 200, 9000, 2, random.choice(("HIT", "HIT", "MISS")), "https://shop.example.com/", u, "", 0)
    elif r < .93: row = ("GET", random.choice(("/.env", "/.git/config", "/backup.sql")), "", 403, 150, 0, "", "", "python-requests/2.31", "waf-file", 1)
    elif r < .945: ip, row = f"203.0.113.{random.randrange(75, 80)}", ("GET", "/", "", 403, 150, 0, "", "", u, random.choice(("country", "badip")), 1)
    elif r < .96: row = ("POST", "/wp-login.php", "", 429, 160, 0, "", "", "curl/8.0", "rate", 1)
    else: row = ("GET", "/missing-page", "token=***", random.choice((404, 404, 502)), 900, 210, "", "", "Go-http-client/1.1", "", 0)
    rows.append([t, dom, ip, *row, "HTTP/2.0"])
for i in range(0, 6000, 2000): p._requests(1, rows[i:i + 2000], {dom})
for o in ({"waf": "log"}, {"waf": "block", "login_limit": 5}, {"wp_page": 600}): p.save_site({"options": o}, "管理员", dom)
s.run("INSERT INTO jobs(ts,domain,kind,paths,done) VALUES(?,?,'pages','[]','{\"1\": {\"n\": 14}}')", now - 700, dom)
p.add_job(dom, dict(kind="url", paths=["/style.css", "/logo.png"]), "管理员"); p._job_results(dict(id=1), {"2": dict(n=3)}); p.add_job(dom, dict(kind="warm", paths=["/a.css"]), "管理员"); p.purge(dom, "管理员")
st = json.loads(s.one("SELECT stats FROM nodes WHERE id=1")["stats"]); st.update(build=P.node_build(), guard=dict(today=34 * g, stop="", fault="", attack={"shop.example.com": dict(since=now - 300, last=now, why="每分钟 9120 次请求")}))
s.run("UPDATE nodes SET stats=? WHERE id=1", json.dumps(st))
for i, (why, d1) in enumerate((("请求太快", 600), ("扫描漏洞", 3600), ("大量试探不存在的网址", 21600), ("请求太快", 86400))): s.run("INSERT INTO bans(ip,ts,until,why,domain,node) VALUES(?,?,?,?,?,1)", f"203.0.113.{40 + i}", now - 60 * i, now + d1, why, dom)
p.ban(dict(ip="203.0.113.99", hours=168), "管理员")
# updates: node 1 is current, 4 and 5 can be updated here (5 fails the first time), 3 is too old; the panel "updates" in a few seconds
for i, name, extra in ((4, "首尔 1", dict(build="old", version="1.1.9")), (5, "法兰克福 1", dict(build="old", version="1.1.9"))):
    p.add_node(dict(name=name, ip=f"192.0.2.{i}", region=""), "管理员")
    s.run("UPDATE nodes SET token_hash=?,last_seen=?,applied=?,stats=? WHERE id=?", P.sha(str(i)), now + 86400, s.get("version"), json.dumps({**st, "guard": {}, **extra}), i)
st["version"] = C.VERSION; s.run("UPDATE nodes SET stats=? WHERE id=1", json.dumps(st)); s.run("UPDATE nodes SET applied=?", s.get("version"))
P.UPDATES = d; Path(d, "ready").touch()
P.Updater.fetch = lambda self, url, accept="": "1.9.0" if url.endswith("VERSION") else "a" * 40
def pretend():
    tried = set()
    while True:
        time.sleep(4)
        for n in s.all("SELECT * FROM nodes WHERE upd IS NOT NULL"):
            job, told = json.loads(n["upd"]), None
            if job["state"] == "go": told = dict(id=job["id"], state="done" if n["id"] == 4 or 5 in tried else "failed", message="新版没有正常启动。已恢复旧版")
            if told and n["id"] == 5: tried.add(5)
            if told and told["state"] == "done": s.run("UPDATE nodes SET stats=? WHERE id=?", json.dumps({**json.loads(n["stats"]), "build": P.node_build(), "version": C.VERSION}), n["id"])
            with P.LOCK: p._update(n, dict(update=told, stats={}))
        for a in s.all("SELECT * FROM cert_asks WHERE state='wait'"):
            said = {"test": "测试通过，到期前会自动续期", "renew": "已换成新证书", "auto": "已换回自动证书"}[a["kind"]]
            with P.LOCK: p.certs.take(s.one("SELECT * FROM nodes WHERE id=1"), {a["id"]: dict(ok=a["domain"] != "chat.example.com", message=said if a["domain"] != "chat.example.com" else "Let's Encrypt 连不上域名的 80 端口，请检查节点的防火墙")})
        if os.path.exists(p.updater.request):
            os.remove(p.updater.request)
            for state, wait in (("applying", 6), ("done", 0)): Path(d, "status.json").write_text(json.dumps(dict(state=state, at=P.now(), message="正在下载并更新面板" if wait else "已更新到 1.9.0"))); time.sleep(wait)
threading.Thread(target=pretend, daemon=True).start()
P.Dns.lookup = lambda self, d: {"shop.example.com": ["192.0.2.1"], "app.example.com": ["192.0.2.2"], "blog.example.com": []}.get(d, ["192.0.2.1"])
# failover and backups: a pretend Cloudflare where one domain has already been moved off the machine that is offline
def cloud(token, method, path, body=None):
    if path.startswith("zones?"): return {"result": [{"name": "example.com", "id": "f" * 32}]}
    name = path.rpartition("name=")[2]
    return {"result": [{"id": "a" * 32, "type": "A", "name": name, "content": "203.0.113.200" if name == "chat.example.com" else "192.0.2.1", "ttl": 1, "proxied": name == "shop.example.com"}] if method == "GET" else []}
p.cf.call, p.cf.reach = cloud, lambda ip, domain: ip != "192.0.2.2"
s.set("cf_token", "demo-" * 8); s.set("cf", json.dumps({"on": True, "sites": ["app.example.com", "shop.example.com"]}))
s.set("cf_state", json.dumps({"app.example.com": {"times": [now - 5400], "moved": {"at": now - 5400, "from": [{"content": "192.0.2.2", "ttl": 1, "proxied": False}], "to": ["192.0.2.1"], "why": "东京 1 离线"}}}))
s.set("ways", json.dumps({"img.example.com": {"mode": "near", "nodes": []}, "app.example.com": {"mode": "pick", "nodes": [1, 3]}}))
# certificates: two renewed by themselves, one that cannot be had, one uploaded by hand that ends soon and has not reached every node
p.save_site(dict(domain="img.example.com", origin_host="198.51.100.6", origin_port=80, cache_profile="static"), "管理员")
auto = {x: dict(fp="x", start=now - 10 * 86400, expires=now + 80 * 86400, issuer="Let's Encrypt R12", names=[x]) for x in ("shop.example.com", "app.example.com")}
own = dict(start=now - 345 * 86400, expires=now + 20 * 86400, issuer="DigiCert Global G2", names=["*.example.com", "example.com"], why="")
s.run("INSERT INTO own_certs(domain,fp,fullchain,privkey,info,created) VALUES('img.example.com','own','','',?,?)", json.dumps(own), now - 345 * 86400)
for i, fp in ((1, "own"), (2, "old"), (4, "own"), (5, "own")): s.run("UPDATE nodes SET certs=? WHERE id=?", json.dumps({**auto, "img.example.com": {**own, "fp": fp}}), i)
s.run("UPDATE nodes SET cert_errors=? WHERE id=1", json.dumps({"chat.example.com": "证书申请失败：Let's Encrypt 连不上域名的 80 端口，请检查节点的防火墙和域名的 AAAA 记录。北京时间 12-24 18:30 自动重试"}))
s.run("INSERT INTO cert_asks(domain,id,kind,ts,state,message,done) VALUES('shop.example.com','1','test',?,'ok','测试通过，到期前会自动续期',?)", now - 7200, now - 7160)
s.run("UPDATE nodes SET applied=?", s.get("version"))
# a real (self-signed) certificate so its details can be opened, notes, and two charts
import subprocess
pem = Path(tempfile.mkdtemp())
if not subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "90", "-subj", "/CN=shop.example.com", "-addext", "subjectAltName=DNS:shop.example.com", "-keyout", pem / "k", "-out", pem / "c"], capture_output=True).returncode:
    s.run("INSERT OR REPLACE INTO certs VALUES('shop.example.com','x',?,'')", (pem / "c").read_text())
s.set("cert_notes", json.dumps({"img.example.com": "图片站，买的泛域名证书", "shop.example.com": "主站"}))
import cdn_graph as G
for key, sites, mode in (("full", ["shop.example.com", "app.example.com"], "block"), ("login", [], "log")):
    t = next(t for t in G.TEMPLATES if t["id"] == key)
    p.graphs.save({"name": t["name"], "nodes": t["nodes"], "sites": sites, "all": not sites, "mode": mode}, "管理员")
s.run("UPDATE nodes SET applied=?", s.get("version"))
# programs among the visitors, one of them left behind on some server, and copies of the backup on the nodes
def calls(domain, n, ip, ua, path, status, every): p._requests(1, [[now - i * every, domain, ip, "GET", path, "", status, 180, 40, "", "", ua, "", 0, "HTTP/1.1"] for i in range(n)], {domain})
calls("app.example.com", 2400, "192.0.2.3", "node", "/api/agent/check-in", 200, 36); calls("shop.example.com", 1500, "203.0.113.90", "Go-http-client/1.1", "/api/clients/v2/rpc", 404, 57)
calls("chat.example.com", 300, "203.0.113.20", UA[0], "/room", 200, 200); calls("chat.example.com", 60, "203.0.113.21", UA[1], "/api/send", 502, 300)
s.run("UPDATE sites SET created=created-?", 30 * 86400)
p.backup.parse = lambda *a: None  # the made-up certificates above would be refused
p.offsite.here = lambda n: n["id"] == 3; p.offsite.start("管理员"); p.offsite.noted(); copy = p.offsite.last()
for r in s.all("SELECT id,stats FROM nodes WHERE stats<>'{}'"): s.run("UPDATE nodes SET stats=? WHERE id=?", json.dumps({**json.loads(r["stats"]), "copies": {"list": [dict(name=copy["name"], sha=copy["sha"], size=copy["size"])] * 4 if r["id"] == 1 else []}}), r["id"])
P.serve()
