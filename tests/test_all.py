import http.client, json, os, random, re, stat, subprocess, sys, tempfile, threading, time, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
TMP = Path(tempfile.mkdtemp())
os.environ.update(CDN_DB=str(TMP / "p.db"), CDN_URL="https://panel.example.com", CDN_DEV="1")
import cdn_agent as A, cdn_common as C, cdn_panel as P, cdn_probe as Q, cdn_rules as R

BIN = TMP / "bin"; BIN.mkdir()
def tool(name, body):
    f = BIN / name; f.write_text("#!/bin/bash\n" + body); f.chmod(0o755)
tool("nginx", f'[ -e {TMP}/reject ] && {{ echo "emerg: bad config"; exit 1; }}; exit 0\n')
tool("systemctl", f'[ "$1" = is-active ] && echo active; [ "$1" = reload ] && echo r >> {TMP}/reloads; exit 0\n')
os.environ["PATH"] = f"{BIN}:{os.environ['PATH']}"

def make_cert(d, domain):
    d.mkdir(parents=True, exist_ok=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "60", "-subj", f"/CN={domain}",
                    "-keyout", d / "privkey.pem", "-out", d / "fullchain.pem"], check=True, capture_output=True)

def use(root):
    """Point the agent module at one fake machine."""
    r = str(root)
    A.ROOT, A.CONFIG, A.CERTS, A.STATE = r, r + "/etc/cdn-node/config.json", r + "/etc/cdn-node/certs", r + "/var/lib/cdn-node/state.json"
    A.SITES, A.HTTP_CONF = r + "/etc/nginx/sites-enabled", r + "/etc/nginx/conf.d/cdn-http.conf"
    A.LOG, A.LIVE = r + "/var/log/nginx/cdn-stats.log", r + "/etc/letsencrypt/live"
    os.makedirs(A.SITES, exist_ok=True); os.makedirs(r + "/var/log/nginx", exist_ok=True)

SITE = {"domain": "a.example.com", "origin_host": "198.51.100.5", "origin_port": 8080, "cache_profile": "wordpress"}

class Test(unittest.TestCase):
    def setUp(self):
        for f in TMP.glob("p.db*"): f.unlink()
        for f in ("reject", "reloads"): (TMP / f).unlink(missing_ok=True)
        self.store = P.Store(str(TMP / "p.db"))
        self.panel = P.Handler.panel = P.Panel(self.store)
        self.panel.dns.lookup = lambda d: ["192.0.2.1"]
        self.srv = P.ThreadingHTTPServer(("127.0.0.1", 0), P.Handler)
        self.srv.daemon_threads = True
        threading.Thread(target=self.srv.serve_forever, args=(.02,), daemon=True).start()
        self.port = self.srv.server_address[1]
        self.store.set("password", P.hash_password("correct horse 1"))
        self.root = Path(tempfile.mkdtemp(dir=TMP))
    def tearDown(self):
        self.srv.shutdown(); self.srv.server_close(); self.store.db.close(); P.DEV = True
    def req(self, method, path, body=None, cookie=None, **hdr):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"X-CDN-Panel": "1", "Content-Type": "application/json"}; h.update({k.replace("_", "-"): v for k, v in hdr.items()})
        if cookie: h["Cookie"] = cookie
        c.request(method, path, None if body is None else (body if isinstance(body, (bytes, str)) else json.dumps(body)), h)
        r = c.getresponse(); data = r.read(); c.close()
        try: data = json.loads(data)
        except ValueError: pass
        return r.status, data, r.headers
    def login(self):
        s, _, h = self.req("POST", "/api/login", {"password": "correct horse 1"})
        self.assertEqual(s, 200)
        return h["Set-Cookie"].split(";")[0]
    def node(self, name, ip):
        root = self.root / name; use(root)
        code = self.panel.add_node({"name": name, "ip": ip}, "t")["code"]
        A.join(f"http://127.0.0.1:{self.port}", code)
        return root, A.Agent()

    def test_validation(self):
        bad = [("domain", "a.example.com;}"), ("domain", "a.example.com\nb.com"), ("domain", "*.example.com"), ("domain", "../x.com"), ("domain", "localhost"),
               ("origin_host", "127.0.0.1"), ("origin_host", "169.254.169.254"), ("origin_host", "0.0.0.0"), ("origin_host", "x.com; include /etc/passwd"), ("origin_host", "http://x.com"),
               ("origin_host", "1.2.3"), ("origin_host", "0127.0.0.1"), ("origin_port", 0), ("origin_port", "80;"), ("origin_port", True), ("cache_profile", "evil"), ("cache_days", 0),
               ("origin_scheme", "file"), ("buffering", "yes"), ("max_upload_mb", 99999)]
        for k, v in bad:
            with self.subTest(k=k, v=v), self.assertRaises(ValueError): C.render_site({**SITE, k: v}, True)
        good = C.render_site({**SITE, "domain": "A.Example.com."}, True)
        self.assertIn("server_name a.example.com;", good)
        plain = re.sub(r"""'[^']*'|"[^"]*\"""", "", good)
        self.assertEqual(plain.count("{"), plain.count("}"))

    def test_options(self):
        """Every option is checked again on the node, and nothing can break out of its quotes."""
        evil = ['x"; } server {', "a\nb", "$request_uri", "a\\", "/a;b{", "/a b", "/a'b"]
        bad = [("rules", [{"path": e, "action": "block"}]) for e in evil] + [("rules", [{"path": "/a*", "action": "redirect301", "value": e}]) for e in evil + ["//evil.com", "ftp://x", "/b/$2", "/b/$10", "/a-new", "", "https://a.example.com/a-new"]]
        bad += [("res_headers", [{"name": "X-A", "value": e}]) for e in ['x"', "a\r\nb", "$host", "\\"]] + [("res_headers", [{"name": n, "value": "1"}]) for n in ("Set-Cookie", "Content-Length", "X A", "", "X-A;")]
        bad += [("req_headers", [{"name": "Host", "value": "x"}]), ("res_headers", [{"name": "X-A", "value": "1"}, {"name": "x-a", "value": "2"}]), ("res_headers", "x"), ("rules", ["x"])]
        bad += [("ua_deny", [e]) for e in ['a"b', "ab", "abc$", "abc\\"]] + [("ip_deny", [e]) for e in ("1.2.3", "0.0.0.0/0", "1.2.3.4;", "9.9.9.9-1.1.1.1", "::1", "1.2.3.4-x")]
        bad += [("hotlink_allow", ["x.com;"]), ("waf", "x"), ("waf_skip", ["x"]), ("limits", [{"path": "/", "n": 0}]), ("limits", [{"path": "/", "n": 5, "per": "h"}]), ("limits", [{"n": 1}] * 6),
                ("host_header", "x y"), ("origins", [{"host": "127.0.0.1", "port": 80}]), ("origins", [{"host": "x.com", "port": 0}]), ("hsts_days", 9999), ("browser_ttl", 5), ("hotlink", "yes"), ("rules", [{"path": "/a", "action": "x"}])]
        for k, v in bad:
            with self.subTest(k=k, v=v), self.assertRaises(ValueError): C.render_site({**SITE, "options": {k: v}}, True)
        with self.assertRaises(ValueError): C.clean_options({"sticky": True, "origins": [{"host": "x.com", "port": 80, "backup": True}]})
        self.assertEqual(C.clean_options({"ip_deny": "1.2.3.4\n1.2.3.9/24，5.5.5.1-5.5.5.3\n1.2.3.4"})["ip_deny"], ["1.2.3.4", "1.2.3.0/24", "5.5.5.1-5.5.5.3"])
        self.assertEqual(C.nets("5.5.5.1-5.5.5.3"), ["5.5.5.1/32", "5.5.5.2/31"])
        # defaults keep the visible behaviour of a site exactly as before
        conf = C.render_site(SITE, True)
        for word in ("add_header Strict", "limit_req", "proxy_hide_header", "expires", "ip_hash", "backup"): self.assertNotIn(word, conf)
        self.assertIn('"~^waf" 0;', conf)
        # cleaning twice gives the same result, so panel and node agree
        o = C.clean_options({"rules": [{"path": "/旧/*", "action": "redirect302", "value": "/new/$1"}, {"path": "/p", "action": "cache", "value": 3}], "limits": [{"n": "5"}], "origins": [{"host": "x.com", "port": "81", "backup": "1"}]})
        self.assertEqual(o, C.clean_options(json.loads(json.dumps(o))))
        self.assertIn("X-Cache DEV", C.render_site({**SITE, "options": {"dev_until": 100}}, True, now=99)); self.assertNotIn("DEV", C.render_site({**SITE, "options": {"dev_until": 100}}, True, now=101))

    def test_waf_patterns(self):
        hit = lambda u: next((k for k, p in C.WAF if re.search(p, u, re.I)), "")
        for u, k in {"/.env": "file", "/a/.git/config": "file", "/db.sql.gz": "file", "/wp-config.php.bak": "file", "/wp-config-sample.php?file=../../etc/passwd": "path", "/x?f=..%2f..%2fetc": "path", "/a?f=....//....//etc": "path",
                     "/?id=1%27%20or%20%271%27=%271": "sqli", "/?id=1+union+all+select+1": "sqli", "/?q=%3Cscript%3Ealert(1)": "xss", "/?q=%22%20onerror=x": "xss", "/?x=${jndi:ldap://a}": "rce", "/?a=php://input": "rce", "/index.php?s=/x/invokefunction&f=system(1)": "rce", "/?c=;wget%20http://x": "rce"}.items():
            self.assertEqual(hit(u), k, u)
        for u in ("/", "/wp-admin/post.php?post=12&action=edit", "/.well-known/acme-challenge/x", "/?s=select+a+union", "/wp-content/plugins/a/b.min.js?ver=6.4.2", "/api/v1/session?position=3&reason=load", "/2026/%E6%96%87%E7%AB%A0/", "/wp-config.php",
                  "/?url=https://github.com/a/b.git", "/a..b/c", "/style...css", "/o'brien?x=1", "/api/data?on=1&error=2", "/wp-json/oembed/1.0/embed?url=https%3A%2F%2Fa.com%2F&format=xml", "/page?description=rock+and+roll", "/system/status", "/?q=java%20script"):
            self.assertEqual(hit(u), "", u)

    def test_requests_and_reports(self):
        ck = self.login(); self.panel.save_site(SITE, "t"); r1, n1 = self.node("one", "192.0.2.1"); n1.issuer.request = lambda d: None
        def line(u="/", s=200, ip="203.0.113.5", ua="Mozilla/5.0 (Windows NT 10.0) Chrome/120 Safari/537", x="", o="200", c="", r="", m="GET", h="a.example.com", ago=5):
            return json.dumps(dict(t=round(time.time() - ago, 3), h=h, s=str(s), b=100, c=c, i=ip, m=m, u=u, r=r, a=ua, d=0.12, o=o, p="HTTP/2.0", x=x)) + "\n"
        Path(A.LOG).write_text("".join([line(), line("/about?token=SECRETVALUE&page=2", r="https://www.google.com/search?q=private"), line("/a.css", c="HIT", o=""), line("/", ip="203.0.113.6", ua="Mozilla/5.0 (iPhone) Mobile Safari/604"),
            line("/.env", 403, "198.51.100.9", "curl/8", "waf-file", ""), line("/.git", 404, "198.51.100.9", "curl/8", "waf-file"), line("/x", 403, o=""), line("/y", 429, o=""), line("/z", 403, o="403"),
            line("/warm", ip="127.0.0.1"), line(h="other.com"), "{broken\n", f"{time.time():.3f}|a.example.com|200|10|HIT\n"]))
        n1.sync(); n1.sync()
        self.assertEqual(self.store.one("SELECT sum(req) n FROM traffic")["n"], 10)      # nine detailed lines and one in the old format
        rows = self.store.all("SELECT * FROM requests ORDER BY id"); self.assertEqual(len(rows), 9)
        self.assertNotIn(b"SECRETVALUE", b"".join(f.read_bytes() for f in TMP.glob("p.db*"))); self.assertEqual((rows[1]["query"], rows[1]["ref"]), ("token=***&page=2", "https://www.google.com/search"))
        self.assertEqual([(r["act"], r["blocked"]) for r in rows[4:]], [("waf-file", 1), ("waf-file", 0), ("rule", 1), ("rate", 1), ("", 0)])
        get = lambda q: self.req("GET", "/api/sites/a.example.com/" + q, cookie=ck)
        for q, n in (("", 9), ("?status=403", 3), ("?status=4xx", 5), ("?ip=198.51.100.9", 2), ("?act=blocked", 3), ("?act=logged", 1), ("?act=bot", 2), ("?path=about", 1), ("?path=%25", 0), ("?cache=HIT", 1), ("?method=POST", 0), ("?skip=8", 1), ("?ip=' OR 1=1 --", 0)):
            s, d, _ = get("logs" + q.replace(" ", "%20")); self.assertEqual((s, len(d["rows"])), (200, n), q)
        for q in ("logs?minutes=x", "logs?status=abc", "stats?range=1y"): self.assertEqual(get(q)[0], 400, q)
        self.assertEqual(self.req("GET", "/api/sites/nope.com/logs", cookie=ck)[0], 404); self.assertEqual(self.req("GET", "/api/sites/a.example.com/logs")[0], 401)
        d = get("stats")[1]
        self.assertEqual((d["req"], d["uv"], d["pv"], d["blocked"], d["logged"], d["bots"]), (9, 2, 3, 3, 1, 2))
        self.assertEqual({x["k"]: x["n"] for x in d["devices"]}, {"电脑": 6, "手机": 1}); self.assertEqual({x["k"]: x["n"] for x in d["refs"]}, {"直接访问": 2, "google.com": 1})
        self.panel.delete_site("a.example.com", "t"); self.assertEqual(self.store.one("SELECT count(*) n FROM requests")["n"], 0)

    def test_flood_of_long_requests(self):
        self.panel.save_site(SITE, "t"); r1, n1 = self.node("one", "192.0.2.1"); n1.issuer.request = lambda d: None
        junk = b"\xff" * 600; head = b'{"t":%.3f,"h":"a.example.com","s":"404","b":1,"c":"","i":"203.0.113.5","m":"GET","u":"/' % time.time()
        Path(A.LOG).write_bytes((head + junk + b"?" + junk + b'","r":"' + junk + b'","a":"' + junk + b'","d":0.1,"o":"404","p":"HTTP/1.1","x":""}\n') * 5000)
        n1.sync(); n1.sync(); self.assertIsNone(n1.error); self.assertFalse(n1.state["batch"])
        self.assertEqual(self.store.one("SELECT sum(req) n FROM traffic")["n"], 5000); self.assertGreater(self.store.one("SELECT count(*) n FROM requests")["n"], 100)

    def test_cache_jobs(self):
        ck = self.login(); self.panel.save_site(SITE, "t"); r1, n1 = self.node("one", "192.0.2.1"); n1.issuer.request = lambda d: None
        A.CACHE = str(r1 / "cache")
        def put(name, key):
            f = Path(A.CACHE) / "a" / name; f.parent.mkdir(parents=True, exist_ok=True); f.write_bytes(b"\x05\0\0\xff\nKEY: " + key.encode() + b"\nHTTP/1.1 200 OK\r\n\r\nbody"); return f
        keep = [put("1", "v1|a.example.com/img/b.png"), put("2", "v1|a.example.com/a.css.map"), put("3", "v1|b.example.com/a.css"), put("4", "v1|a.example.com/imgs/x.png")]
        gone = [put("5", "v1|a.example.com/a.css"), put("6", "v1|a.example.com/a.css?ver=2"), put("7", "v3|a.example.com/up/1.png"), put("8", "v1|a.example.com/up/x/2.png"), put("9", "v1|a.example.com/%E5%9B%BE.png")]
        post = lambda b: self.req("POST", "/api/sites/a.example.com/jobs", b, ck)[0]
        self.assertEqual(post({"kind": "url", "paths": "https://a.example.com/a.css\n/图.png"}), 200); self.assertEqual(post({"kind": "prefix", "paths": ["/up/"]}), 200)
        for b in ({"kind": "x", "paths": ["/a"]}, {"kind": "url", "paths": []}, {"kind": "url", "paths": ["https://b.com/a"]}, {"kind": "prefix", "paths": ["/"]}, {"kind": "url", "paths": ["/a"] * 0 + [f"/{i}" for i in range(51)]}): self.assertEqual(post(b), 400, b)
        n1.sync(); n1.sync()
        while n1.jobs.step(): pass
        self.assertTrue(all(f.exists() for f in keep)); self.assertFalse(any(f.exists() for f in gone))
        before = self.req("GET", "/api/sites/a.example.com/jobs", cookie=ck)[1]; self.assertEqual([j["waiting"] for j in before], [["one"], ["one"]])
        n1.sync(); after = self.req("GET", "/api/sites/a.example.com/jobs", cookie=ck)[1]
        self.assertEqual([(j["kind"], j["done"], j["waiting"]) for j in after], [("prefix", [{"node": "one", "n": 2}], []), ("url", [{"node": "one", "n": 3}], [])])
        n1.sync(); self.assertFalse(n1.jobs.queue)

    def test_dev_mode_and_merge(self):
        ck = self.login(); self.panel.save_site(SITE, "t"); url = "/api/sites/a.example.com"
        self.assertEqual(self.req("PUT", url, {"options": {"hotlink": True, "dev_until": 2**39}}, ck)[0], 200); self.assertEqual(self.req("PUT", url, {"options": {"waf": "block"}}, ck)[0], 200)
        self.assertEqual(self.req("POST", url + "/dev", {"on": True}, ck)[0], 200); self.assertEqual(self.req("PUT", url, {"cache_days": 9}, ck)[0], 200)
        o = self.panel.site("a.example.com")["options"]; self.assertEqual((o["hotlink"], o["waf"]), (True, "block")); self.assertAlmostEqual(o["dev_until"], time.time() + 10800, delta=5)
        self.req("POST", url + "/dev", {"on": False}, ck); self.assertEqual(self.panel.site("a.example.com")["options"]["dev_until"], 0)
        self.assertEqual(self.req("PUT", url, {"options": {"waf": "zzz"}}, ck)[0], 400); self.assertEqual(self.req("PUT", url, {"options": []}, ck)[0], 400)
        self.assertEqual(self.req("PUT", url, {"options": {"origins": [{"host": SITE["origin_host"], "port": 8080}]}}, ck)[0], 400)
        self.panel.save_site({"options": {"origins": [{"host": "198.51.100.77", "port": 80, "backup": True}]}}, "t", "a.example.com")
        self.assertEqual(self.req("POST", "/api/nodes", {"name": "x", "ip": "198.51.100.77"}, ck)[0], 400)

    def test_backup_origin_probe(self):
        import http.server
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self): self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
            def log_message(self, *a): pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
        site = {**C.clean_site(SITE), "origin_host": "127.0.0.1", "origin_port": 1}
        self.assertEqual(A.probe(site)["code"], 0)
        site["options"] = {**site["options"], "origins": [{"host": "127.0.0.1", "port": srv.server_address[1]}]}
        r = A.probe(site); srv.shutdown(); srv.server_close()
        self.assertEqual((r["code"], [x["code"] for x in r["list"]]), (200, [0, 200]))

    def test_upgrade(self):
        """A database written by the previous version opens and keeps its rows."""
        import sqlite3
        db = sqlite3.connect(TMP / "p.db.old"); db.executescript("CREATE TABLE sites(domain TEXT PRIMARY KEY, origin_scheme TEXT, origin_host TEXT, origin_port INT, cache_profile TEXT, cache_days INT, max_upload_mb INT, buffering INT, enabled INT, cache_version INT, created INT);"
            "INSERT INTO sites VALUES('a.example.com','http','198.51.100.5',8080,'wordpress',7,512,1,1,4,99)"); db.commit(); db.close()
        s = P.Store(str(TMP / "p.db.old")); row = s.sites()[0]; self.assertEqual((row["cache_version"], row["created"], row["options"]), (4, 99, C.clean_options({})))
        P.Panel(s).save_site({"cache_days": 8}, "t", "a.example.com"); row = s.sites()[0]; self.assertEqual((row["cache_days"], row["created"], row["cache_version"]), (8, 99, 4)); s.db.close()

    def test_auth(self):
        for m, p in [("GET", "/api/overview"), ("GET", "/api/events"), ("POST", "/api/sites"), ("DELETE", "/api/nodes/1"), ("POST", "/api/node/sync"), ("POST", "/api/password")]:
            self.assertEqual(self.req(m, p, {} if m != "GET" else None)[0], 401, p)
        for p in ("/../cdn_panel.py", "/web/app.js", "/panel.db", "/cdn_panel.py", "/%2e%2e/etc/passwd"):
            self.assertEqual(self.req("GET", p)[0], 404, p)
        ck = self.login()
        self.assertEqual(self.req("GET", "/api/overview", cookie=ck)[0], 200)
        self.assertEqual(self.req("POST", "/api/sites", SITE, ck, X_CDN_Panel="0")[0], 403)
        self.assertEqual(self.req("POST", "/api/sites", SITE, ck, Origin="https://evil.example")[0], 403)
        self.assertEqual(self.req("POST", "/api/sites", b"", ck, Content_Length="70000")[0], 413)
        self.assertEqual(self.req("POST", "/api/sites", "[1]", ck)[0], 400)
        self.assertEqual(self.req("POST", "/api/password", {"old": "nope", "new": "abcdefghijk"}, ck)[0], 403)
        self.assertEqual(self.req("POST", "/api/password", {"old": "correct horse 1", "new": "short"}, ck)[0], 400)
        other = self.login()
        self.assertEqual(self.req("POST", "/api/password", {"old": "correct horse 1", "new": "another pass 2"}, ck)[0], 200)
        self.assertEqual(self.req("GET", "/api/events", cookie=other)[0], 401)
        self.assertEqual(self.req("POST", "/api/logout", {}, ck)[0], 200)
        self.assertEqual(self.req("GET", "/api/events", cookie=ck)[0], 401)
        dump = (TMP / "p.db").read_bytes()
        self.assertNotIn(ck.split("=")[1].encode(), dump)
        self.assertEqual(stat.S_IMODE(os.stat(TMP / "p.db").st_mode), 0o600)

    def test_rules(self):
        T = 1_800_000_000 // 3600 * 3600
        def rows(node, ms, loss=0, hours=30, origin=300, peak=None):
            out = []
            for i in range(hours):
                for isp, ips in C.PING_TARGETS.items():
                    for ip in ips:
                        m = peak if peak and i % 24 < 6 else ms
                        out.append(dict(ts=T - i * 3600, node=node, target=f"{isp}/{ip}", sent=100, recv=100 - loss, ms=(100 - loss) * m))
                out.append(dict(ts=T - i * 3600, node=node, target="o:a.com", sent=60, recv=60, ms=60 * origin))
            return out
        def nodes(*data, **over):
            q = R.quality([r for d in data for r in d], T + 60)
            return [{"id": i, "name": f"n{i}", "ip": f"ip{i}", "joined": True, "online": True, "error": None, "stats": {"nginx": True}, "certs": {"a.com": {}},
                     "health": {"a.com": {"code": 200, "ms": 9}}, "month": {"rx": 0, "tx": 0}, "limit_gb": 0, "quality": q.get(i), **over.get(f"n{i}", {})} for i in range(1, len(data) + 1)]
        def go(dns, ns): p = R.plan("a.com", dns, ns); return p["status"], p["want"]
        role = lambda dns, ns: {r["name"]: r["role"] for r in R.plan("a.com", dns, ns)["rows"]}
        # far worse node stays a backup, near one joins, at most two
        self.assertEqual(go(["ip1"], nodes(rows(1, 60), rows(2, 250))), ("ok", ["ip1"]))
        self.assertEqual(go(["ip1"], nodes(rows(1, 60), rows(2, 60))), ("change", ["ip1", "ip2"]))
        self.assertEqual(len(go(["ip1"], nodes(rows(1, 60), rows(2, 60), rows(3, 61)))[1]), 2)
        # clearly better replaces; slightly better does not
        self.assertEqual(go(["ip1"], nodes(rows(1, 200), rows(2, 60))), ("change", ["ip2"]))
        self.assertIn("ip1", go(["ip1"], nodes(rows(1, 200), rows(2, 175)))[1])
        # loss and bad evenings count
        self.assertEqual(go(["ip1"], nodes(rows(1, 50, loss=8), rows(2, 80))), ("change", ["ip2"]))
        self.assertEqual(go(["ip1"], nodes(rows(1, 50, peak=300), rows(2, 80))), ("change", ["ip2"]))
        # distance to the origin counts
        self.assertEqual(go([], nodes(rows(1, 60, origin=900), rows(2, 90)))[1], ["ip2"])
        # new machine waits 24 hours; a node in use that is still new is left alone
        self.assertEqual(role(["ip1"], nodes(rows(1, 200), rows(2, 40, hours=5))), {"n1": "active", "n2": "new"})
        self.assertEqual(go(["ip1"], nodes(rows(1, 200, hours=5), rows(2, 40))), ("watch", ["ip1"]))
        # failures switch at once, even to a new machine
        for bad in ({"online": False}, {"error": "x"}, {"stats": {"nginx": False}}, {"health": {"a.com": {"code": 0}}}, {"certs": {}}, {"limit_gb": 100, "month": {"rx": 50 << 30, "tx": 41 << 30}}):
            with self.subTest(bad=bad): self.assertEqual(go(["ip1"], nodes(rows(1, 50), rows(2, 90, hours=2), n1=bad)), ("change", ["ip2"]))
        # origin down everywhere is not the nodes' fault; no nodes; no data
        down = {"health": {"a.com": {"code": 0}}}
        self.assertEqual(go(["ip1"], nodes(rows(1, 60), rows(2, 250), n1=down, n2=down)), ("ok", ["ip1"]))
        self.assertEqual(go(["ip1"], nodes(rows(1, 60), n1={"online": False})), ("none", []))
        self.assertEqual(go(["ip1"], nodes([], [])), ("watch", ["ip1"]))
        self.assertEqual(go([], nodes([], [])), ("change", ["ip1"]))
        # a carrier that answers nobody is ignored; one that is dead for a single node is not
        dead = lambda rs: [{**r, "recv": 0, "ms": 0} if r["target"].startswith("mobile/") else r for r in rs]
        self.assertEqual(R.quality(dead(rows(1, 60)), T + 60)[1]["score"], 60)
        self.assertGreater(R.quality(dead(rows(1, 60)) + rows(2, 60), T + 60)[1]["score"], 600)
        # following the advice always settles
        for a in (60, 75, 85, 100, 140):
            ns, dns = nodes(rows(1, 80), rows(2, a), rows(3, 90)), ["ip3"]
            for _ in range(3): dns = go(dns, ns)[1]
            self.assertEqual(go(dns, ns)[0], "ok", a)

    def test_quality_sync(self):
        root, a = self.node("q", "192.0.2.1"); self.panel.save_site(SITE, "t")
        A.ping, old = (lambda ip: [10, 9, 450]), A.ping
        try: a.quality.add("telecom/202.96.128.86", A.ping("x"))
        finally: A.ping = old
        a.quality.add("o:a.example.com", [1, 1, 300]); a.quality.add("telecom/6.6.6.6", [10, 10, 1]); a.quality.add("unicom/221.5.88.88", None)
        a.sync(); a.sync()
        rows = {r["target"]: (r["sent"], r["recv"], r["ms"]) for r in self.store.all("SELECT * FROM quality")}
        self.assertEqual(rows, {"telecom/202.96.128.86": (10, 9, 450), "o:a.example.com": (1, 1, 300)})
        s, d, _ = self.req("GET", "/api/overview", cookie=self.login())
        self.assertEqual((s, d["nodes"][0]["quality"]["isp"]["telecom"]), (200, {"ms": 50, "loss": 10.0}))
        for text, want in (("10 packets transmitted, 9 received, 10% packet loss, time 1ms\nrtt min/avg/max/mdev = 1.0/50.5/60.0/1.0 ms", [10, 9, 454]),
                           ("10 packets transmitted, 0 received, 100% packet loss, time 1ms", [10, 0, 0]), ("ping: not permitted", None)):
            run, A.run = A.run, lambda *x: (0, text)
            try: self.assertEqual(A.ping("1.1.1.1"), want)
            finally: A.run = run

    def test_any_fleet(self):
        """Random machines added, removed, renamed, broken and spent: the advice must hold for all of them."""
        rnd = random.Random(7); T = 1_800_000_000 // 3600 * 3600; G = 1 << 30; seen = set()
        def machine(i):
            return dict(id=i, name=f"n{i}", ip=f"ip{i}", joined=True, online=True, error=None, stats={"nginx": True}, certs={"a.com": {}}, health={"a.com": {"code": 200}}, month=dict(rx=0, tx=0),
                        limit_gb=0, quality=dict(score=rnd.randrange(30, 400), hours=rnd.choice((0, 5, 24, 72, 72)), seen=72, isp={}, origin={"a.com": rnd.randrange(50, 600)}))
        def shake(n):
            what = rnd.randrange(12)
            if what == 0: n["online"] = not n["online"]
            elif what == 1: n["error"] = None if n["error"] else "x"
            elif what == 2: n["month"] = dict(rx=rnd.randrange(0, 120) * G, tx=0); n["limit_gb"] = rnd.choice((0, 100, 100))
            elif what == 3: n["cut"] = dict(n=rnd.randrange(1, 101), unit=rnd.choice(("%", "GB")))
            elif what == 4: n["certs"] = {} if n["certs"] else {"a.com": {}}
            elif what == 5: n["health"] = rnd.choice(({}, {"a.com": {"code": 0}}, {"a.com": {"code": 200}}))
            elif what == 6: n["quality"] = rnd.choice((None, {}, dict(score=None, hours=0, seen=30, isp={}, origin={})))
            elif what == 7: n["probe"] = rnd.choice((None, dict(used=rnd.randrange(0, 120) * G, limit=100 * G), dict(used=None, limit=0)))
            elif what == 8: n["over"] = not n.get("over")
            elif what == 9: n["joined"] = not n["joined"]
            elif what == 10: n["name"], n["ip"] = f"r{rnd.random()}", f"ip{n['id']}.{rnd.randrange(9)}"
            elif n["quality"] and n["quality"].get("score"): n["quality"]["score"] = rnd.randrange(30, 400)
        for fleet in range(60):
            ns, dns, last = [machine(i) for i in range(rnd.choice((0, 1, 2, 3, 8, 40)))], [], 100
            for step in range(60):
                if rnd.random() < .15: last += 1; ns.append(machine(last))
                if ns and rnd.random() < .12: ns.remove(rnd.choice(ns))
                for n in ns:
                    if rnd.random() < .2: shake(n)
                p = R.plan("a.com", dns, ns); want = p["want"]; seen.add(p["status"])
                cert, orig = any("a.com" in n["certs"] for n in ns if n["online"]), any(R.origin_ok(n["health"]["a.com"]) for n in ns if n["online"] and "a.com" in n["health"])
                why = {n["ip"]: R.blocked(n, "a.com", cert, orig) for n in ns}
                good, spent = [i for i in why if why[i] is None], [i for i in why if why[i] == R.SPENT]
                self.assertEqual(bool(want), bool(good or spent))                     # something usable -> always an answer
                self.assertTrue(set(want) <= set(good or spent), (want, why))           # never a broken one, a spent one only as the last resort
                self.assertTrue(len(want) == len(set(want)) <= max(2, len(set(dns) & set(good))))
                self.assertEqual(sorted(r["id"] for r in p["rows"]), sorted(n["id"] for n in ns))
                mixed = ns[:]; rnd.shuffle(mixed)
                self.assertEqual({**R.plan("a.com", dns, mixed), "want": set(want)}, {**p, "want": set(want)})  # order of adding does not matter
                if want:
                    again = R.plan("a.com", want, ns); self.assertEqual((set(again["want"]), again["status"] in ("ok", "watch")), (set(want), True))  # following it settles at once
                if rnd.random() < .7: dns = want
        self.assertEqual(seen, {"ok", "change", "watch", "none"})
        # ordinary noise for a month does not move DNS around; a machine that fails is replaced the same moment
        ns = [machine(i) for i in range(1, 9)]
        base = [60, 64, 72, 78, 90, 110, 150, 200]
        for n in ns: n["quality"].update(hours=72, origin={})
        dns, moves = [], 0
        for hour in range(720):
            for n, b in zip(ns, base): n["quality"]["score"] = round(b * rnd.uniform(.95, 1.05))
            p = R.plan("a.com", dns, ns); moves += p["status"] == "change"; dns = p["want"]
        self.assertLessEqual(moves, 2)
        ns[int(dns[0][2:]) - 1]["online"] = False; self.assertNotIn(dns[0], R.plan("a.com", dns, ns)["want"])

    def test_cut(self):
        G = 1 << 30; n = dict(month=dict(rx=50 * G, tx=20 * G), limit_gb=100, probe=None)
        over = lambda **k: R.over_limit({**n, **k}); cut = lambda n, unit: dict(n=n, unit=unit)
        self.assertEqual([over(), over(cut=cut(70, "%")), over(cut=cut(71, "%")), over(cut=cut(70, "GB")), over(limit_gb=0, cut=cut(70, "GB")), over(limit_gb=0, cut=cut(1, "%")), over(limit_gb=60, cut=cut(500, "GB"))],
                         [False, True, False, True, True, False, True])
        # the probe wins; while it is silent a spent machine stays spent
        self.assertEqual([over(probe=dict(used=95 * G, limit=0)), over(over=True), over(over=True, probe=dict(used=G, limit=0)), over(over=True, probe=dict(used=None, limit=0))], [True, True, False, True])
        self.assertEqual([P.clean_cut(x) for x in ({}, dict(n="", unit="GB"), dict(n="800", unit="GB"))], ["90%", "90%", "800GB"])
        for bad in (dict(n=0, unit="%"), dict(n=101, unit="%"), dict(n=5, unit="TB"), dict(n="x", unit="%")):
            with self.assertRaises((P.ApiError, ValueError)): P.clean_cut(bad)

    def hub(self, answers):
        """A monitor on this machine. answers: {path: (status, data)}; requests are kept in .got"""
        got = []
        class H(P.BaseHTTPRequestHandler):
            def do_GET(self):
                got.append((self.path, dict(self.headers)))
                a = answers.get(self.path, (404, None)); a = a(self.headers) if callable(a) else a
                self.rfile.read(int(self.headers.get("Content-Length") or 0)); self.send_response(a[0])
                if a[0] == 302: self.send_header("Location", a[1])
                self.end_headers(); self.wfile.write(a[1].encode() if isinstance(a[1], str) else json.dumps(a[1]).encode())
            do_POST = do_GET
            def log_message(self, *a): pass
        srv = P.ThreadingHTTPServer(("127.0.0.1", 0), H); srv.daemon_threads = True; srv.got = got; srv.url = f"http://127.0.0.1:{srv.server_address[1]}"
        threading.Thread(target=srv.serve_forever, args=(.02,), daemon=True).start()
        self.addCleanup(srv.server_close); self.addCleanup(srv.shutdown)
        return srv

    def why(self, fn, *a):
        with self.assertRaises(Q.ProbeError) as e: fn(*a)
        return str(e.exception)

    def test_probe_kinds(self):
        T = 1_798_000_000; G = 1 << 30; iso = lambda t: Q.datetime.fromtimestamp(t, Q.timezone.utc).isoformat().replace("+00:00", "Z")   # 2026-12-23
        komari = {"/api/nodes": (200, dict(status="success", data=[dict(uuid="u-1", name="HK 1", mem_total=1000 * 2**20, expired_at="2027-01-02T00:00:00Z", traffic_limit=100 * G, traffic_limit_type="up"), dict(uuid="u-2", name="Off", expired_at="0001-01-01T00:00:00Z", traffic_limit=0)])),
                  "/api/rpc2": (200, dict(jsonrpc="2.0", id=1, result={"u-1": dict(net_total_up=30 * G, net_total_down=99 * G, online=True, uptime=5000, time=iso(T), traffic_cycle_start=iso(T - 86400), traffic_cycle_end="2027-01-04T16:00:00Z")}))}
        nezha = {"/api/v1/service": (200, dict(success=True, data=dict(cycle_transfer_stats={"1": dict(name="每月", max=100 * G, min=0, to="2027-01-01T00:00:00+08:00", server_name={"7": "JP 1"}, transfer={"7": 40 * G}), "2": dict(name="出站", max=50 * G, server_name={"7": "JP 1"}, transfer={"7": 30 * G})})))}
        cfsm = {"/api/servers": (200, dict(servers=[dict(id="c-1", name="US 1", traffic_limit="2TB", traffic_calc_type="ul", reset_day=5, net_rx_monthly=str(9 * G), net_tx_monthly=4 * G, ram_total="1000", boot_time=str((T - 5000) * 1000), last_updated=(T - 20) * 1000, expire_date="2027-02-01"), dict(id="c-2", name="US 2", traffic_limit="500", reset_day=0, net_rx_monthly=G, net_tx_monthly=G)]))}
        cfvm = {"/api/public/bootstrap": (200, dict(clients=[dict(uuid="v-1", name="SG 1", mem_total=1000 * 2**20, traffic_limit=10 * G, traffic_limit_type="max", traffic_reset_day=31)], live=dict(online=["v-1"], last_known={"v-1": dict(net_total_up=2 * G, net_total_down=3 * G, uptime=5000, lastReportTime=T * 1000)})))}
        ss = {"/json/stats.json": (200, dict(servers=[dict(name="node1", network_in=9 * G, network_out=8 * G, last_network_in=4 * G, last_network_out=8 * G, online4=True), dict(name="node2", month_network_in=G, month_network_out=2 * G, network_in=99 * G, online4=False, online6=False), dict(name="node1")]))}
        jt = {"/api/nodes": (200, dict(nodes=[dict(id=1, name="A", month_used=G, traffic_limit=0, metrics=None)]))}
        want = {"komari": [("u-1", 30, 100, "2027-01-05", "2027-01-02", True), ("u-2", None, 0, None, None, False)], "nezha": [("7", 30, 50, None, None, None)],
                "cfsm": [("c-1", 4, 2048, "2027-01-05", "2027-02-01", True), ("c-2", 2, 500, None, None, False)], "cfvm": [("v-1", 3, 10, "2026-12-31", None, True)],
                "sstatus": [("n:node1", 5, 0, None, None, True), ("n:node2", 3, 0, None, None, False)], "jt": [("1", 1, 0, None, None, False)]}
        for kind, answers in dict(komari=komari, nezha=nezha, cfsm=cfsm, cfvm=cfvm, sstatus=ss, jt=jt).items():
            with self.subTest(kind=kind):
                hub = self.hub(answers); found, rows = Q.read(hub.url, private=True, now=T)
                self.assertEqual(found, kind); self.assertEqual([(r["id"], r["used"] if r["used"] is None else r["used"] // G, r["limit"] // G, r["reset"], r["expires"], r["online"]) for r in rows], want[kind])
                if kind in ("komari", "cfsm", "cfvm"): self.assertEqual(Q.same_machine(rows, 1000 * 2**20 + 5000, T - 5010)["id"], rows[0]["id"])
                hub.got.clear(); self.assertEqual(Q.read(hub.url, kind=kind, private=True, now=T)[1], rows)
                self.assertEqual({p for p, _ in hub.got} - {"/api/rpc2"}, {Q.PATHS[kind]})   # once known, nothing else is asked
        self.assertEqual([r["cycle"] for r in Q.read(self.hub(cfsm).url, private=True, now=T)[1]], [True, False])
        def error(answers, **k):
            with self.assertRaises(Q.ProbeError) as e: Q.read(self.hub(answers).url, private=True, **k)
            return str(e.exception)
        self.assertIn("周期流量规则", error({"/api/v1/service": (200, dict(success=True, data=dict(cycle_transfer_stats=None)))}))
        self.assertIn("需要登录", error({"/api/servers": (401, dict(error="x"))})); self.assertIn("密钥不对", error({"/api/nodes": (403, {})}, token="abcdefgh"))
        self.assertIn("会跳转到 https://new.example.com", error({"/api/nodes": (302, "https://new.example.com/x")})); self.assertIn("没有认出", error({"/api/nodes": (200, "<html>")}))
        for junk in (dict(nodes=[5]), dict(nodes=[dict(id=1)]), [1], "null", dict(status="success", data=[dict(uuid="x")])): self.assertTrue(error({"/api/nodes": (200, junk)}))
        self.assertIn("太大", error({"/api/nodes": (200, "x" * (5 << 20))}))
        # the key travels in the header each monitor expects
        seen = {}; answers = {p: (lambda h, p=p: (seen.__setitem__(p, (h.get("Authorization"), h.get("X-App-Password"))), (404, None))[1]) for p in Q.PATHS.values()}
        error(answers, token="secret-key"); self.assertEqual((seen["/api/nodes"], seen["/api/servers"]), (("Bearer secret-key", None), (None, "secret-key")))
        # only public addresses, whatever the name looks like
        for bad in ("http://127.0.0.1", "http://localhost", "http://169.254.169.254", "http://10.1.2.3", "http://[::1]", "http://[::ffff:192.168.1.1]", "http://[64:ff9b::a00:1]", "http://0.0.0.0", "http://2130706433"):
            with self.subTest(bad=bad), self.assertRaises(Q.ProbeError): Q.read(Q.clean_url(bad))
        for bad in ("", "ftp://a.com", "https://u:p@a.com", "https://a.com:99999", "javascript:alert(1)", "https://a b.com"):
            with self.subTest(bad=bad), self.assertRaises(Q.ProbeError): Q.clean_url(bad)
        self.assertEqual([Q.clean_url(u) for u in ("example.com", "https://A.com:443/x?y=1", "http://a.com:8080/")], ["https://example.com", "https://a.com", "http://a.com:8080"])
        with self.assertRaises(Q.ProbeError): Q.clean_token("long-secret", "http://a.com")
        rows = [dict(id=i, name=n) for i, n in enumerate(("Alpha Cloud SG CN2", "Bravo DE CN2", "Delta US.LA.Basic", "Delta HK", "新加坡 2"))]
        pick = lambda n: (Q.by_name(n, rows) or {}).get("id")
        self.assertEqual([pick(n) for n in ("德国 Bravo", "美国1 Delta", "alpha", "新加坡 2", "新加坡 1", "x", "")], [1, None, 0, 4, 4, None, None])

    def test_probe(self):
        T, G = P.now(), 1 << 30; P.DEV = False; day = lambda n: Q.date(T + n * 86400)
        def entry(i, mem, up, **k): return {"id": i, "name": f"p{i}", "mem_total": mem << 20, "last_seen": T, "online": True, "metrics": {"uptime": up}, "month_used": 90 * G, "month_rx": 80 * G, "month_tx": 90 * G,
                                             "traffic_limit": 100 * G, "traffic_mode": "max", "traffic_reset_day": 5, "month_start": "2036-12-05", "expires_at": day(9), **k}
        reply = {"nodes": [entry(1, 1000, 5000), entry(2, 2000, 700), entry(3, 2000, 710), entry(4, 1000, 90000, traffic_limit=0, metrics=None)]}
        hub = self.hub({"/api/nodes": lambda h: (200, reply)})
        for i in (1, 2, 3): self.panel.add_node({"name": f"n{i}", "ip": f"192.0.2.{i}"}, "t")
        stat = lambda i, mem, up: self.store.run("UPDATE nodes SET token_hash='x',last_seen=?,stats=? WHERE id=?", T, json.dumps({"mem_total": mem << 20, "uptime": up}), i)
        stat(1, 1000, 5003); stat(2, 2000, 705); stat(3, 1000, 5001)
        ids = lambda: [r["probe_id"] for r in self.store.all("SELECT probe_id FROM nodes ORDER BY id")]
        pr = self.panel.probe; pr.fetch(); self.assertEqual((pr.nodes, ids()), ({}, [None] * 3))
        self.store.set("probe_url", hub.url); pr.fetch(); self.assertIsNone(pr.error)   # as saved by the previous version
        self.assertEqual((pr.saved()["kind"], pr.saved()["private"]), ("jt", True))
        self.assertEqual(ids(), [1, None, None])  # two candidates or one already taken: never guess
        ck = self.login(); d = self.req("GET", "/api/overview", cookie=ck)[1]; p = d["nodes"][0]["probe"]
        self.assertEqual((p["left"], p["reset"], p["mode"], p["expires_in"], len(d["probe"]["list"]), d["probe"]["kind"]), (10 * G, "2037-01-05", "收发取较大值", 9, 4, "极简探针"))
        self.assertEqual((d["nodes"][0]["spent"], d["nodes"][1]["spent"], d["nodes"][1]["probe"], d["nodes"][0]["cut"]), (True, False, None, {"n": 90, "unit": "%"}))
        edit = lambda i, **v: self.req("PUT", f"/api/nodes/{i}", v, ck)[0]; put = lambda i, v: edit(i, probe_id=v)
        self.assertEqual([put(2, 1), put(2, 99), put(2, "x"), put(2, 3), put(3, 0)], [409, 400, 400, 200, 200]); self.assertEqual(ids(), [1, 3, 0])
        edit(2, name="renamed"); self.assertEqual(ids(), [1, 3, 0]); put(1, ""); self.assertEqual(ids(), [1, 3, 0])   # found again at once
        put(2, 4); n = self.panel.nodes_view()[1]; self.assertEqual((n["probe"]["left"], R.over_limit(n), R.over_limit({**n, "limit_gb": 100}), R.over_limit({**n, "limit_gb": 101})), (None, False, True, False))
        self.assertEqual((edit(1, cut_n=95, cut_unit="%"), self.panel.nodes_view()[0]["spent"], edit(1, cut_n=80, cut_unit="GB"), self.panel.nodes_view()[0]["spent"], edit(1, cut_n=0, cut_unit="%")), (200, False, 200, True, 400))
        # the hub is down or talks nonsense: keep the last figures, but not for ever; a spent machine stays spent until its reset day
        reply["nodes"] = [{"id": "x"}]; pr.fetch(); self.assertTrue(pr.error); self.assertEqual(pr.view(1)["left"], 10 * G)
        pr.at -= 7 * 3600; self.assertIsNone(pr.view(1)); self.assertTrue(self.panel.nodes_view()[0]["spent"])
        self.store.run("UPDATE nodes SET over=? WHERE id=1", day(0)); self.assertFalse(self.panel.nodes_view()[0]["spent"])
        # the page: read first, then save
        reply["nodes"] = [entry(1, 1000, 5000, name="n1 box"), entry(2, 2000, 90, name="renamed"), entry(8, 9, 9, name="other", month_used=0)]
        api = lambda m, path="", **b: self.req(m, "/api/probe" + path, b if m != "GET" else None, ck)[:2]
        s, i = api("GET"); self.assertEqual((s, i["url"], i["kind"], i["token_set"]), (200, hub.url, "极简探针", False)); self.assertTrue(i["error"])
        s, i = api("POST", "/read", url=hub.url); self.assertEqual((s, len(i["nodes"]), i["guess"]), (200, 3, {"1": {"id": "1", "by": "saved"}, "2": {"id": "2", "by": "name"}, "3": {"id": "0", "by": "saved"}}))
        other = self.hub({"/api/nodes": lambda h: (200, reply)}); self.assertEqual(api("POST", "/read", url=other.url)[0], 400)   # an internal address nobody saved on the server
        said = lambda **b: api("POST", "/read", **b)[1]["error"]   # the reason reaches the page
        self.assertEqual((said(url=other.url), said(url="ftp://a.com")), (self.why(Q.read, other.url), self.why(Q.clean_url, "ftp://a.com")))
        self.assertEqual(api("PUT", url=other.url)[0], 400); self.assertEqual(pr.saved()["url"], hub.url)
        self.assertEqual(self.req("POST", "/api/probe/read", {"url": hub.url})[0], 401); self.assertEqual(api("POST", "/read", url=hub.url, token="long-secret")[0], 400)
        pr.fetch(); self.assertEqual(api("PUT", url=hub.url, links={"1": "2", "2": "2"})[0], 409); self.assertEqual(api("PUT", url=hub.url, links={"1": "77"})[0], 400)
        self.assertEqual(api("PUT", url=hub.url, links={"1": "1", "2": "8", "3": ""}, cuts={"2": {"n": 5, "unit": "GB"}})[0], 200); self.assertEqual(ids(), [1, 8, None])
        self.assertEqual([(n["cut"], n["spent"]) for n in self.panel.nodes_view()], [({"n": 80, "unit": "GB"}, True), ({"n": 5, "unit": "GB"}, False), ({"n": 90, "unit": "%"}, False)])
        # a different address: ids from the old monitor mean nothing there; its key is not sent along nor shown
        self.store.set("probe_token", "top-secret"); old, P.DEV = P.DEV, True
        try:
            self.assertEqual(api("PUT", url=other.url, links={"2": "2"})[0], 200)
            self.assertFalse(any("Authorization" in h for _, h in other.got)); self.assertEqual((pr.saved()["token"], pr.saved()["private"]), ("", True))
        finally: P.DEV = old
        self.assertEqual(ids(), [1, 2, None])   # 1 is found again by its hardware
        self.store.set("probe_token", "top-secret"); self.assertNotIn("top-secret", json.dumps([api("GET"), self.req("GET", "/api/overview", cookie=ck)[1], self.store.all("SELECT * FROM events")]))
        self.assertEqual(api("DELETE")[0], 200); self.assertEqual((ids(), pr.saved()["url"], pr.saved()["token"], pr.nodes), ([None] * 3, "", "", {})); pr.fetch(); self.assertIsNone(pr.error)

    def test_probe_text_ids(self):
        hub = self.hub({"/json/stats.json": (200, dict(servers=[dict(name="1e5", network_in=5), dict(name="0", network_in=6)]))}); P.DEV = True
        try:
            for i in (1, 2): self.panel.add_node({"name": f"n{i}", "ip": f"192.0.2.{i}"}, "t")
            self.panel.probe_save(dict(url=hub.url, links={"1": "n:1e5", "2": "n:0"}), "t")
        finally: P.DEV = False
        self.assertEqual([n["probe"]["name"] for n in self.panel.nodes_view()], ["1e5", "0"]); self.panel.probe.fetch(); self.assertEqual([n["probe"]["used"] for n in self.panel.nodes_view()], [5, 6])

    def test_change_ip(self):
        ck = self.login(); self.panel.save_site({**SITE, "origin_host": "198.51.100.5"}, "t")
        for i in (1, 2): self.panel.add_node({"name": f"n{i}", "ip": f"192.0.2.{i}"}, "t"); self.store.run("INSERT INTO quality VALUES(1,?,'x',1,1,1)", i)
        v = self.store.get("version"); put = lambda ip: self.req("PUT", "/api/nodes/1", {"ip": ip}, ck)[0]
        self.assertEqual([put("192.0.2.2"), put("198.51.100.5"), put("x"), put("192.0.2.1")], [409, 400, 400, 200]); self.assertEqual((self.store.get("version"), len(self.store.all("SELECT * FROM quality"))), (v, 2))
        self.assertEqual(put("192.0.2.9"), 200); self.assertNotEqual(self.store.get("version"), v); self.assertEqual([r["node"] for r in self.store.all("SELECT node FROM quality")], [2])

    def test_limit(self):
        ck = self.login()
        self.assertEqual(self.req("POST", "/api/nodes", {"name": "a", "ip": "192.0.2.9", "limit_gb": "x"}, ck)[0], 400)
        self.assertEqual(self.req("POST", "/api/nodes", {"name": "a", "ip": "192.0.2.9", "limit_gb": "500"}, ck)[0], 200)
        self.assertEqual(self.req("PUT", "/api/nodes/1", {"name": "b"}, ck)[0], 200)
        self.assertEqual(self.store.one("SELECT name,limit_gb FROM nodes"), {"name": "b", "limit_gb": 500})

    def test_bruteforce(self):
        codes = [self.req("POST", "/api/login", {"password": "x"}, X_Real_IP="203.0.113.9")[0] for _ in range(7)]
        self.assertEqual(codes, [401] * 5 + [429] * 2)
        self.assertEqual(self.req("POST", "/api/login", {"password": "correct horse 1"}, X_Real_IP="203.0.113.9")[0], 429)
        self.assertEqual(self.req("POST", "/api/login", {"password": "correct horse 1"}, X_Real_IP="203.0.113.10")[0], 200)

    def test_sites(self):
        ck = self.login()
        self.panel.add_node({"name": "sg", "ip": "192.0.2.1"}, "t")
        self.assertEqual(self.req("POST", "/api/sites", SITE, ck)[0], 200)
        self.assertEqual(self.req("POST", "/api/sites", SITE, ck)[0], 409)
        for bad in ({"origin_host": "192.0.2.1"}, {"domain": "panel.example.com"}, {"origin_host": "loop.example.com"}):
            self.assertEqual(self.req("POST", "/api/sites", {**SITE, "domain": "b.example.com", **bad}, ck)[0], 400, bad)
        self.assertEqual(self.req("PUT", "/api/sites/a.example.com", {"enabled": False, "domain": "zzz.com", "cache_version": 99}, ck)[0], 200)
        s = self.req("GET", "/api/overview", cookie=ck)[1]["sites"][0]
        self.assertEqual((s["domain"], s["enabled"], s["origin_port"], s["cache_version"]), ("a.example.com", False, 8080, 1))
        self.req("POST", "/api/sites/a.example.com/purge", {}, ck)
        self.assertEqual(self.store.one("SELECT cache_version v FROM sites")["v"], 2)
        self.assertEqual(self.req("DELETE", "/api/sites/a.example.com", {}, ck)[0], 200)
        self.assertEqual(self.req("DELETE", "/api/sites/a.example.com", {}, ck)[0], 404)
        self.assertEqual(self.req("GET", "/api/overview?range=x", cookie=ck)[0], 400)

    def test_nodes_end_to_end(self):
        self.panel.save_site(SITE, "t"); self.panel.dns.result = {"a.example.com": ["192.0.2.1"]}
        r1, n1 = self.node("one", "192.0.2.1")
        issued = []; n1.issuer.request = issued.append
        conf = r1 / "etc/nginx/sites-enabled/cdn-a.example.com.conf"
        n1.sync()
        self.assertEqual(issued, [["a.example.com"]])
        self.assertNotIn("listen 443", conf.read_text())      # no certificate yet
        make_cert(r1 / "etc/letsencrypt/live/a.example.com", "a.example.com")
        n1.sync(); self.assertIn("listen 443 ssl", conf.read_text())
        reloads = (TMP / "reloads").read_text(); n1.sync()
        self.assertEqual(reloads, (TMP / "reloads").read_text())  # nothing changed, no reload
        self.assertEqual(self.store.all("SELECT * FROM certs"), [])  # a single node keeps keys to itself

        # second machine receives the certificate from the first one
        r2, n2 = self.node("two", "192.0.2.2"); n2.issuer.request = lambda d: self.fail("secondary must not issue") if d else None
        use(r1); n1.sync(); n1.sync()
        use(r2); n2.sync()
        c2 = (r2 / "etc/nginx/sites-enabled/cdn-a.example.com.conf").read_text()
        self.assertIn("listen 443 ssl", c2); self.assertIn("proxy_pass http://192.0.2.1;", c2)
        key = r2 / "etc/cdn-node/certs/a.example.com/privkey.pem"
        self.assertEqual(key.read_text(), (r1 / "etc/letsencrypt/live/a.example.com/privkey.pem").read_text())
        self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)

        # renewal reaches both
        use(r1); make_cert(r1 / "etc/letsencrypt/live/a.example.com", "a.example.com")
        n1.sync(); n1.sync(); n1.sync(); use(r2); n2.sync()
        self.assertEqual(key.read_text(), (r1 / "etc/letsencrypt/live/a.example.com/privkey.pem").read_text())

        # nginx rejecting a change leaves the old files in place, then recovers
        use(r1); before = conf.read_text(); (TMP / "reject").touch()
        self.panel.purge("a.example.com", "t"); n1.sync()
        self.assertEqual(conf.read_text(), before); self.assertIn("已恢复原配置", n1.error)
        n1.sync(); view = {n["name"]: n for n in self.panel.nodes_view()}
        self.assertTrue(view["one"]["error"]); self.assertFalse(view["one"]["synced"])
        (TMP / "reject").unlink(); n1.sync(); n1.sync()
        self.assertIn('"v2|$host', conf.read_text()); self.assertTrue({n["name"]: n for n in self.panel.nodes_view()}["one"]["synced"])

        # foreign files are never touched
        foreign = r1 / "etc/nginx/sites-enabled/cdn-b.example.com.conf"; foreign.write_text("server {}")
        self.panel.save_site({**SITE, "domain": "b.example.com"}, "t"); n1.sync()
        self.assertEqual(foreign.read_text(), "server {}"); self.assertIn("已停止", n1.error)
        foreign.unlink(); self.panel.delete_site("b.example.com", "t"); n1.sync(); self.assertIsNone(n1.error)

        # panel outage: site stays, renewed certificate is still used
        url, n1.url = n1.url, "http://127.0.0.1:1"
        make_cert(r1 / "etc/letsencrypt/live/a.example.com", "a.example.com")
        with self.assertRaises(OSError): n1.sync()
        n1.offline()
        self.assertEqual((r1 / "etc/cdn-node/certs/a.example.com/fullchain.pem").read_text(), (r1 / "etc/letsencrypt/live/a.example.com/fullchain.pem").read_text())
        self.assertTrue(conf.exists()); n1.url = url

        self.panel.delete_site("a.example.com", "t"); n1.sync(); self.assertFalse(conf.exists())
        with self.assertRaises(P.ApiError): self.panel.delete_node(1, "t")
        self.panel.delete_node(2, "t")
        use(r2)
        with self.assertRaises(OSError): n2.sync()   # removed node is refused

    def test_bad_pair_ignored(self):
        use(self.root / "x"); make_cert(self.root / "k1", "a.example.com"); make_cert(self.root / "k2", "a.example.com")
        r = lambda k, f: (self.root / k / f).read_text()
        self.assertTrue(A.store_cert("a.example.com", r("k1", "fullchain.pem"), r("k1", "privkey.pem")))
        self.assertFalse(A.store_cert("a.example.com", r("k2", "fullchain.pem"), r("k1", "privkey.pem")))
        self.assertEqual(A.read(A.CERTS + "/a.example.com/fullchain.pem"), r("k1", "fullchain.pem"))
        self.assertEqual(sorted(os.listdir(A.CERTS + "/a.example.com")), ["fullchain.pem", "privkey.pem"])

    def test_join_code(self):
        code = self.panel.add_node({"name": "n", "ip": "192.0.2.7"}, "t")["code"]
        self.assertEqual(self.req("POST", "/api/node/join", {"code": "wrong"})[0], 403)
        self.assertEqual(self.req("POST", "/api/node/join", {"code": code})[0], 200)
        self.assertEqual(self.req("POST", "/api/node/join", {"code": code})[0], 403)
        code = self.panel.join_code(1, "t")["code"]; self.store.run("UPDATE nodes SET join_expires=1")
        self.assertEqual(self.req("POST", "/api/node/join", {"code": code})[0], 403)
        with self.assertRaises(SystemExit): A.check_url("http://panel.example.com")

    def test_traffic(self):
        self.panel.save_site(SITE, "t"); r1, n1 = self.node("one", "192.0.2.1"); n1.issuer.request = lambda d: None
        t = time.time(); line = lambda d, st, b, c: f"{t:.3f}|{d}|{st}|{b}|{c}\n"
        log = Path(A.LOG); log.write_text(line("a.example.com", 200, 1000, "HIT") + line("a.example.com", 502, 50, "-") + line("other.com", 200, 9, "HIT") + "junk\n" + "partial")
        n1.sync(); n1.sync()
        q = "SELECT sum(req) r,sum(bytes) b,sum(hits) h,sum(hit_bytes) hb,sum(e5) e FROM traffic"
        self.assertEqual(self.store.one(q), dict(r=2, b=1050, h=1, hb=1000, e=1))
        log.write_text(log.read_text().replace("partial", line("a.example.com", 200, 10, "MISS")))
        with open(log, "a") as f: f.write(line("a.example.com", 404, 5, "MISS"))
        log.rename(str(log) + ".1"); log.write_text(line("a.example.com", 200, 7, "HIT"))   # rotated between two reads
        # panel answer lost: the same batch is sent again and counted once
        real = A.post; A.post = lambda *a, **k: (real(*a, **k), (_ for _ in ()).throw(OSError("lost")))[0]
        try:
            with self.assertRaises(OSError): n1.sync()
        finally: A.post = real
        n1.sync(); n1.sync()
        self.assertEqual(self.store.one(q), dict(r=5, b=1072, h=2, hb=1007, e=1))
        for span, n in (("24h", 24), ("7d", 168), ("30d", 30)):
            o = self.panel.overview(span); self.assertIn(len(o["series"]), (n, n + 1)); self.assertEqual(sum(r["req"] for r in o["series"]), 5, span)

if __name__ == "__main__":
    unittest.main()
