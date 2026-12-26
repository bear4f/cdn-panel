import http.client, json, os, random, re, ssl, stat, subprocess, sys, tempfile, threading, time, unittest
from pathlib import Path
from unittest import mock
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
TMP = Path(tempfile.mkdtemp())
os.environ.update(CDN_DB=str(TMP / "p.db"), CDN_URL="https://panel.example.com", CDN_DEV="1")
import cdn_agent as A, cdn_common as C, cdn_lists as L, cdn_panel as P, cdn_probe as Q, cdn_rules as R

BIN = TMP / "bin"; BIN.mkdir()
def tool(name, body):
    f = BIN / name; f.write_text("#!/bin/bash\n" + body); f.chmod(0o755)
tool("nginx", f'[ -e {TMP}/reject ] && {{ echo "emerg: bad config"; exit 1; }}; exit 0\n')
tool("systemctl", f'[ "$1" = is-active ] && echo active; [ "$1" = reload ] && echo r >> {TMP}/reloads; exit 0\n')
tool("nft", f'[ -e {TMP}/no-nft ] && {{ echo "syntax error" >&2; exit 1; }}; [ "$1" = -f ] && cat > {TMP}/rules; exit 0\n')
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
    A.NGINX_CONF, A.CATCH_ALL = r + "/etc/nginx/nginx.conf", A.SITES + "/cdn-0-catch-all.conf"
    A.LISTS, A.PAGES = r + "/etc/nginx/cdn-lists", r + "/etc/nginx/cdn-pages"
    A.NODE, A.UPDATE, A.BACKUP = r + "/opt/cdn-node", r + "/var/lib/cdn-node/update", r + "/var/lib/cdn-node/backup"
    os.makedirs(A.SITES, exist_ok=True); os.makedirs(r + "/var/log/nginx", exist_ok=True)

SITE = {"domain": "a.example.com", "origin_host": "198.51.100.5", "origin_port": 8080, "cache_profile": "wordpress"}

class Test(unittest.TestCase):
    def setUp(self):
        for f in TMP.glob("p.db*"): f.unlink()
        for f in ("reject", "reloads", "no-nft", "rules"): (TMP / f).unlink(missing_ok=True)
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
        conf = C.render_site({**SITE, "options": {"guard": "off"}}, True)
        for word in ("add_header Strict", "limit_req", "proxy_hide_header X", "expires", "ip_hash", "backup"): self.assertNotIn(word, conf)
        self.assertIn('"~^waf" 0;', conf)
        # cleaning twice gives the same result, so panel and node agree
        o = C.clean_options({"rules": [{"path": "/旧/*", "action": "redirect302", "value": "/new/$1"}, {"path": "/p", "action": "cache", "value": 3}], "limits": [{"n": "5"}], "origins": [{"host": "x.com", "port": "81", "backup": "1"}]})
        self.assertEqual(o, C.clean_options(json.loads(json.dumps(o))))
        self.assertIn("X-Cache DEV", C.render_site({**SITE, "options": {"dev_until": 100}}, True, now=99)); self.assertNotIn("DEV", C.render_site({**SITE, "options": {"dev_until": 100}}, True, now=101))

    def line(self, ip="203.0.113.9", status=200, size=1000, act="", up="200", domain="a.example.com", ts=None, url="/"):
        return json.dumps({"t": f"{ts or time.time():.3f}", "h": domain, "s": str(status), "b": size, "c": "", "i": ip, "m": "GET", "u": url, "r": "", "a": "x", "d": 0.1, "o": up, "p": "HTTP/2.0", "x": act}) + "\n"

    def test_guard_config(self):
        """Normal visitors get wide limits; only an attack, or the setting, adds the browser check."""
        SITE = {**globals()["SITE"], "options": {"lists": False}}  # the public list may ask for the check at any time
        calm, hot = C.render_site(SITE, True, secret="k"), C.render_site(SITE, True, attack=True, secret="k")
        self.assertIn("rate=20r/s", calm); self.assertNotIn("@cdn_check", calm)
        self.assertIn("rate=5r/s", hot); self.assertIn("return 597", hot); self.assertIn("location @cdn_check", hot)
        self.assertEqual(hot, C.render_site({**SITE, "options": {"guard": "strict", "lists": False}}, True, secret="k"))
        off = C.render_site({**SITE, "options": {"guard": "off", "lists": False}}, True, attack=True, secret="k")
        self.assertNotIn("limit_", off); self.assertNotIn("@cdn_check", off)
        with self.assertRaises(ValueError): C.clean_options({"guard": "x"})
        token = re.search(r"\|(\w{32})\\\|", hot)[1]
        self.assertNotIn(f"cdn_ck={token}", hot)  # not readable without running the script
        self.assertNotEqual(hot, C.render_site(SITE, True, attack=True, secret="other"))
        self.assertNotEqual(hot, C.render_site(SITE, True, attack=True, secret="k", now=time.time() + 86400))
        stop = C.render_site(SITE, True, stop=A.STOP_TEXT)
        self.assertIn("return 503", stop); self.assertNotIn("proxy_pass", stop); self.assertIn('"x":"stop"', stop)
        self.assertEqual(A.STOP_TEXT.count('"') + A.STOP_TEXT.count("$"), 0)
        self.assertIn(" 192.0.2.0/30 1;", C.http_conf(["192.0.2.0-192.0.2.3"]))

    def test_guard_bans(self):
        g = A.Guard({}); now = time.time(); g.s["conf"] = {"free": ["198.51.100.0/24"]}
        def feed(ip, n, **k):
            for _ in range(n): g.seen(k.get("ts", now), "a.example.com", ip, k.get("status", 200), k.get("size", 500), k.get("act", ""), k.get("up", False))
        feed("203.0.113.1", 199, status=429); feed("203.0.113.2", 200, status=429); feed("203.0.113.3", 20, status=403, act="waf-file"); feed("203.0.113.4", 300, status=404, up=True)
        feed("203.0.113.5", 11, size=1 << 30); feed("203.0.113.6", 900, up=True)
        feed("198.51.100.7", 900, status=429); feed("10.0.0.4", 900, status=429); feed("104.16.0.9", 900, status=429)  # own list, private, Cloudflare
        feed("203.0.113.8", 200, status=429, ts=now - 1000)  # long ago
        g.judge(now)
        self.assertEqual(sorted(g.s["bans"]), [f"203.0.113.{i}" for i in (2, 3, 4, 5)])
        self.assertEqual(g.s["bans"]["203.0.113.2"]["until"], int(now + 600))
        g.firewall(); rules = (TMP / "rules").read_text()
        self.assertIn("203.0.113.2 timeout ", rules); self.assertEqual(rules.count("{"), rules.count("}")); self.assertEqual(g.fault, "")
        g.judge(now + 601); self.assertNotIn("203.0.113.2", g.s["bans"])
        g.s["conf"]["again"] = {"203.0.113.2": 2}; g.s["bans"] = {}; feed("203.0.113.2", 200, status=429); g.judge(now)
        self.assertEqual(g.s["bans"]["203.0.113.2"]["until"], int(now + 21600))  # third time: much longer
        (TMP / "no-nft").touch(); g.shown = None; g.firewall(); self.assertIn("防火墙没有接受规则", g.fault); (TMP / "no-nft").unlink()
        g.s["conf"]["ban"] = False; feed("203.0.113.77", 900, status=429); g.judge(now); self.assertNotIn("203.0.113.77", g.s["bans"])

    def test_guard_flood_and_cap(self):
        g = A.Guard({}); base = int(time.time() // 60) * 60
        real, clock = time.time, [base]
        A.time.time = lambda: clock[0]
        try:
            def minute(k, n, status=200):
                clock[0] = base + 60 * k + 30
                for i in range(n): g.seen(clock[0], "a.example.com", f"203.0.113.{i % 200}", status, 500, "", True)
                g.judge()
            for k in range(5): minute(k, 400)
            self.assertFalse(g.s["attack"])
            minute(5, 3100); self.assertIn("a.example.com", g.s["attack"])  # many addresses, none of them fast enough to be blocked
            self.assertFalse(g.s["bans"])
            for k in range(6, 12): minute(k, 100)
            self.assertIn("a.example.com", g.s["attack"])
            for k in range(12, 18): minute(k, 100)
            self.assertFalse(g.s["attack"])
            g.s["usual"]["a.example.com"] = 1000  # a busy site is not judged by a quiet site's figures
            minute(18, 5000); self.assertFalse(g.s["attack"])
            day = A.bj_day(clock[0]); g.s["conf"] = {"day": 10 << 20}; g.s["days"][day] = 9 << 20
            self.assertEqual(g.stop(), ""); g.seen(clock[0], "a.example.com", "203.0.113.1", 200, 2 << 20, "", True); self.assertEqual(g.stop(), "day")
            self.assertEqual(g.stop(clock[0] + 86400), "")
            g.s["conf"]["pass"] = day; self.assertEqual(g.stop(), "")
            g.s["conf"]["month"] = True; self.assertEqual(g.stop(), "month")
        finally:
            A.time.time = real

    def test_guard_end_to_end(self):
        root, one = self.node("one", "192.0.2.10"); one.sync()
        self.panel.save_site(SITE, "t"); make_cert(root / "etc/cdn-node/certs/a.example.com", "a.example.com"); one.sync()
        conf = root / "etc/nginx/sites-enabled/cdn-a.example.com.conf"
        self.assertIn("rate=20r/s", conf.read_text())
        self.assertIn("198.51.100.5 1;", (root / "etc/nginx/conf.d/cdn-http.conf").read_text())  # the origin is never an attacker
        log = root / "var/log/nginx/cdn-stats.log"
        with log.open("a") as f: f.write(self.line(status=429, up="") * 250 + self.line(ip="198.51.100.5", status=429, up="") * 250)
        one.sync(); one.sync()
        bans = self.store.all("SELECT * FROM bans"); self.assertEqual([b["ip"] for b in bans], ["203.0.113.9"])
        root2, two = self.node("two", "192.0.2.11"); two.sync()
        self.assertEqual(list(two.guard.s["bans"]), ["203.0.113.9"]); self.assertIn("203.0.113.9 timeout", (TMP / "rules").read_text())
        cookie = self.login()
        view = self.req("GET", "/api/guard", cookie=cookie)[1]; self.assertEqual((view["active"], view["bans"][0]["node"], view["bans"][0]["why"]), (1, "one", "请求太快"))
        self.assertEqual(self.req("DELETE", "/api/guard/bans/203.0.113.9", {}, cookie)[0], 200)
        two.sync(); self.assertEqual(two.guard.s["bans"], {})
        for ip, want in (("203.0.113.50", 200), ("192.0.2.10", 400), ("198.51.100.5", 400), ("1.2.3.0/24", 400), ("x;", 400), ("::1", 400), ("104.16.0.9", 400), ("127.0.0.1", 400)):
            self.assertEqual(self.req("POST", "/api/guard/bans", {"ip": ip, "hours": "24"}, cookie)[0], want, ip)
        two.sync(); self.assertEqual(list(two.guard.s["bans"]), ["203.0.113.50"])
        self.assertEqual(self.req("PUT", "/api/guard", {"day_gb": 1, "allow": ["203.0.113.50", ""]}, cookie)[0], 200)
        two.sync(); self.assertEqual(two.guard.s["bans"], {})
        for bad in ({"day_gb": -1}, {"on": "x"}, {"allow": ["0.0.0.0/0"]}, {"allow": "1.2.3.4"}): self.assertEqual(self.req("PUT", "/api/guard", bad, cookie)[0], 400)
        # the day's budget is gone: a tiny notice instead of the website, until the owner lets it go on
        use(root); one.sync()
        with log.open("a") as f: f.write(self.line(size=2 << 30))
        one.watch(); self.assertIn("return 503", conf.read_text())  # within seconds, without asking the panel
        one.sync(); self.assertTrue(any("已暂停服务" in e["text"] for e in self.store.all("SELECT text FROM events")))
        nid = self.store.one("SELECT id FROM nodes WHERE name='one'")["id"]
        self.assertEqual(self.req("POST", f"/api/nodes/{nid}/pass", {"on": True}, cookie)[0], 200)
        one.sync(); self.assertIn("proxy_pass", conf.read_text())
        node = next(n for n in self.panel.nodes_view() if n["name"] == "one"); self.assertEqual((node["old"], node["passed"], node["cap"]), (False, True, 1 << 30))
        self.req("PUT", "/api/guard", {"on": False}, cookie); one.sync(); self.assertNotIn("limit_req", conf.read_text())
        self.assertEqual(self.req("GET", "/api/guard")[0], 401)

    def test_tune(self):
        """Every number of the rules has a range; nodes fall back to the default instead of failing."""
        base = C.tune()
        self.assertEqual((base["auto"]["dyn"], base["ban"]["fast"], base["plan"]["active"]), (20, 200, 2))
        for g, (_, _, rows) in C.TUNE.items():
            for k, (default, low, high, *_rest) in rows.items():
                self.assertTrue(low <= default <= high, (g, k)); self.assertEqual(base[g][k], default)
                for bad in (low - 1, high + 1, "x", None, True, 1.5, "1; drop"):
                    with self.assertRaises(ValueError, msg=(g, k, bad)): C.tune({g: {k: bad}})
                    self.assertEqual(C.tune({g: {k: bad}}, strict=False)[g][k], default)
        for _, _, sets in C.PRESETS.values():
            C.tune(sets); self.assertTrue(all(set(v) <= set(C.TUNE[g][2]) for g, v in sets.items()))
        for bad in ({"strict": {"dyn": 21}}, {"plan": {"join": 50}}, {"plan": {"window": 24, "mature": 48}}, {"ban": {"fast": 5}}):
            with self.assertRaises(ValueError): C.tune(bad)
        self.assertEqual(C.tune({"ban": {"fast": 0}})["ban"]["fast"], 0)
        self.assertEqual(C.tune({"later": {"x": 1}, "auto": 5}), base)  # a newer panel may send more than this version knows
        conf = C.render_site({**SITE, "options": {"lists": False}}, True, secret="k", attack=True, tuned=C.tune({"strict": {"dyn": 7, "check": 0}}))
        self.assertIn("rate=7r/s", conf); self.assertNotIn("@cdn_check", conf)

    def test_waf_settings(self):
        rules = C.clean_waf({"off": ["xss"], "scan": ["sqlmap", "My-Tool"], "own": [{"where": "url", "text": "/xmlrpc.php", "deny": True}, {"where": "url", "text": "/a.b*c"}, {"where": "ua", "text": "BadBot"}, {"where": "url", "text": "/文章"}]})
        conf = C.render_site(SITE, True, waf=rules)
        for part in ('"~*/xmlrpc\\.php" mine;', '"~*/a\\.b.*c" own;', '"~*BadBot" own;', '"~*/%E6%96%87%E7%AB%A0" own;', '" scan;', '"waf-mine" 1;', '(sqlmap|my\\-tool)'): self.assertIn(part, conf)
        self.assertNotIn("iframe", conf); self.assertNotIn("nikto", conf); self.assertIn("information_schema", conf)
        self.assertLess(conf.index(" mine;"), conf.index(" own;"))
        self.assertNotIn('"waf-mine" 1', C.render_site({**SITE, "options": {"waf": "block"}}, True, waf=rules))  # everything is refused there anyway
        self.assertNotIn("xmlrpc", C.render_site({**SITE, "options": {"waf": "off"}}, True, waf=rules))
        self.assertNotIn("~*()", C.render_site(SITE, True, waf=C.clean_waf({"scan": []})))
        self.assertIsNone(C.clean_waf({"scan": list(C.SCANNERS)})["scan"])
        for bad in ({"off": ["x"]}, {"off": "xss"}, {"scan": ["ab"]}, {"scan": 5}, {"own": [{"where": "url", "text": "ab"}]}, {"own": [{"where": "url", "text": "****abc"}]}, {"own": [{"where": "x", "text": "abc"}]},
                    {"own": [{"where": "ua", "text": 'a"; return 200; "'}]}, {"own": [{"where": "ua", "text": "abc$uri"}]}, {"own": [{"where": "ua", "text": "abc\\"}]}, {"own": [{"where": "ua", "text": "abc\nd"}]}, {"own": [{"where": "url", "text": "/abc"}] * 51}):
            with self.assertRaises(ValueError, msg=bad): C.clean_waf(bad)
            self.assertEqual(C.clean_waf(bad, strict=False), C.clean_waf())

    def test_rules_page(self):
        """Changed on the page -> kept -> in force on the node -> back to the defaults."""
        root, one = self.node("one", "192.0.2.10"); self.panel.save_site(SITE, "t"); make_cert(root / "etc/cdn-node/certs/a.example.com", "a.example.com"); one.sync()
        conf, cookie = root / "etc/nginx/sites-enabled/cdn-a.example.com.conf", self.login()
        put = lambda body: self.req("PUT", "/api/rules", body, cookie)
        self.assertEqual((self.req("GET", "/api/rules")[0], self.req("PUT", "/api/rules", {})[0]), (401, 401))
        view = self.req("GET", "/api/rules", cookie=cookie)[1]
        self.assertEqual([g["id"] for g in view["groups"]], list(C.TUNE)); self.assertEqual(view["values"], C.tune())
        self.assertEqual(next(p for p in view["presets"] if p["id"] == "normal")["values"], {g: C.tune()[g] for g in ("auto", "strict", "ban", "flood", "fw")})
        self.assertEqual(put({"values": {"auto": {"dyn": "33"}, "ban": {"fast": 40, "fast_min": 5}, "fw": {"rate": 77}, "plan": {"active": 1}}, "waf": {"own": [{"where": "url", "text": "/secret-door", "deny": "1"}]}})[0], 200)
        self.assertEqual(json.loads(self.store.get("tune")), {"auto": {"dyn": 33}, "ban": {"fast": 40, "fast_min": 5}, "fw": {"rate": 77}, "plan": {"active": 1}})
        self.assertIn("网页和接口 20 → 33", self.store.all("SELECT text FROM events ORDER BY id")[-1]["text"])
        one.sync(); text = conf.read_text()
        self.assertIn("rate=33r/s", text); self.assertIn("/secret\\-door", text); self.assertIn("over 77/second", (TMP / "rules").read_text())
        with (root / "var/log/nginx/cdn-stats.log").open("a") as f: f.write(self.line(status=429, up="") * 45)
        one.sync(); one.sync(); ban = self.store.one("SELECT * FROM bans"); self.assertAlmostEqual(ban["until"] - ban["ts"], 300, delta=5)
        # a saved group leaves the others alone; nothing is kept from a refused one
        self.assertEqual(put({"values": {"fw": {"burst": 500}}})[0], 200); self.assertEqual(self.panel.rules()[0]["auto"]["dyn"], 33)
        before = (self.store.get("tune"), self.store.get("waf"))
        for bad in ({"values": {"auto": {"dyn": 0}}}, {"values": {"auto": {"nope": 1}}}, {"values": {"nope": {}}}, {"values": 5}, {"values": {"auto": 5}}, {"values": {"strict": {"dyn": 900}}}, {"waf": 5}, {"values": {"fw": {"rate": 60}}, "waf": {"off": ["x"]}}):
            s, d, _ = put(bad); self.assertEqual(s, 400, bad); self.assertTrue(d["error"])
        self.assertEqual(json.loads(before[0]), json.loads(self.store.get("tune"))); self.assertEqual(before[1], self.store.get("waf"))
        self.assertEqual(put({"values": C.tune(), "waf": {"off": [], "own": [], "scan": None}})[0], 200)
        self.assertEqual((self.store.get("tune"), self.panel.rules()), ("{}", (C.tune(), C.clean_waf())))
        one.sync(); self.assertIn("rate=20r/s", conf.read_text()); self.assertNotIn("secret", conf.read_text())
        # the allowance of the day follows the page too
        self.store.run("UPDATE nodes SET limit_gb=1000"); put({"values": {"cap": {"share": 20, "stop": 60}}})
        n = self.store.one("SELECT * FROM nodes"); self.store.run("INSERT INTO net VALUES(?,?,?,?)", P.now(), n["id"], 0, 610 << 30)
        got = self.panel.guard_for(n); self.assertEqual((got["day"], got["month"]), (200 << 30, True))

    def test_guide_pictures(self):
        """Every picture the tutorial names is there and served; nothing else in web/ is reachable by guessing."""
        import re
        names = set(re.findall(r"shotOf\('([a-z-]+)'", (ROOT / "web/app.js").read_text())); self.assertEqual(len(names), 3)
        for n in names:
            s, data, head = self.req("GET", f"/guide-{n}.webp"); self.assertEqual((s, head.get_content_type(), data[8:12]), (200, "image/webp", b"WEBP"))
        self.assertEqual({f"/guide-{n}.webp" for n in names}, {k for k in P.STATIC if k.startswith("/guide-")})
        self.assertEqual(self.req("GET", "/guide-../app.js.webp")[0], 404)

    def test_rules_off_and_flood(self):
        g = A.Guard({}); now = time.time(); g.s["conf"] = {"tune": {"ban": {"fast": 0, "missing": 50, "grow": 1, "max_h": 2, "missing_min": 600}, "flood": {"req": 300, "times": 2, "calm": 1}}}
        for _ in range(900): g.seen(now, "a.example.com", "203.0.113.1", 429, 500, "", False)
        for _ in range(50): g.seen(now, "b.example.com", "203.0.113.2", 404, 500, "", True)
        g.judge(now); self.assertEqual(list(g.s["bans"]), ["203.0.113.2"]); self.assertEqual(g.s["bans"]["203.0.113.2"]["until"], int(now + 7200))
        self.assertEqual(list(g.s["attack"]), ["a.example.com"])
        g.minutes.clear(); g.judge(now + 61); self.assertFalse(g.s["attack"])

    def test_plan_any_rule(self):
        """Whatever is set on the page, following the advice settles at once and the number of machines is kept."""
        rnd = random.Random(3); rows = C.TUNE["plan"][2]; tried = 0
        while tried < 400:
            try: rule = C.tune({"plan": {k: rnd.randint(v[1], v[2]) for k, v in rows.items()}})["plan"]
            except ValueError: continue
            tried += 1; dns = []
            ns = [dict(id=i, name=f"n{i}", ip=f"ip{i}", joined=True, online=True, error=None, stats={"nginx": True}, certs={"a.com": {}}, health={"a.com": {"code": 200}}, month=dict(rx=0, tx=0), limit_gb=0,
                       quality=dict(score=rnd.randrange(30, 400), hours=rnd.choice((0, 30, 72)), seen=72, isp={}, origin={"a.com": rnd.randrange(50, 600)})) for i in range(1, rnd.randrange(2, 9))]
            for _ in range(2): dns = R.plan("a.com", dns, ns, rule)["want"]
            again = R.plan("a.com", dns, ns, rule); self.assertIn(again["status"], ("ok", "watch"), rule); self.assertLessEqual(len(dns), rule["active"])

    def test_guard_month_and_defaults(self):
        _, one = self.node("one", "192.0.2.10"); n = lambda: self.store.one("SELECT * FROM nodes")
        self.assertEqual((self.panel.guard_for(n())["day"], self.panel.guard_for(n())["month"]), (0, False))  # no allowance known: no cap
        self.store.run("UPDATE nodes SET limit_gb=100"); self.assertEqual(self.panel.guard_for(n())["day"], 20 << 30)
        self.store.run("UPDATE nodes SET limit_gb=1000"); self.assertEqual(self.panel.guard_for(n())["day"], 80 << 30)
        self.store.run("INSERT INTO net VALUES(?,?,?,?)", P.now(), n()["id"], 0, 981 << 30); self.assertTrue(self.panel.guard_for(n())["month"])
        self.panel.guard_save({"month": False}, "t"); self.assertFalse(self.panel.guard_for(n())["month"])

    def test_log_and_limits_file(self):
        root = self.root / "x"; use(root); A.MAX_LOG, keep = 100, A.MAX_LOG
        try:
            Path(A.LOG).write_text(self.line()); s = {}; A.collect_log(s); self.assertEqual((os.path.getsize(A.LOG), s["offset"]), (0, 0))
            with open(A.LOG, "a") as f: f.write(self.line())
            A.collect_log(s); self.assertEqual(sum(v[0] for v in s["pending"].values()), 2)
        finally: A.MAX_LOG = keep
        stock = "user www-data;\nevents {\n\tworker_connections 768;\n\t# multi_accept on;\n}\n"
        Path(A.NGINX_CONF).write_text(stock); A.tune_nginx(); new = Path(A.NGINX_CONF).read_text()
        self.assertIn("worker_connections 8192;", new); self.assertIn("worker_rlimit_nofile", new); A.tune_nginx(); self.assertEqual(new, Path(A.NGINX_CONF).read_text())
        Path(A.NGINX_CONF).write_text(stock); (TMP / "reject").touch(); A.tune_nginx(); self.assertEqual(stock, Path(A.NGINX_CONF).read_text())
        mine = stock.replace("768", "1000"); (TMP / "reject").unlink(); Path(A.NGINX_CONF).write_text(mine); A.tune_nginx()
        self.assertEqual(mine.replace("events", "worker_shutdown_timeout 2h; # cdn-node\nevents"), Path(A.NGINX_CONF).read_text())
        old = new.replace("worker_shutdown_timeout 2h; # cdn-node\n", ""); self.assertNotEqual(old, new); Path(A.NGINX_CONF).write_text(old); A.tune_nginx()
        self.assertEqual(sorted(new.splitlines()), sorted(Path(A.NGINX_CONF).read_text().splitlines()))  # a node set up by an earlier version

    def test_https_origin_name(self):
        """The check must name the site, or servers with several sites refuse it."""
        import ssl
        make_cert(self.root / "c", "a.example.com"); names = []
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(self.root / "c/fullchain.pem", self.root / "c/privkey.pem"); ctx.sni_callback = lambda s, name, c: names.append(name)
        srv = P.ThreadingHTTPServer(("127.0.0.1", 0), P.Handler); srv.handle_error = lambda *a: None; srv.socket = ctx.wrap_socket(srv.socket, server_side=True); srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, args=(.02,), daemon=True).start()
        try: r = A.probe_one({"domain": "a.example.com", "origin_scheme": "https", "options": C.clean_options({})}, "127.0.0.1", srv.server_address[1])
        finally: srv.shutdown(); srv.server_close()
        self.assertEqual((r.get("code"), names), (200, ["a.example.com"]))

    def test_waf_patterns(self):
        hit = lambda u: next((k for k, p in C.WAF if re.search(p, u, re.I)), "")
        for u, k in {"/.env": "file", "/a/.git/config": "file", "/db.sql.gz": "file", "/wp-config.php.bak": "file", "/wp-config-sample.php?file=../../etc/passwd": "path", "/x?f=..%2f..%2fetc": "path", "/a?f=....//....//etc": "path",
                     "/?id=1%27%20or%20%271%27=%271": "sqli", "/?id=1+union+all+select+1": "sqli", "/?q=%3Cscript%3Ealert(1)": "xss", "/?q=%22%20onerror=x": "xss", "/?x=${jndi:ldap://a}": "rce", "/?a=php://input": "lfi", "/?p=file:///etc/x": "lfi", "/?p=data://text/plain;base64,x": "lfi", "/?u=http://169.254.169.254/latest/meta-data": "ssrf", "/?u=gopher://127.0.0.1:6379/_x": "ssrf", "/a%0d%0aSet-Cookie:x": "crlf", "/?r=x%0d%0aLocation:%20http://a": "crlf",
                     "/wp-content/uploads/2026/01/a.php": "upload", "/uploads/a.php.jpg": "upload", "/upload/x.jsp?c=1": "upload", "/?x=%3C!ENTITY%20a": "xxe", "/?x=<!DOCTYPE%20a%20[": "xxe", "/?x=expect://id": "lfi", "/?x=;phar://a": "rce", "/index.php?s=/x/invokefunction&f=system(1)": "rce", "/?c=;wget%20http://x": "rce"}.items():
            self.assertEqual(hit(u), k, u)
        for u in ("/", "/wp-admin/post.php?post=12&action=edit", "/.well-known/acme-challenge/x", "/?s=select+a+union", "/wp-content/plugins/a/b.min.js?ver=6.4.2", "/api/v1/session?position=3&reason=load", "/2026/%E6%96%87%E7%AB%A0/", "/wp-config.php",
                  "/?url=https://github.com/a/b.git", "/a..b/c", "/style...css", "/o'brien?x=1", "/api/data?on=1&error=2", "/wp-json/oembed/1.0/embed?url=https%3A%2F%2Fa.com%2F&format=xml", "/page?description=rock+and+roll", "/?redirect_uri=http://localhost:3000/cb", "/?text=line1%0d%0aline2:%20x", "/?next=https://a.com/x", "/uploads/2026/photo.jpg", "/index.php/apps/files/", "/?file=report.pdf", "/upload.php", "/?data=1", "/?img=data:image/png;base64,xx", "/system/status", "/?q=java%20script"):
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

    def add(self, n, ago=600, domain="a.example.com", ip="203.0.113.5", ua="Mozilla/5.0 (Windows NT 10.0) Chrome/120", path="/", status=200, size=100, page=None, act="", blocked=0, ms=50, cache="", every=1):
        t = int(time.time() - ago)
        self.store.many("INSERT INTO requests(ts,node,domain,ip,method,path,query,status,bytes,ms,cache,ref,ua,act,blocked,proto,bot,page) VALUES(?,1,?,?,'GET',?,'',?,?,?,?,'',?,?,?,'',0,?)",
                        [(t + i * every / 100, domain, ip, path.replace("#", str(i)), status, size, ms, cache, ua, act, blocked, int(status < 400 and path == "/") if page is None else page) for i in range(n)])

    def test_visitors_and_programs(self):
        V, ck, d = P.cdn_visits, self.login(), "a.example.com"
        self.panel.save_site(SITE, "t")
        tell = V.judge({"bot": [], "human": []})
        for ua in ("node", "node-fetch/1.0", "Go-http-client/2.0", "curl/8", "", "-", "Mozilla/5.0", "python-requests/2", "okhttp/4", "Googlebot/2.1", "Mozilla/5.0 (compatible; bingbot/2.0)", "Uptime-Kuma/1", "undici", "got (https://github.com/sindresorhus/got)"):
            self.assertEqual(tell("203.0.113.5", ua), 1, ua)
        for ua in ("Mozilla/5.0 (Linux; Android 10; CUBOT_X18) Chrome/120 Mobile", "Infuse-Direct/7.6", "Emby/2.0 CFNetwork/1410 Darwin/22", "VLC/3.0", "Mozilla/5.0 (X11; Linux) Firefox/120", "Forgotten Browser"):
            self.assertEqual(tell("203.0.113.5", ua), 0, ua)
        # history is sorted as well: by name, and by what a program does over and over
        self.add(40, ip="203.0.113.1", ua="node", path="/api/check-in"); self.add(40, ip="203.0.113.2", ua="Reporter/1", path="/api/report"); self.add(120, ip="203.0.113.3", path="/gone", status=404)
        self.add(40, ip="203.0.113.4", ua="Player/1", path="/video.mkv", size=900000); self.add(40, ip="203.0.113.5", path="/api/poll"); self.add(2, ip="203.0.113.5"); self.add(40, ip="203.0.113.6", ua="App/1", path="/item/#", page=0)
        self.add(40, ip="203.0.113.7", ua="Old/1", path="/api/report", ago=3 * 86400)
        self.panel.visits.tick()
        kinds = lambda: {r["ip"][-1]: r["bot"] for r in self.store.all("SELECT ip, max(bot) bot FROM requests GROUP BY ip HAVING min(bot)=max(bot)")}
        self.assertEqual(kinds(), {"1": 1, "2": 2, "3": 2, "4": 0, "5": 0, "6": 0, "7": 2})
        self.assertEqual(self.panel.visits.tick(), 0)  # nothing left to change
        self.assertEqual(self.panel.visits.sort(d, "203.0.113.2", "Reporter/1"), 2); self.assertEqual(self.panel.visits.sort(d, "203.0.113.9", "Reporter/1"), 0)
        v = self.req("GET", "/api/overview", cookie=ck)[1]["visits"][d]
        self.assertEqual((v["people"], v["programs"], v["uv"], [x["n"] for x in v["top"]]), (122, 200, 1, [120, 40, 40]))
        get = lambda q: self.req("GET", f"/api/sites/{d}/{q}", cookie=ck)[1]
        r = get("logs?minutes=1440&who=human"); self.assertEqual(({x["ip"][-1] for x in r["rows"]}, r["other"]), ({"4", "5", "6"}, 200)); self.assertEqual(get("logs?minutes=1440&who=bot")["other"], 122)
        self.assertEqual(get("logs?minutes=1440")["other"], 0)
        a, b = get("stats?who=all"), get("stats?who=human"); self.assertEqual((a["bots"], a["habit"], b["bots"]), (200, 160, 200))
        self.assertEqual((a["errors"][0]["n"], b["errors"], len(a["ips"]), len(b["ips"])), (120, [], 6, 3)); self.assertEqual(sum(x["b"] for x in a["series"]), 200)
        # the administrator knows better
        for bad in ({"bot": ["ab"]}, {"bot": ["1.2.3.999"]}, {"bot": "x"}, {"bot": ["same"], "human": ["Same"]}, {"bot": ["x" * 200]}, {"bot": [f"word{i}" for i in range(101)]}):
            self.assertEqual(self.req("PUT", "/api/visits", bad, ck)[0], 400, bad)
        self.assertEqual(self.req("PUT", "/api/visits", {"bot": ["203.0.113.4/32", "app/"], "human": ["203.0.113.0/30"]}, ck)[0], 200)
        self.until(lambda: kinds() == {"1": 0, "2": 0, "3": 0, "4": 1, "5": 0, "6": 1, "7": 2})
        self.assertEqual(self.req("GET", "/api/visits", cookie=ck)[1], {"bot": ["203.0.113.4", "app/"], "human": ["203.0.113.0/30"]})
        self.assertEqual(json.loads(P.cdn_backup.Backup.unpack(self.panel.backup.pack())["tables"]["settings"]["who"])["bot"], ["203.0.113.4", "app/"])
        self.assertEqual(self.req("GET", "/api/visits")[0], 401)

    def test_health(self):
        ck, H = self.login(), self.panel.health
        self.assertEqual([x["kind"] for x in H.look()["found"]], ["totp"])  # a new panel is not told off for what it cannot have yet
        self.panel.save_site({**SITE, "origin_host": "1.1.1.1", "options": {"waf": "log"}}, "t"); self.panel.save_site({**SITE, "origin_host": "1.1.1.1", "domain": "b.example.com", "origin_scheme": "https"}, "t"); self.panel.save_site({**SITE, "domain": "c.example.com", "origin_host": "10.0.0.5", "options": {"waf": "off"}}, "t")
        self.store.run("UPDATE sites SET created=created-900000")
        r1, n1 = self.node("one", "192.0.2.1"); n1.sync(); r2, n2 = self.node("two", "192.0.2.2"); n2.sync()
        self.add(1500, ip="203.0.113.9", ua="Go-http-client/1.1", path="/api/clients/v2/rpc", status=404); self.add(1500, ip="192.0.2.2", ua="node", path="/x", status=404, domain="b.example.com")
        self.add(30, path="/api/metrics", status=503); self.add(60, act="waf-sql", ip="203.0.113.8"); self.add(300, domain="b.example.com", ms=4000, path="/slow"); self.add(500, domain="b.example.com", ms=90000, status=101, path="/ws")
        self.store.run("UPDATE nodes SET stats=json_set(stats,'$.mem_total',1000,'$.mem_used',940,'$.disk_total',1000,'$.disk_used',500) WHERE ip='192.0.2.1'")
        got = {x["kind"] + x["keys"][0].split(":", 1)[1][-3:]: x for x in self.req("POST", "/api/health/check", {}, ck)[1]["found"]}
        text = lambda k: got[k]["title"] + got[k]["why"]
        self.assertEqual({x["kind"] for x in got.values()}, {"flood", "errors", "slow", "plain", "totp", "waf", "copies", "failover", "room", "quota"})
        self.assertIn("Komari", text("flood3.9")); self.assertEqual([x["t"] for x in got["flood3.9"]["do"]], ["看日志", "拉黑这个 IP"])
        self.assertIn("（two）", text("flood2.2")); self.assertIn("你自己的机器", text("flood2.2")); self.assertEqual(len(got["flood2.2"]["do"]), 1)  # never offers to block an own machine
        self.assertIn("503", text("errorscom")); self.assertIn("4.0 秒", text("slowcom")); self.assertEqual(got["plaincom"]["keys"], ["plain:a.example.com"]); self.assertIn("94%", text("roommem"))
        # blocked, ignored and brought back
        self.panel.save_site({"options": {"ip_deny": ["203.0.113.9"]}}, "t", "a.example.com"); self.assertNotIn("flood:a.example.com|203.0.113.9", [k for x in H.look()["found"] for k in x["keys"]])
        for bad in ({"keys": ["totp:x"], "days": 0}, {"keys": [], "days": 0}, {"keys": ["totp:"], "days": 5}, {"keys": "totp:", "days": 0}): self.assertEqual(self.req("POST", "/api/health/ignore", bad, ck)[0], 400, bad)
        s, r, _ = self.req("POST", "/api/health/ignore", {"keys": ["totp:"], "days": 7}, ck); self.assertEqual((s, r["hidden"], "totp" in [x["kind"] for x in r["found"]]), (200, 1, False))
        self.store.set("health_off", json.dumps({"totp:": int(time.time()) - 5})); self.assertIn("totp", [x["kind"] for x in H.look()["found"]])
        self.req("POST", "/api/health/ignore", {"keys": ["plain:a.example.com"], "days": 0}, ck); self.panel.save_site({"origin_scheme": "http"}, "t", "b.example.com")
        self.assertEqual([x["keys"] for x in H.look()["found"] if x["kind"] == "plain"], [["plain:b.example.com"]])  # only the new one
        r = self.req("POST", "/api/health/restore", {}, ck)[1]; self.assertEqual((r["hidden"], [x["keys"] for x in r["found"] if x["kind"] == "plain"]), (0, [["plain:a.example.com", "plain:b.example.com"]]))
        # what was put right disappears without waiting for the next check-up; the logs are not read again for that
        seen = lambda: {k for x in self.req("GET", "/api/overview", cookie=ck)[1]["health"]["found"] for k in x["keys"]}
        at, checks = H.result["at"], []; before = seen(); self.assertLessEqual({"quota:192.0.2.1", "quota:192.0.2.2", "flood:b.example.com|192.0.2.2"}, before)
        with mock.patch.object(H, "_flood", lambda *a: checks.append(1)):
            self.store.run("UPDATE nodes SET limit_gb=1024 WHERE ip='192.0.2.1'"); now = seen(); self.assertNotIn("quota:192.0.2.1", now); self.assertIn("quota:192.0.2.2", now)
            self.store.run("UPDATE nodes SET limit_gb=500"); self.assertFalse([k for k in seen() if k.startswith("quota")])
            self.panel.save_site({"options": {"ip_deny": ["192.0.2.2"]}}, "t", "b.example.com"); self.assertNotIn("flood:b.example.com|192.0.2.2", seen())
            with H.lock: self.assertIn("found", self.req("GET", "/api/overview", cookie=ck)[1]["health"])  # never waits for a check-up under way
        self.assertEqual((checks, H.result["at"]), ([], at))
        self.store.run("UPDATE nodes SET limit_gb=NULL"); self.store.set("probe_url", "https://probe.example.com"); self.assertFalse([k for k in seen() if k.startswith("quota")])  # the monitor may know it
        self.panel.probe.error = "x"; self.assertIn("quota:192.0.2.1", seen()); self.panel.probe.error = None; self.store.set("probe_url", "")
        self.panel.updater.latest = {"at": time.time(), "commit": "0" * 40, "version": "99.0.0"}; self.assertIn("99.0.0", [x for x in H.look()["found"] if x["kind"] == "update"][0]["title"])
        self.assertEqual(self.req("GET", "/api/health")[0], 401); self.assertEqual(self.req("GET", "/api/health", cookie=ck)[0], 200)

    def test_offsite_copy(self):
        O, ck, pw = P.cdn_offsite, self.login(), {"password": "correct horse 1"}
        code = O.new_code(); box = O.seal(b"x" * 5000, code)
        self.assertRegex(code, r"^([0-9A-Z]{5}-){4}[0-9A-Z]{5}$"); self.assertNotIn(b"xxxx", box); self.assertNotEqual(box, O.seal(b"x" * 5000, code))
        self.assertEqual(O.unseal(box, code.lower().replace("-", " ").replace("0", "o").replace("1", "l")), b"x" * 5000)
        for data, c in ((box, O.new_code()), (box, "x"), (box[:-1] + bytes([box[-1] ^ 1]), code), (box[:60] + bytes([box[60] ^ 1]) + box[61:], code), (b"junk" * 50, code), (box[:50], code)):
            with self.assertRaises(ValueError): O.unseal(data, c)
        self.panel.save_site(SITE, "t"); r1, n1 = self.node("one", "192.0.2.1"); n1.sync(); self.assertFalse((r1 / "var/lib/cdn-node/backup").exists())
        r2, n2 = self.node("two", "192.0.2.2"); use(r1)
        view = lambda: self.req("GET", "/api/offsite", cookie=ck)[1]
        self.assertFalse(view()["on"]); self.assertEqual(self.req("POST", "/api/offsite/start", {"password": "x"}, ck)[0], 403)
        s, r, _ = self.req("POST", "/api/offsite/start", pw, ck); code = r["code"]; self.assertEqual(s, 200)
        n1.sync(); n1.sync(); v = view(); self.assertEqual(([x["state"] for x in v["nodes"]], v["saved"], v["error"]), (["ok", "offline"], False, ""))
        self.assertNotIn(code, json.dumps(v)); self.assertEqual(self.req("POST", "/api/offsite/code", {"password": "x"}, ck)[0], 403); self.assertEqual(self.req("POST", "/api/offsite/code", pw, ck)[1]["code"], code)
        self.req("POST", "/api/offsite/saved", {}, ck); self.assertTrue(view()["saved"])
        f, = (r1 / "var/lib/cdn-node/backup").iterdir(); self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600); self.assertEqual(stat.S_IMODE(f.parent.stat().st_mode), 0o700)
        kept = f.read_bytes(); self.assertNotIn(b"a.example.com", kept); self.assertIn(b"a.example.com", __import__("zlib").decompress(O.unseal(kept, code), 31))
        self.assertEqual(self.req("GET", "/api/node/backup")[0], 401); self.assertEqual(self.req("GET", "/api/node/backup", Authorization="Bearer x")[0], 401)
        # a node that does not know about copies is not sent one; a week is kept; a damaged download or a full disk changes nothing
        old = self.store.one("SELECT * FROM nodes WHERE ip='192.0.2.2'"); self.assertIsNone(self.panel.offsite.for_node(old, {"version": "1.7.0"})); self.assertIsNotNone(self.panel.offsite.for_node(old, {"version": "1.8.0"}))
        self.panel.dns.extra = {"panel.example.com": ["192.0.2.2"]}; self.assertIsNone(self.panel.offsite.for_node(old, {"version": "1.8.0"})); self.panel.dns.extra = {}
        for i in range(1, 10): (f.parent / f"202601{i:02}-010101.cdnbak").write_bytes(b"old")
        (f.parent / "20260109-000000.cdnbak").write_bytes(b"older"); before = {x.name for x in f.parent.iterdir()}
        n1.copies.fetch(n1.url, n1.cfg["token"], {"name": "20270101-000000.cdnbak", "sha": "0" * 64}); self.assertIn("不完整", n1.copies.error); self.assertEqual({x.name for x in f.parent.iterdir()}, before)
        n1.copies.fetch(n1.url, n1.cfg["token"], {"name": "../x", "sha": "0" * 64}); self.assertIn("不对", n1.copies.error)
        n1.sync(); self.assertIn("不对", view()["nodes"][0]["error"]); time.sleep(1.1)
        with mock.patch.object(A.shutil, "disk_usage", lambda p: mock.Mock(free=1, total=2, used=1)): self.req("POST", "/api/backup", {}, ck); n1.sync(); self.assertIn("磁盘", n1.copies.error)
        n1.sync(); self.assertEqual(n1.copies.error, ""); names = sorted(x.name for x in f.parent.iterdir()); self.assertEqual(len(names), 7); self.assertEqual(names[0], "20260104-010101.cdnbak"); self.assertNotIn(f.name, names)
        # a file taken from the node by hand works as well, with the code only
        data = __import__("base64").b64encode((f.parent / names[-1]).read_bytes()).decode()
        self.assertEqual(self.req("POST", "/api/backup/restore", {**pw, "data": data, "code": O.new_code()}, ck)[0], 400); self.assertEqual(self.req("POST", "/api/backup/restore", {**pw, "data": data, "code": code}, ck)[0], 200)
        self.assertEqual(self.panel.offsite.conf()["code"], code); self.assertEqual(self.req("POST", "/api/offsite/find", {}, ck)[0], 400)  # has nodes
        # the server is gone: a new, empty panel under the same name
        self.store.db.close()
        for x in [*TMP.glob("p.db*"), *(TMP / "backups").iterdir()]: x.unlink()
        self.store = P.Store(str(TMP / "p.db")); self.panel = P.Handler.panel = P.Panel(self.store); self.panel.dns.lookup = lambda d: ["192.0.2.1"]; self.store.set("password", P.hash_password("correct horse 1")); ck = self.login()
        def ask():
            with self.assertRaises(A.urllib.error.HTTPError) as e: n1.sync()
            n1.copies.give(n1.url, e.exception)
        ask(); self.assertIsNone(n1.copies.given); self.assertEqual(self.req("POST", "/api/node/rescue", {"id": "x"})[0], 404)
        self.assertEqual(self.req("POST", "/api/offsite/find", {}, ck)[0], 200); self.assertEqual(view()["find"]["got"], [])
        self.assertEqual(self.req("POST", "/api/node/rescue", {"id": "x", "name": names[-1], "data": data})[0], 400)
        want = self.panel.offsite.wanted(); self.assertEqual(self.req("POST", "/api/node/rescue", {"id": want, "name": names[-1], "data": "eHh4"})[0], 400)
        ask(); ask(); got, = view()["find"]["got"]; self.assertEqual((got["name"], len(got["from"])), (names[-1], 1))
        go = lambda c: self.req("POST", "/api/backup/restore", {**pw, "found": got["id"], "code": c}, ck)
        self.assertEqual(go(O.new_code())[0], 400); s, r, _ = go(code); self.assertEqual((s, r["sites"], r["nodes"]), (200, 1, 2))
        n1.sync(); n1.sync(); self.assertIsNone(view()["find"]); self.assertTrue(view()["saved"])  # the node belongs to the new panel without joining again
        self.panel.offsite.refresh(); n1.sync(); n1.sync(); self.assertEqual(view()["nodes"][0]["state"], "ok"); self.assertEqual(self.panel.offsite.conf()["code"], code)
        for i in range(8):
            if i < 1: self.store.run("DELETE FROM nodes"); self.panel.offsite.find(); want = self.panel.offsite.wanted()
            give = lambda: self.panel.offsite.give({"id": want, "name": names[-1], "data": __import__("base64").b64encode(O.MAGIC + bytes([i]) * 200).decode()}, "203.0.113.1")
            if i < 5: give()
            else:
                with self.assertRaises(ValueError): give()
        self.assertEqual(self.req("DELETE", "/api/offsite", {}, ck)[0], 200); self.assertFalse(view()["on"]); self.assertFalse((TMP / "backups" / "offsite.cdnbak").exists())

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

    def test_page_files(self):
        """The page arrives compressed and is kept by the browser; answers of the API and programs for the nodes never are."""
        import gzip
        s, page, h = self.req("GET", "/", Accept_Encoding="gzip, br"); page = gzip.decompress(page).decode()
        self.assertEqual((s, h["Content-Encoding"], h["Vary"], h["Cache-Control"]), (200, "gzip", "Accept-Encoding", "no-cache")); self.assertIn("正在打开面板", page)
        links = re.findall(r'(?:src|href)="(/[^"]+)"', page); self.assertEqual({x.split("?")[0] for x in links}, set(P.PAGE))
        for link in links:
            s, data, h = self.req("GET", link, Accept_Encoding="gzip"); raw = (ROOT / P.STATIC[link.split("?")[0]][0]).read_bytes()
            self.assertEqual((s, gzip.decompress(data)), (200, raw), link); self.assertIn("immutable", h["Cache-Control"]); self.assertLess(len(data), len(raw))
            self.assertEqual(self.req("GET", link)[2]["Content-Encoding"], None); self.assertEqual(self.req("GET", link, Accept_Encoding="gzip;q=0")[2]["Content-Encoding"], None)
            # an old or missing version is served, but not kept
            for p in (link.split("?")[0], link.split("?")[0] + "?v=0"): self.assertEqual(self.req("GET", p)[2]["Cache-Control"], "no-cache")
        s, data, h = self.req("GET", "/", Accept_Encoding="gzip"); tag = h["ETag"]
        s, data, h = self.req("GET", "/", Accept_Encoding="gzip", If_None_Match='"x", W/' + tag); self.assertEqual((s, data, h["ETag"], h["Content-Length"]), (304, b"", tag, None))
        self.assertEqual(self.req("GET", "/", If_None_Match=tag)[0], 200)  # that tag belongs to the compressed form
        s, data, h = self.req("HEAD", "/", Accept_Encoding="gzip"); self.assertEqual((s, data), (200, b"")); self.assertGreater(int(h["Content-Length"]), 100)
        for p in ("/cdn_agent.py", "/cdn_common.py", "/cdn-panel.sh"):
            s, data, h = self.req("GET", p, Accept_Encoding="gzip"); self.assertEqual((s, h["Cache-Control"], h["Content-Encoding"], h["ETag"]), (200, "no-store", None, None))
        # a changed file gets a new address at once
        f, was = P.Files(), None; name = TMP / "changed.css"; name.write_text("a{}")
        with mock.patch.dict(P.STATIC, {"/style.css": (str(name), "text/css")}):
            was = f.get("/"); self.assertIs(f.get("/"), was); name.write_text("b{color:red}"); self.assertNotEqual(f.get("/")[0], was[0])
        ck = self.login()
        for i in range(30): self.panel.add_node({"name": f"n{i}", "ip": f"192.0.2.{i + 1}"}, "t")
        s, data, h = self.req("GET", "/api/overview", cookie=ck, Accept_Encoding="gzip"); self.assertEqual((s, h["Cache-Control"], h["Content-Encoding"]), (200, "no-store", "gzip")); self.assertEqual(len(json.loads(gzip.decompress(data))["nodes"]), 30)
        s, data, h = self.req("GET", "/api/overview", cookie=ck); self.assertEqual((len(data["nodes"]), h["Content-Encoding"]), (30, None))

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
        # far worse node stays a backup; at most two for a domain that is new here
        self.assertEqual(go(["ip1"], nodes(rows(1, 60), rows(2, 250))), ("ok", ["ip1"]))
        self.assertEqual(go([], nodes(rows(1, 60), rows(2, 60), rows(3, 61))), ("change", ["ip1", "ip2"]))
        # one that is just as good is no reason to touch a domain that has the best already, and two in use stay together
        for ms in (60, 61, 75, 79, 81): self.assertEqual(go(["ip1"], nodes(rows(1, 60), rows(2, ms))), ("ok", ["ip1"]), ms)
        self.assertEqual(go(["ip1", "ip2"], nodes(rows(1, 60), rows(2, 90))), ("ok", ["ip1", "ip2"]))
        self.assertEqual(go(["ip1", "ip2"], nodes(rows(1, 60), rows(2, 99))), ("change", ["ip1"]))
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

    def test_wordpress_login(self):
        conf = C.render_site({**SITE, "options": {"xmlrpc_off": True, "login_limit": 5, "waf": "log", "guard": "off", "ip_allow": ["198.51.100.9"]}}, True)
        maps = {name: (key, [r.strip().rstrip(";").rsplit(" ", 1) if not r.strip().startswith("set") else [] for r in body.strip().splitlines()])
                for key, name, body in re.findall(r"^map (\S.*?) (\$\w+) \{\n(.*?)^\}", conf, re.S | re.M)}
        def value(var, env):
            if var in env: return env[var]
            key, rows = maps[var]
            key = re.sub(r"\$\w+", lambda m: value(m[0], env), key.strip('"'))
            out = next((v for k, v in rows if k == "default"), '""')
            for k, v in rows:
                k = k.strip('"')
                if k.startswith("~") and re.search(k.lstrip("~*"), key, re.I if k.startswith("~*") else 0) or k == key != "default": out = v; break
            return re.sub(r"\$\w+", lambda m: value(m[0], env), out.strip('"'))
        uid = C.ident("a.example.com")
        def ask(uri, method="POST", ip="203.0.113.1", ua="Mozilla/5.0 (X11)"):
            env = {"$uri": uri, "$request_uri": uri, "$request_method": method, "$http_user_agent": ua, "$binary_remote_addr": ip, "$cdn_free": "0", "$cdn_listed": "0", f"$cdn_allow_{uid}": str(int(ip == "198.51.100.9"))}
            return value(f"$cdn_act_{uid}", env), value(f"$cdn_deny_{uid}", env), value(f"$cdn_login_{uid}", env)
        self.assertEqual(ask("/xmlrpc.php")[:2], ("xmlrpc", "1"))
        self.assertEqual(ask("/blog/xmlrpc.php/x", "GET")[:2], ("xmlrpc", "1"))
        self.assertEqual(ask("/xmlrpc.php", ua="sqlmap/1.0")[:2], ("xmlrpc", "1"))
        self.assertEqual(ask("/.env")[:2], ("waf-file", "0"))  # still only written to the log
        for uri, ip in (("/xmlrpc.php", "198.51.100.9"), ("/xmlrpc.phpx", "203.0.113.1"), ("/", "203.0.113.1")): self.assertEqual(ask(uri, ip=ip)[:2], ("", "0"), uri)
        self.assertEqual([ask("/wp-login.php")[2], ask("/wp-login.php", "GET")[2], ask("/wp-login.php", ip="198.51.100.9")[2], ask("/x")[2]], ["203.0.113.1", "", "", ""])
        self.assertIn("rate=5r/m;", conf); self.assertIn(f"zone=cdn_login_{uid} burst=4 nodelay;", conf)
        self.assertIn(f"zone=cdn_login_{uid};", C.render_site({**SITE, "options": {"login_limit": 1}}, True))  # nginx refuses burst=0
        for v in (-1, 61, "x"):
            with self.assertRaises(ValueError): C.clean_options({"login_limit": v})
        self.assertIn("proxy_hide_header Alt-Svc;", conf)
        own = C.render_site({**SITE, "options": {"res_headers": [{"name": "alt-svc", "value": "clear"}]}}, True)
        self.assertIn('add_header alt-svc "clear" always;', own)

    def test_country_and_lists(self):
        """Public data: refused when it looks wrong, kept when a download fails, taken by nodes only when needed."""
        num = L.number
        with self.assertRaises(ValueError): L.read_country(["1.0.0.0,1.0.0.255,AU"])  # far too short
        for bad in ("0.0.0.0/0", "10.0.0.0/8", "x"):
            with self.assertRaises(ValueError): L.read_bad("ipsum", bad)
        many = "".join(f"203.0.{i // 200}.{i % 200}\n" for i in range(0, 100)).replace("203.0.0.", "45.9.1.")
        drop = "".join(json.dumps({"cidr": f"45.{i // 200}.{i % 200}.0/24"}) + "\n" for i in range(1800, 2200)) + '{"type":"metadata"}\n'
        self.assertEqual((len(L.read_bad("ipsum", many)), len(L.read_bad("drop", drop))), (100, 400))
        lists, sent = self.panel.lists, []
        lists.dir = str(self.root / "lists"); lists.state = {}; lists.packed.clear(); lists.hash.clear()
        def fetch(url): sent.append(url); return many if "ipsum" in url else drop if "spamhaus" in url else "broken"
        lists.fetch = fetch; lists.update()
        self.assertEqual(len(sent), 3); self.assertTrue(lists.state["country"]["error"]); self.assertEqual(lists.state["drop"]["count"], 400)
        lists.update(); self.assertEqual(len(sent), 3)  # not again so soon
        old = lists.hash["bad"]; lists.state["drop"].update(at=0, tried=0); lists.fetch = lambda url: "[]"; lists.update()
        self.assertEqual(lists.hash["bad"], old); self.assertTrue(lists.state["drop"]["error"])
        lists.store("country", f"{num('203.0.113.0')} {num('203.0.113.99')} RU\n{num('203.0.113.100')} {num('203.0.113.255')} CN\n")
        again = L.Lists(self.store); again.dir = lists.dir
        self.assertEqual([self.store.country(ip) for ip in ("203.0.113.5", "203.0.113.200", "1.1.1.1", "::1")], ["RU", "CN", "ZZ", "ZZ"])
        self.assertEqual(L.merge_bad({"drop": {L.ipaddress.IPv4Network("45.9.0.0/16")}, "ipsum": {L.ipaddress.IPv4Network("45.9.1.2/32"), L.ipaddress.IPv4Network("46.1.1.1/32")}}), "d 45.9.0.0/16\nb 45.9.1.2/32\ni 46.1.1.1/32\n")
        for name, text in (("country", "1 2 CN; }\n"), ("country", "5 2 CN\n"), ("bad", "d 1.2.3.0/24;\n"), ("bad", "x 1.2.3.4/32\n")):
            with self.assertRaises(ValueError): list(C.list_rows(name, text.splitlines(True)))
        # the panel's side
        ck = self.login()
        self.assertEqual(self.req("PUT", "/api/lists", {"ipsum": "block"}, ck)[0], 200); self.assertEqual(self.req("PUT", "/api/lists", {"ipsum": "x"}, ck)[0], 400); self.assertEqual(self.req("PUT", "/api/lists", {"x": "off"}, ck)[0], 400)
        self.assertEqual({b["id"]: b["mode"] for b in self.req("GET", "/api/lists", cookie=ck)[1]["bad"]}, {"drop": "block", "ipsum": "block"})
        self.assertEqual(self.req("POST", "/api/lists/find", {"ip": "203.0.113.7"}, ck)[1], {"ip": "203.0.113.7", "cc": "RU", "on": []}); self.assertEqual(self.req("POST", "/api/lists/find", {"ip": "x"}, ck)[0], 400)
        self.assertEqual(self.req("GET", "/api/node/list/bad")[0], 401); self.assertEqual(self.req("GET", "/api/lists")[0], 401)
        # a node takes the bad list at once and the countries only when a site asks for them
        root, one = self.node("one", "192.0.2.10"); one.sync(); http = root / "etc/nginx/conf.d/cdn-http.conf"
        names = lambda: sorted(p.name.split("-")[0] for p in (root / "etc/nginx/cdn-lists").glob("*"))
        self.assertEqual(names(), ["bad"]); self.assertIn("/etc/nginx/cdn-lists/bad-", http.read_text()); self.assertNotIn("cdn-lists/country-", http.read_text())
        self.panel.save_site({**SITE, "options": {"geo_mode": "deny", "geo_list": ["RU"]}}, "t"); one.sync()
        self.assertEqual(names(), ["bad", "country"]); self.assertIn("cdn-lists/country-", http.read_text())
        good = lists.packed["bad"]; lists.packed["bad"] = b"junk"; lists.hash["bad"] = "0" * 64; one.sync()
        self.assertEqual(names(), ["bad", "country"]); self.assertIsNone(one.error)  # a damaged download changes nothing
        lists.packed["bad"] = good; lists.store("bad", "d 45.9.0.0/16\n"); one.sync(); self.assertEqual(names(), ["bad", "country"]); self.assertIn("45.9.0.0/16", next((root / "etc/nginx/cdn-lists").glob("bad*")).read_text())
        self.panel.lists.save({"drop": "off", "ipsum": "off"}); self.store.bump(); one.sync(); self.assertEqual(names(), ["country"])
        # reports
        for ip, act in (("203.0.113.5", "country"), ("203.0.113.6", ""), ("203.0.113.200", "")):
            self.panel._requests(1, [[time.time(), "a.example.com", ip, "GET", "/", "", 403 if act else 200, 10, 1, "", "", "Mozilla/5.0", act, int(bool(act)), "HTTP/2.0"]], {"a.example.com"})
        self.assertEqual(self.req("GET", "/api/sites/a.example.com/stats?range=24h", cookie=ck)[1]["countries"], [{"k": "RU", "n": 2, "ips": 2, "blocked": 1}, {"k": "CN", "n": 1, "ips": 1, "blocked": 0}])
        self.assertEqual([r["cc"] for r in self.req("GET", "/api/sites/a.example.com/logs?cc=CN", cookie=ck)[1]["rows"]], ["CN"]); self.assertEqual(self.req("GET", "/api/sites/a.example.com/logs?cc=xx1", cookie=ck)[0], 400)

    def test_geo_pages_rate(self):
        make = lambda **o: C.render_site({**SITE, "options": o}, True, secret="k")
        for bad in ({"geo_mode": "deny"}, {"geo_mode": "x"}, {"geo_mode": "deny", "geo_list": ["RU;"]}, {"geo_act": "x"}, {"err_page": "x"}, {"rate_kb": 5}, {"rate_kb": -1}, {"rate_conn": 101}, {"rate_after": 1025}, {"err_title": "x" * 61}, {"maint_text": "x" * 501}, {"maint_html": "x" * 20001}):
            with self.assertRaises(ValueError, msg=bad): C.clean_options(bad)
        plain = make(lists=False, err_page="off")
        for word in ("cdn_cc", "cdn_listed", "limit_rate", "cdn_down", "cdn_maint", "return 598", "proxy_max_temp"): self.assertNotIn(word, plain)
        self.assertIn('"0RU" 1;'.replace('"', ""), make(geo_mode="deny", geo_list=["ru"]).replace('"', "")); self.assertIn("return 597", make(geo_mode="only", geo_list=["CN"], geo_act="check", guard="off"))
        slow = C.render_site({**SITE, "buffering": False, "options": {"rate_kb": 1024, "rate_conn": 2}}, True)
        self.assertIn("proxy_buffering on;", slow); self.assertIn("limit_rate_after 5m;", slow); self.assertEqual(slow.count("limit_conn_status"), 1)
        shut = make(maint=True); self.assertLess(shut.index("{ return 403; }"), shut.index("return 598")); self.assertIn("=503 @cdn_maint", shut)
        site = C.clean_site({**SITE, "options": {"maint": True, "err_title": "<b>$x", "maint_html": "<h1>hi</h1>"}}); files = C.page_files(site)
        self.assertEqual(sorted(files), ["a.example.com-down.html", "a.example.com-maint.html"]); self.assertIn("&lt;b&gt;$x", files["a.example.com-down.html"]); self.assertNotIn("<b>$x", files["a.example.com-down.html"]); self.assertTrue(files["a.example.com-maint.html"].startswith("<h1>hi</h1>"))
        # on a node the pages come and go with the setting; the preview cannot touch the panel
        root, one = self.node("one", "192.0.2.10"); self.panel.save_site({**SITE, "options": {"maint": True}}, "t"); one.sync()
        have = lambda: sorted(p.name for p in (root / "etc/nginx/cdn-pages").glob("*")); self.assertEqual(have(), ["a.example.com-down.html", "a.example.com-maint.html"])
        ck = self.login(); s, body, h = self.req("GET", "/api/sites/a.example.com/page/maint", cookie=ck)
        self.assertEqual(s, 200); self.assertIn("网站维护中".encode(), body); self.assertTrue(h["Content-Security-Policy"].startswith("sandbox;")); self.assertEqual(self.req("GET", "/api/sites/a.example.com/page/maint")[0], 401)
        self.assertEqual(self.req("PUT", "/api/sites/a.example.com", {"options": {"maint": False, "err_page": "off", "maint_html": "字" * 20000}}, ck)[0], 200); one.sync(); self.assertEqual(have(), [])
        self.assertEqual(self.req("POST", "/api/batch", {"domains": ["a.example.com"], "action": "set", "set": {"maint": True, "rate_kb": 2048, "lists": False}}, ck)[1], {"count": 1})

    def test_batch(self):
        ck = self.login()
        for d in ("a", "b", "c"): self.panel.save_site({**SITE, "domain": d + ".example.com"}, "t")
        def go(**body): return self.req("POST", "/api/batch", body, ck)[:2]
        two, v = ["a.example.com", "b.example.com", "a.example.com"], self.store.get("version")
        for body in ({}, {"domains": [], "action": "purge"}, {"domains": two, "action": "x"}, {"domains": two, "action": "set"}, {"domains": two, "action": "set", "set": {"rules": []}},
                     {"domains": two, "action": "set", "set": {"guard": "x"}}, {"domains": "a.example.com", "action": "purge"}):
            self.assertEqual(go(**body)[0], 400, body)
        self.assertEqual(go(domains=two + ["zz.example.com"], action="purge")[0], 404)
        self.assertEqual((v, {s["cache_version"] for s in self.store.sites()}), (self.store.get("version"), {1}))  # nothing half done
        self.assertEqual(go(domains=two, action="purge"), (200, {"count": 2}))
        self.assertEqual([s["cache_version"] for s in self.store.sites()], [2, 2, 1])
        new = {"xmlrpc_off": True, "login_limit": 5, "waf": "block"}
        self.assertEqual(go(domains=two, action="set", set=new), (200, {"count": 2}))
        self.assertEqual(go(domains=two, action="set", set=new), (200, {"count": 0}))
        self.assertEqual([s["options"]["login_limit"] for s in self.store.sites()], [5, 5, 0])
        self.assertIn("登录保护", self.store.one("SELECT text FROM events ORDER BY id DESC")["text"])

    def test_two_step(self):
        T = P.cdn_totp
        rfc = T.base64.b32encode(b"12345678901234567890").decode()
        self.assertEqual([T.code(rfc, t // 30) for t in (59, 1111111109, 1234567890, 2000000000)], ["287082", "081804", "005924", "279037"])
        self.assertEqual((T.verify(rfc, "287082", now=59), T.verify(rfc, "287082", now=89), T.verify(rfc, "287082", now=119), T.verify(rfc, "287082", last=1, now=59)), (1, 1, None, None))
        for n, side in ((17, 21), (32, 25), (106, 37)):
            m = T.qr("x" * n); self.assertEqual((len(m), {len(r) for r in m}), (side, {side})); self.assertEqual(m[0][:8], "11111110")
        with self.assertRaises(ValueError): T.qr("x" * 107)
        ck, other, pw = self.login(), self.login(), {"password": "correct horse 1"}
        self.assertEqual(self.req("POST", "/api/totp/start", {"password": "no"}, ck)[0], 403)
        self.assertEqual(self.req("POST", "/api/totp/on", {"code": "123456"}, ck)[0], 400)
        s = self.req("POST", "/api/totp/start", pw, ck)[1]["secret"]
        step = int(time.time()) // 30
        self.assertEqual(self.req("POST", "/api/totp/on", {"code": T.code(s, step)}, other)[0], 400)  # started in another browser
        self.assertEqual(self.req("POST", "/api/totp/on", {"code": T.code(s, step + 50)}, ck)[0], 400)
        self.assertFalse(self.store.get("totp"))
        code, r = T.code(s, step), None
        r = self.req("POST", "/api/totp/on", {"code": code}, ck)[1]
        self.assertEqual((len(r["codes"]), self.req("GET", "/api/events", cookie=other)[0], self.req("GET", "/api/totp", cookie=ck)[1]), (8, 401, {"on": True, "left": 8}))
        dump = json.dumps(self.store.all("SELECT * FROM settings")); self.assertFalse([x for x in r["codes"] if x in dump])
        def go(ip, **b): x = self.req("POST", "/api/login", {**pw, **b}, X_Real_IP=ip); return x[0], x[1].get("ok"), x[1].get("need"), "Set-Cookie" in x[2]
        self.assertEqual(go("203.0.113.1"), (200, False, "code", False))
        self.assertEqual(go("203.0.113.1", code=code)[0], 401)  # used already
        self.assertEqual(go("203.0.113.1", code=T.code(s, step + 1)), (200, True, None, True))
        self.assertEqual(self.req("POST", "/api/login", {"password": "x", "code": "123456"}, X_Real_IP="203.0.113.2")[1]["error"], "密码不对")
        rec = r["codes"][0]
        self.assertEqual(go("203.0.113.3", code=rec[:5] + " " + rec[5:])[1], True); self.assertEqual(go("203.0.113.3", code=rec)[0], 401)
        # asking without a code in between does not reset the count of wrong codes
        self.assertEqual([go("203.0.113.4", **({"code": "000000"} if i % 2 else {}))[0] for i in range(7)], [200, 401, 200, 401, 200, 429, 429])
        self.assertEqual(self.req("DELETE", "/api/totp", pw, ck)[0], 403)
        self.assertEqual(self.req("DELETE", "/api/totp", {**pw, "code": r["codes"][1]}, ck)[0], 200)
        self.assertEqual((go("203.0.113.5")[1], self.store.get("totp_codes")), (True, None))

    def test_backup(self):
        B, ck, pw = P.cdn_backup, self.login(), {"password": "correct horse 1"}
        root, agent = self.node("sg", "192.0.2.1"); self.panel.add_node({"name": "us", "ip": "192.0.2.2", "limit_gb": 500}, "t"); self.store.run("UPDATE nodes SET probe_id='我的 VPS (1)' WHERE ip='192.0.2.2'")
        for d in ("a", "b"): self.panel.save_site({**SITE, "domain": d + ".example.com", "options": {"login_limit": 5}}, "t")
        pem = {"fp": "ab" * 32, "fullchain": "-----BEGIN CERTIFICATE-----\nx", "privkey": "-----BEGIN PRIVATE KEY-----\nx"}
        self.store.run("INSERT INTO certs VALUES('a.example.com',?,?,?)", *pem.values())
        self.store.set("cf_token", "t" * 40); self.store.set("cf", json.dumps({"on": True, "sites": ["a.example.com", "b.example.com"]})); self.store.set("totp", "SECRET"); self.store.set("probe_url", "http://10.0.0.1"); self.store.set("probe_private", 1)
        self.panel.rules_save({"values": {"ban": {"scans": 9}}}, "t"); self.panel.guard_save({"day_gb": 7, "allow": ["203.0.113.0/24"]}, "t")
        mine = {"mode": "pick", "nodes": [self.store.one("SELECT id FROM nodes WHERE ip='192.0.2.2'")["id"]]}; self.panel.way_save("b.example.com", mine, "t")
        self.assertEqual(self.req("POST", "/api/backup", {}, ck)[0], 200)
        r = self.req("GET", "/api/backup", cookie=ck)[1]; name = r["files"][0]["name"]; self.assertEqual(r["error"], "")
        f = TMP / "backups" / name
        self.assertEqual((stat.S_IMODE(f.stat().st_mode), stat.S_IMODE(f.parent.stat().st_mode)), (0o600, 0o700))
        self.assertEqual(self.req("POST", "/api/backup/file", {"name": name, "password": "x"}, ck)[0], 403)
        self.assertEqual(self.req("POST", "/api/backup/file", {"name": "../p.db", **pw}, ck)[0], 400)
        data = self.req("POST", "/api/backup/file", {"name": name, **pw}, ck)[1]
        self.assertEqual(data, f.read_bytes())
        text = B.gzip.decompress(data).decode(); raw = json.loads(text)
        for word in ("SECRET", self.store.get("password")): self.assertNotIn(word, text)
        # changed since: a removed, c added, another cache number, node joined again
        self.panel.way_save("b.example.com", {"mode": "near"}, "t")
        self.panel.delete_site("a.example.com", "t"); self.panel.save_site({**SITE, "domain": "c.example.com"}, "t"); self.panel.purge("b.example.com", "t"); self.panel.rules_save({"values": {"ban": {"scans": 20}}}, "t")
        self.store.run("UPDATE nodes SET token_hash=?, last_seen=5 WHERE ip='192.0.2.1'", "c" * 64); v = int(self.store.get("version"))
        up = {"data": P.base64.b64encode(data).decode(), **pw}
        self.assertEqual(self.req("POST", "/api/backup/restore", {**up, "password": "x"}, ck)[0], 403)
        s, r, _ = self.req("POST", "/api/backup/restore", up, ck)
        self.assertEqual((s, r.get("sites"), r.get("nodes"), r.get("cf")), (200, 2, 2, True), r); self.assertEqual(self.panel.ways(), {"b.example.com": mine})
        self.assertEqual([(x["domain"], x["cache_version"], x["options"]["login_limit"]) for x in self.store.sites()], [("a.example.com", 1, 5), ("b.example.com", 2, 5)])
        n = self.store.one("SELECT * FROM nodes WHERE ip='192.0.2.1'"); self.assertEqual((n["token_hash"], n["last_seen"], n["is_primary"]), ("c" * 64, 5, 1))
        self.assertEqual((self.store.get("totp"), self.store.get("probe_private"), self.panel.cf.conf()["on"], self.panel.cf.conf()["sites"]), ("SECRET", "0", False, ["a.example.com", "b.example.com"]))
        self.assertEqual((self.panel.rules()[0]["ban"]["scans"], self.panel.guard()["day_gb"]), (9, 7))
        self.assertGreater(int(self.store.get("version")), v); self.assertEqual(self.store.one("SELECT fp FROM certs")["fp"], "ab" * 32)
        self.assertTrue(self.panel.sync and self.req("GET", "/api/overview", cookie=ck)[0] == 200)
        self.assertEqual({x["kind"] for x in self.panel.backup.files()}, {"hand", "before"})
        # broken or hostile files change nothing
        was = self.store.all("SELECT * FROM sites") + self.store.all("SELECT * FROM nodes")
        def twist(**t): return B.gzip.compress(json.dumps({**raw, "tables": {**raw["tables"], **t}}).encode())
        node, site = raw["tables"]["nodes"][0], raw["tables"]["sites"][0]
        for bad in (b"", b"x", data[:-20], B.gzip.compress(b"{}"), B.gzip.compress(b"[" * 100), B.gzip.compress(json.dumps({**raw, "format": 9}).encode()), B.gzip.compress(b" " * (B.OPEN + 9)),
                    twist(sites=[{**site, "domain": "a.com;}"}]), twist(sites=[{**site, "origin_host": "127.0.0.1"}]), twist(sites=[{**site, "origin_host": "192.0.2.2"}]), twist(sites=[site, site]), twist(sites=[{}]),
                    twist(nodes=[{**node, "ip": "10.0.0.1; x"}]), twist(nodes=[{**node, "token_hash": "x"}]), twist(settings={"waf": "[]"}), twist(settings={"cf_token": "a b"}), twist(certs=[{"domain": "a.example.com", "fp": "../x", "fullchain": "x", "privkey": "x"}])):
            with self.assertRaises(ValueError): self.panel.backup.restore(bad, "t")
        self.assertEqual(was, self.store.all("SELECT * FROM sites") + self.store.all("SELECT * FROM nodes"))
        # onto an empty panel, by command line; the numbers of nodes and rounds go on from there
        other = P.Panel(P.Store(str(self.root / "new" / "p.db"))); other.backup.restore(data, "t", trusted=True)
        self.assertEqual([n["token_hash"] for n in other.s.all("SELECT token_hash FROM nodes ORDER BY id")], [n["token_hash"] for n in raw["tables"]["nodes"]])
        self.assertEqual((int(other.s.get("version")), other.s.get("probe_private")), (raw["rev"] + 1, "1"))
        self.assertGreater(other.add_node({"name": "x", "ip": "192.0.2.9"}, "t")["id"], 2); other.s.db.close()
        for _ in range(12): self.panel.backup.make("hand")
        self.assertEqual(sum(x["kind"] == "hand" for x in self.panel.backup.files()), 10)
        self.assertEqual(self.req("DELETE", "/api/backup/" + self.panel.backup.files()[0]["name"], {}, ck)[0], 200)
        for x in self.panel.backup.files(): self.panel.backup.delete(x["name"], "t")
        # a backup that could not be restored is reported right away, not on the day it is needed
        self.store.run("UPDATE nodes SET ip='x' WHERE ip='192.0.2.2'"); self.panel.backup.make("hand"); self.assertIn("没有通过检查", self.panel.backup.view()["error"])
        name = self.panel.backup.files()[0]["name"]; self.panel.backup.delete(name, "t"); self.store.run("UPDATE nodes SET ip='192.0.2.2' WHERE ip='x'"); f = TMP / "backups" / name
        f.write_bytes(self.panel.backup.pack()); self.assertEqual(self.panel.backup.view()["error"], "")  # another file under the same name
        for x in self.panel.backup.files(): self.panel.backup.delete(x["name"], "t")
        self.assertEqual(self.panel.backup.view()["error"], "")

    def test_failover(self):
        F, f, ck = P.cdn_cf, self.panel.cf, self.login()
        d, A1, B1, C1 = "a.example.com", "192.0.2.1", "192.0.2.2", "192.0.2.3"
        self.panel.save_site({**SITE, "domain": d}, "t")
        for name, ip in (("sg", A1), ("de", B1), ("us", C1)): self.panel.add_node({"name": name, "ip": ip}, "t")
        zone, clock, calls, open_, off, dead = "f" * 32, [1e6], [], {A1, B1, C1}, set(), set()
        dns = {}
        def put(*ips): dns.clear(); dns.update({f"{i:032x}": {"id": f"{i:032x}", "type": "A", "name": d, "content": ip, "ttl": 60, "proxied": True, "comment": "mine"} for i, ip in enumerate(ips, 1)})
        def api(token, method, path, body=None):
            self.assertEqual(token, "t" * 40); calls.append(method)
            if path.startswith("zones?"): return {"result": [{"name": "example.com", "id": zone}, {"name": "com.example.com", "id": "e" * 32}]}
            base, _, rest = path.partition("/dns_records"); self.assertEqual(base, "zones/" + zone)
            if method == "GET": return {"result": [dict(r) for r in dns.values()]}
            if method == "PATCH": dns[rest[1:]].update(body)
            if method == "DELETE": del dns[rest[1:]]
            if method == "POST": i = f"{len(calls) + 99:032x}"; dns[i] = {"id": i, **body}
            return {"success": True}
        view = self.panel.nodes_view
        def nodes():
            out = view()
            for n in out: n.update(joined=True, online=n["ip"] not in off, certs={d: {}}, stats={"nginx": True, "guard": {"stop": "day"} if n["ip"] in dead else {}}, health={d: {"code": 200}})
            return out
        self.panel.nodes_view = nodes; f.call, f.reach = api, lambda ip, domain: ip in open_
        real, F.time = F.time, type("T", (), {"time": staticmethod(lambda: clock[0])})
        self.addCleanup(setattr, F, "time", real)
        f.started = clock[0]
        def ips(): return sorted(r["content"] for r in dns.values())
        def run(minutes):
            for _ in range(int(minutes * 2)): clock[0] += 30; f.round()
        put(A1)
        for body, code in (({"on": True}, 400), ({"token": "a b"}, 400), ({"token": "t" * 40, "on": True}, 400), ({"token": "t" * 40, "on": True, "sites": ["zz.com"]}, 400), ({"token": "t" * 40, "on": True, "sites": [d], "wait": 1}, 400)):
            self.assertEqual(self.req("PUT", "/api/cf", body, ck)[0], code, body)
        self.assertFalse(self.store.get("cf_token"))
        self.assertEqual(self.req("PUT", "/api/cf", {"token": "t" * 40, "on": True, "sites": [d]}, ck)[0], 200)
        self.assertNotIn("t" * 40, json.dumps(self.req("GET", "/api/cf", cookie=ck)[1]) + json.dumps(self.store.all("SELECT * FROM events")))
        self.assertEqual(self.req("POST", "/api/cf/check", {}, ck)[1], [{"domain": d, "records": [{"ip": A1, "node": "sg", "proxied": True}], "ok": True, "why": ""}])
        # calm: Cloudflare is not even asked
        calls.clear(); run(10); self.assertEqual(calls, [])
        # the node's own program is silent but the site still opens: nothing moves
        off.add(A1); run(10); self.assertEqual((ips(), set(calls)), ([A1], {"GET"})); self.assertIn("还能正常打开", f.notes[d])
        # short trouble: nothing moves
        off.clear(); run(3); open_.discard(A1); off.add(A1); run(2.5); self.assertEqual(ips(), [A1])
        run(1.5); self.assertEqual(len(ips()), 1); self.assertNotIn(A1, ips()); r = next(iter(dns.values()))
        self.assertEqual((r["ttl"], r["proxied"], r["comment"], len(dns)), (60, True, "mine", 1))
        self.assertIn("sg 离线", self.req("GET", "/api/cf", cookie=ck)[1]["moved"][d]["why"])
        # back only after it has been well for a while, and only when it really opens
        off.clear(); run(14); self.assertNotEqual(ips(), [A1]); run(2); self.assertNotEqual(ips(), [A1]); open_.add(A1); run(1); self.assertEqual((ips(), f.view()["moved"]), ([A1], {}))
        # changed by hand meanwhile: stays as the user wants it
        off.add(A1); open_.discard(A1); run(5); self.assertNotEqual(ips(), [A1]); put(C1, B1); off.clear(); open_.add(A1); run(20); self.assertEqual((ips(), f.view()["moved"]), ([B1, C1], {}))
        # two records, one breaks: it is taken out, later put back with its settings
        off.add(C1); open_.discard(C1); run(5); self.assertEqual(ips(), [B1]); off.clear(); open_.add(C1); run(17); self.assertEqual(ips(), [B1, C1])
        self.assertEqual({(r["ttl"], r["proxied"], r["comment"]) for r in dns.values()}, {(60, True, "mine")})
        # records of somebody else, or everything down: hands off
        put(A1, "203.0.113.5"); off.add(A1); open_.discard(A1); run(5); self.assertEqual(ips(), [A1, "203.0.113.5"])
        put(A1); off.update((B1, C1)); open_.clear(); run(9); self.assertEqual(ips(), [A1])
        # out of traffic counts unless switched off, and the button moves back at once
        off.clear(); open_.update((A1, B1, C1)); run(9); self.panel.cf.save({"spent": False}, "t"); dead.add(A1); run(9); self.assertEqual(ips(), [A1])
        self.panel.cf.save({"spent": True, "back": False}, "t"); f.since = {}; run(9); self.assertNotEqual(ips(), [A1])
        dead.clear(); run(30); self.assertNotEqual(ips(), [A1])
        self.assertEqual(self.req("POST", "/api/cf/back", {"domain": d}, ck)[0], 200); self.assertEqual(ips(), [A1]); self.assertEqual(self.req("POST", "/api/cf/back", {"domain": d}, ck)[0], 400)
        # not more than a few moves a day
        for _ in range(9):
            here = ips()[0]; off.clear(); open_.update((A1, B1, C1)); run(3); off.add(here); open_.discard(here); run(5)
        self.assertEqual(len(f.state()[d]["times"]), F.DAILY); self.assertIn("今天已经切换", f.notes[d])
        # right after a restart nothing is known yet
        f.started, f.since = clock[0], {}; calls.clear(); run(2.5); self.assertEqual(calls, [])
        def refuse(*a, **k): raise F.CfError("连不上 Cloudflare 的接口")
        clock[0] += 90000; f.call = refuse; run(6); self.assertIn("连不上", f.notes[d])
        self.assertEqual(self.req("DELETE", "/api/cf", {}, ck)[0], 200); self.assertEqual((self.store.get("cf_token"), f.conf()["on"]), ("", False))
        self.panel.delete_site(d, "t"); f.round()

    def test_node_choice_rules(self):
        R = P.rules
        def node(i, score, origin, **over): return {"id": i, "name": f"n{i}", "ip": f"ip{i}", "joined": True, "online": True, "error": None, "stats": {"nginx": True}, "certs": {"a.com": {}}, "health": {"a.com": {"code": 200}},
            "month": {"rx": 0, "tx": 0}, "limit_gb": 0, "quality": {"score": score, "hours": 72, "seen": 72, "origin": {"a.com": origin}, "isp": {}}, **over}
        ns = [node(1, 60, 1500), node(2, 150, 100), node(3, 170, 120)]
        go = lambda dns, way, ns=ns: (lambda p: (p["status"], p["want"], p["lost"]))(R.plan("a.com", dns, ns, way=way))
        near, pick = {"mode": "near", "nodes": []}, lambda *ids: {"mode": "pick", "nodes": list(ids)}
        # with the way to the origin counted n2 wins, without it n1. A visitor's five round trips weigh more than one fetch
        self.assertEqual(R.plan("a.com", ["ip2"], ns), R.plan("a.com", ["ip2"], ns, way=R.AUTO)); self.assertIn("ip2", go([], R.AUTO)[1]); self.assertNotIn("ip1", go([], R.AUTO)[1])
        self.assertEqual([(r["name"], r["near"], r["far"], r["cost"]) for r in R.plan("a.com", ["ip1"], ns)["rows"]], [("n2", 150, 100, 150), ("n3", 170, 120, 172), ("n1", 60, 1500, 200)])
        # measured for real: close to the visitors but far from the origin, against the other way round; near it wins by a lot and stays alone
        pair = [node(1, 61, 646), node(2, 149, 71)]; p = R.plan("a.com", ["ip2"], pair); self.assertEqual(({r["name"]: r["open"] for r in p["rows"]}, p["rows"][0]["name"]), ({"n1": 628, "n2": 780}, "n1"))
        self.assertEqual(R.plan("a.com", ["ip1"], pair)["status"], "ok"); self.assertEqual((R.opening(None, 5), R.opening(5, None), R.opening(100, 100)), (None, None, 550))
        self.assertEqual(go([], near), ("change", ["ip1"], False)); self.assertEqual(go(["ip1"], near)[0], "ok")
        # chosen by hand: exactly these, also a slow or a new one, more than the rules would take
        self.assertEqual(go(["ip2"], pick(3)), ("change", ["ip3"], False)); self.assertEqual(go(["ip3"], pick(3)), ("ok", ["ip3"], False))
        self.assertEqual(set(go(["ip2"], pick(1, 2, 3))[1]), {"ip1", "ip2", "ip3"})
        young = [*ns[:2], node(3, 170, 120, quality={"score": 170, "hours": 1, "origin": {}, "isp": {}})]; self.assertEqual(go(["ip2"], pick(3), young)[1], ["ip3"])
        # a chosen one breaks: the other chosen one; all of them: whatever works, and it says so
        down = [ns[0], ns[1], node(3, 170, 120, online=False)]
        self.assertEqual(go(["ip3"], pick(1, 3), down), ("change", ["ip1"], False)); _, want, lost = go(["ip3"], pick(3), down); self.assertTrue(lost and want and "ip3" not in want)
        self.assertEqual(go([], pick(1), [node(1, 60, 9, online=False)]), ("none", [], True))
        for bad in (None, {}, {"mode": "x"}, {"mode": "pick"}, {"mode": "pick", "nodes": []}, {"mode": "pick", "nodes": [9]}, {"mode": "pick", "nodes": [True]}, {"mode": "pick", "nodes": "1"}, {"mode": ["auto"]}):
            with self.assertRaises(ValueError, msg=bad): R.clean_way(bad, {1, 2})
        self.assertEqual(R.clean_way({"mode": "pick", "nodes": [2, 1, 2]}, {1, 2}), pick(1, 2)); self.assertEqual(R.clean_way({"mode": "near", "nodes": [7]}, {1}), near)

    def test_node_choice(self):
        F, f, ck, d = P.cdn_cf, self.panel.cf, self.login(), "a.example.com"
        A1, B1, C1 = "192.0.2.1", "192.0.2.2", "192.0.2.3"
        self.panel.save_site({**SITE, "domain": d}, "t")
        for name, ip in (("sg", A1), ("de", B1), ("us", C1)): self.panel.add_node({"name": name, "ip": ip}, "t")
        ids, dns, calls, open_, off = {n["ip"]: n["id"] for n in self.panel.nodes_view()}, {}, [], {A1, B1, C1}, set()
        def put(*ips): dns.clear(); dns.update({f"{i:032x}": {"id": f"{i:032x}", "type": "A", "name": d, "content": ip, "ttl": 300, "proxied": False} for i, ip in enumerate(ips, 1)}); self.panel.dns.result = {d: sorted(ips)}
        def api(token, method, path, body=None):
            calls.append(method)
            if path.startswith("zones?"): return {"result": [{"name": "example.com", "id": "f" * 32}]}
            rest = path.partition("/dns_records")[2]
            if method == "GET": return {"result": [dict(r) for r in dns.values()]}
            if method == "PATCH": dns[rest[1:]].update(body)
            if method == "DELETE": del dns[rest[1:]]
            if method == "POST": i = f"{len(calls) + 99:032x}"; dns[i] = {"id": i, **body}
            return {"success": True}
        view = self.panel.nodes_view
        def nodes():
            out = view()
            for n in out: n.update(joined=True, online=n["ip"] not in off, certs={d: {"expires": 2e9}}, stats={"nginx": True}, health={d: {"code": 200}})
            return out
        self.panel.nodes_view = nodes; f.call, f.reach = api, lambda ip, domain: ip in open_
        ips = lambda: sorted(r["content"] for r in dns.values())
        way = lambda mode, *ip, **more: self.req("PUT", f"/api/sites/{d}/way", {"mode": mode, "nodes": [ids[i] for i in ip], **more}, ck)
        seen = lambda: self.req("GET", "/api/overview", cookie=ck)[1]
        put(A1); version = self.store.get("version")
        # no token: saved, the records are left to the user; nodes are not told
        self.assertEqual(way("pick", B1)[:2], (200, {"changed": False, "error": ""})); s = seen(); self.assertEqual((s["can_dns"], s["sites"][0]["way"], s["sites"][0]["plan"]["want"]), (False, {"mode": "pick", "nodes": [ids[B1]]}, [B1]))
        self.assertEqual((self.store.get("version"), calls), (version, [])); self.assertIn("令牌", way("pick", B1, dns=True)[1]["error"])
        self.store.set("cf_token", "t" * 40); self.assertTrue(seen()["can_dns"])
        # a node that does not open the site is never used; then it is, with the settings of the old record kept
        open_.discard(B1); self.assertIn("打不开", way("pick", B1, dns=True)[1]["error"]); self.assertEqual(ips(), [A1])
        open_.add(B1); self.assertEqual(way("pick", B1, dns=True)[1], {"changed": True, "error": ""}); self.assertEqual((ips(), {(r["ttl"], r["proxied"]) for r in dns.values()}), ([B1], {(300, False)}))
        self.assertEqual(self.req("POST", f"/api/sites/{d}/dns", {}, ck)[1], {"changed": False, "error": ""})
        # resolvers still answer with the old address: the page shows the new one and says that it is waiting, but not for ever
        s = seen()["sites"][0]; self.assertEqual((s["dns_ips"], s["dns_wait"], s["plan"]["status"]), ([B1], True, "ok"))
        with mock.patch.object(P, "DNS_WAIT", -1): s = seen()["sites"][0]; self.assertEqual((s["dns_ips"], s["dns_wait"]), ([A1], False))
        self.panel.dns.expect(d, [B1]); self.panel.dns.result = {d: [B1]}; self.assertEqual((seen()["sites"][0]["dns_wait"], self.panel.dns.changed), (False, {}))
        f.seen(d, [A1], [{"proxied": True}]); self.assertEqual(self.panel.dns.changed, {})
        way("pick", A1, C1, dns=True); self.assertEqual(ips(), [A1, C1]); way("pick", C1, dns=True); self.assertEqual((ips(), len(dns)), ([C1], 1))
        # records of somebody else, none at all, a stopped domain, broken nodes: hands off
        put("203.0.113.5"); self.assertIn("别的服务器", way("pick", A1, dns=True)[1]["error"]); self.assertEqual(ips(), ["203.0.113.5"])
        put(); self.assertIn("没有这个域名", way("pick", A1, dns=True)[1]["error"]); self.assertEqual(ips(), [])
        put(C1); off.add(A1); self.assertIn("都不能用", way("pick", A1, dns=True)[1]["error"]); self.assertEqual(ips(), [C1]); off.clear()
        self.panel.save_site({**SITE, "domain": d, "enabled": False}, "t", d); self.assertIn("停用", way("pick", A1, dns=True)[1]["error"]); self.panel.save_site({**SITE, "domain": d, "enabled": True}, "t", d)
        # an automatic move is forgotten once the user decides
        self.store.set("cf_state", json.dumps({d: {"times": [], "moved": {"at": 1, "from": [], "to": [C1], "why": "x"}}})); way("pick", C1, dns=True); self.assertFalse((f.state().get(d) or {}).get("moved"))
        # failover goes to another chosen node first
        way("pick", B1, C1); self.assertEqual(P.rules.plan(d, [C1], [n for n in nodes() if n["ip"] != C1], way=self.panel.way(d))["want"], [B1])
        for bad in ({}, {"mode": "pick", "nodes": []}, {"mode": "pick", "nodes": [99]}): self.assertEqual(self.req("PUT", f"/api/sites/{d}/way", bad, ck)[0], 400, bad)
        self.assertEqual(self.req("GET", "/api/sites/zz.com/way", cookie=ck)[0], 404); self.assertEqual(self.req("PUT", f"/api/sites/{d}/way", {"mode": "near"})[0], 401)
        got = self.req("GET", f"/api/sites/{d}/way", cookie=ck)[1]; self.assertEqual((got["mode"], len(got["nodes_all"]), set(got["want"])), ("pick", 3, {"auto", "near"})); self.assertNotIn("t" * 40, json.dumps(got))
        # a deleted node leaves the choice, the last one ends it; a deleted domain leaves nothing
        self.panel.delete_node(ids[C1], "t"); self.assertEqual(self.panel.way(d)["nodes"], [ids[B1]]); self.panel.delete_node(ids[B1], "t"); self.assertEqual(self.panel.way(d), P.rules.AUTO)
        way("near"); self.assertEqual(self.panel.way(d)["mode"], "near"); self.panel.delete_site(d, "t"); self.assertEqual(self.panel.ways(), {})

    def test_follow_advice(self):
        F, f, ck, d = P.cdn_cf, self.panel.cf, self.login(), "a.example.com"
        A1, B1 = "192.0.2.1", "192.0.2.2"
        self.panel.save_site({**SITE, "domain": d}, "t")
        for name, ip in (("sg", A1), ("us", B1)): self.panel.add_node({"name": name, "ip": ip}, "t")
        clock, dns, calls, open_, off, score = [1e6], [A1], [], {A1, B1}, set(), {A1: 300, B1: 60}
        def api(token, method, path, body=None):
            calls.append(method)
            if path.startswith("zones?"): return {"result": [{"name": "example.com", "id": "f" * 32}]}
            if method == "PATCH": dns[0] = body["content"]; self.panel.dns.result = {d: list(dns)}
            return {"result": [{"id": "a" * 32, "type": "A", "name": d, "content": dns[0], "ttl": 1, "proxied": False}] if method == "GET" else [], "success": True}
        view = self.panel.nodes_view
        def nodes():
            out = view()
            for n in out: n.update(joined=True, online=n["ip"] not in off, certs={d: {"expires": 2e9}}, stats={"nginx": True}, health={d: {"code": 200}}, quality={"score": score[n["ip"]], "hours": 72, "seen": 72, "origin": {}, "isp": {}})
            return out
        self.panel.nodes_view = nodes; f.call, f.reach = api, lambda ip, domain: ip in open_
        real, F.time = F.time, type("T", (), {"time": staticmethod(lambda: clock[0])}); self.addCleanup(setattr, F, "time", real)
        f.started = clock[0]; self.panel.dns.result = {d: [A1]}
        def run(hours):
            for _ in range(int(hours * 12)): clock[0] += 300; f.round()
        due = lambda: self.req("GET", "/api/overview", cookie=ck)[1]["due"]
        put = lambda **v: self.assertEqual(self.req("PUT", "/api/cf", v, ck)[0], 200, v)
        # off unless asked for
        put(token="t" * 40, on=True, sites=[d]); self.assertFalse(f.conf()["follow"]); calls.clear(); run(30); self.assertEqual((dns, calls, due()), ([A1], [], {}))
        # steady advice for six hours; a change of mind in between starts again
        put(follow=True); run(5); self.assertEqual((dns, calls), ([A1], [])); self.assertAlmostEqual(due()[d], clock[0] + 3600, delta=301)
        score[A1] = 60; score[B1] = 300; run(.2); self.assertEqual(due(), {}); score.update({A1: 300, B1: 60}); run(5.5); self.assertEqual(dns, [A1]); run(1); self.assertEqual(dns, [B1])
        e = [x for x in self.store.all("SELECT actor,text FROM events") if x["actor"] == "自动调整"]; self.assertEqual([x["text"] for x in e], [d + "：解析从 sg 改为 us"]); self.assertEqual((due(), f.view()["moved"]), ({}, {}))
        # not twice within a day, and a trouble in between does not forget that
        score.update({A1: 60, B1: 300}); run(8); self.assertEqual(dns, [B1]); run(17); self.assertEqual(dns, [A1])
        off.add(A1); open_.discard(A1); run(.5); self.assertEqual(dns, [B1]); off.clear(); open_.add(A1); run(1); self.assertEqual(dns, [A1]); self.assertIn("tuned", f.state()[d])
        # the faster node does not open the site: nothing moves, it says so and asks again an hour later at the earliest
        score.update({A1: 300, B1: 60}); open_.discard(B1); run(26); self.assertEqual(dns, [A1]); self.assertIn("打不开", f.notes[d]); calls.clear(); run(3); self.assertLessEqual(len(calls), 8); self.assertIn("打不开", f.notes[d]); open_.add(B1); run(1.2); self.assertEqual((dns, f.notes), ([B1], {}))
        # an update of the panel does not start the six hours again; a failed try is told to the page
        score.update({A1: 60, B1: 300}); run(22); self.assertEqual(dns, [B1]); at = due()[d]; self.assertEqual((f.auto(), dns), ({"on": True, "sites": [d], "failed": {}}, [B1]))
        g = self.panel.cf = F.Failover(self.panel); g.call, g.reach, g.started = f.call, f.reach, clock[0]; f = g; self.assertEqual(due()[d], at); open_.discard(A1); run(3)
        self.assertEqual(dns, [B1]); self.assertIn("打不开", self.req("GET", "/api/overview", cookie=ck)[1]["auto"]["failed"][d]); open_.add(A1); score.update({A1: 300, B1: 60}); run(.2); self.assertEqual((f.auto()["failed"], self.store.get("cf_advice")), ({}, "{}"))
        # chosen by hand, records elsewhere, or switched off: hands off
        score.update({A1: 60, B1: 300}); ids = {n["ip"]: n["id"] for n in nodes()}; self.panel.way_save(d, {"mode": "pick", "nodes": [ids[B1]]}, "t"); run(40); self.assertEqual(dns, [B1])
        self.panel.way_save(d, {"mode": "auto"}, "t"); self.panel.dns.result = {d: ["203.0.113.5"]}; run(40); self.assertEqual(dns, [B1])
        self.panel.dns.result = {d: [B1]}; put(follow=False); run(40); self.assertEqual((dns, f.auto()), ([B1], {"on": False, "sites": [], "failed": {}})); put(follow=True); run(7); self.assertEqual(dns, [A1])
        self.assertEqual([x["text"] for x in self.store.all("SELECT text FROM events WHERE text LIKE '%自动换节点%' ORDER BY id DESC LIMIT 2")], ["修改故障切换设置（开启自动换节点）", "修改故障切换设置（关闭自动换节点）"])

    def test_failover_new_sites(self):
        F, f, ck, asked = P.cdn_cf, self.panel.cf, self.login(), []
        new = lambda name, **more: self.req("POST", "/api/sites", {**SITE, "domain": name, **more}, ck)
        f.call = lambda token, method, path, body=None: asked.append(path) or {"result": [{"name": "example.com", "id": "f" * 32}]}
        # switched off: the question is not asked, and an answer sent anyway changes nothing
        self.assertFalse(self.req("GET", "/api/overview", cookie=ck)[1]["failover"])
        self.assertEqual(new("a.example.com", failover=True)[0], 200); self.assertEqual((f.conf()["sites"], asked), ([], []))
        self.assertEqual(self.req("PUT", "/api/cf", {"token": "t" * 40, "on": True, "sites": ["a.example.com"]}, ck)[0], 200)
        self.assertTrue(self.req("GET", "/api/overview", cookie=ck)[1]["failover"])
        # yes, no, and a domain that the token cannot manage
        self.assertEqual(new("b.example.com", failover=True)[1]["failover"], ""); self.assertNotIn("failover", new("c.example.com", failover=False)[1]); new("d.example.com")
        self.assertIn("管不到", new("e.example.net", failover=True)[1]["failover"])
        self.assertEqual(f.conf()["sites"], ["a.example.com", "b.example.com", "e.example.net"]); self.assertEqual((f.conf()["on"], f.conf()["wait"]), (True, 3))
        # refused domains are not taken in, editing does not ask again
        self.assertEqual(new("b.example.com", failover=True)[0], 409); self.assertEqual(new("x y", failover=True)[0], 400)
        self.assertEqual(self.req("PUT", "/api/sites/c.example.com", {**SITE, "failover": True}, ck)[0], 200); self.assertEqual(len(f.conf()["sites"]), 3)
        # Cloudflare out of reach: still taken in, with the reason
        def refuse(*a, **k): raise F.CfError("连不上 Cloudflare 的接口")
        f.call, f.zones = refuse, (0, []); self.assertIn("连不上", new("g.example.com", failover=True)[1]["failover"]); self.assertIn("g.example.com", f.conf()["sites"])
        # adding does not wait for a round that is busy asking Cloudflare
        with f.lock: self.assertEqual(new("h.example.com", failover=True)[0], 200)
        # deleted and added again: not looked after without a new yes
        self.assertEqual(self.req("DELETE", "/api/sites/b.example.com", {}, ck)[0], 200); self.assertNotIn("b.example.com", f.conf()["sites"]); new("b.example.com"); self.assertNotIn("b.example.com", f.conf()["sites"])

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

    # ---------- certificates ----------
    def sign(self, name, names, days=90, ca=None, start=0):
        """A certificate for several names, valid from `start` days from now -> (certificate, key) as text; ca: (cert file, key file)"""
        d = self.root / ("c-" + re.sub(r"\W+", "", name)); d.mkdir(exist_ok=True); go = lambda *cmd: subprocess.run(["openssl", *map(str, cmd)], check=True, capture_output=True)
        when = lambda x: time.strftime("%Y%m%d%H%M%SZ", time.gmtime(time.time() + x * 86400))
        (d / "index").write_text(""); (d / "serial").write_text(os.urandom(8).hex())
        (d / "conf").write_text(f"[ca]\ndefault_ca=x\n[x]\ndatabase={d}/index\nserial={d}/serial\nnew_certs_dir={d}\ndefault_md=sha256\npolicy=p\nx509_extensions=e\nunique_subject=no\n[p]\nO=optional\nCN=supplied\n"
                                f"[e]\nbasicConstraints=critical,CA:{'FALSE' if ca else 'TRUE'}\nsubjectAltName={','.join('DNS:' + n for n in names)}\n[req]\ndistinguished_name=n\n[n]\n")
        go("req", "-new", "-config", d / "conf", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", f"/O=Test/CN={name}", "-keyout", d / "k", "-out", d / "r")
        go("ca", "-batch", "-notext", "-config", d / "conf", "-in", d / "r", "-out", d / "c", "-startdate", when(start - 1e-4), "-enddate", when(start + days), *(["-cert", ca[0], "-keyfile", ca[1]] if ca else ["-selfsign", "-keyfile", d / "k"]))
        return (d / "c").read_text(), (d / "k").read_text()

    def test_idle_node(self):
        """While nothing changes a node does next to nothing, but every change is still noticed with the next report."""
        self.panel.save_site(SITE, "t"); root, n = self.node("one", "192.0.2.1"); live = root / "etc/letsencrypt/live/a.example.com"; make_cert(live, "a.example.com")
        for _ in range(3): n.sync()
        made, asked, real, run = [], [], A.desired_files, A.run
        def files(*a): made.append(1); return real(*a)
        def program(cmd, timeout=60): asked.append(cmd[0]); return run(cmd, timeout)
        A.desired_files, A.run = files, program; self.addCleanup(setattr, A, "desired_files", real); self.addCleanup(setattr, A, "run", run)
        def did():
            made.clear(); n.sync(); return len(made)
        self.assertEqual((did(), did()), (0, 0)); self.assertNotIn("nft", asked); self.assertNotIn("openssl", asked); self.assertIsNone(n.error)
        n.guard.looked -= 61; n.sync(); n.sync(); self.assertEqual(asked.count("nft"), 1)  # the firewall is looked at once a minute
        conf = root / "etc/nginx/sites-enabled/cdn-a.example.com.conf"; good = conf.read_text()
        conf.write_text(good + "# edited by hand\n"); self.assertEqual((did(), did()), (1, 0)); self.assertEqual(conf.read_text(), good)
        conf.unlink(); self.assertEqual((did(), did()), (1, 0)); self.assertEqual(conf.read_text(), good)
        self.panel.save_site({**SITE, "origin_port": 8443}, "t", "a.example.com"); self.assertEqual((did(), did()), (1, 0)); self.assertIn("8443", conf.read_text()); self.assertEqual(n.applied, self.store.get("version"))
        self.store.bump(); self.assertEqual(did(), 0); self.assertEqual(n.applied, self.store.get("version"))  # something that is no business of the node
        old = (root / "etc/cdn-node/certs/a.example.com/fullchain.pem").read_text(); make_cert(live, "a.example.com"); reloads = (TMP / "reloads").read_text()
        self.assertEqual((did(), did()), (1, 0)); self.assertNotEqual((root / "etc/cdn-node/certs/a.example.com/fullchain.pem").read_text(), old); self.assertGreater(len((TMP / "reloads").read_text()), len(reloads))
        n.guard.s["attack"]["a.example.com"] = {"since": P.now(), "last": P.now(), "why": "x"}; self.assertEqual((did(), did()), (1, 0)); n.guard.s["attack"].clear(); self.assertEqual((did(), did()), (1, 0))
        (TMP / "reject").touch(); self.panel.save_site({**SITE, "origin_port": 8444}, "t", "a.example.com")
        try: self.assertEqual((did(), did()), (1, 1)); self.assertTrue(n.error)  # tried again until it works
        finally: (TMP / "reject").unlink()
        self.assertEqual((did(), did()), (1, 0)); self.assertIsNone(n.error)
        # what the CDN takes itself
        self.assertIn("own", json.loads(self.store.one("SELECT stats FROM nodes")["stats"]))
        real_memory = A.memory; self.addCleanup(setattr, A, "memory", real_memory); A.memory = lambda pid: 1000 + pid % 2
        self.assertEqual(A.own_use([]), {"agent": 1000 + os.getpid() % 2, "nginx": 0, "old": 0})
        def gone(pid): raise OSError()
        A.memory = gone; self.assertEqual(A.own_use([1]), {})

    def certbot(self, root, says="", days=90):
        """Stands in for certbot: writes down how it was called, then fails with a message or leaves a new certificate."""
        real = A.run
        def run(cmd, timeout=60):
            if cmd[0] != "certbot": return real(cmd, timeout)
            self.calls.append(cmd[1:])
            if says: return 1, says
            if "--dry-run" not in cmd:
                full, key = self.sign("Let's Encrypt, R" + str(len(self.calls)), ["a.example.com"], days)
                live = root / "etc/letsencrypt/live/a.example.com"; live.mkdir(parents=True, exist_ok=True)
                (live / "fullchain.pem").write_text(full); (live / "privkey.pem").write_text(key)
            return 0, "ok"
        self.calls = []
        p = mock.patch.object(A, "run", run); p.start(); self.addCleanup(p.stop)
        return p

    def until(self, test):
        end = time.monotonic() + 10
        while not test():
            self.assertLess(time.monotonic(), end, "nothing happened"); time.sleep(.01)

    def test_certificate_upload_check(self):
        C, d = P.cdn_certs, "a.example.com"
        full, key = self.sign("one", [d, "www.example.com"]); wild, wkey = self.sign("wild", ["*.example.com"]); other, okey = self.sign("other", ["b.example.com"])
        got = C.inspect(full, key, d)
        self.assertEqual((got["names"], got["trusted"], got["issuer"]), ([d, "www.example.com"], False, "Test one")); self.assertIn("自签名", got["why"])
        self.assertAlmostEqual(got["expires"] - got["start"], 90 * 86400, delta=20)
        self.assertEqual(C.inspect(wild, wkey, d)["names"], ["*.example.com"])
        self.assertTrue(C.covers(["*.Example.com"], d)); self.assertFalse(C.covers(["*.example.com"], "x.a.example.com")); self.assertFalse(C.covers(["*.com"], "example.com"))
        # everything in one box, wrong order, Windows line ends, text around it
        self.assertEqual(C.inspect("hello\n" + key + other + full, "", d)["fullchain"], full + other)
        self.assertEqual(C.inspect(full.replace("\n", "\r\n"), key.replace("\n", "\r\n"), d)["fullchain"], full)
        locked = subprocess.run(["openssl", "ec", "-aes256", "-passout", "pass:x"], input=key, capture_output=True, text=True).stdout
        old, oldkey = self.sign("old", [d], start=-120)
        for f, k, why in ((full, okey, "不是一对"), (other, okey, "不包含 a.example.com"), ("", key, "没有找到证书"), (full, "", "没有找到私钥"), (full, key + okey, "多个私钥"), (full, locked, "密码"),
                          (old, oldkey, "已经过期"), (full[:200] + full[260:], key, "不完整"), ("x" * 50000, key, "太长"), (None, None, "没有找到证书")):
            with self.assertRaises(ValueError, msg=why) as e: C.inspect(f, k, d)
            self.assertIn(why, str(e.exception))
        # signed by somebody the browser does not know, then by somebody it does
        ca, _ = self.sign("ca", ["ca.example.com"]); cafile = self.root / "c-ca/c"
        full, key = self.sign("leaf", [d], ca=(cafile, self.root / "c-ca/k"))
        got = C.inspect(full, key, d); self.assertFalse(got["trusted"]); self.assertIn("中间证书", got["why"])
        with mock.patch.object(ssl.SSLContext, "load_default_certs", lambda s, *a: s.load_verify_locations(cafile)):
            got = C.inspect(full, key, d); self.assertEqual((got["trusted"], got["why"]), (True, ""))
            self.assertIn("Cloudflare", "".join([C.inspect(*self.sign("x", [d]), d)["why"], "Cloudflare"]))

    def test_certificate_own(self):
        ck = self.login(); self.panel.save_site(SITE, "t"); d = "a.example.com"; self.panel.dns.result = {d: ["192.0.2.1"]}
        r1, n1 = self.node("one", "192.0.2.1"); self.certbot(r1); make_cert(r1 / f"etc/letsencrypt/live/{d}", d)
        r2, n2 = self.node("two", "192.0.2.2")
        def round_():
            for r, n in ((r1, n1),) * 3 + ((r2, n2),) * 2: use(r); n.sync()
        at = lambda r: (r / f"etc/cdn-node/certs/{d}/fullchain.pem").read_text()
        live = (r1 / f"etc/letsencrypt/live/{d}/fullchain.pem").read_text(); round_(); self.assertEqual((at(r1), at(r2)), (live, live))
        full, key = self.sign("mine", [d]); body = {"fullchain": full, "privkey": key}
        s, r, _ = self.req("POST", f"/api/certs/{d}/check", body, ck); self.assertEqual((s, r["trusted"], r["names"]), (200, False, [d])); self.assertNotIn("PRIVATE", json.dumps(r))
        s, r, _ = self.req("PUT", f"/api/certs/{d}", body, ck); self.assertEqual(s, 400); self.assertIn("仍然使用", r["error"])
        self.assertEqual(self.req("PUT", f"/api/certs/{d}", {**body, "anyway": True})[0], 401)
        self.assertEqual(self.req("PUT", f"/api/certs/x.example.com", {**body, "anyway": True}, ck)[0], 404)
        self.assertEqual(self.req("PUT", f"/api/certs/{d}", {**body, "anyway": True}, ck)[0], 200)
        round_(); self.assertEqual((at(r1), at(r2)), (full, full)); self.assertEqual(self.store.all("SELECT * FROM certs"), [])
        # certbot renews in the background, which changes nothing; the panel being away changes nothing either
        make_cert(r1 / f"etc/letsencrypt/live/{d}", d); round_(); use(r1); n1.offline(); self.assertEqual((at(r1), at(r2)), (full, full)); self.assertEqual(self.calls, [])
        s, view, _ = self.req("GET", "/api/certs", cookie=ck); row = view["rows"][0]
        self.assertEqual((row["own"], row["issuer"], [n["state"] for n in row["nodes"]], view["blocked"]), (True, "Test mine", ["ok", "ok"], ""))
        for path in ("/api/certs", "/api/overview", "/api/events"): self.assertNotIn("BEGIN", json.dumps(self.req("GET", path, cookie=ck)[1]))
        # it is part of a backup and comes back from it
        data = self.panel.backup.pack(); self.store.run("DELETE FROM own_certs"); self.panel.backup.restore(data, "t")
        self.assertEqual(self.store.one("SELECT fullchain f, privkey k FROM own_certs"), {"f": full, "k": key})
        # one machine left: the uploaded one has to stay
        self.panel.delete_node(2, "t"); self.assertTrue(self.store.all("SELECT * FROM own_certs"))
        r2, n2 = self.node("two", "192.0.2.2"); round_(); self.assertEqual(at(r2), full)
        # back to the automatic one, without a gap
        self.assertEqual(self.req("POST", f"/api/certs/{d}/renew", {}, ck)[0], 400)
        self.assertEqual(self.req("POST", f"/api/certs/{d}/auto", {}, ck)[0], 200); self.assertEqual(self.req("POST", f"/api/certs/{d}/auto", {}, ck)[0], 400)
        use(r1); n1.sync(); self.until(lambda: n1.issuer.results); self.assertEqual(at(r1), full); round_(); round_()
        live = (r1 / f"etc/letsencrypt/live/{d}/fullchain.pem").read_text(); self.assertEqual((at(r1), at(r2)), (live, live)); self.assertEqual(self.calls, [])
        self.assertEqual((self.store.all("SELECT * FROM own_certs"), self.store.one("SELECT state FROM cert_asks")["state"]), ([], "ok"))
        # a primary node with the old program would not know what to do with it
        self.store.run("UPDATE nodes SET stats=json_set(stats,'$.version','1.5.0') WHERE id=1")
        s, r, _ = self.req("PUT", f"/api/certs/{d}", {**body, "anyway": True}, ck); self.assertEqual(s, 400); self.assertIn("先更新主节点", r["error"])
        self.panel.delete_site(d, "t"); self.assertEqual(self.store.all("SELECT * FROM cert_asks"), [])

    def test_certificate_renewal(self):
        ck = self.login(); self.panel.save_site(SITE, "t"); d = "a.example.com"; self.panel.dns.result = {d: ["192.0.2.1"]}
        r1, n1 = self.node("one", "192.0.2.1"); live = r1 / f"etc/letsencrypt/live/{d}"
        self.assertEqual([A.c.renew_before(0, x * 86400) // 86400 if not s else A.c.renew_before(s, s + x * 86400) / 86400 for s, x in ((1, 90), (1, 64), (1, 45), (0, 90))], [20, 16, 11.25, 20])
        # certbot's own timer failed: the certificate has 10 days left, so the node steps in
        live.mkdir(parents=True); full, key = self.sign("late", [d], start=-80)
        (live / "fullchain.pem").write_text(full); (live / "privkey.pem").write_text(key)
        patch = self.certbot(r1, "  Domain: a.example.com\n  Type:   connection\n  Detail: 192.0.2.1: Fetching http://a.example.com/.well-known/acme-challenge/x: Timeout during connect (likely firewall problem)\n\nHint: x")
        n1.sync(); n1.sync(); self.until(lambda: n1.issuer.errors and not n1.issuer.busy); n1.sync(); n1.sync()
        self.assertEqual(len(self.calls), 1); self.assertNotIn("--force-renewal", self.calls[0])
        said = self.panel.overview("24h")["sites"][0]["cert_error"]
        for word in ("80 端口", "Timeout during connect", "自动重试"): self.assertIn(word, said)
        n1.issuer.retry_at.clear(); patch.stop(); patch = self.certbot(r1); n1.sync(); self.until(lambda: self.calls and not n1.issuer.busy); n1.sync(); n1.sync()
        self.assertIsNone(self.panel.overview("24h")["sites"][0]["cert_error"]); row = self.panel.certs.view()["rows"][0]
        self.assertEqual((row["issuer"], row["due"], row["own"]), ("Test Let's Encrypt, R1", False, False)); n1.sync(); self.assertEqual(len(self.calls), 1)
        # by hand: a test changes nothing, a renewal really gets a new one, once a day
        before = (live / "fullchain.pem").read_text()
        def ask(kind, want=200):
            s, r, _ = self.req("POST", f"/api/certs/{d}/{kind}" if kind else "/api/certs/test", {}, ck); self.assertEqual(s, want, r)
            if want == 200:
                n1.sync(); self.until(lambda: n1.issuer.results); n1.sync(); n1.sync()
            return r.get("error") or self.panel.certs.view()["rows"][0]["ask"]
        self.assertEqual(ask("test")["state"], "ok"); self.assertIn("--dry-run", self.calls[-1]); self.assertEqual(self.calls[-1][0], "certonly")
        (r1 / "etc/letsencrypt/renewal").mkdir(); (r1 / f"etc/letsencrypt/renewal/{d}.conf").write_text("x"); ask(""); self.assertEqual(self.calls[-1][0], "renew"); self.assertIn("--no-random-sleep-on-renew", self.calls[-1])
        self.assertEqual((live / "fullchain.pem").read_text(), before); self.assertIn("今天刚签发", ask("renew", 400)); self.assertEqual(ask("nonsense", 404), "没有这个操作")
        self.store.run("UPDATE nodes SET certs=json_set(certs,'$.\"a.example.com\".start',1000)")
        self.assertEqual(ask("renew")["state"], "ok"); self.assertIn("--force-renewal", self.calls[-1]); self.assertNotEqual((live / "fullchain.pem").read_text(), before)
        self.assertEqual((r1 / f"etc/cdn-node/certs/{d}/fullchain.pem").read_text(), (live / "fullchain.pem").read_text())
        # a failure keeps the certificate, and asking again at once is refused
        patch.stop(); self.certbot(r1, "too many certificates (5) already issued for this exact set of domains in the last 168h0m0s, retry after 2099-01-01 00:00:00 UTC: see https://letsencrypt.org/docs/rate-limits/")
        self.store.run("UPDATE nodes SET certs=json_set(certs,'$.\"a.example.com\".start',1000)"); r = ask("renew"); self.assertEqual(r["state"], "bad"); self.assertIn("太多", r["message"]); self.assertGreater(n1.issuer.retry_at[d], 4e9)
        self.store.run("UPDATE nodes SET certs=json_set(certs,'$.\"a.example.com\".start',1000)"); self.assertIn("15 分钟", ask("renew", 400))
        # DNS elsewhere, no answer from the node, node away
        self.panel.dns.result = {d: ["192.0.2.1", "198.51.100.9"]}; self.assertIn("只指向", ask("test", 400)); self.assertIn("没有可以测试", ask("", 400)); self.panel.dns.result = {d: ["192.0.2.1"]}
        self.assertEqual(self.req("POST", f"/api/certs/{d}/test", {}, ck)[0], 200); self.store.run("UPDATE cert_asks SET ts=ts-7200"); self.panel.certs.waiting({d}); self.assertEqual(self.store.one("SELECT message FROM cert_asks")["message"], "节点没有返回结果")
        self.store.run("UPDATE nodes SET last_seen=5"); self.assertIn("不在线", ask("test", 400))

    def test_certificate_leftovers(self):
        """A deleted domain leaves no certificate behind, and nothing that belongs to somebody else is touched."""
        self.login(); r1, n1 = self.node("one", "192.0.2.1"); r2, n2 = self.node("two", "192.0.2.2"); acme = f"{r1}/var/www/acme"
        conf = lambda d, path=acme, more="", hosts=None, how="webroot": f"version = 2.1.0\narchive_dir = {r1}/etc/letsencrypt/archive/{d}\n[renewalparams]\naccount = 1\nauthenticator = {how}\nwebroot_path = {path},\n{more}[[webroot_map]]\n" + "".join(f"{h} = {path}\n" for h in hosts or [d])
        use(r1)
        for good, text in ((True, conf("a.example.com")), (True, conf("a.example.com").split("[[")[0]), (False, conf("a.example.com", "/var/www/html")), (False, conf("a.example.com", hosts=["a.example.com", "b.example.com"])), (False, conf("a.example.com", f"{acme}, /srv")),
                           (False, conf("a.example.com", more="renew_hook = systemctl reload postfix\n")), (False, conf("a.example.com", how="nginx")), (False, ""), (False, "x")):
            self.assertEqual(A.made_here("a.example.com", text), good, text)
        names = ["a.example.com", "hand.example.com", "used.example.com", "stay.example.com"]; renew = r1 / "etc/letsencrypt/renewal"; renew.mkdir(parents=True)
        for d in names:
            self.panel.save_site({**SITE, "domain": d}, "t"); make_cert(r1 / f"etc/letsencrypt/live/{d}", d)
            (renew / f"{d}.conf").write_text(conf(d, more="deploy_hook = x\n" if d[0] == "h" else ""))
        real, calls, state = A.run, [], {"certbot": 1, "nginx": 0}
        def run(cmd, timeout=60):
            if cmd[:2] == ["nginx", "-T"]: return state["nginx"], f"# configuration file /etc/nginx/x\nssl_certificate {r1}/etc/letsencrypt/live/used.example.com/fullchain.pem;"
            if cmd[0] != "certbot": return real(cmd, timeout)
            calls.append(cmd[1:])
            if not state["certbot"]: (A.LIVE and renew / f"{cmd[-1]}.conf").unlink()
            return state["certbot"], "Another instance of Certbot is already running."
        p = mock.patch.object(A, "run", run); p.start(); self.addCleanup(p.stop)
        def round_(times=2):
            for r, n in ((r1, n1),) * times + ((r2, n2),) * times:
                use(r); n.sync(); self.until(lambda: not n.issuer.busy)
        has = lambda r: sorted(x.name for x in (r / "etc/cdn-node/certs").glob("*")); round_(3); self.assertEqual((has(r1), has(r2)), (sorted(names),) * 2)
        self.panel.save_site({**SITE, "domain": names[3], "enabled": False}, "t", names[3]); round_(); self.assertEqual((has(r1), has(r2), calls), (sorted(names), sorted(names), []))  # switched off is not deleted
        for d in names[:3]: self.panel.delete_site(d, "t")
        state["nginx"] = 1; round_(1); self.assertEqual((has(r1), calls), (sorted(names), []))  # no answer from nginx: nothing is deleted
        state["nginx"] = 0; n1.issuer.later.clear(); n2.issuer.later.clear(); round_()
        self.assertEqual((has(r1), has(r2)), (["hand.example.com", "stay.example.com", "used.example.com"], [names[3]]))
        self.assertEqual(calls, [["delete", "-n", "--cert-name", "a.example.com"]]); self.assertEqual(self.store.all("SELECT * FROM gone"), [{"domain": "a.example.com", "node": 1}])  # certbot was busy: later again
        state["certbot"] = 0; n1.issuer.later.clear(); round_(); round_(); self.assertEqual((len(calls), self.store.all("SELECT * FROM gone"), n1.issuer.gone, n1.issuer.later), (2, [], {}, {}))
        self.assertEqual(sorted(x.name for x in renew.glob("*")), [f"{d}.conf" for d in ("hand.example.com", "stay.example.com", "used.example.com")])
        said = [e["text"] for e in self.store.all("SELECT text FROM events WHERE actor='one'")]
        self.assertEqual((sum("已清理 a.example.com" in x for x in said), sum("已保留" in x for x in said)), (1, 2)); self.assertNotIn("gone", json.loads((r1 / "var/lib/cdn-node/state.json").read_text())["last"])
        # added again before the node came round: it stays
        self.panel.delete_site(names[3], "t"); self.panel.save_site({**SITE, "domain": names[3]}, "t"); round_(); self.assertEqual((has(r2), len(calls)), ([names[3]], 2))
        # the first start of this version looks up what earlier ones left behind
        self.panel.delete_site(names[3], "t"); self.store.run("DROP TABLE gone"); again = P.Store(str(TMP / "p.db")); self.addCleanup(again.db.close)
        self.assertEqual({(r["domain"], r["node"]) for r in again.all("SELECT * FROM gone")}, {(d, n) for d in names for n in (1, 2)})
        round_(); self.assertEqual((has(r2), len(calls)), ([], 3)); self.panel.make_primary(2, "t"); self.panel.delete_node(1, "t"); self.assertEqual(self.store.all("SELECT * FROM gone WHERE node=1"), [])

    def test_certificate_reasons(self):
        for out, why in (("Another instance of Certbot is already running.", "正在忙"), ("Command '['certbot']' timed out after 240 seconds", "太久"), ("[Errno 2] No such file or directory: 'certbot'", "没有安装"),
                         ("Type:   dns\n  Detail: DNS problem: NXDOMAIN looking up A for x - check that a DNS record exists", "DNS 记录"), ("Type: caa\nDetail: CAA record for x prevents issuance", "CAA"),
                         ("Type:   unauthorized\n  Detail: 192.0.2.9: Invalid response from http://x/.well-known: 404", "没有到达节点"), ("Type: unauthorized\nDetail: The key authorization file from the server did not match", "没有到达节点"),
                         ("Type: connection\nDetail: 192.0.2.9: Fetching http://x: Connection refused", "80 端口"), ("Type: connection\nDetail: Fetching http://x: Too many redirects", "80 端口"), ("urn:ietf:params:acme:error:rateLimited :: too many failed authorizations (5) recently", "次数太多"),
                         ("requests.exceptions.ConnectionError: HTTPSConnectionPool(host='acme-v02.api.letsencrypt.org', port=443): Max retries exceeded", "连不上 Let's Encrypt"), ("Saving debug log to /x\nsomething odd\nAsk for help or search", "something odd"), ("", "没有成功")):
            self.assertIn(why, A.cert_reason(out), out)

    def test_flow(self):
        ck = self.login(); self.panel.save_site(SITE, "t"); self.panel.save_site({**SITE, "domain": "b.example.com"}, "t"); now = P.now()
        for d, act, blocked, ts in (("a.example.com", "waf-file", 0, now), ("a.example.com", "waf-file", 1, now), ("b.example.com", "waf-file", 1, now), ("a.example.com", "country", 1, now), ("a.example.com", "", 0, now), ("a.example.com", "ip", 1, now - 90000)):
            self.store.run("INSERT INTO requests(ts,node,domain,ip,act,blocked) VALUES(?,1,?,'203.0.113.1',?,?)", ts, d, act, blocked)
        self.store.run("INSERT INTO traffic VALUES(?,1,'a.example.com',50,1,0,0,0,0)", now // 3600 * 3600)
        for node, d in ((1, "a.example.com"), (None, "")): self.store.run("INSERT INTO bans(ip,ts,until,why,domain,node) VALUES('203.0.113.1',?,?,'x',?,?)", now, now + 99, d, node)
        r = self.req("GET", "/api/flow?domain=a.example.com", cookie=ck)[1]
        self.assertEqual((r["acts"], r["total"], r["bans"], r["ban"], r["lists"]), ({"waf-file": {"n": 1, "seen": 1}, "country": {"n": 1, "seen": 0}}, 50, 1, True, {"drop": "block", "ipsum": "check"}))
        self.assertEqual(self.req("GET", "/api/flow", cookie=ck)[1]["acts"]["waf-file"], {"n": 2, "seen": 1})
        self.assertEqual(self.req("GET", "/api/flow?domain=x.example.com", cookie=ck)[0], 404); self.assertEqual(self.req("GET", "/api/flow")[0], 401)

    # ---------- charts ----------
    def nginx(self, text):
        """Enough of nginx to answer one question: what is the value of this variable for this request?"""
        words, defs, i = re.findall(r'"[^"]*"|[;{}]|[^\s;{}"]+(?:\$\{\w+\}[^\s;{}"]*)*', re.sub(r"(?m)^\s*#.*$", "", text)), {}, 0
        while i < len(words):
            if words[i] in ("map", "geo") and (words[i + 2] == "{" or words[i + 3:i + 4] == ["{"]):
                kind, end = words[i], words.index("{", i); name, source = words[end - 1], words[i + 1] if end - i == 3 else "$remote_addr"
                rows, row, i = [], [], end + 1
                while words[i] != "}":
                    if words[i] == ";": rows.append(row); row = []
                    else: row.append(words[i].strip('"'))
                    i += 1
                self.assertNotIn(name, defs, "defined twice"); defs[name] = (kind, source.strip('"'), [r for r in rows if len(r) == 2])
            i += 1
        def fill(text, env): return re.sub(r"\$\{(\w+)\}|\$(\w+)", lambda m: value("$" + (m[1] or m[2]), env), text)
        def value(var, env):
            if var in env: return env[var]
            kind, source, rows = defs[var]
            key, out = fill(source, env), next((v for k, v in rows if k == "default"), "")
            if kind == "geo":
                return next((v for k, v in rows if k[0].isdigit() and L.ipaddress.IPv4Address(key) in L.ipaddress.IPv4Network(k)), out)
            exact = next((v for k, v in rows if k == key and k != "default"), None)
            if exact is None: exact = next((v for k, v in rows if k[:1] == "~" and re.search(k.lstrip("~*").replace(r"\z", r"\Z"), key, re.I if k[:2] == "~*" else 0)), out)
            return fill(exact, env)
        return value, defs

    def complete(self, conf):
        """nginx refuses a file that uses a name nobody defined. Our own names all begin with cdn_."""
        used = {a or b for a, b in re.findall(r"\$\{(cdn_\w+)\}|\$(cdn_\w+)", conf)}
        self.assertEqual(used - {n[1:] for n in self.nginx(conf)[1]}, set())

    def test_no_unknown_names(self):
        for guard in ("off", "auto", "strict"):
            for attack in (False, True):
                for more in ({}, {"waf": "off"}, {"waf": "block", "waf_skip": ["/x/*"], "geo_mode": "deny", "geo_list": ["RU"], "geo_act": "check", "hotlink": True, "xmlrpc_off": True, "login_limit": 5, "limits": [{"path": "/*", "n": 5, "per": "s"}],
                                                   "rate_kb": 100, "rate_conn": 2, "maint": True, "err_page": "all", "ip_deny": ["198.51.100.7"], "ua_deny": ["bad-bot"]}):
                    for first in (None, 0, 1):
                        graphs = [] if first is None else C.clean_graphs([{**t, "id": i + 1, "mode": ("log", "block")[(i + first) % 2], "all": True} for i, t in enumerate(P.cdn_graph.TEMPLATES)])
                        self.complete(C.http_conf(graphs=graphs) + C.render_site({**SITE, "options": {"guard": guard, **more}}, True, secret="k", attack=attack, graphs=graphs))

    def chart(self, *nodes, **more):
        return {"id": 1, "name": "x", "mode": "block", "all": True, "nodes": [{"id": 1, "type": "start", "yes": 2}, *({"id": i + 2, **n} for i, n in enumerate(nodes))], **more}

    def test_chart_checks(self):
        ip, block = {"type": "ip", "ips": ["198.51.100.1"]}, {"type": "block"}
        good = C.clean_graph(self.chart({**ip, "yes": 3, "x": "12", "name": " 办公室 "}, block))
        self.assertEqual((good["nodes"][1]["name"], good["nodes"][1]["x"], good["nodes"][1]["no"], good["nodes"][2]["name"]), ("办公室", 12, 0, "阻止"))
        self.assertEqual(C.clean_graph(good), good)
        for why, bad in (("一个圈", self.chart({**ip, "yes": 3}, {**ip, "no": 2})), ("一个圈", self.chart({**ip, "yes": 2})), ("一个圈", self.chart(block, {**ip, "yes": 4}, {**ip, "yes": 3})), ("不存在的地方", self.chart({**ip, "yes": 9})),
                         ("不存在的地方", self.chart({**ip, "yes": 1})), ("还没有填写 IP", self.chart({"type": "ip"})), ("还没有选择国家", self.chart({"type": "geo"})), ("还没有填写关键词", self.chart({"type": "ua"})), ("还没有填写路径", self.chart({"type": "path"})),
                         ("至少要打开一项", self.chart({"type": "waf"})), ("选项不存在", self.chart({"type": "waf", "kinds": ["x"]})), ("IP 格式不对", self.chart({"type": "ip", "ips": ["1.2.3.4; }"]})), ("路径格式不对", self.chart({"type": "path", "paths": ['/a"']})),
                         ("只能用英文", self.chart({"type": "ua", "words": ["a$b\\"]})), ("至少 3 个字符", self.chart({"type": "ua", "words": ["a*"]})), ("请求方法不对", self.chart({"type": "path", "methods": ["GET|X"]})), ("国家代码", self.chart({"type": "geo", "countries": ["C1"]})),
                         ("不认识的节点", self.chart({"type": "lua"})), ("只有一个", self.chart({"type": "start"})), ("只有一个", {**self.chart(), "nodes": []}), ("只有一个", self.chart(block, {"type": "block", "id": 2})), ("最多 40", self.chart(*[block] * 40)),
                         ("格式不对", self.chart(mode="x")), ("格式不对", 5), ("节点编号", {**self.chart(), "nodes": [{"id": "1; }", "type": "start"}]}), ("30 个字", self.chart(name="x" * 31))):
            with self.assertRaises(ValueError, msg=(why, bad)) as e: C.clean_graph(bad)
            self.assertIn(why, str(e.exception))
        self.assertEqual(C.clean_graph(self.chart({"type": "ip"}, mode="off"))["nodes"][1]["ips"], [])  # a draft may be unfinished
        self.assertEqual(len(C.clean_graph(self.chart(block, {"type": "geo"}))["nodes"]), 3)  # and so may a step nobody comes to
        with self.assertRaises(ValueError): C.clean_graphs([good, good])
        with self.assertRaises(ValueError): C.clean_graphs([{**good, "id": i + 1} for i in range(11)])
        self.assertEqual(C.clean_graphs([self.chart({"type": "from the future"}), {**good, "id": 2}, 5], strict=False), [{**good, "id": 2}]); self.assertEqual(C.clean_graphs("x", strict=False), [])
        plain = C.render_site(SITE, True, secret="k")
        for other in ([{**good, "mode": "off"}], [{**good, "all": False, "sites": ["b.example.com"]}]): self.assertEqual(C.render_site(SITE, True, secret="k", graphs=other), plain)
        self.assertEqual(C.http_conf(graphs=[{**good, "mode": "off"}]), C.http_conf())
        long = C.clean_graph(self.chart(*[{**ip, "no": i + 3} for i in range(38)], block)); self.complete(C.http_conf(graphs=[long]) + C.render_site(SITE, True, secret="k", graphs=[long]))

    def test_chart_same_answer(self):
        """The nginx rules and the simulator on the page must agree about every request."""
        G, uid, waf = P.cdn_graph, C.ident("a.example.com"), C.clean_waf()
        token = lambda conf: re.search(r"\\\|([0-9a-f]{32})\\\|", conf)[1]
        cc = {"198.51.100.1": "CN", "198.51.100.2": "US", "203.0.113.9": "RU"}; bad = {"203.0.113.9": "b", "198.51.100.2": "i"}
        asks = [(ip, m, u, ua, done) for ip in cc for m in ("GET", "POST") for ua in ("", "Mozilla/5.0 Chrome", "curl/8.1", "sqlmap/1") for done in (False, True)
                for u in ("/", "/wp-login.php", "/wp-admin/x.php?a=1", "/wp-admin/admin-ajax.php", "/api/x", "/.env", "/?f=php://filter/x", "/a.css", "/?u=http://169.254.169.254/latest", "/uploads/2026/a.php", "/a//b/../wp-login.php", "/skip/.env")]
        ends = set()
        for t in G.TEMPLATES:
            g = C.clean_graph({**t, "id": 7, "mode": "block", "all": True}); options = {"waf": "off", "guard": "off", "lists": False}
            conf = C.http_conf(graphs=[g]) + C.render_site({**SITE, "options": options}, True, secret="k", graphs=[g]); value = self.nginx(conf)[0]
            quiet = [{**g, "mode": "log"}]; notes = self.nginx(C.http_conf(graphs=quiet) + C.render_site({**SITE, "options": options}, True, secret="k", graphs=quiet))[0]
            for ip, method, uri, ua, done in asks:
                path = C.plain_path(uri)
                env = {"$remote_addr": ip, "$cdn_free": "0", "$cdn_cc": cc[ip], "$cdn_bad": bad.get(ip, ""), "$http_user_agent": ua, "$request_method": method, "$request_uri": uri, "$uri": path, "$http_upgrade": "",
                       "$http_authorization": "", "$http_x_emby_authorization": "", "$http_x_emby_token": "", "$cookie_cdn_ck": (token(conf) if done and "cdn_fk_" in conf else ""), "$binary_remote_addr": ip}
                way, end = G.walk(g, {"ip": ip, "cc": cc[ip], "bad": [k for k, n in (("drop", "db"), ("ipsum", "ib")) if bad.get(ip, "-") in n], "ua": ua, "method": method, "uri": uri, "path": path, "passed": done,
                                      "page": method == "GET" and not C.NO_CHECK.search(path)}, waf)
                act, deny = value(f"$cdn_act_{uid}", env), value(f"$cdn_deny_{uid}", env); ends.add(end)
                asked = value(f"$cdn_ck_{uid}", env) if f"$cdn_ck_{uid} " in conf else "0"
                want = {"pass": ("", "0", "0"), "block": (f"flow-7-{way[-1][0]}", "1", asked), "check": ("", "0", "1")}[end]
                self.assertEqual((act, deny, asked), want, (t["id"], env, way))
                env["$cookie_cdn_ck"] = ""
                self.assertEqual(notes(f"$cdn_deny_{uid}", env), "0"); self.assertEqual(notes(f"$cdn_act_{uid}", env), "" if G.walk(g, {"ip": ip, "cc": cc[ip], "bad": [k for k, n in (("drop", "db"), ("ipsum", "ib")) if bad.get(ip, "-") in n], "ua": ua,
                    "method": method, "uri": uri, "path": path, "passed": False, "page": method == "GET" and not C.NO_CHECK.search(path)}, waf)[1] == "pass" else notes(f"$cdn_act_{uid}", env) or "nothing written down")
                self.assertEqual(value(f"$cdn_act_{uid}", {**env, "$cdn_free": "1"}), "")
        self.assertEqual(ends, {"pass", "block", "check"})

    def test_chart_with_request_check(self):
        """A note never hides a refusal, and the allow list of the site beats every chart."""
        uid, block = C.ident("a.example.com"), {"type": "block"}
        every = lambda i, mode: C.clean_graph({**self.chart({"type": "path", "paths": ["/*"], "yes": 3}, block), "id": i, "mode": mode})
        def ask(uri, graphs, ip="203.0.113.1", **o):
            conf = C.http_conf(graphs=graphs) + C.render_site({**SITE, "options": {"guard": "off", **o}}, True, secret="k", graphs=graphs); self.complete(conf); value = self.nginx(conf)[0]
            env = {"$remote_addr": ip, "$cdn_free": "0", "$cdn_bad": "", "$http_user_agent": "Mozilla/5.0", "$request_method": "GET", "$request_uri": uri, "$uri": uri}
            return value(f"$cdn_act_{uid}", env), value(f"$cdn_deny_{uid}", env)
        log, on = every(1, "log"), every(2, "block")
        self.assertEqual(ask("/.env", [log], waf="block"), ("waf-file", "1")); self.assertEqual(ask("/.env", [log], waf="log"), ("waf-file", "0")); self.assertEqual(ask("/", [log], waf="log"), ("flow-1-3", "0"))
        self.assertEqual(ask("/.env", [log, on], waf="log"), ("flow-2-3", "1")); self.assertEqual(ask("/", [log, on], waf="off"), ("flow-2-3", "1")); self.assertEqual(ask("/", [log, every(12, "log")][::-1], waf="off"), ("flow-12-3", "0"))
        self.assertEqual(ask("/", [on], ip_allow=["203.0.113.1"]), ("", "0")); self.assertEqual(ask("/", [on], ip_deny=["203.0.113.1"]), ("ip", "1"))
        seen = C.clean_graph(self.chart({"type": "waf", "kinds": ["file"], "yes": 3}, block)); self.assertEqual(ask("/a/.env", [seen], waf="off"), ("flow-1-3", "1")); self.assertEqual(ask("/a/.env", [seen], waf="off", waf_skip=["/a/*"]), ("", "0"))

    def test_chart_pages(self):
        ck = self.login(); self.panel.save_site(SITE, "t"); self.panel.save_site({**SITE, "domain": "b.example.com"}, "t"); go = lambda m, p, b=None: self.req(m, "/api/graphs" + p, b, ck)[:2]
        chart = self.chart({"type": "bad", "kinds": ["ipsum"], "yes": 4, "no": 3}, {"type": "geo", "countries": ["RU"], "yes": 4}, {"type": "block"}, all=False, sites=["b.example.com", "gone.example.com"])
        self.assertEqual(self.req("GET", "/api/graphs")[0], 401); self.assertEqual(go("GET", "")[1]["list"], [])
        before = self.store.get("version"); self.assertEqual(go("POST", "", chart), (200, {"id": 1})); self.assertNotEqual(self.store.get("version"), before)
        self.assertEqual(go("GET", "")[1]["list"][0]["sites"], ["b.example.com"]); self.assertEqual(go("POST", "", {**chart, "sites": []})[0], 400); self.assertEqual(go("POST", "", {**chart, "sites": [], "mode": "off"})[1], {"id": 2})
        self.assertEqual(go("PUT", "/9", chart)[0], 404); self.assertEqual(go("DELETE", "/9")[0], 404); self.assertEqual(go("DELETE", "/2")[0], 200); self.assertEqual(go("POST", "", {**chart, "name": "第三个"})[1], {"id": 3})  # numbers are never used again
        s, bad = go("PUT", "/1", {**chart, "nodes": chart["nodes"][:1] + [{"id": 2, "type": "ip", "yes": 0}]}); self.assertEqual(s, 400); self.assertIn("还没有填写 IP", bad["error"])
        # nodes get the lists the charts need, and only the sites meant are changed
        lists = self.panel.lists; lists.save({"drop": "off", "ipsum": "off"}); lists.store("bad", "i 203.0.113.9/32\n"); lists.store("country", f"{L.number('203.0.113.0')} {L.number('203.0.113.99')} RU\n")
        self.assertEqual(self.panel.graphs.wants(), (True, {"ipsum"})); sent = []; lists.state = {"country": {"at": time.time()}}; lists.fetch = lambda url: sent.append(url) or ""; lists.update(); self.assertEqual(len(sent), 1)
        root, one = self.node("one", "192.0.2.10"); one.sync(); http = (root / "etc/nginx/conf.d/cdn-http.conf").read_text(); self.assertIsNone(one.error)
        for word in ("cdn-lists/bad-", "cdn-lists/country-", "$cdn_t1_2 ", "$cdn_t3_2 "): self.assertIn(word, http)
        self.assertNotIn("$cdn_t2_", http)
        for d, name in (("a.example.com", ["a.example.com"]), ("b.example.com", ["b.example.com"])):
            pair = self.sign("s" + d[0], name); live = root / f"etc/letsencrypt/live/{d}"; live.mkdir(parents=True); (live / "fullchain.pem").write_text(pair[0]); (live / "privkey.pem").write_text(pair[1])
        one.sync(); read = lambda d: (root / f"etc/nginx/sites-enabled/cdn-{d}.example.com.conf").read_text(); self.assertNotIn("flow-", read("a")); self.assertIn('"flow-1-4"', read("b")); self.assertIn('"flow-3-4"', read("b"))
        # one made-up request
        ask = lambda **b: go("POST", "/try", {"graph": chart, "ip": "203.0.113.5", **b})
        self.assertEqual(ask(url="https://b.example.com/x?y=1#z")[1], {"way": [[1, "yes"], [2, "no"], [3, "yes"], [4, ""]], "end": "block", "cc": "RU", "on": [], "free": False, "page": True})
        self.assertEqual((ask(ip="203.0.113.9")[1]["way"], ask(ip="8.8.8.8")[1]["end"], ask(ip="192.0.2.10")[1]["free"]), ([[1, "yes"], [2, "yes"], [4, ""]], "pass", True))
        self.assertEqual([ask(ip="x")[0], ask(method="X")[0], go("POST", "/try", {"ip": "8.8.8.8"})[0], go("POST", "/try", {"graph": 5, "ip": "8.8.8.8"})[0]], [400] * 4)
        # hits, names in the log, and what happens when a domain goes away
        for act, blocked in (("flow-1-4", 1), ("flow-1-4", 0), ("waf-file", 1)): self.panel._requests(1, [[time.time(), "b.example.com", "203.0.113.5", "GET", "/", "", 403, 10, 1, "", "", "x", act, blocked, "HTTP/2.0"]], {"b.example.com"})
        self.assertEqual(go("GET", "")[1]["hits"], {"1-4": {"n": 1, "seen": 1}}); self.assertEqual(self.req("GET", "/api/sites/b.example.com/logs", cookie=ck)[1]["graphs"]["3"], {"name": "第三个", "nodes": {"4": "阻止"}})
        self.assertEqual([g["id"] for g in self.req("GET", "/api/flow?domain=b.example.com", cookie=ck)[1]["graphs"]], [1, 3]); self.assertEqual(self.req("GET", "/api/flow?domain=a.example.com", cookie=ck)[1]["graphs"], [])
        self.panel.backup.make("hand"); saved = self.panel.backup.files()[0]["name"]
        self.panel.delete_site("b.example.com", "t"); self.assertEqual([g["sites"] for g in self.panel.graphs.saved()["list"]], [[], []]); self.assertEqual(self.panel.graphs.wants(), (False, set()))  # never becomes "all"
        self.panel.backup.restore(self.panel.backup.read(saved), "t", trusted=True); self.assertEqual([g["sites"] for g in self.panel.graphs.saved()["list"]], [["b.example.com"]] * 2)
        # an older node program forgets everything when it meets a word it does not know
        self.panel.rules_save({"waf": {"off": ["ssrf", "xss"]}}, "t"); node = self.store.one("SELECT * FROM nodes"); self.assertEqual(self.panel.guard_for(node)["waf"]["off"], ["xss", "ssrf"])
        self.assertEqual(self.panel.guard_for({**node, "stats": '{"version": "1.6.0"}'})["waf"]["off"], ["xss"]); self.assertEqual(self.panel.graphs.view()["old"], [])

    def test_certificate_several(self):
        ck = self.login(); root, one = self.node("one", "192.0.2.10"); one.sync()
        for d in ("a.example.com", "b.example.com", "c.example.org"): self.panel.save_site({**SITE, "domain": d}, "t")
        full, key = self.sign("wild", ["*.example.com"]); pair = {"fullchain": full, "privkey": key}; go = lambda m, p, b=None: self.req(m, "/api/certs" + p, b, ck)[:2]
        s, r = go("POST", "/fits", pair); self.assertEqual((s, r["fits"], r["trusted"]), (200, [{"domain": "a.example.com", "own": False}, {"domain": "b.example.com", "own": False}], False)); self.assertNotIn("privkey", r)
        two = {**pair, "domains": ["a.example.com", "b.example.com"], "note": "泛域名 <b>", "anyway": True}
        for bad in ({**two, "domains": []}, {**two, "domains": ["a.example.com", "c.example.org"]}, {**two, "anyway": False}, {**two, "note": "x" * 101}): self.assertEqual(go("POST", "", bad)[0], 400)
        self.assertEqual(go("POST", "", {**two, "domains": ["x.example.com"]})[0], 404); self.assertEqual(self.panel.certs.own(), {})  # nothing half done
        self.assertEqual(go("POST", "", two), (200, {"count": 2})); rows = {r["domain"]: r for r in go("GET", "")[1]["rows"]}
        self.assertEqual([(rows[d]["own"], rows[d]["note"]) for d in rows], [(True, "泛域名 <b>"), (True, "泛域名 <b>"), (False, "")])
        s, got = go("GET", "/a.example.com"); self.assertEqual((s, got["names"], got["pem"], got["own"], got["count"], got["issuer"]), (200, ["*.example.com"], full, True, 1, "Test wild")); self.assertNotIn("PRIVATE", json.dumps(got)); self.assertRegex(got["sha256"], r"^([0-9A-F]{2}:){31}[0-9A-F]{2}$")
        self.assertEqual(got["expires"], rows["a.example.com"]["expires"]); self.assertEqual(go("GET", "/c.example.org")[1]["count"], 0); self.assertEqual(go("GET", "/x.example.com")[0], 404); self.assertEqual(self.req("GET", "/api/certs/a.example.com")[0], 401)
        self.assertEqual(go("PUT", "/a.example.com/note", {"note": "主站"})[0], 200); self.assertEqual(go("PUT", "/x.example.com/note", {"note": "1"})[0], 404); self.assertEqual(self.panel.certs.notes(), {"a.example.com": "主站", "b.example.com": "泛域名 <b>"})
        self.panel.delete_site("a.example.com", "t"); go("PUT", "/b.example.com/note", {"note": ""}); self.assertEqual(self.panel.certs.notes(), {})
        old = P.cdn_certs.facts(self.sign("old", ["a.example.com"], start=-120)[0]); self.assertLess(old["expires"], time.time()); self.assertEqual(P.cdn_certs.facts("x")["count"], 0)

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

    def test_node_update(self):
        """The real download, swap and rollback; only systemd is played by small scripts."""
        self.assertEqual((ROOT / "VERSION").read_text().strip(), C.VERSION)
        root, agent = self.node("one", "192.0.2.1")
        home = root / "opt/cdn-node"; home.mkdir(parents=True)
        def install():
            for f in A.PROGRAM: (home / f).write_text((ROOT / f).read_text() + "# old\n")
        def build(): return P.hashlib.sha256(b"".join((home / f).read_bytes() for f in A.PROGRAM)).hexdigest()[:12]
        py = "/usr/bin/python3"
        one = f'import sys; sys.path.insert(0, "{home}"); import cdn_agent as A; A.PROVE = 4; A.Agent().sync()'
        def systemctl(show="0", start=f"{py} -B -c '{one}'"):
            tool("systemctl", f'echo "$*" >> {root}/calls\n[ "$1" = is-active ] && echo active; [ "$1" = show ] && echo {show}; [ "$*" = "restart cdn-node" ] && {start} >> {root}/out 2>&1; exit 0\n')
        def run_swap(): return subprocess.run([py, "-B", "-c", f'import sys; sys.path.insert(0, "{root}/var/lib/cdn-node/update/old"); import cdn_agent as A; A.PROVE = 3; A.swap()'], env={**os.environ, "CDN_ROOT": str(root)}, capture_output=True, text=True)
        self.addCleanup(tool, "systemctl", f'[ "$1" = is-active ] && echo active; [ "$1" = reload ] && echo r >> {TMP}/reloads; exit 0\n')
        os.environ["CDN_ROOT"] = str(root); self.addCleanup(os.environ.pop, "CDN_ROOT")
        tool("systemd-run", f'echo "$*" > {root}/unit; exit 0\n'); self.addCleanup((BIN / "systemd-run").unlink)
        cookie, view = self.login(), lambda: self.panel.nodes_view()[0]
        # up to date: nothing to do
        agent.sync(); self.assertFalse(view()["old"])
        self.assertEqual(self.req("POST", "/api/nodes/update", {}, cookie)[0], 409)
        def start():
            install(); agent.build = build(); agent.sync()
            self.assertTrue(view()["can_update"])
            self.assertEqual(self.req("POST", "/api/nodes/update", {}, cookie)[:2], (200, {"count": 1}))
            self.assertEqual(self.req("POST", "/api/nodes/1/update", {}, cookie)[0], 409)  # already on its way
            self.assertTrue(agent.sync()); self.assertEqual(view()["update"]["state"], "go")
        # success
        systemctl(); start()
        self.assertIn("update/old/cdn_agent.py swap", (root / "unit").read_text())
        self.assertEqual((root / "var/lib/cdn-node/update/old/cdn_agent.py").read_text(), (home / "cdn_agent.py").read_text())
        r = run_swap(); self.assertEqual(r.returncode, 0, r.stderr + (root / "out").read_text())
        self.assertEqual((home / "cdn_agent.py").read_text(), (ROOT / "cdn_agent.py").read_text(), (root / "out").read_text())
        self.assertEqual(A.read_json(A.UPDATE + "/status.json")["state"], "done")
        agent.build = build(); agent.sync()
        self.assertEqual(view()["update"]["state"], "done"); self.assertFalse(view()["old"])
        self.assertFalse(os.path.exists(A.UPDATE + "/plan.json"))
        # the new version crashes, then: it runs but never reaches the panel, then: it cannot write the nginx configuration
        for how, why in ((dict(show="1", start="false"), "没有正常启动"), (dict(start="true"), "没能和面板同步"), (None, "不能更新 Nginx 配置")):
            with self.subTest(why=why):
                systemctl(**(how or {})); start(); (root / "calls").unlink(missing_ok=True)
                if how is None:
                    self.panel.save_site({**SITE, "domain": "b.example.com"}, "t"); (TMP / "reject").touch()
                r = run_swap(); self.assertEqual(r.returncode, 0, r.stderr)
                self.assertTrue((home / "cdn_agent.py").read_text().endswith("# old\n"))
                self.assertEqual([x for x in (root / "calls").read_text().splitlines() if x == "restart cdn-node"], ["restart cdn-node"] * 2)
                (TMP / "reject").unlink(missing_ok=True); agent.sync()
                self.assertEqual(view()["update"]["state"], "failed"); self.assertIn(why, view()["update"]["message"]); self.assertIn("已恢复旧版", view()["update"]["message"])
                self.assertNotIn("update", self.panel.sync(agent.cfg["token"], {"stats": {}}))  # not tried again by itself
        # a changed file on the way, or no systemd-run: nothing is touched
        real = P.STATIC["/cdn_agent.py"]
        P.STATIC["/cdn_agent.py"] = ("cdn_common.py", "text/plain")
        try: start()
        finally: P.STATIC["/cdn_agent.py"] = real
        agent.sync(); self.assertIn("不一致", view()["update"]["message"]); self.assertTrue((home / "cdn_agent.py").read_text().endswith("# old\n"))
        tool("systemd-run", "echo nope; exit 1\n"); start(); agent.sync(); self.assertIn("nope", view()["update"]["message"])

    def test_update_order(self):
        """One machine at a time, the main one last, and a failure stops the rest."""
        tokens = []
        for i in (1, 2, 3, 4):
            _, a = self.node(f"n{i}", f"192.0.2.{i}"); tokens.append(a.cfg["token"])
        old = {"stats": {"build": "x", "version": "1.0"}}
        sync = lambda i, **b: self.panel.sync(tokens[i - 1], {**old, **b}).get("update")
        state = lambda: [n["update"].get("state") for n in sorted(self.panel.nodes_view(), key=lambda n: n["id"])]
        for i in (1, 2, 3): sync(i)
        self.panel.sync(tokens[3], {"stats": {}})  # too old to update itself
        self.assertEqual([n["can_update"] for n in sorted(self.panel.nodes_view(), key=lambda n: n["id"])], [True, True, True, False])
        self.assertEqual(self.panel.update_nodes("t"), {"count": 3})
        with self.assertRaises(P.ApiError): self.panel.update_nodes("t", 4)
        self.assertIsNone(sync(1)); self.assertIsNone(sync(3))
        job = sync(2); self.assertEqual(job["build"], P.node_build()); self.assertEqual(sync(2)["id"], job["id"])
        self.assertIsNone(sync(3)); self.assertEqual(state(), ["wait", "go", "wait", None])
        self.assertIsNone(sync(2, update={"id": "other", "state": "failed"} | {"id": job["id"], "state": "done"}))
        self.assertIsNone(sync(1)); self.store.run("UPDATE nodes SET last_seen=0 WHERE id=3")
        self.assertIsNotNone(sync(1))  # 3 is offline and does not hold up the others
        self.assertIsNone(sync(3)); self.panel.sync(tokens[0], {"stats": {"build": P.node_build(), "version": C.VERSION}})
        self.assertIsNotNone(sync(3)); self.assertEqual(state(), ["done", "done", "go", None])
        self.assertEqual(self.panel.update_nodes("t"), {"count": 1})  # 2 still reports the old program
        up = json.loads(self.store.one("SELECT upd FROM nodes WHERE id=3")["upd"]); self.store.run("UPDATE nodes SET upd=? WHERE id=3", json.dumps({**up, "at": P.now() - 601}))
        self.assertEqual(state(), ["done", "failed", "failed", None])
        self.assertIn("n3", self.panel.nodes_view()[1]["update"]["message"])

    def test_panel_update(self):
        up, cookie = self.panel.updater, self.login()
        P.UPDATES = str(self.root / "u"); os.makedirs(P.UPDATES); self.addCleanup(up.__class__.status.__globals__.update, UPDATES="/var/lib/cdn-panel-update")
        answers = {"VERSION": "9.0.0", "main": "a" * 40}
        def fetch(url, accept=""):
            got = answers[url.rsplit("/", 1)[1]]
            if isinstance(got, Exception): raise got
            return got
        up.fetch = fetch
        post = lambda **b: self.req("POST", "/api/update", {"password": "correct horse 1", "nodes": True, **b}, cookie)
        view = lambda: (setattr(up, "latest", {"at": 0}), self.req("GET", "/api/update", None, cookie)[1])[1]
        self.assertEqual(self.req("GET", "/api/update")[0], 401); self.assertEqual(self.req("POST", "/api/update", {})[0], 401)
        self.assertEqual(post(password="no")[0], 403)
        self.assertFalse(view()["ready"]); self.assertEqual(post()[0], 409); self.assertFalse(os.path.exists(up.request))
        (Path(P.UPDATES) / "ready").touch()
        self.assertTrue(view()["available"])
        self.assertEqual(post()[0], 200); self.assertEqual(os.path.getsize(up.request), 0); self.assertEqual(view()["state"], "wait"); self.assertEqual(post()[0], 409)
        self.assertEqual(self.store.get("update_nodes"), "1")
        os.utime(up.request, (1, 1)); self.assertEqual(view()["state"], "failed"); self.assertFalse(os.path.exists(up.request))
        status = Path(P.UPDATES) / "status.json"
        for text, want in (('{"state":"applying","message":"m","at":%d}' % P.now(), "applying"), ('{"state":"applying","at":1}', "failed"), ('{"state":"done","at":1}', "done"), ("[]", ""), ("{", ""), ('{"state":"evil","at":1}', "")):
            status.write_text(text); self.assertEqual(view()["state"], want, text)
        answers["VERSION"] = "0.9"; v = view(); self.assertTrue(v["older"]); self.assertFalse(v["available"]); self.assertIn("还旧", post()[1]["error"])
        answers["VERSION"] = C.VERSION; self.assertFalse(view()["available"])
        answers["main"] = P.urllib.error.HTTPError("u", 404, "", {}, None); self.assertIn("私有", view()["latest"]["error"]); self.assertEqual(post()[0], 409)
        answers["main"] = "<html>"; self.assertIn("error", view()["latest"]); answers["main"] = OSError("refused"); self.assertIn("连不上", view()["latest"]["error"])
        self.assertFalse(os.path.exists(up.request))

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

    def test_shell(self):
        """The page is kept by a service worker, and an open page learns that the panel was updated."""
        ck = self.login(); s, data, h = self.req("GET", "/sw.js", Accept_Encoding="gzip")
        self.assertEqual((s, h["Cache-Control"]), (200, "no-store")); self.assertIn("javascript", h["Content-Type"])
        build = lambda: re.search(r'data-build="(\w+)"', self.req("GET", "/")[1].decode())[1]
        one = build(); self.assertEqual(self.req("GET", "/api/overview?range=24h", cookie=ck)[1]["build"], one)
        files = P.Files(); self.assertEqual(files.build(), one)
        self.assertIn("X-CDN-Panel", (ROOT / "web/app.js").read_text()); self.assertNotIn("/api", re.sub(r"//.*|/\*.*?\*/", "", (ROOT / "web/sw.js").read_text(), flags=re.S))
        asked = []; up = self.panel.updater if hasattr(self.panel, "updater") else None
        if up and hasattr(up, "ask"): up.ask = lambda *a: asked.append(1)
        self.req("GET", "/api/overview?range=24h", cookie=ck); self.assertFalse(asked)

    def test_wp_pages(self):
        ck = self.login(); self.panel.save_site(SITE, "t"); url = "/api/sites/a.example.com"
        off = C.render_site(SITE, True); self.assertNotIn("cdn_wp", off)
        for v in (-1, 61, 7200, "x", True): self.assertEqual(self.req("PUT", url, {"options": {"wp_page": v}}, ck)[0], 400, v)
        self.assertEqual(self.req("PUT", url, {"options": {"wp_page": 600}}, ck)[0], 200)
        on = C.render_site(self.panel.site("a.example.com"), True); part = on[on.index(C.WP_PAGE):]
        for x in ("proxy_cache_valid 200 600s;", "proxy_cache_background_update on;", '"w${cdn_phone}1|$host$request_uri"', "proxy_cache_bypass $cdn_wp_own $cdn_wp_args $http_authorization;", "proxy_no_cache $cdn_wp_vary $cdn_wp_own $cdn_wp_args $http_authorization;"): self.assertIn(x, part)
        self.assertLess(on.index("^/wp-(content"), on.index(C.WP_PAGE)); self.assertEqual(on.count("{") - on.count("}"), off.count("{") - off.count("}"))
        self.assertIn("X-Cache DEV", C.render_site({**self.panel.site("a.example.com"), "options": {"wp_page": 600, "dev_until": 2**39}}, True).split(C.WP_PAGE)[1])
        for m in ("$cdn_wp_own", "$cdn_wp_args", "$cdn_phone", "$cdn_wp_vary"): self.assertEqual(C.http_conf().count(f" {m} {{"), 1)
        page = lambda p: bool(re.search(C.WP_PAGE, p))
        for p in ("/", "/hello/", "/2026/12/a", "/关于/", "/index.php/2026/a/", "/a/page.html", "/v1.2/", "/feedback/", "/cartoon/", "/user-guide/"): self.assertTrue(page(p), p)
        for p in ("/wp-admin/", "/wp-login.php", "/x/wp-json/a", "/xmlrpc.php", "/cart/", "/cart", "/my-account/o/", "/feed/", "/a/feed", "/s.xml", "/.well-known/x", "/a/.env", "/wp-content/u/a.mp4", "/index.php/a.json"): self.assertFalse(page(p), p)

    def test_wp_clears_itself(self):
        """Saving in the back office clears the pages; strangers and the noise of an open editor do not."""
        self.panel.save_site(SITE, "t"); self.panel.save_site({**SITE, "domain": "b.example.com"}, "t"); self.panel.save_site({"options": {"wp_page": 300}}, "t", "a.example.com")
        def go(method, path, status, ip="203.0.113.5", query="", domain="a.example.com"):
            self.store.run("DELETE FROM jobs"); self.panel._requests(1, [[time.time(), domain, ip, method, path, query, status, 10, 1, "", "", "Mozilla/5.0", "", 0, "HTTP/2.0"]], {"a.example.com", "b.example.com"})
            return [j["kind"] for j in self.store.all("SELECT * FROM jobs")]
        yes = ["pages", "fresh"]
        for m, p, s, q in (("POST", "/wp-json/wp/v2/posts/12", 200, "_locale=user"), ("POST", "/blog/wp-json/wp/v2/pages", 201, ""), ("PUT", "/wp-json/wp/v2/global-styles/9", 200, ""), ("DELETE", "/wp-json/wp/v2/posts/12", 200, ""),
                           ("POST", "/index.php", 200, "rest_route=/wp/v2/posts/12&_locale=user"), ("POST", "/wp-json/wc/v3/products/4", 200, "")): self.assertEqual(go(m, p, s, query=q), yes, p + q)
        for m, p, s, q in (("POST", "/wp-json/wp/v2/posts/12", 401, ""), ("GET", "/wp-json/wp/v2/posts/12", 200, ""), ("POST", "/wp-json/wp/v2/posts/12/autosaves", 200, "_locale=user"), ("POST", "/index.php", 200, "rest_route=/wp/v2/posts/12/autosaves&x=1"),
                           ("POST", "/wp-json/wp/v2/users/me", 200, ""), ("POST", "/wp-json/wp/v2/media", 201, ""), ("POST", "/xmlrpc.php", 200, ""), ("POST", "/wp-comments-post.php", 302, "")): self.assertEqual(go(m, p, s, query=q), [], p + q)
        # a form is answered with 302 for strangers too
        self.assertEqual(go("POST", "/wp-admin/post.php", 302), []); self.assertEqual(go("GET", "/wp-admin/post.php", 302, query="post=1&action=trash"), [])
        go("GET", "/wp-admin/", 302); self.assertEqual(go("POST", "/wp-admin/post.php", 302), [])
        go("GET", "/wp-admin/edit.php", 200)
        self.assertEqual(go("POST", "/wp-admin/post.php", 302), yes); self.assertEqual(go("GET", "/wp-admin/post.php", 302, query="post=1&action=trash&_wpnonce=***"), yes)
        self.assertEqual(go("POST", "/wp-admin/post.php", 302, ip="203.0.113.6"), []); self.assertEqual(go("POST", "/wp-admin/admin-ajax.php", 200), [])
        go("GET", "/wp-admin/customize.php", 200); self.assertEqual(go("POST", "/wp-admin/admin-ajax.php", 200), yes)
        self.assertEqual(go("POST", "/wp-json/wp/v2/posts/12", 200, domain="b.example.com"), [])  # not switched on there

    def test_wp_job_on_the_node(self):
        ck = self.login(); self.panel.save_site(SITE, "t"); self.panel.save_site({"options": {"wp_page": 300}}, "t", "a.example.com"); r1, n1 = self.node("one", "192.0.2.1"); n1.issuer.request = lambda d: None
        A.CACHE = str(r1 / "cache")
        def put(name, key):
            f = Path(A.CACHE) / "a" / name; f.parent.mkdir(parents=True, exist_ok=True); f.write_bytes(b"\x05\0\0\xff\nKEY: " + key.encode() + b"\nHTTP/1.1 200 OK\r\n\r\nbody"); return f
        keep = [put("1", "v1|a.example.com/a.css"), put("2", "w1|b.example.com/"), put("3", "v1|a.example.com/page/")]; gone = [put("4", "w1|a.example.com/"), put("5", "wm1|a.example.com/x/"), put("6", "w3|a.example.com/?p=1")]
        with self.panel.s.reader() as read: self.assertEqual(P.cdn_speed.share(read, "a.example.com"), {"n": 0, "h": 0})
        job = lambda: self.store.run("INSERT INTO jobs(ts,domain,kind,paths,done) VALUES(?,?,'pages','[]','{}')", P.now(), "a.example.com")
        real = P.WP_JOBS
        try:
            P.WP_JOBS = (99, 0, 0); job(); n1.sync(); n1.sync(); self.assertFalse(n1.jobs.queue)  # an older program would never answer
            self.assertEqual(self.req("GET", "/api/sites/a.example.com/jobs", cookie=ck)[1][0]["waiting"], []); self.assertEqual(self.req("GET", "/api/sites/a.example.com/wp", cookie=ck)[1]["old"], ["one"])
            P.WP_JOBS = (1, 0, 0); n1.sync()
        finally: P.WP_JOBS = real
        while n1.jobs.step(): pass
        self.assertTrue(all(f.exists() for f in keep)); self.assertFalse(any(f.exists() for f in gone))

    def test_wp_fetched_again(self):
        """After clearing, the nodes that visitors use fetch the start page and the most read ones."""
        ck = self.login(); self.panel.save_site(SITE, "t"); host = "a.example.com"; self.req("POST", f"/api/sites/{host}/purge", {}, ck)
        fresh = lambda: [json.loads(j["paths"]) for j in self.store.all("SELECT * FROM jobs WHERE kind='fresh' ORDER BY id")]
        self.assertEqual(fresh(), [])  # not switched on
        self.panel.save_site({"options": {"wp_page": 300}}, "t", host); r1, n1 = self.node("one", "192.0.2.1"); r2, n2 = self.node("two", "192.0.2.2")
        row = lambda path, status=200, ua="Mozilla/5.0 (X11) Chrome/131.0", query="", ip="203.0.113.5": [time.time() - 60, host, ip, "GET", path, query, status, 10, 1, "", "", ua, "", 0, "HTTP/2.0"]
        rows = [row("/top/")] * 3 + [row("/%E5%85%B3/")] * 2 + [row("/"), row("/x/", query="s=1"), row("/gone/", 404), row("/moved/", 301), row("/cart/"), row("/wp-admin/"), row("/bot/", ua="curl/8.0", ip="203.0.113.9")] + [row(f"/p{i:02}/") for i in range(20)]
        self.panel._requests(1, rows, {host}); self.store.run("DELETE FROM jobs")
        for _ in range(2): self.req("POST", f"/api/sites/{host}/purge", {}, ck)
        self.assertEqual(fresh(), [["/", "/top/", "/%E5%85%B3/"] + [f"/p{i:02}/" for i in range(7)]])
        real, asked = A.warm, []
        def run(n): n.sync(); n.sync(); q = [j["kind"] for j in n.jobs.queue]; n.jobs.queue.clear(); n.jobs.seen.clear(); return q
        wait = lambda: next(j["waiting"] for j in self.req("GET", f"/api/sites/{host}/jobs", cookie=ck)[1] if j["kind"] == "fresh")
        self.panel.dns.result = {host: ["192.0.2.2"]}; self.assertEqual((run(n1), run(n2), wait()), ([], ["fresh"], ["two"]))
        self.panel.dns.result = {host: ["104.16.0.1"]}; self.assertEqual((run(n1), run(n2), wait()), (["fresh"], ["fresh"], ["one", "two"]))
        self.store.run("UPDATE jobs SET ts=ts-7200"); self.store.run("UPDATE nodes SET created=created-9000"); self.assertEqual((run(n2), wait()), ([], [])); self.store.run("UPDATE jobs SET ts=ts+7200")
        real_v, P.WP_FRESH = P.WP_FRESH, (99, 0, 0)
        try: self.assertEqual((run(n2), wait()), ([], []))
        finally: P.WP_FRESH = real_v
        try:
            A.warm = lambda job: asked.append(job["paths"]) or {"n": 10}
            n2.sync(); n2.sync()
            while n2.jobs.step(): pass
            n2.sync()
        finally: A.warm = real
        self.assertEqual((len(asked), wait()), (1, ["one"]))

    def test_old_pages_leave(self):
        self.panel.save_site(SITE, "t"); self.panel.save_site({"options": {"wp_page": 300}}, "t", "a.example.com"); r1, n1 = self.node("one", "192.0.2.1"); n1.sync(); A.CACHE = str(r1 / "cache")
        def put(name, key, age):
            f = Path(A.CACHE) / name; f.parent.mkdir(parents=True, exist_ok=True); f.write_bytes(b"\x05\nKEY: " + key.encode() + b"\nHTTP/1.1 200 OK\r\n\r\n"); os.utime(f, (time.time() - age,) * 2); return f
        late = C.WP_OLD + 400; keep = [put("1", "w1|a.example.com/", late - 200), put("2", "v1|a.example.com/a.css", late), put("3", "w1|b.example.com/", late)]; old = put("4", "wm1|a.example.com/x/", late)
        for code, want in ((0, {}), (502, {}), (404, {"a.example.com": 300}), (200, {"a.example.com": 300})):
            n1.health.result = {"a.example.com": {"code": code}}; self.assertEqual(n1.jobs.kept(), want)
        self.assertEqual((A.drop_old({}), A.drop_old(n1.jobs.kept()), old.exists(), [f.exists() for f in keep]), (0, 1, False, [True] * 3))

    def test_speed(self):
        ck = self.login(); self.panel.save_site(SITE, "t"); self.panel.add_node({"name": "one", "ip": "192.0.2.1"}, "t"); url = "/api/sites/a.example.com/speed"
        row = lambda path, ms, cache="", ua="Mozilla/5.0 (X11) Chrome/131.0", status=200, ago=60, act="", blocked=0: [time.time() - ago, "a.example.com", "203.0.113.5", "GET", path, "", status, 1000, ms, cache, "", ua, act, blocked, "HTTP/2.0"]
        rows = [row("/", i * 10, "HIT") for i in range(1, 9)] + [row("/slow/", 1000 + i, "MISS") for i in range(6)] + [row("/rare/", 90000)] + [row("/", 5, ua="curl/8.0"), row("/x", 7, status=500), row("/ws", 99999, status=101), row("/.env", 1, act="waf-file", blocked=1, status=403)]
        rows += [row("/a.css", 3, "HIT") for _ in range(5)] + [row("/api/x", 400) for _ in range(5)]
        self.panel._requests(1, rows, {"a.example.com"})
        r = self.req("GET", url + "?range=24h&kind=page", cookie=ck)[1]
        self.assertEqual((r["n"], r["mid"], r["slow"], r["hits"], r["hit"], r["miss"]), (15, 80, 1005, 8, 40, 1003))
        self.assertEqual([(p["path"], p["n"], p["mid"]) for p in r["paths"]], [("/slow/", 6, 1002), ("/", 8, 40)]); self.assertEqual([(n["node"], n["n"]) for n in r["nodes"]], [("one", 15)])
        self.assertEqual((len(r["series"]), sum(s["n"] for s in r["series"])), (24, 15)); last = [s for s in r["series"] if s["n"]][-1]; self.assertGreaterEqual(last["b"], 0)
        f = self.req("GET", url + "?range=7d&kind=file", cookie=ck)[1]; self.assertEqual([p["path"] for p in f["paths"]], ["/api/x", "/a.css"]); self.assertIn(len(f["series"]), (7, 8)); self.assertEqual(sum(s["n"] for s in f["series"]), f["n"])
        self.assertEqual(self.req("GET", url + "?range=1y", cookie=ck)[0], 400); self.assertEqual(self.req("GET", url + "?kind=x", cookie=ck)[0], 400); self.assertEqual(self.req("GET", url)[0], 401); self.assertEqual(self.req("GET", "/api/sites/none.example.com/speed", cookie=ck)[0], 404)
        self.panel.save_site({**SITE, "domain": "b.example.com"}, "t"); e = self.req("GET", "/api/sites/b.example.com/speed", cookie=ck)[1]; self.assertEqual((e["n"], e["mid"], e["paths"], e["nodes"]), (0, None, [], []))

    def test_history(self):
        ck = self.login(); self.panel.save_site(SITE, "t"); url = "/api/sites/a.example.com"; put = lambda b: self.req("PUT", url, b, ck)[0]; site = lambda: self.panel.site("a.example.com")
        look = lambda: self.req("GET", url + "/history", cookie=ck)[1]; undo = lambda n: self.req("POST", url + "/undo", {"id": n}, ck)[0]
        self.assertEqual(look(), []); first = site()
        put({"options": {"waf": "block", "req_headers": [{"name": "X-Key", "value": "very-secret"}]}}); put({"cache_days": 9, "origin_host": "198.51.100.6"}); put({"cache_days": 9})
        self.req("POST", url + "/dev", {"on": True}, ck); self.req("POST", url + "/purge", {}, ck)
        rows = look(); self.assertEqual([[c["name"] for c in r["changes"]] for r in rows], [["源站地址", "缓存天数"], ["WAF 防火墙", "请求头"]])
        self.assertEqual(rows[0]["changes"][1], {"name": "缓存天数", "from": "7 天", "to": "9 天"}); self.assertEqual(rows[1]["changes"][0], {"name": "WAF 防火墙", "from": "只记录", "to": "拦截"}); self.assertNotIn("very-secret", json.dumps(rows))
        self.assertIn("缓存天数", self.store.one("SELECT text FROM events WHERE text LIKE '修改域名%缓存%' ORDER BY id DESC")["text"])
        version = site()["cache_version"]; self.assertEqual(undo(rows[1]["id"]), 200); now = site()
        self.assertEqual((now["cache_days"], now["origin_host"], now["options"]["waf"], now["options"]["req_headers"]), (7, first["origin_host"], "log", []))
        self.assertEqual(now["cache_version"], version); self.assertGreater(now["options"]["dev_until"], time.time())  # going back does not bring old files back
        self.assertEqual(undo(look()[0]["id"]), 200); self.assertEqual((site()["cache_days"], site()["options"]["waf"], site()["options"]["req_headers"][0]["value"]), (9, "block", "very-secret"))
        self.panel.save_site({**SITE, "domain": "b.example.com"}, "t"); self.assertEqual(self.req("POST", "/api/sites/b.example.com/undo", {"id": rows[0]["id"]}, ck)[0], 404)
        for b in ({}, {"id": 0}, {"id": "x"}, {"id": 999}): self.assertIn(self.req("POST", url + "/undo", b, ck)[0], (400, 404))
        self.assertEqual(self.req("POST", "/api/batch", {"domains": ["a.example.com", "b.example.com"], "action": "set", "set": {"login_limit": 5}}, ck)[0], 200)
        self.assertEqual([look()[0]["changes"], self.req("GET", "/api/sites/b.example.com/history", cookie=ck)[1][0]["changes"]], [[{"name": "每分钟登录次数", "from": "不限制", "to": "5"}]] * 2)
        for i in range(35): self.panel.save_site({"cache_days": 10 + i}, "t", "a.example.com")
        self.assertEqual(len(look()), 30); self.panel.delete_site("a.example.com", "t"); self.assertEqual(self.store.one("SELECT count(*) n FROM history WHERE domain='a.example.com'")["n"], 0)

if __name__ == "__main__":
    unittest.main()
