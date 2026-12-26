"""Caching of WordPress pages with a real nginx and a stand-in for the origin. Needs nginx and openssl, uses high ports only.

    python3 tests/cache_test.py
"""
import http.client
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import cdn_agent as A
import cdn_common as C

HOST, TLS, ORIGIN = "blog.example.com", 19443, 19480
PC, PHONE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0", "Mozilla/5.0 (Linux; Android 14) Chrome/131.0 Mobile"
seen, down, slow, gone = [], threading.Event(), threading.Event(), threading.Event()


class Blog(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if down.is_set():  # connections that nginx kept open die as well
            self.close_connection = True
            return
        size = int(self.headers.get("Content-Length") or 0)
        sent = self.rfile.read(size).decode()
        seen.append((self.command, self.path))
        if slow.is_set():
            time.sleep(2)
        who = "member" if "logged_in" in (self.headers.get("Cookie") or "") else "guest"
        body = f"{len(seen)} {who} {'phone' if 'Mobile' in self.headers['User-Agent'] else 'pc'} {sent}".encode()
        path = self.path.split("?")[0]
        code = 404 if path == "/gone/" or gone.is_set() and path == "/hello-2/" else 206 if self.headers.get("Range") else 200
        self.send_response(code)
        self.send_header("Content-Type", "text/css" if path.endswith(".css") else "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        for name, value in {"/first/": [("Set-Cookie", "PHPSESSID=1")], "/private/": [("Cache-Control", "no-cache, must-revalidate, max-age=0")],
                            "/lang/": [("Vary", "Accept-Language")]}.get(path, [("Vary", "Accept-Encoding" if path.endswith(".css") else "Accept-Encoding, Cookie")]):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body if self.command != "HEAD" else b"")

    do_POST = do_HEAD = do_GET

    def log_message(self, *a):
        pass


def ask(path, ua=PC, method="GET", body=None, **headers):
    """-> (status, X-Cache, body)"""
    conn = http.client.HTTPSConnection("127.0.0.1", TLS, timeout=20, context=ssl._create_unverified_context())
    conn.putrequest(method, path, skip_host=True)
    for k, v in {"Host": HOST, "User-Agent": ua, "Content-Length": str(len(body or "")), **headers}.items():
        conn.putheader(k, v)
    conn.endheaders((body or "").encode())
    r = conn.getresponse()
    out = r.status, r.getheader("X-Cache"), r.read().decode()
    conn.close()
    return out


def same(got, want, what):
    if got != want:
        sys.exit(f"FAILED {what}: got {got!r}, want {want!r}")
    print("ok  ", what)


def two(path, **k):
    """What the cache says to the first and to the second request"""
    return ask(path, **k)[1], ask(path, **k)[1]


def main():
    d = tempfile.mkdtemp(prefix="cdn-cache-")
    os.chmod(d, 0o755)
    for x in ("tmp", "cache", f"certs/{HOST}"):
        os.makedirs(f"{d}/{x}")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", f"/CN={HOST}", "-keyout", f"{d}/certs/{HOST}/privkey.pem",
                    "-out", f"{d}/certs/{HOST}/fullchain.pem"], check=True, capture_output=True)
    site = {"domain": HOST, "origin_host": "203.0.113.250", "origin_port": ORIGIN, "cache_profile": "wordpress",
            "options": {"wp_page": 60, "ignore_query": True, "guard": "off", "waf": "off", "err_page": "off"}}
    conf = C.http_conf() + "\n" + C.render_site(site, True, cert_dir=f"{d}/certs")
    conf = conf.replace("203.0.113.250", "127.0.0.1").replace("/var/cache/nginx/cdn", f"{d}/cache").replace("/var/log/nginx/cdn-stats.log", f"{d}/a.log")
    conf = re.sub(r"listen 443", f"listen 127.0.0.1:{TLS}", conf)
    conf = re.sub(r"listen 80\b", "listen 127.0.0.1:19481", conf)
    same(conf.count("proxy_cache_valid 200 60s;"), 1, "one place for pages")
    conf = conf.replace("proxy_cache_valid 200 60s;", "proxy_cache_valid 200 4s;")
    temp = "".join(f"{k}_temp_path {d}/tmp; " for k in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    user = "user root; " if os.getuid() == 0 else ""
    Path(d, "n.conf").write_text(f"{user}worker_processes 1; pid {d}/pid; error_log {d}/e.log info; daemon off; events {{ worker_connections 512; }}\nhttp {{ access_log off; {temp}\n{conf}\n}}")
    origin = ThreadingHTTPServer(("127.0.0.1", ORIGIN), Blog)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    nginx = subprocess.Popen(["nginx", "-p", d, "-c", f"{d}/n.conf"])
    try:
        for _ in range(50):
            time.sleep(.1)
            try:
                ask("/warm-up.txt")
                break
            except OSError:
                if nginx.poll() is not None:
                    sys.exit("nginx did not start: " + Path(d, "e.log").read_text())
        same(two("/"), ("MISS", "HIT"), "the start page is kept")
        same(ask("/", PHONE)[1:2] + (ask("/", PHONE)[2].split()[2],), ("MISS", "phone"), "phones get a page of their own")
        code, state, text = ask("/", Cookie="wordpress_logged_in_x=1")
        same((state, text.split()[1]), ("BYPASS", "member"), "whoever is signed in gets the origin")
        same(ask("/")[2].split()[1:], ["guest", "pc"], "and that answer is not kept for others")
        same(ask("/", Cookie="woocommerce_items_in_cart=1")[1], "BYPASS", "so does a filled cart")
        same(ask("/", Authorization="Basic eDp4")[1], "BYPASS", "and a password in the request")
        same(ask("/", Cookie="_ga=GA1.2.3")[1], "HIT", "cookies of statistics do not matter")
        for path in ("/hello/", "/2026/12/a-post/", "/%E5%85%B3%E4%BA%8E/", "/index.php/2026/a/", "/old/page.html", "/?p=12", "/?cat=3&paged=2", "/v1.2/"):
            same(two(path), ("MISS", "HIT"), "kept: " + path)
        same(ask("/?p=13")[1], "MISS", "another number is another page, even where parameters of files are ignored")
        for path in ("/?s=word", "/?preview=true", "/?p=12&preview=true", "/?rest_route=/wp/v2/posts", "/?add-to-cart=3", "/hello/?utm_source=x"):
            same(two(path), ("BYPASS", "BYPASS"), "always asked for: " + path)
        for path in ("/wp-admin/", "/wp-admin/post.php", "/wp-login.php", "/wp-json/wp/v2/posts", "/blog/wp-json/", "/xmlrpc.php", "/wp-cron.php", "/cart/", "/my-account/orders/", "/feed/", "/hello/feed/",
                     "/sitemap.xml", "/robots.txt", "/.well-known/x", "/wp-content/uploads/a.mp4"):
            same(two(path), (None, None), "not touched: " + path)
        for path in ("/first/", "/private/", "/lang/", "/gone/"):
            same(two(path), ("MISS", "MISS"), "the origin's answer forbids it: " + path)
        n = len(seen)
        code, _, text = ask("/", method="POST", body="a=1")
        same((code, text.split()[-1], len(seen) - n), (200, "a=1", 1), "forms arrive")
        same(ask("/", method="HEAD")[0], 200, "HEAD")
        same(ask("/wp-content/uploads/a.mp4", Range="bytes=0-9")[0], 206, "parts of a film")

        same(two("/wp-content/a.css"), ("MISS", "HIT"), "files are kept as before")
        same(two("/hello-2/"), ("MISS", "HIT"), "a page before clearing")
        A.CACHE = f"{d}/cache"
        done = A.purge([{"id": 7, "domain": HOST, "kind": "pages", "paths": []}, {"id": 8, "domain": "other.example.com", "kind": "pages", "paths": []}])
        same((done[7]["n"] > 10, done[8]["n"]), (True, 0), "clearing the pages of one site")
        same((ask("/hello-2/")[1], ask("/", PHONE)[1], ask("/wp-content/a.css")[1]), ("MISS", "MISS", "HIT"), "pages are gone, files are not")
        A.purge([{"id": 9, "domain": HOST, "kind": "url", "paths": ["/hello-2/"]}])
        same(two("/hello-2/"), ("MISS", "HIT"), "clearing one address")
        time.sleep(6)
        slow.set()
        old, start = ask("/wp-content/a.css")[2], time.monotonic()
        n, (code, state, text) = len(seen), ask("/hello-2/")
        same((code, state, time.monotonic() - start < 1), (200, "STALE", True), "after its time a page is shown at once")
        same(ask("/hello-2/")[1:], ("UPDATING", text), "also to the next visitor, while the new one is on its way")
        time.sleep(2.5)
        code, state, new = ask("/hello-2/")
        same((state, new != text, len(seen) - n), ("HIT", True, 1), "and then the new one, fetched once")
        time.sleep(.5)
        took = [r["d"] for r in map(json.loads, Path(d, "a.log").read_text().splitlines()) if r["c"] == "STALE"]
        same((len(took), took[0] < 1), (1, True), f"the log has the time of the visitor, not of the origin: {took}")
        same(ask("/slow-one/")[1], "MISS", "a page that is not there has to be waited for")
        took = [r["d"] for r in map(json.loads, Path(d, "a.log").read_text().splitlines()) if r["u"] == "/slow-one/"]
        same(took[0] >= 2, True, f"and the log says so: {took}")
        slow.clear()

        # what the node does after clearing
        A.SETTLE = 0
        A.purge([{"id": 10, "domain": HOST, "kind": "pages", "paths": []}])
        done = A.warm({"id": 11, "domain": HOST, "kind": "fresh", "paths": ["/", "/hello-2/", "/gone/"]}, TLS)
        same(done, {"n": 2}, "fetched again, an article that is gone is no trouble")
        same([ask(p, ua)[1] for p in ("/", "/hello-2/") for ua in (PC, PHONE)], ["HIT"] * 4, "for computers and phones")

        # the newer answer may not be kept: the old page must not stay for ever
        time.sleep(6)
        gone.set()
        same([(ask("/hello-2/")[:2], time.sleep(1))[0] for _ in range(2)], [(200, "STALE")] * 2, "a page that was removed is still shown")
        same(A.drop_old({HOST: 4}), 0, "for some hours")
        for f in Path(A.CACHE).rglob("*"):
            if f.is_file():
                os.utime(f, (time.time() - C.WP_OLD - 9,) * 2)
        same((A.drop_old({}), A.drop_old({"other.example.com": 4}), A.drop_old({HOST: 4}) > 2), (0, 0, True), "then it is dropped, only where the origin works")
        same((ask("/hello-2/")[0], ask("/wp-content/a.css")[1:]), (404, ("HIT", old)), "and files stay")
        gone.clear()
        same(two("/hello-2/"), ("MISS", "HIT"), "there again")
        time.sleep(6)
        down.set()
        origin.shutdown()
        origin.server_close()
        code, state, _ = ask("/hello-2/")
        same((code, state), (200, "STALE"), "the old page while the origin is down")
        bad = [x for x in Path(d, "e.log").read_text().splitlines() if "[emerg]" in x or "[alert]" in x]
        same(bad, [], "nothing alarming in the log")
    finally:
        nginx.terminate()
        nginx.wait(10)
        shutil.rmtree(d, ignore_errors=True)
    print("ALL PASSED")


if __name__ == "__main__":
    main()
