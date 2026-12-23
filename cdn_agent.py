#!/usr/bin/env python3
"""Node agent: pulls the desired configuration from the panel, applies it to
nginx (with rollback), and reports health and traffic. Runs as root."""
import glob
import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit

import cdn_common as c

ROOT = os.environ.get("CDN_ROOT", "")
CONFIG = ROOT + "/etc/cdn-node/config.json"
CERTS = ROOT + "/etc/cdn-node/certs"
STATE = ROOT + "/var/lib/cdn-node/state.json"
SITES = ROOT + "/etc/nginx/sites-enabled"
HTTP_CONF = ROOT + "/etc/nginx/conf.d/cdn-http.conf"
LOG = ROOT + "/var/log/nginx/cdn-stats.log"
LIVE = ROOT + "/etc/letsencrypt/live"
CACHE = ROOT + "/var/cache/nginx/cdn"
MAX_ROWS = 2000  # request details sent per sync; totals are always complete
MAX_ROW_BYTES = 3 << 20
INTERVAL = 20


def log(*args):
    print(*args, flush=True)


def run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)


def read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return None


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp-{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


# ---------- traffic ----------
def collect_log(state):
    try:
        st = os.stat(LOG)
    except FileNotFoundError:
        return
    if "inode" not in state:
        state.update(inode=st.st_ino, offset=0)
    if state["inode"] != st.st_ino:
        old = LOG + ".1"
        try:
            if os.stat(old).st_ino == state["inode"]:
                read_log(old, state)
        except FileNotFoundError:
            pass
        state.update(inode=st.st_ino, offset=0)
    if st.st_size < state["offset"]:
        state["offset"] = 0
    read_log(LOG, state)


SECRET = re.compile(r"tok|key|pass|pwd|secret|auth|sig|sess|code|jwt|credential", re.I)


def split_uri(uri):
    """Values of parameters that look like credentials never leave this machine."""
    path, _, query = uri.partition("?")
    if query and SECRET.search(unquote(query)):
        query = urlencode([(k, "***" if SECRET.search(k) else v) for k, v in parse_qsl(query, keep_blank_values=True)], safe="*/:")
    return path[:400], query[:400]


def request_row(r):
    """-> what the panel stores for one request"""
    act, up = r["x"], r["o"].strip("-, ")
    status = int(r["s"])
    refused = not up and (status == 403 and (act or not r["c"].strip("-")))
    if status == 429 and not up:
        act, refused = "rate", True
    elif refused and not act:
        act = "rule"
    path, query = split_uri(r["u"])
    return [round(float(r["t"]), 3), r["h"], r["i"], r["m"][:10], path, query, status, int(r["b"]), round(float(r["d"]) * 1000),
            r["c"].strip("-"), split_uri(r["r"])[0][:300], r["a"][:300], act, int(bool(refused)), r["p"]]


def read_log(path, state):
    pending, rows = state.setdefault("pending", {}), state.setdefault("rows", [])
    with open(path, "rb") as f:
        f.seek(state["offset"])
        for line in f:
            if not line.endswith(b"\n"):
                break
            state["offset"] += len(line)
            try:
                if line.startswith(b"{"):
                    r = json.loads(line.decode("utf-8", "replace"))
                    if r["i"] == "127.0.0.1":
                        continue  # our own cache warming
                    ts, domain, status, size, cache = r["t"], r["h"], r["s"], r["b"], r["c"]
                    if len(rows) < MAX_ROWS:
                        rows.append(request_row(r))
                    else:
                        state["skipped"] = state.get("skipped", 0) + 1
                else:  # lines written before the format changed
                    ts, domain, status, size, cache = line.decode().rstrip("\n").split("|")
                key = f"{domain}|{int(float(ts)) // 3600 * 3600}"
                size, status = int(size), int(status)
            except (ValueError, KeyError, TypeError, AttributeError):
                continue
            row = pending.setdefault(key, [0, 0, 0, 0, 0, 0])
            hit = cache in ("HIT", "STALE", "UPDATING", "REVALIDATED")
            row[0] += 1
            row[1] += size
            row[2] += hit
            row[3] += size if hit else 0
            row[4] += 400 <= status < 500
            row[5] += status >= 500


def net_bytes():
    try:
        dev = next(l.split()[0] for l in open("/proc/net/route") if l.split()[1] == "00000000")
        for line in open("/proc/net/dev"):
            if line.strip().startswith(dev + ":"):
                v = line.split(":")[1].split()
                return int(v[0]), int(v[8])
    except (OSError, StopIteration, ValueError, IndexError):
        pass
    return None


def system_stats(state):
    out = {"nginx": run(["systemctl", "is-active", "nginx"])[1] == "active"}
    try:
        mem = {l.split(":")[0]: int(l.split()[1]) for l in open("/proc/meminfo")}
        out["mem_total"] = mem["MemTotal"] * 1024
        out["mem_used"] = (mem["MemTotal"] - mem["MemAvailable"]) * 1024
        out["load"] = float(open("/proc/loadavg").read().split()[0])
        out["uptime"] = int(float(open("/proc/uptime").read().split()[0]))
    except (OSError, KeyError, ValueError):
        pass
    out["cpus"] = os.cpu_count()
    disk = shutil.disk_usage("/")
    out["disk_total"], out["disk_used"] = disk.total, disk.used
    now = net_bytes()
    if now:
        last = state.get("net")
        if last:
            # a smaller counter means the machine rebooted
            delta = [n - l if n >= l else n for n, l in zip(now, last)]
            acc = state.setdefault("net_pending", {})
            row = acc.setdefault(str(int(time.time()) // 3600 * 3600), [0, 0])
            row[0] += delta[0]
            row[1] += delta[1]
        state["net"] = list(now)
    return out


# ---------- origin health ----------
def probe(site):
    """The main origin and any extra ones. The site counts as healthy while one of them answers."""
    first = probe_one(site, site["origin_host"], site["origin_port"])
    extra = site["options"]["origins"]
    if not extra:
        return first
    rows = [{"addr": f"{site['origin_host']}:{site['origin_port']}", **first}]
    rows += [{"addr": f"{x['host']}:{x['port']}", **probe_one(site, x["host"], x["port"])} for x in extra]
    best = next((r for r in rows if r["code"] and r["code"] < 500), rows[0])
    return {**{k: v for k, v in best.items() if k != "addr"}, "list": [{k: v for k, v in r.items() if k != "at"} for r in rows]}


def probe_one(site, host, port):
    start = time.monotonic()
    try:
        if site["origin_scheme"] == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=8,
                                               context=ssl._create_unverified_context())
        else:
            conn = http.client.HTTPConnection(host, port, timeout=8)
        conn.request("GET", "/", headers={"Host": site["options"]["host_header"] or site["domain"], "X-Forwarded-Proto": "https",
                                          "User-Agent": "cdn-health-check"})
        code = conn.getresponse().status
        conn.close()
        return {"code": code, "ms": int((time.monotonic() - start) * 1000), "at": int(time.time())}
    except (OSError, http.client.HTTPException) as exc:
        text = "连接超时" if isinstance(exc, TimeoutError) else (str(exc) or type(exc).__name__)
        return {"code": 0, "error": text[:120], "at": int(time.time())}


class Health(threading.Thread):
    def __init__(self, record=lambda target, row: None):
        super().__init__(daemon=True)
        self.sites, self.result, self.record = [], {}, record

    def run(self):
        while True:
            sites = list(self.sites)
            result = {}

            def one(site):
                result[site["domain"]] = probe(site)
            workers = [threading.Thread(target=one, args=(s,), daemon=True) for s in sites]
            for w in workers:
                w.start()
            for w in workers:
                w.join(60)
            self.result = dict(result)
            for d, r in self.result.items():
                ok = bool(r["code"]) and r["code"] < 500
                self.record("o:" + d, [1, int(ok), r["ms"] if ok else 0])
            for _ in range(60):
                time.sleep(1)
                if {s["domain"] for s in self.sites} != {s["domain"] for s in sites}:
                    break


# ---------- line quality ----------
def ping(ip):
    """-> [sent, received, total ms]"""
    _, out = run(["ping", "-n", "-q", "-c", "10", "-i", "0.3", "-W", "2", ip], 15)
    got, avg = re.search(r"(\d+) (?:packets )?received", out), re.search(r"= [\d.]+/([\d.]+)/", out)
    if not got:
        return None  # ping missing or not permitted: no data, not 100% loss
    n = int(got[1]) if avg else 0
    return [10, n, round(n * float(avg[1])) if n else 0]


class Quality(threading.Thread):
    """Every 5 minutes: 10 pings to each carrier address."""
    def __init__(self):
        super().__init__(daemon=True)
        self.rows, self.lock = [], threading.Lock()

    def add(self, target, row):
        if row:
            with self.lock:
                self.rows.append((f"{target}|{int(time.time()) // 3600 * 3600}", row))

    def take(self, state):
        with self.lock:
            rows, self.rows = self.rows, []
        for key, row in rows:
            old = state.setdefault("q_pending", {}).setdefault(key, [0, 0, 0])
            for i in range(3):
                old[i] += row[i]

    def run(self):
        while True:
            jobs = [threading.Thread(target=lambda t=f"{isp}/{ip}", ip=ip: self.add(t, ping(ip)), daemon=True)
                    for isp, ips in c.PING_TARGETS.items() for ip in ips]
            for j in jobs:
                j.start()
            for j in jobs:
                j.join(20)
            time.sleep(300)


# ---------- cache jobs ----------
def cache_key(path):
    """The key nginx wrote at the top of a cache file."""
    try:
        with open(path, "rb") as f:
            m = re.search(rb"\nKEY: ([^\n]*)\n", f.read(4096))
        return m[1].decode("utf-8", "replace") if m else ""
    except OSError:
        return ""


def purge(jobs):
    """Remove matching cache files. One pass over the cache covers all jobs."""
    count, wanted = {j["id"]: 0 for j in jobs}, []
    for j in jobs:
        for p in j["paths"]:
            wanted += [(j["id"], j["domain"], j["kind"], x) for x in {p, unquote(p), quote(unquote(p), safe="/~!@$&'()*+,;=:")}]
    for base, _, names in os.walk(CACHE):
        for name in names:
            path = os.path.join(base, name)
            key = cache_key(path).partition("|")[2]
            for job, domain, kind, want in wanted:
                if key.startswith(domain + "/"):
                    have = key[len(domain):]
                    if have.startswith(want) if kind == "prefix" else have == want or have.startswith(want + "?"):
                        try:
                            os.unlink(path)
                            count[job] += 1
                        except FileNotFoundError:
                            pass
                        break
    return {j["id"]: {"n": count[j["id"]]} for j in jobs}


def warm(job, port=443):
    """Fetch addresses through this machine's own nginx so that they are cached."""
    good, bad = 0, ""
    ctx = ssl._create_unverified_context()  # connects to 127.0.0.1 only
    for path in job["paths"]:
        try:
            raw = socket.create_connection(("127.0.0.1", port), 10)
            raw.settimeout(60)
            conn = http.client.HTTPConnection(job["domain"], timeout=60)
            conn.sock = ctx.wrap_socket(raw, server_hostname=job["domain"])
            conn.request("GET", quote(path, safe="/%?=&~!@$'()*+,;:"), headers={"User-Agent": "cdn-warm"})
            r = conn.getresponse()
            size = 0
            while (chunk := r.read(65536)) and size < 500 << 20:
                size += len(chunk)
            cache = r.getheader("X-Cache")
            conn.close()
            if r.status == 200 and cache not in (None, "DEV", "BYPASS"):
                good += 1
            else:
                bad = bad or f"{path} {'不在缓存范围内' if r.status == 200 else '返回 ' + str(r.status)}"
        except (OSError, http.client.HTTPException) as exc:
            bad = bad or f"{path} {exc}"
    return {"n": good, **({"error": bad[:200]} if bad else {})}


class Jobs(threading.Thread):
    """Runs cache jobs in order. A purge is repeated after a restart if its result was not delivered."""
    def __init__(self):
        super().__init__(daemon=True)
        self.queue, self.seen, self.results, self.lock, self.wake = [], set(), {}, threading.Lock(), threading.Event()

    def add(self, jobs):
        """-> True when something new was queued"""
        new = False
        with self.lock:
            for j in jobs:
                job = {"id": int(j["id"]), "domain": c.clean_domain(j["domain"]), "kind": j["kind"], "paths": [str(p) for p in j["paths"]][:100]}
                if job["id"] not in self.seen and job["kind"] in ("url", "prefix", "warm"):
                    self.seen.add(job["id"])
                    self.queue.append(job)
                    new = True
        self.wake.set()
        return new

    def step(self):
        with self.lock:
            n = next((i for i, j in enumerate(self.queue) if j["kind"] == "warm"), len(self.queue)) or min(1, len(self.queue))
            now, self.queue = self.queue[:n], self.queue[n:]
        if not now:
            return False
        done = {now[0]["id"]: warm(now[0])} if now[0]["kind"] == "warm" else purge(now)
        with self.lock:
            self.results.update(done)
        return True

    def run(self):
        while True:
            self.wake.wait()
            self.wake.clear()
            try:
                while self.step():
                    pass
            except (OSError, ValueError, KeyError) as exc:
                log("cache job failed:", exc)


# ---------- certificates ----------
def cert_info(domain):
    text = read(f"{CERTS}/{domain}/fullchain.pem")
    if not text or not read(f"{CERTS}/{domain}/privkey.pem"):
        return None
    code, out = run(["openssl", "x509", "-noout", "-enddate", "-in", f"{CERTS}/{domain}/fullchain.pem"])
    try:
        expires = int(ssl.cert_time_to_seconds(out.split("=", 1)[1].strip())) if code == 0 else 0
    except (IndexError, ValueError):
        expires = 0
    return {"fp": hashlib.sha256(text.encode()).hexdigest(), "expires": expires}


def store_cert(domain, full, key):
    """Both files are replaced; returns True when something changed."""
    base = f"{CERTS}/{c.clean_domain(domain)}"
    if read(base + "/fullchain.pem") == full and read(base + "/privkey.pem") == key:
        return False
    os.makedirs(base, mode=0o700, exist_ok=True)
    write(base + "/new.key", key, 0o600)
    write(base + "/new.pem", full, 0o600)
    try:  # a mismatched pair would stop nginx from starting
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(base + "/new.pem", base + "/new.key")
    except (ssl.SSLError, ValueError) as exc:
        log("ignored unusable certificate for", domain, exc)
        return False
    finally:
        os.unlink(base + "/new.key")
        os.unlink(base + "/new.pem")
    write(base + "/privkey.pem", key, 0o600)
    write(base + "/fullchain.pem", full, 0o600)
    return True


class Issuer:
    """Primary node only: obtains certificates with the certbot already on the machine."""
    def __init__(self):
        self.busy, self.retry_at, self.errors = set(), {}, {}

    def request(self, domains):
        for domain in domains:
            domain = c.clean_domain(domain)
            if domain in self.busy or time.time() < self.retry_at.get(domain, 0):
                continue
            if os.path.exists(f"{LIVE}/{domain}/fullchain.pem"):
                continue
            self.busy.add(domain)
            threading.Thread(target=self._issue, args=(domain,), daemon=True).start()

    def _issue(self, domain):
        os.makedirs(ROOT + "/var/www/acme", exist_ok=True)
        code, out = run(["certbot", "certonly", "-n", "--agree-tos",
                         "--register-unsafely-without-email", "--webroot", "-w", ROOT + "/var/www/acme",
                         "--cert-name", domain, "-d", domain], timeout=240)
        log("certificate", domain, "ok" if code == 0 else "failed: " + out[-400:])
        if code:
            self.retry_at[domain] = time.time() + 1800
            self.errors[domain] = "证书申请失败，30 分钟后自动重试"
        else:
            self.errors.pop(domain, None)
        self.busy.discard(domain)


# ---------- nginx ----------
def desired_files(resp):
    acme = resp.get("acme_proxy")
    files = {HTTP_CONF: c.HTTP_CONF}
    for raw in resp["sites"]:
        site = c.clean_site(raw)
        has = cert_info(site["domain"]) is not None
        files[f"{SITES}/cdn-{site['domain']}.conf"] = c.render_site(site, has, acme)
    return files


def apply_nginx(files, force_reload=False):
    """Write, test, reload. Restores the previous files if nginx rejects them."""
    managed = {p for p in glob.glob(SITES + "/cdn-*.conf") if c.MARKER in (read(p) or "")}
    changes = {}
    for path, text in files.items():
        current = read(path)
        if current == text:
            continue
        if current is not None and c.MARKER not in current:
            return f"{path} 不是由面板创建的，已停止修改"
        changes[path] = text
    for path in managed - set(files):
        changes[path] = None
    if not changes and not force_reload:
        return None
    backup = {p: (os.readlink(p) if os.path.islink(p) else None, read(p)) for p in changes}
    os.makedirs(ROOT + "/var/cache/nginx", exist_ok=True)
    for path, text in changes.items():
        if text is None:
            os.unlink(path)
        else:
            write(path, text)
    code, out = run(["nginx", "-t"])
    if code == 0:
        code, out = run(["systemctl", "reload", "nginx"])
        if code == 0:
            log("applied", len(changes), "change(s)")
            return None
    for path, (link, text) in backup.items():
        if os.path.lexists(path):
            os.unlink(path)
        if link is not None:
            os.symlink(link, path)
        elif text is not None:
            write(path, text)
    log("rejected by nginx, restored:", out[-600:])
    return "Nginx 拒绝了新配置，已恢复原配置：" + out[-300:]


# ---------- main loop ----------
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None  # never carry the node token to another address


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)


def check_url(url):
    p = urlsplit(url)
    if p.scheme != "https" and p.hostname not in ("127.0.0.1", "localhost"):
        raise SystemExit("panel url must use https")
    return url.rstrip("/")


def post(url, body, token=None):
    headers = {"Content-Type": "application/json", "User-Agent": "cdn-node"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, json.dumps(body).encode(), headers)
    with OPENER.open(req, timeout=30) as r:
        return json.loads(r.read(8 << 20))


class Agent:
    def __init__(self):
        self.cfg = json.loads(read(CONFIG))
        self.url = check_url(self.cfg["url"])
        self.state = json.loads(read(STATE) or "{}")
        self.quality = Quality()
        self.health, self.issuer, self.jobs = Health(self.quality.add), Issuer(), Jobs()
        self.domains, self.applied, self.error, self.upload = [], None, None, []
        self.reload_due = False

    def sync(self):
        s = self.state
        collect_log(s)
        stats = system_stats(s)
        self.quality.take(s)
        # a flood of very long requests must never make the report too large for the panel to accept
        while len(json.dumps(s.get("rows", []))) > MAX_ROW_BYTES:
            s["skipped"] = s.get("skipped", 0) + len(s["rows"]) // 2
            s["rows"] = s["rows"][::2]
        if not s.get("batch") and (s.get("pending") or s.get("net_pending") or s.get("q_pending")):
            s["batch"] = {"id": uuid.uuid4().hex, "sites": s.pop("pending", {}), "net": s.pop("net_pending", {}),
                          "quality": s.pop("q_pending", {}), "rows": s.pop("rows", []), "skipped": s.pop("skipped", 0)}
        write(STATE, json.dumps(s), 0o600)
        certs = {d: i for d in self.domains if (i := cert_info(d))}
        with self.jobs.lock:
            done = dict(self.jobs.results)
        body = {"jobs": done, "stats": stats, "applied": self.applied, "error": self.error, "batch": s.get("batch"),
                "health": self.health.result, "certs": certs, "cert_errors": self.issuer.errors}
        if self.upload:
            body["cert_files"] = {d: {"fullchain": read(f"{CERTS}/{d}/fullchain.pem"),
                                      "privkey": read(f"{CERTS}/{d}/privkey.pem")} for d in self.upload if d in certs}
        resp = post(self.url + "/api/node/sync", body, self.cfg["token"])
        s["batch"] = None
        with self.jobs.lock:
            for k in done:
                self.jobs.results.pop(k, None)
        self.upload = resp.get("want_certs", [])
        s["last"] = {k: v for k, v in resp.items() if k not in ("certs", "want_certs", "issue", "jobs")}
        write(STATE, json.dumps(s), 0o600)
        again = self.apply(resp) or bool(self.upload)
        return self.jobs.add(resp.get("jobs", [])) or again

    def apply(self, resp):
        primary = not resp.get("acme_proxy")
        sites = [c.clean_site(x) for x in resp["sites"]]
        self.domains = [x["domain"] for x in sites]
        changed = self.reload_due
        if primary:
            for d in self.domains:
                full, key = read(f"{LIVE}/{d}/fullchain.pem"), read(f"{LIVE}/{d}/privkey.pem")
                if full and key:
                    changed |= store_cert(d, full, key)
        else:
            for d, pair in resp.get("certs", {}).items():
                changed |= store_cert(d, pair["fullchain"], pair["privkey"])
        before = (self.applied, self.error)
        self.reload_due = changed  # stays set until nginx has really reloaded
        self.error = apply_nginx(desired_files(resp), changed)
        if not self.error:
            self.applied, self.reload_due = resp["version"], False
        self.health.sites = sites
        if primary:
            self.issuer.request(resp.get("issue", []))
        return before != (self.applied, self.error)

    def offline(self):
        """Panel unreachable: keep serving, and still pick up renewed certificates."""
        try:
            if self.state.get("last"):
                self.apply(self.state["last"])
        except (OSError, ValueError, KeyError) as exc:
            log("offline apply failed:", exc)

    def loop(self):
        self.health.start()
        self.quality.start()
        self.jobs.start()
        while True:
            again = False
            try:
                again = self.sync()
            except (OSError, urllib.error.URLError, ValueError, KeyError) as exc:
                log("sync failed:", exc)
                self.offline()
            time.sleep(1 if again else INTERVAL)


def join(url, code):
    url = check_url(url)
    for left in range(8, -1, -1):  # a new domain name may not resolve everywhere yet
        try:
            resp = post(url + "/api/node/join", {"code": code})
            break
        except urllib.error.HTTPError as exc:
            raise SystemExit(f"接入被拒绝（{exc.code}），请在面板重新生成接入命令")
        except urllib.error.URLError as exc:
            if not left or not isinstance(exc.reason, socket.gaierror):
                raise SystemExit(f"连不上面板 {url}：{exc.reason}") from None
            time.sleep(2)
    os.makedirs(os.path.dirname(CONFIG), mode=0o700, exist_ok=True)
    write(CONFIG, json.dumps({"url": url, "token": resp["token"]}), 0o600)
    log("已加入：" + resp["name"])


if __name__ == "__main__":
    os.umask(0o022)
    if len(sys.argv) == 4 and sys.argv[1] == "join":
        join(sys.argv[2], sys.argv[3])
    else:
        Agent().loop()
