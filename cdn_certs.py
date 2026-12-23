"""The certificates page: what is in use where, why one is missing, and certificates uploaded by the administrator.

Certificates are normally obtained and renewed by certbot on the primary node. Private keys are never sent to the browser.
"""
import hashlib
import json
import os
import re
import secrets
import shutil
import ssl
import tempfile
import time

import cdn_common as c

NEEDS = (1, 6, 0)  # first version of the node program that knows about uploaded certificates and requests from this page
KINDS = {"renew": "立即续期", "auto": "换回自动证书", "test": "测试续期"}
WAIT = 3600  # nobody waits longer than this for an answer from the node
BLOCK = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----[A-Za-z0-9+/=\s:,.-]*?-----END \1-----")


def version(node):
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", str(json.loads(node["stats"] or "{}").get("version")))
    return tuple(int(x) for x in m.groups()) if m else (0,)


def covers(names, domain):
    """The browser's rule: a wildcard stands for exactly one label."""
    parent = domain.partition(".")[2]
    return any(n.lower() == domain or n.startswith("*.") and "." in parent and n[2:].lower() == parent for n in names)


def meet(server, client, host):
    """A TLS handshake in memory -> what the client learned about the certificate"""
    a, b = ssl.MemoryBIO(), ssl.MemoryBIO()
    s, k = server.wrap_bio(a, b, server_side=True), client.wrap_bio(b, a, server_hostname=host)
    todo = [k, s]
    for _ in range(12):
        for x in list(todo):
            try:
                x.do_handshake()
                todo.remove(x)
            except ssl.SSLWantReadError:
                pass
        if k not in todo:
            return k.getpeercert()
    raise ssl.SSLError("no handshake")


def facts(full):
    """What everybody may know about a certificate, without its key"""
    chain = [m[0] for m in BLOCK.finditer(full or "") if "CERTIFICATE" in m[1]]
    out = {"count": len(chain), "names": [], "start": 0, "expires": 0, "issuer": "", "serial": "", "sha256": "", "pem": "\n".join(chain) + "\n"}
    if not chain:
        return out
    out["sha256"] = ":".join(re.findall("..", hashlib.sha256(ssl.PEM_cert_to_DER_cert(chain[0].strip())).hexdigest().upper()))
    with tempfile.NamedTemporaryFile("w", suffix=".pem") as f:
        f.write(chain[0] + "\n")
        f.flush()
        try:
            got = ssl._ssl._test_decode_cert(f.name)  # the only reader in the standard library that also takes expired ones
        except (AttributeError, ssl.SSLError, ValueError):
            return out
    issuer = {k: v for part in got.get("issuer", ()) for k, v in part}
    return {**out, "names": [v for k, v in got.get("subjectAltName", ()) if k == "DNS"][:100], "serial": got.get("serialNumber", ""), "start": int(ssl.cert_time_to_seconds(got["notBefore"])),
            "expires": int(ssl.cert_time_to_seconds(got["notAfter"])), "issuer": " ".join(issuer[k] for k in ("organizationName", "commonName") if k in issuer)[:80]}


def inspect(full, key, domain=None):
    """domain None: any website will do. -> {fullchain, privkey, names, start, expires, issuer, trusted, why}; raises ValueError with the reason in plain words"""
    full, key = str(full or ""), str(key or "")
    if len(full) > 40000 or len(key) > 20000:
        raise ValueError("内容太长，请确认粘贴的是证书和私钥")
    blocks = [(m[1], "\n".join(x.strip() for x in m[0].splitlines() if x.strip())) for m in BLOCK.finditer(full + "\n" + key)]
    chain = list(dict.fromkeys(text for kind, text in blocks if kind in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE")))
    keys = list(dict.fromkeys(text for kind, text in blocks if kind.endswith("PRIVATE KEY")))
    if not chain:
        raise ValueError("没有找到证书。应以 -----BEGIN CERTIFICATE----- 开头")
    if not keys:
        raise ValueError("没有找到私钥。应以 -----BEGIN PRIVATE KEY----- 或类似的一行开头")
    if len(keys) > 1:
        raise ValueError("里面有多个私钥，请只保留一个")
    if "ENCRYPTED" in keys[0]:
        raise ValueError("私钥有密码保护，请先去掉密码再上传")
    if len(chain) > 8:
        raise ValueError("里面的证书太多，请只保留这个域名的证书和中间证书")
    server, why = None, None
    box = tempfile.mkdtemp()  # only readable by the panel
    try:
        with open(os.open(f"{box}/k", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(keys[0] + "\n")
        for i in range(len(chain)):  # some providers put the certificate of the domain last
            order = [chain[i], *chain[:i], *chain[i + 1:]]
            with open(f"{box}/c", "w") as f:
                f.write("\n".join(order) + "\n")
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(f"{box}/c", f"{box}/k", password=lambda: "")
                server, chain = ctx, order
                break
            except (ssl.SSLError, ValueError) as exc:
                why = why or exc
    finally:
        shutil.rmtree(box, ignore_errors=True)
    if not server:
        said = str(why)
        raise ValueError("证书和私钥不是一对" if "MISMATCH" in said else "证书的加密强度太低，浏览器不会接受" if "TOO_SMALL" in said or "TOO_WEAK" in said else "证书或私钥的内容不完整，请重新复制")
    own = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # trusts exactly this certificate, to read what is in it
    own.check_hostname, own.verify_flags = False, own.verify_flags | ssl.VERIFY_X509_PARTIAL_CHAIN
    try:
        own.load_verify_locations(cadata=chain[0])
        got = meet(server, own, domain or "example.com")
    except ssl.SSLCertVerificationError as exc:
        raise ValueError("证书已经过期" if exc.verify_code == 10 else "证书还没有到生效时间" if exc.verify_code == 9 else "这不是网站用的证书") from None
    except (ssl.SSLError, ValueError):
        raise ValueError("读不出证书的内容") from None
    names = [v for k, v in got.get("subjectAltName", ()) if k == "DNS"]
    if not names:
        raise ValueError("证书里没有写用于哪些域名，浏览器不会接受")
    if domain and not covers(names, domain):
        raise ValueError(f"这张证书不包含 {domain}" + (f"，它用于：{'、'.join(names[:5])}" if names else ""))
    issuer = {k: v for part in got.get("issuer", ()) for k, v in part}
    out = {"fullchain": "\n".join(chain) + "\n", "privkey": keys[0] + "\n", "names": names[:50], "start": int(ssl.cert_time_to_seconds(got["notBefore"])),
           "expires": int(ssl.cert_time_to_seconds(got["notAfter"])), "issuer": " ".join(issuer[k] for k in ("organizationName", "commonName") if k in issuer)[:80], "trusted": True, "why": ""}
    public = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    public.load_default_certs()
    try:
        meet(server, public, domain or names[0].replace("*", "www"))
    except ssl.SSLError as exc:
        code = getattr(exc, "verify_code", 0)
        origin = "cloudflare" in out["issuer"].lower() and "origin" in out["issuer"].lower()
        out.update(trusted=False, why="这是 Cloudflare 源证书，只有 Cloudflare 认。只能在这个域名开着小黄云时使用，否则访客会看到不安全警告" if origin else
                   "这是自签名证书，访客会看到不安全警告" if code == 18 else
                   "缺少中间证书，或者签发它的机构不受浏览器信任，部分访客会看到不安全警告" if code in (19, 20, 21) else "浏览器可能不信任这张证书")
    return out


class Certs:
    def __init__(self, panel, error):
        self.p, self.s, self.Error = panel, panel.s, error

    # ---------- with the primary node ----------
    def own(self):
        return {r["domain"]: r for r in self.s.all("SELECT * FROM own_certs")}

    def due(self, info):
        return not info or info["expires"] - c.renew_before(info.get("start", 0), info["expires"]) < time.time()

    def pointed(self, domain, ips):
        """Certificates are asked for only once DNS really points here, to stay clear of the limits of Let's Encrypt."""
        found = self.p.dns.result.get(domain)
        return bool(found) and set(found) <= ips

    def take(self, node, results):
        """Answers of the node to what was asked on the page."""
        for number, r in results.items():
            ask = self.s.one("SELECT * FROM cert_asks WHERE id=? AND state='wait'", str(number))
            if not ask:
                continue
            good, said = bool(r.get("ok")), str(r.get("message") or "")[:300]
            if good and ask["kind"] == "auto":  # only now, so that there was a certificate all the time
                self.s.run("DELETE FROM own_certs WHERE domain=?", ask["domain"])
            self.s.run("UPDATE cert_asks SET state=?, message=?, done=? WHERE id=?", "ok" if good else "bad", said, int(time.time()), ask["id"])
            self.s.event(node["name"], f"{ask['domain']} {KINDS[ask['kind']]}{'成功' if good else '没有成功'}" + ("" if good else "：" + said[:160]))

    def waiting(self, names):
        late = int(time.time()) - WAIT
        self.s.run("UPDATE cert_asks SET state='bad', message='节点没有返回结果', done=? WHERE state='wait' AND ts<?", int(time.time()), late)
        return [{k: r[k] for k in ("id", "domain", "kind")} for r in self.s.all("SELECT * FROM cert_asks WHERE state='wait' ORDER BY ts, domain") if r["domain"] in names]

    # ---------- notes of the administrator ----------
    def notes(self):
        return json.loads(self.s.get("cert_notes") or "{}")

    def note(self, domain, text):
        notes, text = self.notes(), c.clean_words(text, 100, "备注")
        if notes.get(domain, "") != text:
            notes.pop(domain, None)
            self.s.set("cert_notes", json.dumps({**notes, **({domain: text} if text else {})}, ensure_ascii=False))

    # ---------- the page ----------
    def primary(self):
        node = self.s.one("SELECT * FROM nodes WHERE is_primary=1 AND token_hash IS NOT NULL")
        why = "还没有节点" if not node else f"主节点 {node['name']} 不在线" if not self.p.online(node) else \
            f"请先更新主节点 {node['name']} 的节点程序" if version(node) < NEEDS else ""
        return node, why

    def view(self):
        nodes = self.s.all("SELECT * FROM nodes WHERE token_hash IS NOT NULL ORDER BY is_primary DESC, id")
        ips, own, asks, now = {n["ip"] for n in self.s.all("SELECT ip FROM nodes")}, self.own(), {r["domain"]: r for r in self.s.all("SELECT * FROM cert_asks")}, int(time.time())
        have = [(n, json.loads(n["certs"] or "{}"), json.loads(n["cert_errors"] or "{}")) for n in nodes]
        rows, notes = [], self.notes()
        for s in self.s.sites():
            d = s["domain"]
            mine, ask = own.get(d), asks.get(d)
            info = json.loads(mine["info"]) if mine else next((certs[d] for _, certs, _ in have if d in certs), {})
            fp = mine["fp"] if mine else info.get("fp")
            found = self.p.dns.result.get(d)
            rows.append({"domain": d, "enabled": bool(s["enabled"]), "own": bool(mine), "note": notes.get(d, ""), "expires": info.get("expires") or 0, "start": info.get("start") or 0, "issuer": info.get("issuer", ""),
                         "names": info.get("names", []), "why": info.get("why", ""), "due": bool(info) and self.due(info),
                         "dns": "unknown" if found is None else "none" if not found else "ok" if self.pointed(d, ips) else "other",
                         "error": "" if mine else next((errors[d] for _, _, errors in have if d in errors), ""),
                         "nodes": [{"name": n["name"], "online": self.p.online(n), "state": "ok" if fp and certs.get(d, {}).get("fp") == fp else "old" if d in certs else "none"} for n, certs, _ in have],
                         "ask": {**{k: ask[k] for k in ("kind", "ts", "state", "message", "done")}, "name": KINDS[ask["kind"]]} if ask else None})
        node, why = self.primary()
        return {"now": now, "primary": node["name"] if node else "", "blocked": why, "rows": rows}

    def detail(self, domain):
        """Never the private key: only what every visitor of the site receives anyway."""
        self.p.site(domain)
        row, own = self.s.one("SELECT fullchain FROM own_certs WHERE domain=?", domain), True
        if not row:
            row, own = self.s.one("SELECT fullchain FROM certs WHERE domain=?", domain), False
        return {**facts(row["fullchain"] if row else ""), "own": own, "note": self.notes().get(domain, "")}

    def fits(self, raw):
        """Which of our domains a certificate can be used for."""
        got = inspect(raw.get("fullchain"), raw.get("privkey"))
        return {**{k: got[k] for k in ("names", "start", "expires", "issuer", "trusted", "why")},
                "fits": [{"domain": s["domain"], "own": s["domain"] in self.own()} for s in self.s.sites() if covers(got["names"], s["domain"])]}

    def spread(self, raw, actor):
        """One certificate for several domains at once: all of them or none."""
        domains = c.clean_list(raw.get("domains") or [], c.clean_domain, 200, "域名")
        if not domains:
            raise self.Error(400, "请选择用在哪些域名")
        for d in domains:
            self.p.site(d)
        names = inspect(raw.get("fullchain"), raw.get("privkey"))["names"]
        missing = [d for d in domains if not covers(names, d)]
        if missing:
            raise self.Error(400, f"这张证书不包含 {'、'.join(missing[:5])}")
        text = c.clean_words(raw.get("note"), 100, "备注")
        for d in domains:
            self.upload(d, raw, actor)
            if text:
                self.note(d, text)
        return {"count": len(domains)}

    def upload(self, domain, raw, actor):
        got = self.check(domain, raw)
        if not got["trusted"] and raw.get("anyway") is not True:
            raise self.Error(400, got["why"] + "。确实要用的话，请勾选“仍然使用”")
        _, why = self.primary()
        if why:
            raise self.Error(400, why + "，再上传证书")
        info = {k: got[k] for k in ("names", "start", "expires", "issuer", "trusted", "why")}
        self.s.run("INSERT OR REPLACE INTO own_certs(domain,fp,fullchain,privkey,info,created) VALUES(?,?,?,?,?,?)", domain, hashlib.sha256(got["fullchain"].encode()).hexdigest(), got["fullchain"], got["privkey"],
                   json.dumps(info), int(time.time()))
        # the automatic one kept here may be long expired when it is wanted again; the primary node hands in a fresh copy then
        self.s.run("DELETE FROM certs WHERE domain=?", domain)
        self.s.run("DELETE FROM cert_asks WHERE domain=?", domain)
        self.s.bump()
        self.s.event(actor, f"给 {domain} 上传证书（{got['issuer'] or '未知机构'}，{time.strftime('%Y-%m-%d', time.gmtime(got['expires'] + 28800))} 到期）")

    def check(self, domain, raw):
        self.p.site(domain)
        return inspect(raw.get("fullchain"), raw.get("privkey"), domain)

    def ask(self, domain, kind, actor):
        """domain '' with kind 'test': every automatic certificate that can be tested."""
        if kind not in KINDS:
            raise self.Error(404, "没有这个操作")
        _, why = self.primary()
        if why:
            raise self.Error(400, why)
        now, own, ips = int(time.time()), self.own(), {n["ip"] for n in self.s.all("SELECT ip FROM nodes")}
        busy = {r["domain"]: r for r in self.s.all("SELECT * FROM cert_asks")}
        if not domain:
            todo = [s["domain"] for s in self.s.sites("enabled=1") if s["domain"] not in own and self.pointed(s["domain"], ips) and busy.get(s["domain"], {}).get("state") != "wait"]
            if kind != "test" or not todo:
                raise self.Error(400, "现在没有可以测试的证书")
        else:
            site, todo, old = self.p.site(domain), [domain], busy.get(domain)
            if not site["enabled"]:
                raise self.Error(400, "这个域名已停用")
            if (kind == "auto") != (domain in own):
                raise self.Error(400, "这个域名用的就是自动证书" if kind == "auto" else "自己上传的证书不会自动续期，请上传新的证书")
            if not self.pointed(domain, ips):
                raise self.Error(400, "域名还没有只指向你的节点（或者开着 Cloudflare 小黄云），Let's Encrypt 无法验证")
            if old and old["state"] == "wait":
                raise self.Error(400, f"正在{KINDS[old['kind']]}，请等它完成")
            if kind != "test":
                if old and old["kind"] != "test" and old["state"] == "bad" and now - (old["done"] or 0) < 900:
                    raise self.Error(400, "刚刚失败过。连续失败会被 Let's Encrypt 暂停申请，请 15 分钟后再试")
                node = self.primary()[0]
                if kind == "renew" and now - json.loads(node["certs"] or "{}").get(domain, {}).get("start", 0) < 86400:
                    raise self.Error(400, "这张证书是今天刚签发的，不用续期。Let's Encrypt 每周只给同一个域名签发 5 张")
        for d in todo:
            self.s.run("INSERT OR REPLACE INTO cert_asks(domain,id,kind,ts,state,message,done) VALUES(?,?,?,?,'wait','',0)", d, secrets.token_hex(8), kind, now)
        self.s.event(actor, f"{KINDS[kind]}：{domain}" if domain else f"测试全部自动证书的续期（{len(todo)} 个域名）")
        return {"count": len(todo)}
