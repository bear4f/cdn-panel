"""Encrypted copies of the daily backup on the nodes, for the day the server with the panel is gone.

A copy: MAGIC, 16 bytes of salt, the backup encrypted with AES-256 by openssl, and an HMAC-SHA256 over everything before it.
Both keys come from the recovery code, which only the administrator keeps outside of the panel. The nodes cannot read the copies.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import threading
import time
from urllib.parse import urlsplit

import cdn_backup
import cdn_common as c

MAGIC, NEEDS = b"CDNBAK1\n", (1, 8, 0)
SEALED = 5 << 20  # the largest copy; sent as text it must fit into one request to the panel
LETTERS = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"  # no I, L, O and U, which are easy to misread
NAME = re.compile(r"\d{8}-\d{6}\.cdnbak")
WINDOW = 900


def new_code():
    text = "".join(secrets.choice(LETTERS) for _ in range(25))
    return "-".join(text[i:i + 5] for i in range(0, 25, 5))


def clean_code(raw):
    text = re.sub(r"[\s-]", "", str(raw or "").upper()).replace("O", "0").replace("I", "1").replace("L", "1")
    if len(text) != 25 or set(text) - set(LETTERS):
        raise ValueError("恢复码是 25 个字母和数字，请检查有没有抄错")
    return text


def keys(code, salt):
    both = hashlib.scrypt(clean_code(code).encode(), salt=salt, n=2**14, r=8, p=1, dklen=64)
    return both[:32], both[32:]


def aes(data, key, *more):
    """openssl gets the key from its environment, which other users of the machine cannot see, unlike its arguments."""
    try:
        done = subprocess.run(["openssl", "enc", "-aes-256-ctr", "-pbkdf2", "-iter", "1000", "-md", "sha256", "-salt", "-pass", "env:CDN_KEY", *more], input=data, capture_output=True, timeout=60,
                              env={"PATH": os.environ.get("PATH") or "/usr/bin:/bin", "CDN_KEY": key.hex()})
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("这台服务器上的 openssl 不能用，请先安装：apt install openssl") from None
    if done.returncode:
        raise ValueError("openssl 没有完成加密，请检查它的版本")
    return done.stdout


def seal(data, code):
    salt = secrets.token_bytes(16)
    key, sign = keys(code, salt)
    body = MAGIC + salt + aes(data, key)
    return body + hmac.digest(sign, body, "sha256")


def sealed(data):
    return data[:len(MAGIC)] == MAGIC


def unseal(data, code):
    if not sealed(data) or not 100 < len(data) <= SEALED:
        raise ValueError("这不是异地备份文件，或者文件已经损坏")
    key, sign = keys(code, data[len(MAGIC):len(MAGIC) + 16])
    if not hmac.compare_digest(hmac.digest(sign, data[:-32], "sha256"), data[-32:]):
        raise ValueError("恢复码不对，或者文件已经损坏")
    return aes(data[len(MAGIC) + 16:-32], key, "-d")


class Offsite:
    def __init__(self, panel):
        self.p, self.s, self.lock, self.error = panel, panel.s, threading.Lock(), ""
        self.path = os.path.join(panel.backup.dir, "offsite.cdnbak")
        self.call = None  # open for a few minutes while a new panel looks for copies: {"id", "until", "got"}

    def conf(self):
        return {"on": False, "saved": False, "code": "", **json.loads(self.s.get("offsite") or "{}")}

    def last(self):
        return json.loads(self.s.get("offsite_last") or "null")

    # ---------- settings ----------
    def start(self, actor):
        """A new code each time. Copies made with an earlier one stay on the nodes for a while and still need that one."""
        code = new_code()
        self.s.set("offsite", json.dumps({"on": True, "saved": False, "code": code}))
        self.s.set("offsite_last", "")
        self.s.event(actor, "开启异地备份，生成新的恢复码")
        self.refresh(again=True)
        return code

    def noted(self):
        conf = self.conf()
        if conf["on"]:
            self.s.set("offsite", json.dumps({**conf, "saved": True}))

    def stop(self, actor):
        self.s.set("offsite", "")
        self.s.set("offsite_last", "")
        self.error = ""
        if os.path.exists(self.path):
            os.unlink(self.path)
        self.s.event(actor, "关闭异地备份")

    # ---------- today's copy ----------
    def refresh(self, again=False):
        """`again`: with a fresh backup, which then knows the new code as well. Otherwise seals the newest backup, if that has not been done yet."""
        with self.lock:
            conf, last = self.conf(), self.last()
            if not conf["on"]:
                return
            files = [f for f in self.p.backup.files() if f["kind"] != "before"]
            try:
                if again or not files:
                    files = [{"name": self.p.backup.make("hand" if again else "auto")}]
                if last and last["from"] == files[0]["name"] and os.path.exists(self.path):
                    return
                data = self.p.backup.read(files[0]["name"])
                box = seal(data, conf["code"])
                if len(box) > SEALED:
                    raise ValueError("备份太大，不能存到节点")
                if unseal(box, conf["code"]) != data:
                    raise ValueError("加密后的备份没有通过检查")
                self.p.backup.parse(data, True)
                with os.fdopen(os.open(self.path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
                    f.write(box)
                os.replace(self.path + ".new", self.path)
                self.s.set("offsite_last", json.dumps({"from": files[0]["name"], "name": re.search(r"\d{8}-\d{6}", files[0]["name"])[0] + ".cdnbak",
                                                       "sha": hashlib.sha256(box).hexdigest(), "size": len(box), "at": int(time.time())}))
                self.error = ""
            except (OSError, ValueError) as exc:
                self.error = str(exc) if isinstance(exc, ValueError) else "面板服务器写不了文件：" + (exc.strerror or "")
                print("offsite:", exc, flush=True)

    # ---------- nodes ----------
    def here(self, node):
        """A node on the same server as the panel is no second place."""
        return node["ip"] in (self.p.dns.extra.get(urlsplit(self.p.url()).hostname) or [])

    def version(self, stats):
        return tuple(int(x) for x in re.findall(r"\d+", str(stats.get("version", "")))[:3])

    def for_node(self, node, stats):
        last = self.last() if self.conf()["on"] else None
        if last and self.version(stats) >= NEEDS and not self.here(node):
            return {k: last[k] for k in ("name", "sha", "size")}

    def file(self):
        try:
            with open(self.path, "rb") as f:
                return f.read()
        except OSError:
            return None

    def view(self):
        conf, last, out = self.conf(), self.last(), []
        for n in self.p.nodes_view() if conf["on"] else []:
            if not n["joined"]:
                continue
            v = n["stats"].get("copies") or {}
            have = [x for x in v.get("list", []) if isinstance(x, dict)]
            state = "here" if self.here(n) else "ok" if last and any(x.get("sha") == last["sha"] for x in have) else "offline" if not n["online"] else \
                "old" if self.version(n["stats"]) < NEEDS else "error" if v.get("error") else "wait"
            out.append({"id": n["id"], "name": n["name"], "state": state, "count": len(have), "error": str(v.get("error") or "")[:200]})
        return {"on": conf["on"], "saved": conf["saved"], "error": self.error, "last": last and {k: last[k] for k in ("name", "size", "at")}, "nodes": out, "find": self.finding(), "empty": not self.s.one("SELECT 1 FROM nodes")}

    # ---------- a new panel asks for the copies ----------
    def find(self):
        if self.s.one("SELECT 1 FROM nodes"):
            raise ValueError("这个面板已经有节点，不需要从节点找备份。请用上面的备份恢复")
        with self.lock:
            self.call = {"id": secrets.token_hex(16), "until": time.time() + WINDOW, "got": {}}

    def wanted(self):
        """Told to nodes this panel does not know: they belong to the panel that was here before."""
        return self.call["id"] if self.call and self.call["until"] > time.time() else None

    def give(self, raw, ip):
        """Anyone can send something here while the window is open. What was not sealed with the code is refused later, so only size and number matter."""
        call = self.call
        if not self.wanted() or not hmac.compare_digest(str(raw.get("id")), call["id"]):
            raise ValueError("现在没有在找备份")
        try:
            data = base64.b64decode(str(raw.get("data") or ""), validate=True)
        except ValueError:
            data = b""
        if not sealed(data) or len(data) > SEALED or not NAME.fullmatch(str(raw.get("name"))):
            raise ValueError("这不是异地备份")
        with self.lock:
            sha = hashlib.sha256(data).hexdigest()[:16]
            if sha not in call["got"] and len(call["got"]) >= 5:
                raise ValueError("收到的备份太多")
            row = call["got"].setdefault(sha, {"name": raw["name"], "size": len(data), "from": [], "data": data})
            if ip not in row["from"] and len(row["from"]) < 20:
                row["from"].append(ip)

    def finding(self):
        if not self.wanted():
            return None
        rows = sorted(self.call["got"].items(), key=lambda x: x[1]["name"], reverse=True)
        return {"until": int(self.call["until"]), "got": [{"id": k, **{x: v[x] for x in ("name", "size", "from")}} for k, v in rows]}

    def take(self, key):
        row = self.call and self.call["got"].get(str(key))
        if not row:
            raise ValueError("这份备份已经不在了，请重新查找")
        return row["data"]
