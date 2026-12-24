"""Public data shared with the nodes: which country an address belongs to, and addresses known for attacks.

Both are fetched by the panel only, checked, and kept as small text files. A node takes a file when its content changes.
A failed download never replaces what is already there.
"""
import bisect
import gzip
import hashlib
import io
import ipaddress
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from array import array

import cdn_common as c

COUNTRY = "https://github.com/sapics/ip-location-db/releases/download/latest/user-country-ipv4.csv"  # public domain (PDDL)
# id: (name, what it is, address, seconds between two downloads, fewest entries that make sense)
BAD = {
    "drop": ("犯罪团伙网段", "Spamhaus DROP：整段被垃圾邮件和网络犯罪团伙占用的地址，正常访客不会出现在里面",
             "https://www.spamhaus.org/drop/drop_v4.json", 86400, 300),
    "ipsum": ("多家共同上榜的攻击 IP", "IPsum：最近同时被 5 份以上黑名单收录的单个 IP。偶尔会有正常人用到同一个出口 IP，所以建议用“要求验证”",
              "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt", 86400, 100)}
MODES = {"drop": "block", "ipsum": "check"}
WEEK, RETRY, MOST = 7 * 86400, 3600, 40 << 20


def number(ip):
    return int(ipaddress.IPv4Address(ip))


def read_country(lines):
    """-> text the nodes understand: one range per line, sorted, neighbours of one country joined"""
    out, last, count, codes = io.StringIO(), None, 0, set()
    for line in lines:  # one at a time: held all at once they need more memory than the rest of the panel
        a, b, cc = line.strip().split(",")[:3]
        a, b = number(a), number(b)
        if not re.fullmatch("[A-Z]{2}", cc) or b < a or last and a <= last[1]:
            raise ValueError("国家数据的格式不对")
        if last and last[2] == cc and last[1] + 1 == a:
            last[1] = b
        else:
            if last:
                out.write("%d %d %s\n" % tuple(last))
            last = [a, b, cc]
            count += 1
            codes.add(cc)
    if count < 50000 or len(codes) < 150:
        raise ValueError("国家数据不完整")
    out.write("%d %d %s\n" % tuple(last))
    return out.getvalue()


def read_bad(name, text):
    """-> set of networks. An entry larger than /8 or a private one means that something is wrong with the list."""
    found = set()
    for line in text.splitlines():
        line = line.strip()
        if name == "drop":
            line = json.loads(line).get("cidr", "") if line else ""
        if line and not line.startswith("#"):
            net = ipaddress.IPv4Network(line)
            if net.prefixlen < 8 or net.is_private:
                raise ValueError("名单里有不该出现的网段")
            found.add(net)
    if not BAD[name][4] <= len(found) <= 60000:
        raise ValueError("名单条数不正常")
    return found


def merge_bad(lists):
    """One line per network: d, i, or b for an address that is on both lists."""
    drop, single = lists.get("drop") or set(), lists.get("ipsum") or set()
    both = {n for n in single if n in drop or any(n.supernet(new_prefix=p) in drop for p in range(8, n.prefixlen))}
    rows = [(n, "b" if n in both else "d") for n in drop] + [(n, "b" if n in both else "i") for n in single - drop]
    return "".join(f"{k} {n}\n" for n, k in sorted(rows))


class Country:
    """Compact: about 3 MB for the whole world."""
    def __init__(self, lines=()):
        self.first, self.last, self.code, self.names = array("I"), array("I"), array("H"), []
        seen = {}
        for line in lines:
            a, b, cc = line.split()
            self.first.append(int(a))
            self.last.append(int(b))
            self.code.append(seen.setdefault(cc, len(seen)))
        self.names = list(seen)

    def find(self, ip):
        try:
            n = number(ip)
        except ValueError:
            return "ZZ"  # not an IPv4 address
        i = bisect.bisect_right(self.first, n) - 1
        return self.names[self.code[i]] if i >= 0 and self.last[i] >= n else "ZZ"


class Lists(threading.Thread):
    def __init__(self, store):
        super().__init__(daemon=True)
        self.force, self.asked = False, lambda: set()  # asked: lists that something else than the modes below needs
        self.s, self.lock, self.wake = store, threading.Lock(), threading.Event()
        self.dir = os.path.join(os.path.dirname(os.path.abspath(store.path)), "lists")
        self.packed, self.hash, self.country, self.bad = {}, {}, Country(), {}
        self.state = self._json("state.json")
        for name in ("country", "bad"):
            try:
                with open(os.path.join(self.dir, name + ".gz"), "rb") as f:
                    self._use(name, f.read())
            except (OSError, ValueError, EOFError):
                self.state.pop(name, None)  # damaged or missing: fetch it again
                if name == "bad":
                    for k in BAD:
                        self.state.pop(k, None)

    # ---------- files ----------
    def _json(self, name):
        try:
            with open(os.path.join(self.dir, name), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def _write(self, name, data):
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        path = os.path.join(self.dir, name)
        with open(path + ".new", "wb") as f:
            f.write(data)
        os.replace(path + ".new", path)

    def _use(self, name, packed):
        with gzip.open(io.BytesIO(packed), "rt", encoding="ascii") as lines:
            if name == "country":
                self.country = Country(lines)
            else:
                bad = {k: set() for k in BAD}
                for line in lines:
                    kind, net = line.split()
                    for k in ("drop",) * (kind in "db") + ("ipsum",) * (kind in "ib"):
                        bad[k].add(ipaddress.IPv4Network(net))
                self.bad = bad
        self.packed[name], self.hash[name] = packed, hashlib.sha256(packed).hexdigest()

    def store(self, name, text):
        packed = gzip.compress(text.encode("ascii"), 6, mtime=0)
        if hashlib.sha256(packed).hexdigest() != self.hash.get(name):
            self._write(name + ".gz", packed)
            self._use(name, packed)

    # ---------- fetching ----------
    def fetch(self, url):
        req = urllib.request.Request(url, headers={"User-Agent": "cdn-panel"})
        with urllib.request.urlopen(req, timeout=30) as r:
            data = r.read(MOST + 1)
        if len(data) > MOST:
            raise ValueError("文件太大")
        return data.decode("utf-8")

    def due(self, name, every):
        s = self.state.get(name) or {}
        return time.time() - s.get("at", 0) > every and time.time() - s.get("tried", 0) > RETRY

    def update(self, force=False):
        """Fetch what is old. Each source fails on its own."""
        with self.lock:
            modes = self.modes()
            jobs = [("country", COUNTRY, WEEK)] + [(k, v[2], v[3]) for k, v in BAD.items() if modes[k] != "off" or k in self.asked()]
            for name, url, every in jobs:
                if not self.due(name, every) and not (force and time.time() - (self.state.get(name) or {}).get("tried", 0) > 60):
                    continue
                s = self.state.setdefault(name, {})
                s["tried"] = int(time.time())
                try:
                    text = self.fetch(url)
                    if name == "country":
                        self.store(name, read_country(io.StringIO(text)))
                        s["count"] = len(self.country.first)
                    else:
                        found = read_bad(name, text)
                        self.store("bad", merge_bad({**self.bad, name: found}))
                        s["count"] = len(found)
                    s.update(at=int(time.time()), error="")
                except (OSError, ValueError, KeyError, AttributeError, TypeError) as exc:
                    s["error"] = str(exc) if re.search("[一-龥]", str(exc)) else f"对方返回 {exc.code}" if isinstance(exc, urllib.error.HTTPError) else \
                        "连不上下载地址" if isinstance(exc, OSError) else "下载到的内容格式不对"
                    print("list", name, "not updated:", repr(exc)[:200], flush=True)
                self._write("state.json", json.dumps(self.state).encode())

    def run(self):
        while True:
            try:
                force, self.force = self.force, False
                self.update(force)
            except Exception as exc:  # the panel must keep running without these lists
                print("lists:", repr(exc), flush=True)
            self.wake.wait(600)
            self.wake.clear()

    # ---------- for the pages and the nodes ----------
    def modes(self):
        try:
            saved = json.loads(self.s.get("lists") or "{}")
        except ValueError:
            saved = {}
        return {**MODES, **{k: v for k, v in saved.items() if k in MODES and v in c.LIST_MODES}}

    def save(self, raw):
        """-> what changed, in words"""
        old, new = self.modes(), clean_modes(raw)
        new = {**old, **new}
        self.s.set("lists", json.dumps(new))
        self.wake.set()
        say = {"off": "关闭", "check": "要求验证", "block": "拦截"}
        return [f"{BAD[k][0]} {say[old[k]]} → {say[new[k]]}" for k in MODES if old[k] != new[k]]

    def refresh(self):
        self.force = True
        self.wake.set()

    def view(self):
        modes, now = self.modes(), int(time.time())
        info = lambda k: {x: (self.state.get(k) or {}).get(x) for x in ("at", "count", "error")}
        return {"now": now, "country": {**info("country"), "codes": sorted(self.country.names)},
                "bad": [{"id": k, "name": v[0], "hint": v[1], "mode": modes[k], **info(k)} for k, v in BAD.items()]}

    def find(self, ip):
        try:
            ip = str(ipaddress.IPv4Address(str(ip or "").strip()))
        except ValueError:
            raise ValueError("请填写一个 IPv4 地址") from None
        net = ipaddress.IPv4Network(ip)
        on = [BAD[k][0] for k, nets in self.bad.items() if any(net.supernet(new_prefix=p) in nets for p in range(8, 33))]
        return {"ip": ip, "cc": self.country.find(ip), "on": on}

    def for_node(self, countries, bad=False):
        """What a node should have right now; countries: whether any site asks for the country; bad: whether a chart asks for the attackers."""
        modes = self.modes()
        return {"country": self.hash.get("country") if countries else None, "mode": modes,
                "bad": self.hash.get("bad") if bad or any(v != "off" for v in modes.values()) else None}


def clean_modes(raw):
    if not isinstance(raw, dict) or not set(raw) <= set(MODES) or not all(v in c.LIST_MODES for v in raw.values()):
        raise ValueError("名单的设置不对")
    return dict(raw)
