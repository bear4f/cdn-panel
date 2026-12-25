"""Decides which nodes each domain should use. Pure functions, no I/O.

Rules, in order:
 1. A node must be healthy: online, config applied, nginx running, certificate present,
    origin reachable, monthly traffic below the point set for that node (90% of its limit by default).
    If traffic is the only thing wrong with every node, the one with most left keeps serving.
 2. A new node is only a backup until it has been measured for a day (one evening peak included).
 3. Nodes are ranked by measured cost, never by country: latency to the three mainland carriers
    plus a penalty for loss, taken from the worse hours of the last days, plus a share of the extra
    time that node needs to reach the site's origin: opening a page takes TRIPS round trips between
    the visitor and the node, but only one fetch from the origin.
 4. The best node serves; a second one joins only when it is nearly as good. The rest are backups.
 5. A node already in use is kept unless another is clearly better, so DNS does not flap. A second one
    joins a domain that is already served only when it is really faster than the one in use.
The numbers come from the page; their defaults are in cdn_common.TUNE["plan"].
The user can choose another way for a domain: "near" leaves the distance to the origin out of rule 3, "pick" names the
nodes. Rule 1 holds for every way: when no chosen node works, the others step in as if nothing had been chosen.
"""
import cdn_common as c

RULE = c.tune()["plan"]
TRIPS = 5  # connect, TLS, request and the rest of the page; agrees with measurements from 280 places in the mainland
CUT = {"n": 90, "unit": "%"}
SPENT = "流量用到了设定值"
WAYS = {"auto": "综合最快", "near": "离大陆最近", "pick": "自己指定"}
AUTO = {"mode": "auto", "nodes": []}


def clean_way(raw, known):
    """What the user chose for one domain. `known`: ids of the nodes that exist."""
    if not isinstance(raw, dict) or raw.get("mode") not in list(WAYS):
        raise ValueError("请选择一种方案")
    if raw["mode"] != "pick":
        return {"mode": raw["mode"], "nodes": []}
    ids = raw.get("nodes")
    if not isinstance(ids, list) or not ids or not all(type(i) is int and i in known for i in ids):
        raise ValueError("请至少选择一台节点")
    return {"mode": "pick", "nodes": sorted(set(ids))}


def quality(rows, now, rule=RULE):
    """rows: dicts ts,node,target,sent,recv,ms -> {node: {score, hours, isp:{name:{ms,loss}}, origin:{domain:ms}}}"""
    rows = [r for r in rows if r["ts"] > now - rule["window"] * 3600]
    # a carrier that answers nobody says nothing about any node
    alive = {r["target"].split("/")[0] for r in rows if "/" in r["target"] and r["recv"]}
    out, by_node = {}, {}
    for r in rows:
        by_node.setdefault(r["node"], []).append(r)
    for node, mine in by_node.items():
        hours = {}
        for r in mine:
            isp = r["target"].split("/")[0]
            if "/" in r["target"] and isp in alive and r["sent"]:
                hours.setdefault(r["ts"], {}).setdefault(isp, []).append(r)
        scores = sorted(sum(_cost(t, rule["loss"]) for t in h.values()) / len(h) for h in hours.values())
        day = [r for r in mine if r["ts"] > now - 86400]
        isps = {}
        for isp in c.PING_TARGETS:
            merged = {}
            for r in day:
                if r["target"].startswith(isp + "/"):
                    m = merged.setdefault(r["target"], {"sent": 0, "recv": 0, "ms": 0})
                    for k in m:
                        m[k] += r[k]
            if merged and isp in alive:
                ms, loss = _measure(list(merged.values()))
                isps[isp] = {"ms": None if ms is None else round(ms), "loss": round(loss, 1)}
        origin = {}
        for r in day:
            if r["target"].startswith("o:") and r["recv"]:
                o = origin.setdefault(r["target"][2:], [0, 0])
                o[0] += r["ms"]
                o[1] += r["recv"]
        out[node] = {"score": round(scores[int((len(scores) - 1) * rule["worse"] / 100)]) if scores else None, "hours": len(scores), "seen": len({r["ts"] for r in mine}),
                     "isp": isps, "origin": {d: round(a / b) for d, (a, b) in origin.items()}}
    return out


def _measure(targets):
    """Loss of the better target: carriers' servers sometimes drop pings on purpose."""
    loss = min(100 - 100 * t["recv"] / t["sent"] for t in targets if t["sent"])
    got = [t["ms"] / t["recv"] for t in targets if t["recv"]]
    return (sum(got) / len(got) if got else None), loss


def _cost(targets, penalty):
    ms, loss = _measure(targets)
    return 2000 if ms is None else ms + loss * penalty


def fetch(ms):
    """One request to the origin. The health check opens a new connection, about two round trips; visitors mostly find a warm one."""
    return ms / 2


def opening(near, far):
    """Estimated milliseconds until a new visitor has the page, None while something is unknown."""
    return None if near is None or far is None else round(TRIPS * near + fetch(far))


def blocked(node, domain, any_cert, any_origin):
    """Why this node cannot serve the domain now, or None."""
    if not node["joined"]:
        return "还没有接入"
    if not node["online"]:
        return "离线"
    if node["error"]:
        return "配置未生效"
    if node["stats"].get("nginx") is False:
        return "Nginx 未运行"
    if any_cert and domain not in node["certs"]:
        return "证书还没同步"
    h = node["health"].get(domain)
    if any_origin and h and not origin_ok(h):
        return "连不上源站"
    return SPENT if over_limit(node) else None


def origin_ok(h):
    return bool(h.get("code")) and h["code"] < 500


def usage(node):
    """-> (used, limit) in bytes. The probe knows each machine's billing rule and reset day, so its figures win over our own count."""
    p, own = node.get("probe"), (node.get("limit_gb") or 0) * 2**30
    if p and p["used"] is not None:
        return p["used"], p["limit"] or own
    return node["month"]["rx"] + node["month"]["tx"], (p and p["limit"]) or own


def used_up(used, limit, cut=None):
    cut = cut or CUT
    stop = cut["n"] * 2**30 if cut["unit"] == "GB" else limit * cut["n"] / 100
    return bool(limit and used >= limit or stop and used >= stop)


def over_limit(node):
    """`over`: what the last good reading said. It holds while the probe is silent, so an outage of the probe cannot bring a spent machine back."""
    if node.get("over") and not (node.get("probe") and node["probe"]["used"] is not None):
        return True
    return used_up(*usage(node), node.get("cut"))


def _choose(pool, used, rule):
    cost = lambda i: i["cost"] if i["cost"] is not None else 9999
    best = min(pool, key=lambda i: (cost(i) * (1 - rule["edge"] / 100) - rule["edge_ms"] if i["id"] in used else cost(i), i["id"]))
    # one that is only about as good is no reason to change the records of a domain that already has a good one: a small wobble in the
    # measurements would be enough to ask for it, and half of the visitors would get the slower one
    worth = lambda i: i["id"] in used or best["id"] not in used or cost(best) - cost(i) > rule["edge_ms"]
    near = sorted((i for i in pool if i is not best and worth(i) and cost(i) - cost(best) <= rule["stay" if i["id"] in used else "join"]),
                  key=lambda i: (i["id"] not in used, cost(i), i["id"]))
    return [best] + near[:rule["active"] - 1]


def plan(domain, dns_ips, nodes, rule=RULE, way=AUTO):
    """-> {status: ok|change|watch|none, want: [ip], rows: [{id,name,ip,role,cost,why,near,far,open}], lost: none of the chosen nodes works}
    near: score of the lines to the mainland, far: milliseconds to the origin; open: estimated milliseconds to open a page; these only explain the cost"""
    any_cert = any(domain in n["certs"] for n in nodes if n["online"])
    any_origin = any(origin_ok(n["health"][domain]) for n in nodes if n["online"] and domain in n["health"])
    ready, rows = [], []
    for n in nodes:
        why = blocked(n, domain, any_cert, any_origin)
        q = n.get("quality") or {}
        item = {"id": n["id"], "name": n["name"], "ip": n["ip"], "role": "off" if why else "backup", "why": why, "cost": None, "near": q.get("score"), "far": q.get("origin", {}).get(domain)}
        item["open"] = opening(item["near"], item["far"])
        rows.append(item)
        if not why:
            ready.append((n, q, item))
    if not ready:  # better a machine that is nearly out of traffic than no website
        spent = [(n, item) for n, item in zip(nodes, rows) if item["why"] == SPENT]
        if spent:
            left = lambda n: (lambda used, limit: limit - used if limit else -used)(*usage(n))
            n, item = max(spent, key=lambda x: (left(x[0]) > 0 and x[0]["ip"] in dns_ips, left(x[0]), -x[0]["id"]))
            item["why"] = SPENT + "，但没有别的节点可换，先继续用"
            ready.append((n, n.get("quality") or {}, item))
    known = [] if way["mode"] == "near" else [q["origin"][domain] for _, q, _ in ready if domain in q.get("origin", {})]
    for n, q, item in ready:
        if q.get("score") is not None:
            item["cost"] = q["score"] + (round(fetch(q["origin"][domain] - min(known)) / TRIPS) if known and domain in q.get("origin", {}) else 0)
        # a machine whose pings never work has been here long enough too, it just has no score
        item["mature"] = q.get("hours", 0) >= rule["mature"] or (q.get("score") is None and q.get("seen", 0) >= rule["mature"])
        item["used"] = n["ip"] in dns_ips
    items, order = [i for _, _, i in ready], {"active": 0, "backup": 1, "new": 2, "off": 3}
    chosen = [i for i in items if way["mode"] == "pick" and i["id"] in way["nodes"]]
    done = lambda status, want: {"status": status, "want": want, "lost": way["mode"] == "pick" and not chosen, "rows": [{k: i[k] for k in ("id", "name", "ip", "role", "cost", "why", "near", "far", "open")} for i in
                                 sorted(rows, key=lambda i: (order[i["role"]], i["cost"] if i["cost"] is not None else 9999, i["id"]))]}
    if not items:
        return done("none", [])
    used, watch = [i for i in items if i["used"]], False
    if chosen:
        want = sorted(chosen, key=lambda i: (i["cost"] if i["cost"] is not None else 9999, i["id"]))
    elif len(items) == 1:
        want = items
    elif used and not all(i["mature"] for i in used):
        want, watch = used, True  # too early to judge the node in use
    else:
        pool = [i for i in items if i["mature"] and i["cost"] is not None] or \
               [i for i in items if i["cost"] is not None] or [min(items, key=lambda i: (not i["used"], i["id"]))]
        want, now = None, {i["id"] for i in pool if i["used"]}
        for _ in range(5):  # settle here, so that following the advice never leads to another piece of advice
            want = _choose(pool, now, rule)
            if {i["id"] for i in want} == now:
                break
            now = {i["id"] for i in want}
    for i in want:
        i["role"] = "active"
    for i in items:
        if i["role"] == "backup" and not i["mature"]:
            i["role"], i["why"] = "new", f"测量不足 {rule['mature']} 小时，先做备用"
    ips = [i["ip"] for i in want]
    return done("change" if set(dns_ips) != set(ips) else "watch" if watch else "ok", ips)
