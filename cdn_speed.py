"""How long visitors wait, from the request log. Percentiles instead of averages: one stuck request would hide hundreds of quick ones."""
import time

HIT = "cache IN ('HIT','STALE','UPDATING','REVALIDATED')"
KINDS = {"page": "page AND NOT bot", "file": "NOT page AND NOT blocked AND status<400 AND status<>101"}
LEAST = 5  # an address asked for less often says nothing


def at(rows, share):
    """rows: (ms, count) in order of ms"""
    total = sum(n for _, n in rows)
    seen = 0
    for ms, n in rows:
        seen += n
        if seen >= total * share:
            return ms
    return None


def summary(rows):
    """rows: dicts with ms, n, h (answered from the cache)"""
    both = sorted((r["ms"], r["n"]) for r in rows)
    n, hits = sum(x for _, x in both), sum(r["h"] for r in rows)
    return {"n": n, "mid": at(both, .5), "slow": at(both, .9), "hits": hits,
            "hit": at(sorted((r["ms"], r["h"]) for r in rows if r["h"]), .5),
            "miss": at(sorted((r["ms"], r["n"] - r["h"]) for r in rows if r["n"] > r["h"]), .5)}


def group(rows, key):
    out = {}
    for r in rows:
        out.setdefault(r[key], []).append(r)
    return out


def view(read, domain, hours, kind, names):
    """names: number of a node -> its name"""
    step = 3600 if hours <= 24 else 86400
    now = int(time.time())
    # days start at midnight in Beijing, like everywhere else on the page
    first = now // 3600 * 3600 - (hours - 1) * 3600 if step == 3600 else (now + 28800) // 86400 * 86400 - 28800 - (hours // 24 - 1) * 86400
    base, args = f"FROM requests WHERE domain=? AND ts>=? AND {KINDS[kind]}", (domain, first)
    rows = read(f"SELECT cast((ts-?)/? AS INT) t, node, ms, count(*) n, sum({HIT}) h {base} GROUP BY 1,2,3", first, step, *args)
    by_time, by_node = group(rows, "t"), group(rows, "node")
    series = []
    for i in range((now - first) // step + 1):
        s = summary(by_time.get(i, []))
        series.append({"t": first + i * step, "n": s["n"], "a": s["mid"] or 0, "b": (s["slow"] or 0) - (s["mid"] or 0)})
    # the likely ones first, then exact numbers for those alone
    top = [r["path"] for r in read(f"SELECT path {base} GROUP BY path HAVING count(*)>={LEAST} ORDER BY sum(min(ms,10000))*1.0/count(*) DESC, path LIMIT 60", *args)]
    paths = group(read(f"SELECT path, ms, count(*) n, sum({HIT}) h, sum(bytes) b {base} AND path IN ({','.join('?' * len(top))}) GROUP BY 1,2", *args, *top), "path") if top else {}
    slow = sorted(({"path": p, "bytes": sum(r["b"] for r in v) // sum(r["n"] for r in v), **summary(v)} for p, v in paths.items()), key=lambda x: (-x["mid"], -x["slow"], x["path"]))
    return {**summary(rows), "step": step, "series": series, "paths": slow[:20], "least": LEAST,
            "nodes": sorted(({"node": names[k], **summary(v)} for k, v in by_node.items() if k in names), key=lambda x: -x["n"])}


def share(read, domain):
    """How many pages of the last day came from the cache"""
    return read(f"SELECT count(*) n, coalesce(sum({HIT}),0) h FROM requests WHERE domain=? AND ts>=? AND {KINDS['page']}", domain, int(time.time()) - 86400)[0]
