"""Shared by the panel and every node: input validation and nginx rendering.

Nodes never accept raw nginx text from the panel. They receive structured
fields, validate them again here, and render the configuration themselves.
"""
import hashlib
import html
import ipaddress
import re
import time
from urllib.parse import quote, unquote

VERSION = "1.13.0"  # same as the VERSION file
# Public DNS servers of the three mainland carriers, used only to measure latency and loss.
PING_TARGETS = {"telecom": ("202.96.128.86", "202.96.209.133"), "unicom": ("221.5.88.88", "202.102.128.68"),
                "mobile": ("211.136.192.6", "221.179.155.161")}
MARKER = "# managed-by: cdn-node"
DOMAIN_RE = re.compile(r"(?=.{4,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]\Z")
STATIC_EXT = r"(css|js|mjs|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot)"
PROFILES = {
    "wordpress": rf"^/wp-(content|includes)/.+\.{STATIC_EXT}$",
    "app": r"^/assets/.+\.(css|js|mjs|woff2?)$",
    "static": rf"\.{STATIC_EXT}$",
    "off": None,
}


def renew_before(start, expires):
    """Seconds before its end by which a certificate should have been replaced. certbot does it after two thirds of the lifetime,
    or 30 days ahead, so whatever is still in use later than this needs help. Lifetimes are getting shorter, hence a share of them."""
    return min(20 * 86400, max(0, expires - start) // 4) if start else 20 * 86400


def clean_domain(value):
    value = str(value or "").strip().lower().rstrip(".")
    if not DOMAIN_RE.match(value):
        raise ValueError("域名格式不对，例如 www.example.com")
    return value


def clean_ip(value):
    try:
        ip = ipaddress.IPv4Address(str(value or "").strip())
    except ValueError:
        raise ValueError("请填写正确的 IPv4 地址") from None
    return str(ip)


def clean_origin_host(value):
    value = str(value or "").strip().lower()
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        if re.fullmatch(r"[0-9.]+", value):
            raise ValueError("源站 IP 格式不对") from None
        try:
            return clean_domain(value)
        except ValueError:
            raise ValueError("源站地址请填写 IP 或域名，不要带 http:// 和路径") from None
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        raise ValueError("源站不能使用本机或保留地址")
    return str(ip)


def clean_int(value, low, high, name):
    if isinstance(value, bool):
        raise ValueError(f"{name}必须是数字")
    try:
        number = int(str(value).strip())
    except ValueError:
        raise ValueError(f"{name}必须是数字") from None
    if not low <= number <= high:
        raise ValueError(f"{name}要在 {low} 到 {high} 之间")
    return number


def clean_bool(value):
    if isinstance(value, bool) or value in (0, 1):
        return bool(value)
    raise ValueError("开关取值不对")


# ---------- optional features of one site ----------
# Addresses of WordPress that show the same page to everyone who is not signed in. Left out: the back office, the API, feeds,
# everything with a file name, and the pages shops and member themes make for one person.
WP_PAGE = (r"^/(?!(.*/)?(wp-(admin|includes|content|json|login|cron|signup|activate|mail)|cart|checkout|my-account|account|user|users|member|members|profile"
           r"|dashboard|login|logout|register|signin|signup|search|feed|embed)([/.]|$))(?!(.*/)?\.)(.*/)?([^/.]*|[^/]*\.html?|index\.php(/[^.]*)?)$")
WP_TTL = (0, 60, 300, 600, 1800, 3600)
WP_OLD = 6 * 3600  # how long after its time a page may still be shown while a newer one is fetched; forms in a page stop working after 12 hours
ACTIONS = ("redirect301", "redirect302", "cache", "bypass", "block")
BROWSER_TTL = (0, 3600, 14400, 86400, 604800, 2592000)
DEFAULTS = {
    "hsts_days": 0, "upgrade_insecure": False,
    "ignore_query": False, "browser_ttl": 0, "wp_page": 0, "dev_until": 0,
    "ip_allow": [], "ip_deny": [], "ua_deny": [],
    "hotlink": False, "hotlink_allow": [], "hotlink_empty": True,
    "waf": "log", "waf_skip": [], "limits": [],
    "rules": [], "res_headers": [], "req_headers": [], "sec_headers": False, "hide_origin": False,
    "host_header": "", "origin_verify": False, "origins": [], "sticky": False, "guard": "auto",
    "xmlrpc_off": False, "login_limit": 0,
    "geo_mode": "off", "geo_list": [], "geo_act": "block", "lists": True,
    "err_page": "down", "err_title": "", "err_text": "", "err_html": "",
    "maint": False, "maint_title": "", "maint_text": "", "maint_html": "",
    "rate_kb": 0, "rate_after": 5, "rate_conn": 0,
}
# Every number behind the protection and the node assignment, with the range the page accepts. The panel stores what
# differs from the default; nodes check the values again. A page of one site can fire many requests, and a school or a
# hospital often shares a single address, so the limits for normal times are generous.
# key: (default, low, high, unit, name, hint). Unit "开关" is 0 or 1. Where `low` is 0 and a floor is given after the
# hint, 0 turns that single rule off and any other value starts at the floor.
TUNE = {
    "auto": ("平时的访问限制", "按每个 IP、每个域名分别计算。学校、医院常常很多人共用一个 IP，不要设得太低", {
        "dyn": (20, 3, 1000, "次/秒", "网页和接口", "一个 IP 每秒最多多少次，不含图片等静态文件"),
        "dyn_burst": (120, 10, 5000, "次", "网页和接口可瞬间超出", "打开复杂网页时会一下发很多请求，超出这个数才会被拒绝"),
        "all": (100, 20, 5000, "次/秒", "全部请求", "包含图片、样式和脚本"),
        "all_burst": (500, 50, 20000, "次", "全部请求可瞬间超出", ""),
        "conn": (200, 130, 5000, "个", "同时进行的请求", "浏览器最多同时发 128 个，所以不能低于 130"),
        "site": (1500, 100, 7000, "个", "整个域名同时进行的请求", "所有访客合计，防止一个域名拖垮整台机器"),
    }),
    "strict": ("被刷时的访问限制", "某个域名被大量访问时自动换成这一组；把域名设为“一直严格”时也用这一组", {
        "dyn": (5, 1, 1000, "次/秒", "网页和接口", ""),
        "dyn_burst": (40, 5, 5000, "次", "网页和接口可瞬间超出", ""),
        "all": (40, 10, 5000, "次/秒", "全部请求", ""),
        "all_burst": (200, 30, 20000, "次", "全部请求可瞬间超出", ""),
        "conn": (130, 130, 5000, "个", "同时进行的请求", ""),
        "site": (800, 50, 7000, "个", "整个域名同时进行的请求", ""),
        "check": (1, 0, 1, "开关", "访客先通过浏览器验证", "约 1 秒，自动完成。能挡住大多数刷流量的程序，接口和静态文件不验证"),
    }),
    "ban": ("自动封禁 IP", "一台节点发现，全部节点一起封。次数填 0 表示不用这一项", {
        "fast": (200, 0, 100000, "次", "请求太快：被拒绝多少次就封", "约 2 分钟内因为太快被拒绝的次数", 30),
        "fast_min": (10, 1, 10080, "分钟", "请求太快：封多久", ""),
        "scans": (20, 0, 100000, "次", "扫描漏洞：多少次就封", "约 6 分钟内探测敏感文件、目录穿越等的次数", 3),
        "scans_min": (60, 1, 10080, "分钟", "扫描漏洞：封多久", ""),
        "missing": (300, 0, 100000, "次", "试探不存在的网址：多少次就封", "约 6 分钟内打开不存在网址的次数", 30),
        "missing_min": (60, 1, 10080, "分钟", "试探不存在的网址：封多久", ""),
        "checks": (120, 0, 100000, "次", "不通过浏览器验证：多少次就封", "约 2 分钟内一直停在验证页的次数", 20),
        "checks_min": (30, 1, 10080, "分钟", "不通过浏览器验证：封多久", ""),
        "down_gb": (10, 0, 10000, "GB", "下载过多：多少流量就封", "约 6 分钟内。每天流量上限的六分之一比它大时，按大的算", 1),
        "down_min": (60, 1, 10080, "分钟", "下载过多：封多久", ""),
        "grow": (6, 1, 20, "倍", "再犯时间乘以", "一天内再次被封，时间按这个倍数加长。1 表示不加长"),
        "max_h": (24, 1, 168, "小时", "最长封多久", ""),
    }),
    "flood": ("怎样算被刷", "达到任意一条，这个域名就换成“被刷时的访问限制”。其他域名不受影响", {
        "req": (3000, 300, 1000000, "次/分钟", "请求量至少达到", "低于这个数不算被刷"),
        "times": (8, 2, 100, "倍", "并且超过平时的", "节点会慢慢记住每个域名平时的访问量"),
        "refused": (1000, 0, 1000000, "次/分钟", "被拒绝的请求达到", "填 0 表示不用这一条", 100),
        "broken": (300, 0, 1000000, "次/分钟", "源站出错达到", "并且每分钟请求超过 1000 次。填 0 表示不用这一条", 30),
        "gb": (20, 0, 10000, "GB", "几分钟内流量达到", "每天流量上限的四分之一比它大时，按大的算。填 0 表示不用这一条", 1),
        "calm": (10, 1, 1440, "分钟", "平静多久后恢复", ""),
    }),
    "fw": ("防火墙新建连接", "在系统防火墙里限制，挡住不停新建连接的攻击。对整台节点的 80 和 443 端口生效", {
        "rate": (50, 10, 10000, "个/秒", "一个 IP 每秒新建连接", ""),
        "burst": (300, 50, 60000, "个", "可瞬间超出", ""),
    }),
    "cap": ("流量上限的算法", "每台机器每天的上限没有手动填写时，按这里自动计算", {
        "share": (8, 1, 100, "%", "每天最多用每月流量的", ""),
        "least": (20, 1, 100000, "GB", "每天至少给", ""),
        "stop": (98, 50, 100, "%", "每月用到多少停止服务", "避免超量扣费。总开关在“概览”里"),
    }),
    "plan": ("节点分配", "决定每个域名该用哪几台节点。比较的是折算延迟：到大陆的延迟，加上丢包和回源的影响，越低越好", {
        "loss": (20, 0, 500, "毫秒", "每 1% 丢包加", ""),
        "worse": (80, 50, 100, "%", "按较差时段计算", "80 表示取最近几天里排在 80% 位置的较差时段。50 是中间水平，100 是最差的一小时"),
        "window": (72, 24, 168, "小时", "参考最近多久的测量", ""),
        "mature": (24, 1, 72, "小时", "新机器先观察", "建议包含一次晚高峰"),
        "active": (2, 1, 5, "台", "一个域名最多同时用", ""),
        "join": (20, 0, 500, "毫秒", "差距多少以内可以一起用", "只在新接入域名或换节点时用到。已经在用较快的节点，就不会为了多加一台差不多的而改"),
        "stay": (35, 0, 1000, "毫秒", "已在用的放宽到", "不能小于上一项，否则会来回切换"),
        "edge": (15, 0, 80, "%", "新节点要好多少才换（比例）", "两项都要达到，避免频繁切换"),
        "edge_ms": (10, 0, 500, "毫秒", "新节点要好多少才换（毫秒）", ""),
    }),
}
# Ready-made sets for the first five groups; what is not named keeps its default.
PRESETS = {
    "loose": ("宽松", "误伤最少，适合访客多、共用 IP 多的网站", {
        "auto": {"dyn": 40, "dyn_burst": 240, "all": 200, "all_burst": 1000, "conn": 400, "site": 3000},
        "strict": {"dyn": 10, "dyn_burst": 80, "all": 80, "all_burst": 400, "conn": 200, "site": 1500},
        "ban": {"fast": 500, "fast_min": 5, "scans": 40, "scans_min": 30, "missing": 600, "missing_min": 30, "checks": 240, "checks_min": 15, "down_gb": 20, "down_min": 30},
        "flood": {"req": 6000, "refused": 2000, "broken": 600, "gb": 40}, "fw": {"rate": 100, "burst": 600}}),
    "normal": ("推荐", "默认的一套，适合大多数网站", {}),
    "tight": ("严格", "更早限制和封禁，适合经常被攻击的网站", {
        "auto": {"dyn": 10, "dyn_burst": 60, "all": 60, "all_burst": 300, "conn": 150, "site": 1000},
        "strict": {"dyn": 3, "dyn_burst": 20, "all": 25, "all_burst": 130, "site": 500},
        "ban": {"fast": 100, "fast_min": 30, "scans": 10, "scans_min": 360, "missing": 150, "missing_min": 120, "checks": 60, "checks_min": 60, "down_min": 120},
        "flood": {"req": 1500, "times": 5, "refused": 500, "broken": 150, "gb": 10, "calm": 20}, "fw": {"rate": 30, "burst": 150}}),
}


def tune(raw=None, strict=True):
    """-> every value of every group, defaults filled in. Not strict (on a node): what cannot be used falls back to its default."""
    raw, out = raw if isinstance(raw, dict) else {}, {}
    for g, (title, _, rows) in TUNE.items():
        given = raw.get(g) if isinstance(raw.get(g), dict) else {}
        out[g] = {}
        for k, (default, low, high, unit, name, _, *floor) in rows.items():
            try:
                v = out[g][k] = clean_int(given.get(k, default), low, high, f"“{title}”里的“{name}”")
                if floor and 0 < v < floor[0]:
                    raise ValueError(f"“{title}”里的“{name}”要么填 0（不用这一项），要么至少 {floor[0]}")
            except ValueError:
                if strict:
                    raise
                out[g][k] = default
    if strict:
        for k, row in TUNE["auto"][2].items():
            if out["strict"][k] > out["auto"][k]:
                raise ValueError(f"“{row[4]}”在被刷时（{out['strict'][k]}）不能比平时（{out['auto'][k]}）还宽松")
        if out["plan"]["stay"] < out["plan"]["join"]:
            raise ValueError("“已在用的放宽到”不能小于“差距多少以内可以一起用”，否则节点会来回切换")
        if out["plan"]["mature"] > out["plan"]["window"]:
            raise ValueError("“新机器先观察”不能比“参考最近多久的测量”还长")
    return out


# Published at https://www.cloudflare.com/ips-v4. Lets the user turn on Cloudflare's proxy during a flood without
# every visitor looking like the same few addresses.
CLOUDFLARE = ("173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
              "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
              "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22")
# Characters that could end or escape a quoted nginx string never get through.
SAFE_PATH = re.compile(r"""/[^\s"'\\{};$?#\x00-\x1f\x7f]{0,300}\Z""")
SAFE_TEXT = re.compile(r"[^\"\\$\x00-\x1f\x7f]{1,500}\Z")
HEADER_NAME = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,60}\Z")
RESERVED_HEADERS = {"host", "connection", "upgrade", "content-length", "transfer-encoding", "keep-alive", "te", "trailer",
                    "set-cookie", "cookie", "date", "content-encoding", "content-type", "x-cache", "x-real-ip", "x-forwarded-for",
                    "x-forwarded-proto", "x-forwarded-host", "accept-encoding", "location", "range", "content-range", "expect"}


def clean_list(value, item, limit, name):
    if isinstance(value, str):
        value = re.split(r"[\r\n,，]+", value)
    if not isinstance(value, list):
        raise ValueError(f"{name}格式不对")
    out = []
    for v in value:
        v = str(v).strip()
        if v and (v := item(v)) not in out:
            out.append(v)
    if len(out) > limit:
        raise ValueError(f"{name}最多 {limit} 条")
    return out


def clean_rows(value, item, limit, name):
    if not isinstance(value, list) or not all(isinstance(v, dict) for v in value):
        raise ValueError(f"{name}格式不对")
    if len(value) > limit:
        raise ValueError(f"{name}最多 {limit} 条")
    return [item(v) for v in value]


def clean_net(value):
    """One address, a CIDR block, or a range such as 1.2.3.4-1.2.3.9"""
    try:
        if "-" in value:
            first, last = (ipaddress.IPv4Address(x.strip()) for x in value.split("-", 1))
            if len(list(ipaddress.summarize_address_range(first, last))) > 64:
                raise ValueError
            return f"{first}-{last}"
        net = ipaddress.IPv4Network(value, strict=False)
    except (ValueError, TypeError):
        raise ValueError(f"IP 格式不对：{value[:40]}（可填 1.2.3.4、1.2.3.0/24 或 1.2.3.4-1.2.3.9）") from None
    if net.prefixlen == 0:
        raise ValueError("IP 名单不能包含全部地址")
    return str(net.network_address) if net.prefixlen == 32 else str(net)


def nets(value):
    if "-" not in value:
        return [value]
    return [str(n) for n in ipaddress.summarize_address_range(*(ipaddress.IPv4Address(x) for x in value.split("-")))]


def clean_path(value, stars=True):
    value = unquote(str(value or "").strip())
    if not SAFE_PATH.match(value) or (not stars and "*" in value):
        raise ValueError(f"路径格式不对：{value[:60]}（要以 / 开头，不带问号后面的参数）")
    if value.count("*") > 5:
        raise ValueError("一条路径最多用 5 个 *")
    return value


def clean_text(value, name):
    value = str(value or "").strip()
    if not SAFE_TEXT.match(value) or not value.isascii():
        raise ValueError(f"{name}只能用英文、数字和常见符号，不能含双引号、反斜杠或 $")
    return value


def clean_words(value, limit, name, lines=False):
    """Text for our own pages. It is escaped where it is used, so any language and any sign is fine."""
    value = str(value or "").replace("\r\n", "\n").strip()
    if len(value) > limit:
        raise ValueError(f"{name}最多 {limit} 个字")
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f\ud800-\udfff]" if lines else r"[\x00-\x1f\x7f\ud800-\udfff]", value):
        raise ValueError(f"{name}里有不能显示的字符")
    return value


def clean_country(value):
    value = value.upper()
    if not re.fullmatch("[A-Z]{2}", value) or value == "ZZ":
        raise ValueError(f"国家代码不对：{value[:10]}（两个字母，例如 CN）")
    return value


def clean_rule(raw):
    action = raw.get("action")
    if action not in ACTIONS:
        raise ValueError("页面规则的动作不存在")
    rule = {"path": clean_path(raw.get("path")), "action": action, "value": ""}
    if action.startswith("redirect"):
        to = str(raw.get("value") or "").strip()
        if not re.match(r"(https?://[A-Za-z0-9.-]+(:\d+)?(/|\Z)|/(?!/))", to) or not to.isascii() or re.search(r"""[\s"'\\{};]""", to):
            raise ValueError("转发目标要以 / 或 https:// 开头，中文请先转成 %E4 这样的编码")
        if any(int(n or 0) not in range(1, rule["path"].count("*") + 1) for n in re.findall(r"\$(\d?)", to)) or re.search(r"\$\d\d", to):
            raise ValueError("转发目标里的 $1、$2 要和路径里的 * 一一对应")
        if to == rule["path"]:
            raise ValueError("转发目标不能和原路径相同")
        rule["value"] = to
    elif action == "cache":
        rule["value"] = str(clean_int(raw.get("value") or 1, 1, 8760, "缓存小时数"))
    return rule


def clean_header(raw):
    name = str(raw.get("name") or "").strip()
    if not HEADER_NAME.match(name) or name.lower() in RESERVED_HEADERS:
        raise ValueError(f"不能设置这个头：{name[:40] or '（空）'}")
    value = str(raw.get("value") or "").strip()
    return {"name": name, "value": clean_text(value, "头的内容") if value else ""}


def clean_limit(raw):
    per = raw.get("per", "m")
    if per not in ("s", "m"):
        raise ValueError("限速单位不对")
    return {"path": clean_path(raw.get("path") or "/*"), "n": clean_int(raw.get("n"), 1, 10000, "限速次数"), "per": per}


def clean_extra(raw):
    return {"host": clean_origin_host(raw.get("host")), "port": clean_int(raw.get("port"), 1, 65535, "备用源站端口"),
            "weight": clean_int(raw.get("weight") or 1, 1, 100, "权重"), "backup": clean_bool(raw.get("backup") in (True, 1, "1", "true"))}


def clean_options(raw):
    if not isinstance(raw, dict):
        raise ValueError("设置格式不对")
    o = {k: raw.get(k, v) for k, v in DEFAULTS.items()}
    for k, v in DEFAULTS.items():
        if isinstance(v, bool):
            o[k] = clean_bool(o[k])
    o["hsts_days"] = clean_int(o["hsts_days"], 0, 730, "HSTS 天数")
    o["browser_ttl"] = clean_int(o["browser_ttl"], 0, 2592000, "浏览器缓存时长")
    if o["browser_ttl"] not in BROWSER_TTL:
        raise ValueError("浏览器缓存时长不在可选范围")
    o["wp_page"] = clean_int(o["wp_page"], 0, 3600, "网页缓存时长")
    if o["wp_page"] not in WP_TTL:
        raise ValueError("网页缓存时长不在可选范围")
    o["dev_until"] = clean_int(o["dev_until"], 0, 2**40, "开发模式时间")
    o["ip_allow"] = clean_list(o["ip_allow"], clean_net, 500, "IP 白名单")
    o["ip_deny"] = clean_list(o["ip_deny"], clean_net, 500, "IP 黑名单")
    o["ua_deny"] = clean_list(o["ua_deny"], lambda v: clean_text(v, "浏览器标识"), 50, "浏览器标识黑名单")
    if any(len(v) < 3 for v in o["ua_deny"]):
        raise ValueError("浏览器标识至少 3 个字符，否则容易误拦")
    o["hotlink_allow"] = clean_list(o["hotlink_allow"], clean_domain, 50, "防盗链允许的域名")
    if o["guard"] not in ("off", "auto", "strict"):
        raise ValueError("防刷模式不对")
    if o["waf"] not in ("off", "log", "block"):
        raise ValueError("WAF 防火墙的模式不对")
    o["waf_skip"] = clean_list(o["waf_skip"], clean_path, 50, "不检查的路径")
    o["limits"] = clean_rows(o["limits"], clean_limit, 5, "限速规则")
    o["login_limit"] = clean_int(o["login_limit"], 0, 60, "每分钟登录次数")
    o["rules"] = clean_rows(o["rules"], clean_rule, 20, "页面规则")
    for k, name in (("res_headers", "响应头"), ("req_headers", "请求头")):
        o[k] = clean_rows(o[k], clean_header, 20, name)
        if len({x["name"].lower() for x in o[k]}) != len(o[k]):
            raise ValueError(f"{name}里有重复的名字")
    if o["geo_mode"] not in ("off", "deny", "only"):
        raise ValueError("国家和地区的模式不对")
    if o["geo_act"] not in ("block", "check"):
        raise ValueError("国家和地区的处理方式不对")
    o["geo_list"] = clean_list(o["geo_list"], clean_country, 250, "国家和地区")
    if o["geo_mode"] != "off" and not o["geo_list"]:
        raise ValueError("请先选择国家或地区")
    if o["err_page"] not in ("off", "down", "all"):
        raise ValueError("错误页的模式不对")
    for k, name in (("err", "错误页"), ("maint", "维护页")):
        o[k + "_title"] = clean_words(o[k + "_title"], 60, name + "标题")
        o[k + "_text"] = clean_words(o[k + "_text"], 500, name + "说明", lines=True)
        o[k + "_html"] = clean_words(o[k + "_html"], 20000, name + "代码", lines=True)
    o["rate_kb"] = clean_int(o["rate_kb"], 0, 10**6, "下载速度")
    if 0 < o["rate_kb"] < 32:
        raise ValueError("下载速度不能低于 32 KB/s，否则网页也打不开")
    o["rate_after"] = clean_int(o["rate_after"], 0, 1024, "不限速的开头部分")
    o["rate_conn"] = clean_int(o["rate_conn"], 0, 100, "同时下载数")
    o["host_header"] = clean_domain(o["host_header"]) if o["host_header"] else ""
    o["origins"] = clean_rows(o["origins"], clean_extra, 5, "其他源站")
    if o["sticky"] and any(x["backup"] for x in o["origins"]):
        raise ValueError("“同一访客固定源站”不能和备用源站一起用，请二选一")
    return o


def check_loops(domain, rules):
    for r in rules:
        if r["action"].startswith("redirect"):
            to = re.sub(rf"^https?://{re.escape(domain)}(?=/|$)", "", re.sub(r"\$\d", "x", r["value"])) or "/"
            hit = next((x for x in rules if re.match(wildcard(x["path"])[:-2] + r"\Z", to.split("?")[0].split("#")[0])), None)
            if to.startswith("/") and hit is r:
                raise ValueError(f"转发 {r['path']} 会转回自己，造成死循环")


def clean_site(raw):
    scheme = raw.get("origin_scheme", "http")
    if scheme not in ("http", "https"):
        raise ValueError("回源协议只能是 http 或 https")
    profile = raw.get("cache_profile", "static")
    if profile not in PROFILES:
        raise ValueError("缓存规则不存在")
    options = clean_options(raw.get("options") or {})
    check_loops(clean_domain(raw.get("domain")), options["rules"])
    return {
        "domain": clean_domain(raw.get("domain")),
        "origin_scheme": scheme,
        "origin_host": clean_origin_host(raw.get("origin_host")),
        "origin_port": clean_int(raw.get("origin_port"), 1, 65535, "源站端口"),
        "cache_profile": profile,
        "cache_days": clean_int(raw.get("cache_days", 7), 1, 365, "缓存天数"),
        "max_upload_mb": clean_int(raw.get("max_upload_mb", 512), 1, 4096, "上传上限"),
        "buffering": clean_bool(raw.get("buffering", True)),
        "enabled": clean_bool(raw.get("enabled", True)),
        "cache_version": clean_int(raw.get("cache_version", 1), 1, 10**9, "缓存版本"),
        "options": options,
    }


HTTP_CONF = f"""{MARKER}
proxy_cache_path /var/cache/nginx/cdn levels=1:2 keys_zone=cdn:10m max_size=2g inactive=7d use_temp_path=off;
map $http_upgrade $cdn_connection {{ default upgrade; '' ''; }}
# Pages are never cached for visitors who carry a login or cart cookie.
map $http_cookie $cdn_login {{ default 0; "~*(logged_in|postpass|comment_author|woocommerce_|wp_woo|sess|token|auth|login|user)" 1; }}
# Origins are always asked for uncompressed files, so one copy serves every browser whatever encodings it accepts.
# A response that varies by anything else (device, language...) is not stored, because one copy would be wrong for some visitors.
map $upstream_http_vary $cdn_vary {{ default 1; "" 0; "~*^[ ,]*accept-encoding[ ,]*$" 0; }}
# WordPress pages: visitors with any cookie that makes a page personal, and addresses with unusual parameters, always reach the origin.
# Many themes send another page to phones (wp_is_mobile looks for the same words), so there are two copies.
map $http_cookie $cdn_wp_own {{ default $cdn_login; "~*(cart|wp-|wordpress_|wp_|member|account|currency)" 1; }}
map $args $cdn_wp_args {{ default 1; "" 0; "~^((p|page_id|cat|paged|page|tag|author|m|cpage)=[0-9A-Za-z_%-]*(&|$))+$" 0; }}
map $http_user_agent $cdn_phone {{ default ""; "~(Mobile|Android|Silk/|Kindle|BlackBerry|Opera Mini|Opera Mobi)" m; }}
# nginx writes the log only after a page has also been renewed in the background. For those answers, note the time when the visitor got the page.
map $server_name $cdn_took {{ default $request_time; }}
map $upstream_cache_status $cdn_early {{ default ""; STALE $cdn_took; }}
map $cdn_early $cdn_none {{ default ""; }}
map $upstream_http_vary $cdn_wp_vary {{ default 1; "~*^[ ,]*((accept-encoding|cookie|user-agent)[ ,]*)*$" 0; }}
"""

LOCAL = ("10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16")


LIST_MODES = ("off", "check", "block")
LIST_KINDS = {"d": ("drop",), "i": ("ipsum",), "b": ("drop", "ipsum")}


def list_rows(name, lines):
    """Lists arrive as plain data. Yields rows for an nginx geo block, or raises ValueError when a single line is not what it should be.
    One line at a time: the list of countries has 300,000 of them, too many for a small machine to hold at once."""
    last, some = -1, False
    dotted = lambda n: f"{n >> 24}.{n >> 16 & 255}.{n >> 8 & 255}.{n & 255}"
    shape = re.compile({"country": r"([0-9]{1,10}) ([0-9]{1,10}) ([A-Z]{2})\n", "bad": r"([dib]) ([0-9.]{7,15}/[0-9]{1,2})\n"}[name])
    for line in lines:
        m = shape.fullmatch(line)
        if not m:
            raise ValueError(f"{name} list has unexpected lines")
        some = True
        if name == "country":
            a, b = int(m[1]), int(m[2])
            if not last < a <= b < 2**32:
                raise ValueError("country list is not in order")
            last = b
            yield f"{dotted(a)}-{dotted(b)} {m[3]};\n"
        else:
            if ipaddress.IPv4Network(m[2]).prefixlen < 8:
                raise ValueError("network too large")
            yield f"{m[2]} {m[1]};\n"
    if not some:
        raise ValueError(f"{name} list has unexpected lines")


def http_conf(free=(), files=None, mode=None, graphs=(), waf=None):
    """free: addresses that never count as an attacker (our own machines, the administrator, the list on the page).
    files: where the lists of countries and known attackers are on this machine; mode: what each list of attackers is used for.
    graphs, waf: the charts drawn on the page and the settings of the request check."""
    rows = "".join(f" {n} 1;" for n in sorted({n for v in free for n in nets(clean_net(v))} - {"127.0.0.1"}))
    files, mode = files or {}, mode or {}
    include = lambda name: f" include {files[name]};" if files.get(name) else ""
    use = {k: next((m for m in ("block", "check") if m in [mode.get(n) for n in names]), "") for k, names in LIST_KINDS.items()}
    pick = lambda m: "".join(f" 0{k} 1;" for k, v in use.items() if v == m)
    return HTTP_CONF + f"""geo $cdn_free {{ default 0; 127.0.0.1 1;{rows} }}
geo $cdn_cc {{ ranges; default ZZ;{include("country")} }}
geo $cdn_bad {{ default "";{include("bad")} }}
map "$cdn_free$cdn_bad" $cdn_listed {{ default 0;{pick("block")} }}
map "$cdn_free$cdn_bad" $cdn_doubt {{ default 0;{pick("check")} }}
# Our own pages are for people: programs and embedded files get one short line instead.
map "$request_method $http_accept" $cdn_html {{ default 0; "~^(GET|HEAD) .*text/html" 1; }}
""" + graph_conf(graphs, waf or clean_waf())


# Requests that name none of our sites come from scanners walking through addresses.
CATCH_ALL = f"""{MARKER}
server {{
    listen 443 ssl http2 default_server;
    server_name _;
    ssl_reject_handshake on;
}}
"""

TLS = """    ssl_session_cache shared:cdn_ssl:10m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;"""

BIG_EXT = r"(mp4|m4v|webm|mov|mkv|avi|ts|flv|mp3|m4a|flac|wav|zip|rar|7z|tar|gz|bz2|xz|apk|ipa|exe|msi|dmg|pkg|deb|rpm|iso|img|bin|pdf)"
MEDIA = r"\.(png|jpe?g|gif|webp|avif|svg|bmp|mp4|m4v|webm|mov|mkv|mp3|m4a|flac|wav|zip|rar|7z|gz|apk|exe|dmg|iso|pdf)$"
# Checked against the address and query string only, first match wins. Request bodies are not inspected.
WAF = (
    ("file", r"^[^?]*/\.(env|git|svn|hg|aws|ssh|docker|htpasswd|htaccess|vscode|idea|ds_store)([/.?_-]|$)"
             r"|^[^?]*\.(sql|bak|swp|old)(\.(gz|zip))?(\?|$)|^[^?]*/wp-config[^/?]*(~|\.(txt|bak|old|save|orig|zip))(\?|$)|^[^?]*/id_rsa"),
    ("path", r"(\.|%2e|%252e)(\.|%2e|%252e)(/|;|\x5c|%2f|%5c|%252f|%255c|%c0%af)|/etc/(passwd|shadow)|%2fetc%2f(passwd|shadow)|/proc/self/"),
    ("sqli", r"union(%20|\+|%09|%0a|/\*.*?\*/)+(all(%20|\+)+)?select|information_schema|(sleep|benchmark|extractvalue|updatexml)(\(|%28)"
             r"|('|%27)(%20|\+)*(or|and)(%20|\+)+[^&]{1,40}(=|%3d)"),
    ("xss", r"(<|%3c)(%20|\+|/|%2f)*(script|iframe|svg|img|object|embed)([^a-z]|$)|(=|%3d)javascript(:|%3a)"
            r"|(%20|\+|%22|%27|/)on(error|load|mouseover|focus|click)(%20|\+)*(=|%3d)"),
    ("lfi", r"(=|%3d)(php|expect|phar|file|zip|glob|ogg|rar|ssh2|data)(:|%3a)(/|%2f){2}|php(:|%3a)(/|%2f){2}(input|filter)|(=|%3d)data(:|%3a)text(/|%2f)[a-z-]+(;|%3b|,|%2c)"),
    # http addresses in parameters are common in honest links, so only what an attacker is after counts: the data of a cloud machine and odd protocols
    ("ssrf", r"(=|%3d)https?(:|%3a)(/|%2f){2}([^/?&]*(@|%40))?(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|0x[0-9a-f]{8}|0\.0\.0\.0)"
             r"|(=|%3d)(gopher|dict|ldaps?|tftp|jar|netdoc)(:|%3a)(/|%2f)?"),
    ("crlf", r"^[^?]*(%0d|%0a)|(%0d|%0a|%250d|%250a|%e5%98%8a|%e5%98%8d)(%20|\+|%09)*(set-cookie|location|content-(type|length|security-policy)|transfer-encoding|refresh|x-[a-z-]{2,30})(%20)*(:|%3a)"),
    ("upload", r"^[^?]*/(uploads?|upfiles?|userfiles|attachments?|avatars?)/([^?]*/)?[^/?]*\.(php[0-9]?|phtml|phar|jspx?|aspx?|ashx|cgi|pl|sh)([/?.]|%00|$)"
               r"|^[^?]*\.(php|jsp|aspx?)(\.|%00|;|%3b)[^/?]*(jpe?g|png|gif|txt)(\?|$)"),
    ("xxe", r"(<|%3c)(!|%21)(entity|doctype[^&]*(\[|%5b))"),
    ("rce", r"(expect|phar)(:|%3a)//|(allow_url_include|auto_prepend_file)|(base64_decode|passthru|shell_exec|phpinfo|system)(\(|%28)"
            r"|(\$|%24)(\{|%7b)jndi|/vendor/phpunit/|invokefunction|(;|%3b|\||%7c|`|%60)(%20|\+)*(wget|curl|bash|nc)(%20|\+)"),
)
WAF_NAMES = {"file": ("探测敏感文件", "/.env、/.git、数据库备份、wp-config 副本等"), "path": ("目录穿越", "用 ../ 读取网站以外的文件"),
             "sqli": ("SQL 注入", "网址里带数据库查询语句"), "xss": ("脚本注入（XSS）", "网址里带 <script> 等代码"),
             "lfi": ("文件包含（LFI / RFI）", "用 php://、file://、data:// 让网站读取或执行别的文件"), "ssrf": ("借服务器访问内网（SSRF）", "让网站去取云主机的内部数据，或用 gopher://、dict:// 等协议"),
             "crlf": ("换行注入（CRLF）", "用 %0d%0a 往回答里塞进别的头"), "upload": ("运行上传的程序", "访问上传目录里的 .php、.jsp 等文件，或 .php.jpg 这类伪装"),
             "xxe": ("外部实体（XXE）", "网址参数里带 <!ENTITY 等 XML 声明；放在提交内容里的看不到"), "rce": ("远程执行", "想让服务器执行命令，如 jndi、phpinfo")}
SCANNERS = ("sqlmap", "nikto", "nmap", "masscan", "zgrab", "nuclei", "acunetix", "nessus", "wpscan", "dirbuster", "gobuster", "dirsearch", "hydra")


def clean_own(raw):
    """One rule written on the page: plain text with optional *, never a regular expression."""
    where, text = raw.get("where"), str(raw.get("text") or "").strip()
    if where not in ("url", "ua"):
        raise ValueError("自定义规则要选择检查网址还是浏览器标识")
    if where == "url":
        text = quote(text, safe="/%?=&~!@'()*+,;:#[]<>|{}^`")
    clean_text(text, "自定义规则")
    if len(text.replace("*", "")) < 3 or text.count("*") > 3:
        raise ValueError("自定义规则至少 3 个字符，最多用 3 个 *，否则容易误拦")
    return {"where": where, "text": text, "deny": clean_bool(raw.get("deny") in (True, 1, "1", "true"))}


def clean_waf(raw=None, strict=True):
    """What all sites share: classes switched off, extra rules, names of scanning tools (None: the built-in list)."""
    raw = raw if isinstance(raw, dict) else {}
    try:
        off = raw.get("off") or []
        if not isinstance(off, list) or not set(off) <= set(WAF_NAMES):
            raise ValueError("攻击类型不存在")
        own = clean_rows(raw.get("own") or [], clean_own, 50, "自定义规则")
        scan = raw.get("scan")
        if scan is not None:
            scan = clean_list(scan, lambda v: clean_text(v, "扫描工具").lower(), 100, "扫描工具名单")
            if any(len(v) < 3 for v in scan):
                raise ValueError("扫描工具的名字至少 3 个字符，否则容易误拦")
        return {"off": [k for k in WAF_NAMES if k in off], "own": own, "scan": None if scan == list(SCANNERS) else scan}
    except ValueError:
        if strict:
            raise
        return {"off": [], "own": [], "scan": None}


# ---------- rules drawn on the canvas ----------
# A chart starts at one point and follows the lines. Every step has up to two exits; an exit without a line lets the request through.
GRAPH_MODES = ("off", "log", "block")
STEPS = {  # kind: (name, exits)
    "start": ("开始", ("yes",)), "ip": ("IP 匹配", ("yes", "no")), "geo": ("国家和地区", ("yes", "no")), "ua": ("浏览器标识", ("yes", "no")), "path": ("网址路径", ("yes", "no")),
    "bad": ("恶意 IP 名单", ("yes", "no")), "waf": ("安全防护", ("yes", "no")), "check": ("浏览器验证", ("yes",)), "block": ("阻止", ())}
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
MOST_GRAPHS, MOST_STEPS = 10, 40  # nginx follows at most 100 variables that lead to one another


def clean_step(raw, strict=True):
    """strict: nothing may be missing, because this chart is about to be used."""
    kind = raw.get("type")
    if kind not in STEPS:
        raise ValueError("画布里有不认识的节点")
    step = {"id": clean_int(raw.get("id"), 1, 999, "节点编号"), "type": kind, "name": clean_words(raw.get("name"), 30, "节点名称") or STEPS[kind][0],
            "x": clean_int(raw.get("x", 0), -20000, 20000, "节点位置"), "y": clean_int(raw.get("y", 0), -20000, 20000, "节点位置")}
    step |= {k: clean_int(raw.get(k) or 0, 0, 999, "连线") for k in STEPS[kind][1]}

    def need(ok, text):
        if strict and not ok:
            raise ValueError(f"节点“{step['name']}”{text}")
    try:
        if kind == "ip":
            step["ips"] = clean_list(raw.get("ips") or [], clean_net, 500, "IP")
            need(step["ips"], "还没有填写 IP")
        elif kind == "geo":
            step["countries"] = clean_list(raw.get("countries") or [], clean_country, 250, "国家和地区")
            need(step["countries"], "还没有选择国家或地区")
        elif kind == "ua":
            step["words"] = clean_list(raw.get("words") or [], lambda v: clean_text(v, "关键词"), 100, "关键词")
            if any(len(v.replace("*", "")) < 3 or v.count("*") > 3 for v in step["words"]):
                raise ValueError("关键词至少 3 个字符，最多用 3 个 *，否则容易误拦")
            step["empty"] = clean_bool(raw.get("empty") in (True, 1, "1", "true"))
            need(step["words"] or step["empty"], "还没有填写关键词")
        elif kind == "path":
            step["paths"] = clean_list(raw.get("paths") or [], clean_path, 50, "路径")
            given = raw.get("methods") or []
            if not isinstance(given, list) or not all(isinstance(m, str) for m in given) or not set(given) <= set(METHODS):
                raise ValueError("请求方法不对")
            step["methods"] = [m for m in METHODS if m in given]
            need(step["paths"] or step["methods"], "还没有填写路径或请求方法")
        elif kind in ("bad", "waf"):
            have, given = ("drop", "ipsum") if kind == "bad" else (*WAF_NAMES, "scan"), raw.get("kinds") or []
            if not isinstance(given, list) or not all(isinstance(m, str) for m in given) or strict and not set(given) <= set(have):
                raise ValueError("选项不存在")
            step["kinds"] = [k for k in have if k in given]
            need(step["kinds"], "至少要打开一项")
    except ValueError as exc:
        raise exc if str(exc).startswith("节点“") else ValueError(f"节点“{step['name']}”：{exc}") from None
    return step


# pages of these kinds never show the browser check; the same words as in _needs
NO_CHECK = re.compile(rf"\.({STATIC_EXT[1:-1]}|txt|xml|json|map|mp4|mp3|pdf|zip)$|^/([^/]+/)?(api|wp-json|feed|emby|\.well-known)(/|$)", re.I)


def plain_path(uri):
    """What nginx calls $uri: without the query, decoded, with .. and double slashes resolved."""
    out = []
    for part in unquote(uri.split("?")[0]).split("/")[1:]:
        if part == "..":
            out = out[:-1]
        elif part not in ("", "."):
            out.append(part)
    return "/" + "/".join(out) + ("/" if out and re.search(r"/\.{0,2}$", unquote(uri.split("?")[0])) else "")


def reached(graph):
    """Steps a request can really come to, each before the ones it leads to; ValueError when the lines run in a circle."""
    by, done, busy = {n["id"]: n for n in graph["nodes"]}, [], set()

    def walk(i):
        if i in busy:
            raise ValueError("连线绕成了一个圈，请求会永远走不完")
        if i and by[i] not in done:
            busy.add(i)
            for k in reversed(STEPS[by[i]["type"]][1]):
                walk(by[i][k])
            busy.discard(i)
            done.append(by[i])
    for n in graph["nodes"]:  # a circle nobody comes to is still a mistake
        walk(n["id"])
    done.clear()
    walk(next(n["id"] for n in graph["nodes"] if n["type"] == "start"))
    return done[::-1]


def clean_graph(raw):
    if not isinstance(raw, dict) or raw.get("mode", "off") not in GRAPH_MODES:
        raise ValueError("规则流程的格式不对")
    graph = {"id": clean_int(raw.get("id"), 1, 9999, "规则流程编号"), "name": clean_words(raw.get("name"), 30, "名称") or "规则流程", "mode": raw.get("mode", "off"),
             "all": clean_bool(raw.get("all", False)), "sites": clean_list(raw.get("sites") or [], clean_domain, 1000, "域名")}
    nodes = raw.get("nodes")
    if not isinstance(nodes, list) or not all(isinstance(n, dict) for n in nodes) or len(nodes) > MOST_STEPS:
        raise ValueError(f"一个流程最多 {MOST_STEPS} 个节点")
    draft = [clean_step(n, strict=False) for n in nodes]
    ids = {n["id"]: n["type"] for n in draft}
    if len(ids) != len(draft) or [n["type"] for n in draft].count("start") != 1:
        raise ValueError("流程里要有且只有一个“开始”")
    for n in draft:
        for k in STEPS[n["type"]][1]:
            if n[k] and ids.get(n[k], "start") == "start":
                raise ValueError(f"节点“{n['name']}”连到了不存在的地方")
    used = {n["id"] for n in reached({"nodes": draft})}
    # what no line leads to does nothing, so it may stay unfinished
    return {**graph, "nodes": [clean_step(n, strict=graph["mode"] != "off" and n["id"] in used) for n in nodes]}


def clean_graphs(raw, strict=True):
    """Not strict: a chart this program cannot read is left out, the others still work."""
    if not isinstance(raw, list) or len(raw) > MOST_GRAPHS:
        if strict:
            raise ValueError(f"最多 {MOST_GRAPHS} 个规则流程")
        raw = raw[:MOST_GRAPHS] if isinstance(raw, list) else []
    out = []
    for g in raw:
        try:
            out.append(clean_graph(g))
        except (ValueError, TypeError, AttributeError):
            if strict:
                raise
    if len({g["id"] for g in out}) != len(out):
        raise ValueError("规则流程的编号重复")
    return out


def graph_conf(graphs, waf):
    """What each step asks about a request: the same for all sites, so it is written once. -> $cdn_t<chart>_<step> is 1 or 0"""
    out = []
    for g in graphs:
        for n in reached(g) if g["mode"] != "off" else []:
            var, kind, rows = f"$cdn_t{g['id']}_{n['id']}", n["type"], ["default 0"]
            source = {"ip": "geo ", "geo": "map $cdn_cc ", "ua": "map $http_user_agent ", "path": 'map "$request_method:$uri" ', "bad": "map $cdn_bad "}.get(kind)
            if kind == "ip":
                rows += [f"{x} 1" for x in sorted({x for v in n["ips"] for x in nets(v)})]
            elif kind == "geo":
                rows += [f"{cc} 1" for cc in n["countries"]]
            elif kind == "ua":
                rows += [f'"" {int(n["empty"])}'] + [f'"~*{".*".join(re.escape(p) for p in v.split("*"))}" 1' for v in n["words"]]
            elif kind == "path":
                rows += [f'"(?s)^({"|".join(n["methods"]) or "[^:]+"}):{wildcard(p)[5:]}" 1'.replace('"', '"~', 1) for p in n["paths"] or ["/*"]]
            elif kind == "bad":
                rows += [f"{k} 1" for k, names in LIST_KINDS.items() if set(names) & set(n["kinds"])]
            elif kind == "waf":
                found, tools = [f'"~*{p}" 1' for k, p in WAF if k in n["kinds"]], (SCANNERS if waf["scan"] is None else waf["scan"]) if "scan" in n["kinds"] else ()
                source = "map $request_uri "
                if tools:
                    if found:
                        out.append(f"{source}{var}u {{ {'; '.join(rows + found)}; }}")
                        rows = [f"default {var}u"]
                    source, found = "map $http_user_agent ", [f'"~*({"|".join(map(re.escape, tools))})" 1']
                rows += found
            else:
                continue
            out.append(f"{source}{var} {{ {'; '.join(rows)}; }}")
    return "".join(x + "\n" for x in out)


def _graph(g, uid, skip, needs):
    """Follow the lines backwards: what a step leads to is known before the step itself. -> (maps, variable holding "", ck or flow-<chart>-<step>)"""
    out, ends = [], {0: '""'}
    for n in reached(g)[::-1]:
        kind, var = n["type"], f"$cdn_f{g['id']}_{n['id']}_{uid}"
        if kind == "block":
            ends[n["id"]] = f'"flow-{g["id"]}-{n["id"]}"'
        elif kind == "start" or kind == "check" and not needs:
            ends[n["id"]] = ends[n["yes"]]
        elif kind == "check":
            out.append(f"map {needs} {var} {{ default {ends[n['yes']]}; 1 " + ("ck" if g["mode"] == "block" else f'"flow-{g["id"]}-{n["id"]}"') + "; }")
            ends[n["id"]] = var
        else:
            test = f"$cdn_t{g['id']}_{n['id']}"
            source, no = (f'"{skip}{test}"', "01") if skip and kind == "waf" else (test, "1")
            out.append(f"map {source} {var} {{ default {ends[n['no']]}; {no} {ends[n['yes']]}; }}")
            ends[n["id"]] = var
    var = f"$cdn_f{g['id']}_{uid}"  # our own machines and the administrator never get stuck in here
    out.append(f'map $cdn_free {var} {{ default {ends[next(n["id"] for n in g["nodes"] if n["type"] == "start")]}; 1 ""; }}')
    return out, var


def ident(domain):
    return hashlib.sha1(domain.encode()).hexdigest()[:12]


def wildcard(path, redirect=False):
    """/old/* -> anchored regular expression. A redirect copies the matched part into a
    header, so control characters and spaces must not match there."""
    star = r"([^\x00-\x20\x7f]*)" if redirect else "(.*)"
    return "(?s)^" + star.join(re.escape(p) for p in path.split("*")) + r"\z"


def _acme(acme_proxy):
    if acme_proxy:
        body = f"proxy_pass http://{clean_ip(acme_proxy)}; proxy_set_header Host $host;"
    else:
        body = "root /var/www/acme;"
    return f"    location ^~ /.well-known/acme-challenge/ {{ {body} }}"


def _http_server(domain, acme_proxy, has_cert):
    if has_cert:
        rest = "    location / { return 301 https://$host$request_uri; }"
    else:
        rest = ("    location / { default_type text/plain; charset utf-8; add_header Retry-After 60 always; "
                "return 503 \"HTTPS certificate is being issued, please retry in a minute.\\n\"; }")
    return f"""server {{
    listen 80;
    server_name {domain};
    access_log off;
    client_header_timeout 15s;
    keepalive_requests 20;
{_acme(acme_proxy)}
{rest}
}}
"""


def _tls_head(domain, cert_dir):
    return f"""server {{
    listen 443 ssl http2;
    server_name {domain};
    ssl_certificate     {cert_dir}/{domain}/fullchain.pem;
    ssl_certificate_key {cert_dir}/{domain}/privkey.pem;
{TLS}
"""


def challenge_page(token):
    """Shown once per visitor while a site is under attack. A real browser sets the cookie and comes straight back."""
    half = len(token) // 2
    return ("<!doctype html><html lang=zh><meta charset=utf-8><meta name=viewport content='width=device-width'><title>正在验证浏览器</title>"
            "<body style='font:16px system-ui;text-align:center;padding:20vh 20px;color:#334155'><p id=m>正在验证浏览器，马上进入网站…</p><noscript>请开启 JavaScript 后刷新</noscript>"
            f"<script>document.cookie='cdn_ck='+['{token[half:]}','{token[:half]}'].reverse().join('')+';path=/;max-age=86400;secure;samesite=lax';"
            "if(document.cookie.indexOf('cdn_ck=')<0)document.getElementById('m').textContent='请允许网站使用 Cookie 后刷新';"
            "else setTimeout(function(){location.reload()},300)</script>")


PAGES = "/etc/nginx/cdn-pages"
PAGE_WORDS = {"down": ("网站暂时打不开", "网站的服务器现在没有回应，通常几分钟内会恢复。这个页面会自动重试，也可以稍后再来。"),
              "maint": ("网站维护中", "我们正在维护网站，很快就回来。给你带来不便，请谅解。")}


def page(site, kind):
    """The page visitors get when the origin fails (down) or while the site is closed on purpose (maint)."""
    o, k = site["options"], {"down": "err", "maint": "maint"}[kind]
    if o[k + "_html"]:
        return o[k + "_html"] + f"\n<!-- {MARKER} -->\n"
    title, text = (html.escape(o[f"{k}_{x}"] or d) for x, d in zip(("title", "text"), PAGE_WORDS[kind]))
    return f"""<!doctype html>
<html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta name="robots" content="noindex">
<meta http-equiv="refresh" content="{30 if kind == "down" else 120}"><title>{title}</title>
<style>:root{{color-scheme:light dark}}body{{margin:0;min-height:100vh;display:grid;place-items:center;font:16px/1.7 system-ui,sans-serif;background:Canvas;color:CanvasText}}
main{{max-width:30rem;padding:2rem;text-align:center}}h1{{font-size:1.5rem;margin:0 0 .5rem}}p{{margin:0;opacity:.75;white-space:pre-line}}small{{display:block;margin-top:2rem;opacity:.5}}</style></head>
<body><main><h1>{title}</h1><p>{text}</p><small>{html.escape(site["domain"])}</small></main></body></html>
<!-- {MARKER} -->
"""


def page_files(site):
    o, d = site["options"], site["domain"]
    return {f"{d}-{kind}.html": page(site, kind) for kind, on in (("down", o["err_page"] != "off"), ("maint", o["maint"])) if on}


def _page_location(domain, kind, code, wait):
    return f"""    location @cdn_{kind} {{
        root {PAGES};
        types {{ text/html html; }}
        default_type text/plain;
        charset utf-8;
        add_header Retry-After {wait} always;
        add_header Cache-Control no-store always;
        if ($cdn_html = 0) {{ return {code} "{PAGE_WORDS[kind][0]}\\n"; }}
        rewrite ^ /{domain}-{kind}.html break;
    }}
"""


def _guard(uid, allow, level, tuned):
    """-> (http-level text, server-level text)"""
    g, out = tuned[level], []
    out.append(f'map "$cdn_free{allow}" $cdn_gk_{uid} {{ default ""; 00 $binary_remote_addr; }}')
    out.append(f'map "$cdn_free{allow}$uri" $cdn_gd_{uid} {{ default ""; "~*\\.{STATIC_EXT}$" ""; "~^00" $binary_remote_addr; }}')
    out.append(f"limit_req_zone $cdn_gd_{uid} zone=cdn_gd_{uid}:2m rate={g['dyn']}r/s;")
    out.append(f"limit_req_zone $cdn_gk_{uid} zone=cdn_ga_{uid}:2m rate={g['all']}r/s;")
    out.append(f"limit_conn_zone $cdn_gk_{uid} zone=cdn_gc_{uid}:2m;\nlimit_conn_zone $server_name zone=cdn_gs_{uid}:32k;")
    server = (f"    limit_req zone=cdn_gd_{uid} burst={g['dyn_burst']} nodelay;\n    limit_req zone=cdn_ga_{uid} burst={g['all_burst']} nodelay;\n"
              f"    limit_conn cdn_gc_{uid} {g['conn']};\n    limit_conn cdn_gs_{uid} {g['site']};\n")
    return "\n".join(out), server


APP = 'map "$http_authorization$http_x_emby_authorization$http_x_emby_token" $cdn_app_{} {{ default 1; "" 0; }}'


def _needs(name, uid, allow, some, token):
    """1 for a page that is opened without a passed browser check. Programs calling an interface cannot run a script, so they never count."""
    # braces: without them a following 0 would become part of the name
    return (f'map "$cdn_free{allow}${{cdn_app_{uid}}}{some}:$request_method:$http_upgrade|$cookie_cdn_ck|$uri" {name} {{\n    default 0;\n'
            f'    "~^0000:[A-Z]+:[^|]*\\|{token}\\|" 0;\n    "~*\\.({STATIC_EXT[1:-1]}|txt|xml|json|map|mp4|mp3|pdf|zip)$" 0;\n'
            '    "~*^0000:GET:[^|]*\\|[^|]*\\|/([^/]+/)?(api|wp-json|feed|emby|\\.well-known)(/|$)" 0;\n    "~*^0000:GET:websocket\\|" 0;\n    "~^0000:(GET|HEAD):" 1;\n}')


def _check(uid, allow, always, wants, token):
    """Ask for the browser check: always, or only when one of `wants` is 1. -> (http-level text, server-level text, variable)"""
    out, some = [], "0"
    if not always:
        some = f"$cdn_calm_{uid}"
        out.append(f'map "{"".join(wants)}" {some} {{ default 1; ~1 0; }}')
    out.append(_needs(f"$cdn_ck_{uid}", uid, allow, some, token))
    # 597 and 598 exist only inside nginx, so an answer of the origin can never lead to these pages
    return "\n".join(out), f"    error_page 597 = @cdn_check;\n    if ($cdn_ck_{uid}) {{ return 597; }}\n", f"$cdn_ck_{uid}"


def _guards(site, uid, level, token, tuned, waf, graphs=()):
    """http-level maps -> $cdn_act_<uid> says why a request is suspicious, $cdn_deny_<uid> whether to refuse it."""
    o, out = site["options"], []

    def add(kind, source, name, lines):
        out.append(f"{kind} {source}${name}_{uid} {{\n" + "".join(f"    {x};\n" for x in lines) + "}")
        return f"${name}_{uid}"
    allow = add("geo", "", "cdn_allow", ["default 0", "127.0.0.1 1"] + [f"{n} 1" for n in sorted({n for v in o["ip_allow"] for n in nets(v)} - {"127.0.0.1"})])
    parts, reasons = [allow], ['default ""', '"~^1" ""']

    def reason(var, value):
        reasons.append(f'"~^0{":0" * (len(parts) - 1)}:{"1" if value else ".+"}" "{value or "waf-" + var}"')
        parts.append(var)
    if o["ip_deny"]:
        reason(add("geo", "", "cdn_ipdeny", ["default 0"] + [f"{n} 1" for n in sorted({n for v in o["ip_deny"] for n in nets(v)})]), "ip")
    wants = []
    if o["geo_mode"] != "off":  # an address nobody can place is let through
        a, b = (0, 1) if o["geo_mode"] == "deny" else (1, 0)
        far = add("map", '"$cdn_free$cdn_cc" ', "cdn_far", [f"default {a}", "~^1 0", "0ZZ 0"] + [f"0{cc} {b}" for cc in o["geo_list"]])
        if o["geo_act"] == "block":
            reason(far, "country")
        else:
            wants.append(far)
    if o["lists"]:
        reason("$cdn_listed", "badip")
        wants.append("$cdn_doubt")
    if o["ua_deny"]:
        reason(add("map", "$http_user_agent ", "cdn_ua", ["default 0"] + [f'"~*{re.escape(v)}" 1' for v in o["ua_deny"]]), "ua")
    if o["hotlink"]:
        ok = [site["domain"]] + o["hotlink_allow"]
        ref = add("map", "$http_referer ", "cdn_ref", ["default 1", f'"" {int(not o["hotlink_empty"])}'] +
                  [f'"~*^https?://([^/]+\\.)?{re.escape(d)}(:[0-9]+)?(/|$)" 0' for d in ok])
        media = add("map", "$uri ", "cdn_media", ["default 0", f'"~*{MEDIA}" 1'])
        reason(add("map", f'"{media}{ref}" ', "cdn_hot", ["default 0", '"11" 1']), "hotlink")
    if o["xmlrpc_off"]:
        reason(add("map", "$uri ", "cdn_rpc", ["default 0", r'"~*/xmlrpc\.php(/|$)" 1']), "xmlrpc")
    both, needs = "", ""
    if o["waf"] != "off":  # stays last: its value may be empty
        # own rules come first. `mine` is refused on every site, `own` follows the site's setting like the built-in classes
        own = lambda where: [f'"~*{".*".join(re.escape(p) for p in x["text"].split("*"))}" {"mine" if x["deny"] else "own"}'
                             for x in sorted(waf["own"], key=lambda x: not x["deny"]) if x["where"] == where]
        tools = SCANNERS if waf["scan"] is None else waf["scan"]
        bad = add("map", "$request_uri ", "cdn_uri", ['default ""'] + own("url") + [f'"~*{p}" {k}' for k, p in WAF if k not in waf["off"]])
        both = add("map", "$http_user_agent ", "cdn_scan", [f"default {bad}"] + own("ua") + ([f'"~*({"|".join(map(re.escape, tools))})" scan'] if tools else []))
        if o["waf_skip"]:
            both = add("map", "$uri ", "cdn_waf", [f"default {both}"] + [f'"~{wildcard(p)}" ""' for p in o["waf_skip"]])
        if not graphs:
            reason(both, None)
    if graphs:
        # what a chart refuses comes first, then the request check, then charts that only take notes: a note must never hide a refusal
        asks = any(n["type"] == "check" for g in graphs for n in reached(g))
        needs = asks and token and f"$cdn_fk_{uid}"
        skip = add("map", "$uri ", "cdn_fs", ["default 0"] + [f'"~{wildcard(p)}" 1' for p in o["waf_skip"]]) if o["waf_skip"] else ""
        if needs:
            out.append(APP.format(uid))
            out.append(_needs(needs, uid, allow, "0", token))
        last = add("map", f"{both} ", "cdn_fw", [f'default "waf-{both}"', '"" ""']) if both else '""'
        for i, g in enumerate(sorted(graphs, key=lambda g: g["mode"] == "block")):
            maps, var = _graph(g, uid, skip, needs)
            out.extend(maps)
            if g["mode"] == "log":
                last = add("map", f"{last} ", f"cdn_fl{i}", [f"default {last}", f'"" {var}']) if last != '""' else var
            else:
                last = add("map", f"{var} ", f"cdn_fl{i}", [f"default {var}", f'"" {last}', f"ck {last}"])
                if needs and any(n["type"] == "check" for n in reached(g)):
                    wants.append(add("map", f"{var} ", f"cdn_fc{i}", ["default 0", "ck 1"]))
        reasons.append(f'"~^0{":0" * (len(parts) - 1)}:.+" "{last}"')
        parts.append(last)
    act = add("map", '"' + ":".join(parts) + '" ', "cdn_act", reasons)
    deny = add("map", f"{act} ", "cdn_deny", ["default 1", '"" 0'] + (['"~^waf" 0', '"waf-mine" 1'] if o["waf"] == "log" else []) +
               [f'"~^flow-({"|".join(str(g["id"]) for g in graphs if g["mode"] == "log")})-" 0'] * any(g["mode"] == "log" for g in graphs))
    limits, conns, check = [], [], None
    if level != "off":
        text, server = _guard(uid, allow, level, tuned)
        out.append(text)
        conns.append(server)
    for i, r in enumerate(o["limits"]):
        # images, scripts and allow-listed addresses do not count
        key = add("map", f'"{allow}$uri" ', f"cdn_lk{i}", ['default ""', f'"~*^0.*\\.{STATIC_EXT}$" ""', f'"~{wildcard("0" + r["path"])}" $binary_remote_addr'])
        out.append(f"limit_req_zone {key} zone=cdn_l{i}_{uid}:1m rate={r['n']}r/{r['per']};")
        limits.append(f"    limit_req zone=cdn_l{i}_{uid} burst={max(1, r['n'] * (2 if r['per'] == 's' else 1))} nodelay;\n")
    if o["login_limit"]:  # only submitting the form counts, opening the page does not
        n = o["login_limit"]
        key = add("map", f'"{allow}$request_method:$uri" ', "cdn_login", ['default ""', r'"~*^0POST:.*/wp-login\.php(/|$)" $binary_remote_addr'])
        out.append(f"limit_req_zone {key} zone=cdn_login_{uid}:1m rate={n}r/m;")
        limits.append(f"    limit_req zone=cdn_login_{uid}{f' burst={n - 1} nodelay' if n > 1 else ''};\n")
    if o["rate_kb"]:
        rate = add("map", f'"$cdn_free{allow}" ', "cdn_rate", ["default 0", f"00 {o['rate_kb']}k"])
        conns.append(f"    limit_rate {rate};\n    limit_rate_after {o['rate_after']}m;\n")
    if o["rate_conn"]:  # a page loads many small files at once, so only large files and parts of files count
        key = add("map", f'"$cdn_free{allow}$http_range|$uri" ', "cdn_part", ['default ""', '"~^00[^|]+\\|" $binary_remote_addr', f'"~*^00.*\\.{BIG_EXT}$" $binary_remote_addr'])
        out.append(f"limit_conn_zone {key} zone=cdn_part_{uid}:2m;")
        conns.append(f"    limit_conn cdn_part_{uid} {o['rate_conn']};\n")
    if any("limit_conn " in x for x in conns):
        conns.append("    limit_conn_status 429;\n    limit_conn_log_level info;\n")
    if limits or level != "off":
        limits.append("    limit_req_status 429;\n    limit_req_log_level info;\n")
    if o["maint"]:  # the administrator and the allow list still see the real site
        shut = add("map", f'"$cdn_free{allow}" ', "cdn_shut", ["default 0", "00 1"])
        limits.append(f"    if ({shut}) {{ return 598; }}\n")
    always = level == "strict" and tuned["strict"]["check"]
    if token and (always or wants):
        if not needs:
            out.append(APP.format(uid))
        text, server, check = _check(uid, allow, always, wants, token)
        out.append(text)
        limits.append(server)
    limits = conns + limits
    if check:  # shown in the log, so that addresses which never pass can be blocked
        act = add("map", f'"{check}{act}" ', "cdn_why", [f"default {act}", '"1" check'])
    return "\n".join(out), act, deny, "".join(limits), check


def _log_format(uid, act):
    return (f"log_format cdn_log_{uid} escape=json '{{\"t\":$msec,\"h\":\"$server_name\",\"s\":\"$status\",\"b\":$body_bytes_sent,"
            "\"c\":\"$upstream_cache_status\",\"i\":\"$remote_addr\",\"m\":\"$request_method\",\"u\":\"$request_uri\",\"r\":\"$http_referer\","
            f"\"a\":\"$http_user_agent\",\"d\":$cdn_took,\"o\":\"$upstream_status\",\"p\":\"$server_protocol\",\"x\":\"{act}\"}}';")


def _proxy(site):
    o, scheme = site["options"], site["origin_scheme"]
    host = o["host_header"] or "$host"
    out = f"""        proxy_http_version 1.1;
        proxy_set_header Host {host};
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $cdn_connection;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-Host $host;
        proxy_connect_timeout 10s;
        proxy_send_timeout 300s;
        proxy_read_timeout 300s;"""
    if scheme == "https":
        out += f"\n        proxy_ssl_server_name on;\n        proxy_ssl_name {host};"
        if o["origin_verify"]:
            out += ("\n        proxy_ssl_verify on;\n        proxy_ssl_verify_depth 4;"
                    "\n        proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;")
    if o["host_header"]:  # keep visitors on this domain when the origin redirects to its own name
        out += "".join(f"\n        proxy_redirect {p}://{host}/ https://$host/;" for p in ("http", "https"))
    for x in o["req_headers"]:
        out += f'\n        proxy_set_header {x["name"]} "{x["value"]}";'
    return out


def _headers(o):
    """Repeated in every location, because nginx drops inherited headers as soon as a location adds its own."""
    # an origin that offers HTTP/3 means its own port, visitors would try it on the node and wait for nothing
    add, hide = {}, ["Alt-Svc"]
    if o["hsts_days"]:
        add["Strict-Transport-Security"] = f"max-age={o['hsts_days'] * 86400}"
    if o["upgrade_insecure"]:
        add["Content-Security-Policy"] = "upgrade-insecure-requests"
    if o["sec_headers"]:
        add |= {"X-Content-Type-Options": "nosniff", "X-Frame-Options": "SAMEORIGIN", "Referrer-Policy": "strict-origin-when-cross-origin"}
    if o["hide_origin"]:
        hide += ["X-Powered-By", "X-Generator", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Runtime", "X-Backend-Server"]
    for x in o["res_headers"]:
        for k in [k for k in add if k.lower() == x["name"].lower()]:
            del add[k]
        if x["value"]:
            add[x["name"]] = x["value"]
        else:
            hide.append(x["name"])
    # a policy sent by the origin stays: two policies both apply, replacing one could break the page
    hide += [k for k in add if not (k == "Content-Security-Policy" and o["upgrade_insecure"])]
    names = {k.lower(): k for k in hide}
    return "".join(f"\n        proxy_hide_header {k};" for k in names.values()) + \
        "".join(f'\n        add_header {k} "{v}" always;' for k, v in add.items())


# Against connections that are opened and then kept waiting; also gives real visitor addresses behind Cloudflare.
CONNECTION = """    client_header_timeout 15s;
    client_body_timeout 30s;
    send_timeout 60s;
    reset_timedout_connection on;
""" + "".join(f"    set_real_ip_from {n};\n" for n in CLOUDFLARE) + "    real_ip_header CF-Connecting-IP;\n"


def render_site(raw, has_cert, acme_proxy=None, cert_dir="/etc/cdn-node/certs", now=None, attack=False, stop="", secret="", tuned=None, waf=None, graphs=()):
    """attack: tighten this site for now; stop: serve nothing but a short notice, to keep the machine's traffic allowance.
    graphs: all charts drawn on the page; http_conf must have been given the same ones."""
    site = clean_site(raw)
    domain, scheme, o = site["domain"], site["origin_scheme"], site["options"]
    uid = ident(domain)
    name = "cdn_" + uid
    out = [MARKER, f"# {domain} -> {scheme}://{site['origin_host']}:{site['origin_port']}",
           _http_server(domain, acme_proxy, has_cert)]
    if not has_cert:
        return "\n".join(out)
    dev = o["dev_until"] > (time.time() if now is None else now)
    proxy, headers, target = _proxy(site), _headers(o), f"\n        proxy_pass {scheme}://{name};\n    }}\n"
    servers = f"server {site['origin_host']}:{site['origin_port']};"
    if o["origins"]:
        servers = f"server {site['origin_host']}:{site['origin_port']} max_fails=2 fail_timeout=15s;" + "".join(
            f" server {x['host']}:{x['port']} max_fails=2 fail_timeout=15s" + (" backup;" if x["backup"] else f" weight={x['weight']};") for x in o["origins"])
        if o["sticky"]:
            servers = "ip_hash; " + servers
    level = "strict" if attack and o["guard"] == "auto" else o["guard"]
    day = int((time.time() if now is None else now) // 86400)
    token = hashlib.sha256(f"{secret}|{domain}|{day}".encode()).hexdigest()[:32] if secret else ""
    if stop:
        out.append(_log_format(uid, "stop") + "\n")
        out.append(_tls_head(domain, cert_dir) + CONNECTION + f"""    access_log /var/log/nginx/cdn-stats.log cdn_log_{uid};
    location / {{
        default_type text/html;
        charset utf-8;
        add_header Retry-After 3600 always;
        add_header Cache-Control no-store always;
        return 503 "{stop}";
    }}
}}
""")
        return "\n".join(out)
    maps, act, deny, limits, check = _guards(site, uid, level, token, tuned or tune(), waf or clean_waf(),
                                              [g for g in graphs if g["mode"] != "off" and (g["all"] or domain in g["sites"])])
    out.append(f"upstream {name} {{ {servers} keepalive 32; keepalive_timeout 300s; }}\n")
    out.append(maps + "\n" + _log_format(uid, act) + "\n")
    out.append(_tls_head(domain, cert_dir) + CONNECTION + f"""    client_max_body_size {site['max_upload_mb']}m;
    access_log /var/log/nginx/cdn-stats.log cdn_log_{uid};
    gzip on;
    gzip_vary on;
    gzip_comp_level 5;
    gzip_min_length 1024;
    gzip_types text/css text/plain text/javascript application/javascript application/json application/manifest+json image/svg+xml;
    if ({deny}) {{ return 403; }}
{limits}""")
    if o["err_page"] != "off":
        both = o["err_page"] == "all"  # also replace what the origin itself says when its program is down
        out.append(f"    error_page 502 {'503 ' if both else ''}504 @cdn_down;\n{'    proxy_intercept_errors on;' if both else ''}\n" + _page_location(domain, "down", 502, 30))
    if o["maint"]:
        out.append("    error_page 598 =503 @cdn_maint;\n" + _page_location(domain, "maint", 503, 600))
    if check:
        out.append(f"""    location @cdn_check {{
        default_type text/html;
        charset utf-8;
        add_header Retry-After 30 always;
        add_header Cache-Control no-store always;
        return 503 "{challenge_page(token)}";
    }}
""")

    def cached(match, valid, page=False, wp=False):
        if dev:
            return f"    location {match} {{\n{proxy}{headers}\n        add_header X-Cache DEV always;{target}"
        ttl = f"\n        expires {o['browser_ttl']}s;" if o["browser_ttl"] and not page else ""
        own = " $cdn_wp_own $cdn_wp_args $http_authorization" if wp else " $cdn_login $http_authorization" if page else ""
        skip = f"\n        proxy_cache_bypass{own};" if own else ""
        skip += f"\n        proxy_ignore_headers Vary;\n        proxy_no_cache {'$cdn_wp_vary' if wp else '$cdn_vary'}{own};"
        if wp:  # never let a visitor wait for a page that is there; an empty header is not sent, it only makes nginx look at the clock
            ttl += "\n        proxy_cache_background_update on;\n        add_header X-Took $cdn_none;"
        kind = "w${cdn_phone}" if wp else "v"  # pages of WordPress are cleared on their own after every change
        return f"""    location {match} {{
{proxy}
        proxy_set_header Accept-Encoding "";
        proxy_cache cdn;
        proxy_cache_key "{kind}{site['cache_version']}|$host{'$uri' if o['ignore_query'] and not page else '$request_uri'}";
        proxy_cache_valid 200 {valid};
        proxy_cache_lock on;
        proxy_cache_use_stale error timeout updating http_502 http_503 http_504;{skip}{ttl}{headers}
        add_header X-Cache $upstream_cache_status always;{target}"""
    # nginx cannot slow down an unbuffered answer; keep what is waiting in memory instead of filling the disk
    slow = "\n        proxy_max_temp_file_size 0;" if o["rate_kb"] else ""
    plain = f"""{proxy}{headers}
        proxy_buffering {'on' if site['buffering'] or site['options']['rate_kb'] else 'off'};{slow}{target}"""
    for r in o["rules"]:
        redirect = r["action"].startswith("redirect")
        match = f'~ "{wildcard(r["path"], redirect)}"'
        if redirect:
            to = r["value"] + ("" if "?" in r["value"] else "$is_args$args")
            out.append(f'    location {match} {{ return {r["action"][-3:]} "{to}"; }}\n')
        elif r["action"] == "block":
            out.append(f"    location {match} {{ return 403; }}\n")
        elif r["action"] == "cache":
            out.append(cached(match, r["value"] + "h", page=True))
        else:
            out.append(f"    location {match} {{\n{plain}")
    pattern = PROFILES[site["cache_profile"]]
    if pattern:
        out.append(cached(f'~* "{pattern}"', f"{site['cache_days']}d"))
    if o["wp_page"]:
        out.append(cached(f'~ "{WP_PAGE}"', f"{o['wp_page']}s", page=True, wp=True))
    out.append(f"    location / {{\n{plain}}}\n")
    return "\n".join(out)
