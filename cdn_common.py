"""Shared by the panel and every node: input validation and nginx rendering.

Nodes never accept raw nginx text from the panel. They receive structured
fields, validate them again here, and render the configuration themselves.
"""
import hashlib
import ipaddress
import re
import time
from urllib.parse import unquote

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
ACTIONS = ("redirect301", "redirect302", "cache", "bypass", "block")
BROWSER_TTL = (0, 3600, 14400, 86400, 604800, 2592000)
DEFAULTS = {
    "hsts_days": 0, "upgrade_insecure": False,
    "ignore_query": False, "browser_ttl": 0, "dev_until": 0,
    "ip_allow": [], "ip_deny": [], "ua_deny": [],
    "hotlink": False, "hotlink_allow": [], "hotlink_empty": True,
    "waf": "log", "waf_skip": [], "limits": [],
    "rules": [], "res_headers": [], "req_headers": [], "sec_headers": False, "hide_origin": False,
    "host_header": "", "origin_verify": False, "origins": [], "sticky": False,
}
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
    o["dev_until"] = clean_int(o["dev_until"], 0, 2**40, "开发模式时间")
    o["ip_allow"] = clean_list(o["ip_allow"], clean_net, 500, "IP 白名单")
    o["ip_deny"] = clean_list(o["ip_deny"], clean_net, 500, "IP 黑名单")
    o["ua_deny"] = clean_list(o["ua_deny"], lambda v: clean_text(v, "浏览器标识"), 50, "浏览器标识黑名单")
    if any(len(v) < 3 for v in o["ua_deny"]):
        raise ValueError("浏览器标识至少 3 个字符，否则容易误拦")
    o["hotlink_allow"] = clean_list(o["hotlink_allow"], clean_domain, 50, "防盗链允许的域名")
    if o["waf"] not in ("off", "log", "block"):
        raise ValueError("攻击拦截的模式不对")
    o["waf_skip"] = clean_list(o["waf_skip"], clean_path, 50, "不检查的路径")
    o["limits"] = clean_rows(o["limits"], clean_limit, 5, "限速规则")
    o["rules"] = clean_rows(o["rules"], clean_rule, 20, "页面规则")
    for k, name in (("res_headers", "响应头"), ("req_headers", "请求头")):
        o[k] = clean_rows(o[k], clean_header, 20, name)
        if len({x["name"].lower() for x in o[k]}) != len(o[k]):
            raise ValueError(f"{name}里有重复的名字")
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
"""

TLS = """    ssl_session_cache shared:cdn_ssl:10m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;"""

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
    ("rce", r"(php|expect|phar)(:|%3a)//|(allow_url_include|auto_prepend_file)|(base64_decode|passthru|shell_exec|phpinfo|system)(\(|%28)"
            r"|(\$|%24)(\{|%7b)jndi|/vendor/phpunit/|invokefunction|(;|%3b|\||%7c|`|%60)(%20|\+)*(wget|curl|bash|nc)(%20|\+)"),
)
SCANNERS = "sqlmap|nikto|nmap|masscan|zgrab|nuclei|acunetix|nessus|wpscan|dirbuster|gobuster|dirsearch|hydra"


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


def _guards(site, uid):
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
    if o["ua_deny"]:
        reason(add("map", "$http_user_agent ", "cdn_ua", ["default 0"] + [f'"~*{re.escape(v)}" 1' for v in o["ua_deny"]]), "ua")
    if o["hotlink"]:
        ok = [site["domain"]] + o["hotlink_allow"]
        ref = add("map", "$http_referer ", "cdn_ref", ["default 1", f'"" {int(not o["hotlink_empty"])}'] +
                  [f'"~*^https?://([^/]+\\.)?{re.escape(d)}(:[0-9]+)?(/|$)" 0' for d in ok])
        media = add("map", "$uri ", "cdn_media", ["default 0", f'"~*{MEDIA}" 1'])
        reason(add("map", f'"{media}{ref}" ', "cdn_hot", ["default 0", '"11" 1']), "hotlink")
    if o["waf"] != "off":
        bad = add("map", "$request_uri ", "cdn_uri", ['default ""'] + [f'"~*{p}" {k}' for k, p in WAF])
        both = add("map", "$http_user_agent ", "cdn_scan", [f"default {bad}", f'"~*({SCANNERS})" scan'])
        if o["waf_skip"]:
            both = add("map", "$uri ", "cdn_waf", [f"default {both}"] + [f'"~{wildcard(p)}" ""' for p in o["waf_skip"]])
        reason(both, None)
    act = add("map", '"' + ":".join(parts) + '" ', "cdn_act", reasons)
    deny = add("map", f"{act} ", "cdn_deny", ["default 1", '"" 0'] + (['"~^waf" 0'] if o["waf"] == "log" else []))
    limits = []
    for i, r in enumerate(o["limits"]):
        # images, scripts and allow-listed addresses do not count
        key = add("map", f'"{allow}$uri" ', f"cdn_lk{i}", ['default ""', f'"~*^0.*\\.{STATIC_EXT}$" ""', f'"~{wildcard("0" + r["path"])}" $binary_remote_addr'])
        out.append(f"limit_req_zone {key} zone=cdn_l{i}_{uid}:1m rate={r['n']}r/{r['per']};")
        limits.append(f"    limit_req zone=cdn_l{i}_{uid} burst={max(1, r['n'] * (2 if r['per'] == 's' else 1))} nodelay;\n")
    if limits:
        limits.append("    limit_req_status 429;\n")
    return "\n".join(out), act, deny, "".join(limits)


def _log_format(uid, act):
    return (f"log_format cdn_log_{uid} escape=json '{{\"t\":$msec,\"h\":\"$server_name\",\"s\":\"$status\",\"b\":$body_bytes_sent,"
            "\"c\":\"$upstream_cache_status\",\"i\":\"$remote_addr\",\"m\":\"$request_method\",\"u\":\"$request_uri\",\"r\":\"$http_referer\","
            f"\"a\":\"$http_user_agent\",\"d\":$request_time,\"o\":\"$upstream_status\",\"p\":\"$server_protocol\",\"x\":\"{act}\"}}';")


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
    add, hide = {}, []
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


def render_site(raw, has_cert, acme_proxy=None, cert_dir="/etc/cdn-node/certs", now=None):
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
    maps, act, deny, limits = _guards(site, uid)
    out.append(f"upstream {name} {{ {servers} keepalive 16; }}\n")
    out.append(maps + "\n" + _log_format(uid, act) + "\n")
    out.append(_tls_head(domain, cert_dir) + f"""    client_max_body_size {site['max_upload_mb']}m;
    access_log /var/log/nginx/access.log combined;
    access_log /var/log/nginx/cdn-stats.log cdn_log_{uid};
    gzip on;
    gzip_vary on;
    gzip_comp_level 5;
    gzip_min_length 1024;
    gzip_types text/css text/plain text/javascript application/javascript application/json application/manifest+json image/svg+xml;
    if ({deny}) {{ return 403; }}
{limits}""")

    def cached(match, valid, page=False):
        if dev:
            return f"    location {match} {{\n{proxy}{headers}\n        add_header X-Cache DEV always;{target}"
        ttl = f"\n        expires {o['browser_ttl']}s;" if o["browser_ttl"] and not page else ""
        skip = "\n        proxy_cache_bypass $cdn_login $http_authorization;" if page else ""
        skip += f"\n        proxy_ignore_headers Vary;\n        proxy_no_cache $cdn_vary{' $cdn_login $http_authorization' if page else ''};"
        return f"""    location {match} {{
{proxy}
        proxy_set_header Accept-Encoding "";
        proxy_cache cdn;
        proxy_cache_key "v{site['cache_version']}|$host{'$uri' if o['ignore_query'] and not page else '$request_uri'}";
        proxy_cache_valid 200 {valid};
        proxy_cache_lock on;
        proxy_cache_use_stale error timeout updating http_502 http_503 http_504;{skip}{ttl}{headers}
        add_header X-Cache $upstream_cache_status always;{target}"""
    plain = f"""{proxy}{headers}
        proxy_buffering {'on' if site['buffering'] else 'off'};{target}"""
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
    out.append(f"    location / {{\n{plain}}}\n")
    return "\n".join(out)
