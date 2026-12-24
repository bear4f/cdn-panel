"""What the settings of each domain looked like before every change, so that a change can be taken back."""
import json
import time

KEEP = 30  # changes kept for each domain
FIELDS = {"origin_scheme": "回源协议", "origin_host": "源站地址", "origin_port": "源站端口", "cache_profile": "缓存哪些文件", "cache_days": "缓存天数",
          "max_upload_mb": "上传上限", "buffering": "响应缓冲", "enabled": "加速"}
DETAIL = {"hotlink_allow": "防盗链允许的域名", "hotlink_empty": "防盗链放行空来源", "waf_skip": "WAF 不检查的路径", "xmlrpc_off": "关闭 xmlrpc.php", "login_limit": "每分钟登录次数",
          "geo_list": "国家和地区名单", "geo_act": "国家和地区的处理", "err_title": "错误页标题", "err_text": "错误页说明", "err_html": "错误页代码",
          "rate_after": "不限速的开头部分", "rate_conn": "同时下载数"}
WORDS = {"waf": {"off": "关闭", "log": "只记录", "block": "拦截"}, "guard": {"off": "关闭", "auto": "自动", "strict": "一直严格"},
         "geo_mode": {"off": "不限制", "deny": "禁止名单内", "only": "只允许名单内"}, "geo_act": {"block": "拦截", "check": "先验证"},
         "err_page": {"off": "不显示", "down": "连不上源站时", "all": "源站报错时也显示"},
         "cache_profile": {"static": "全部静态文件", "wordpress": "WordPress", "app": "应用", "off": "不缓存"}}
UNITS = {"hsts_days": "天", "cache_days": "天", "max_upload_mb": "MB", "rate_kb": "KB/秒", "rate_after": "MB"}
LONG = ("err_text", "err_html", "maint_text", "maint_html")
LEFT = ("cache_version",)  # belongs to clearing the cache, going back would show old files again


def words(key, value):
    if isinstance(value, bool):
        return "开" if value else "关"
    if isinstance(value, list):
        return f"{len(value)} 条" if value else "空"
    if key in WORDS:
        return WORDS[key].get(value, str(value))
    if key in ("browser_ttl", "wp_page"):
        size, unit = next(((n, u) for n, u in ((86400, "天"), (3600, "小时"), (60, "分钟")) if value and value % n == 0), (1, "秒"))
        return f"{value // size} {unit}" if value else "关" if key == "wp_page" else "由源站决定"
    if value == "" or value is None:
        return "空"
    if key in LONG:
        return f"{len(value)} 个字"
    if value == 0 and key in ("login_limit", "rate_kb", "rate_conn"):
        return "不限制"
    return f"{str(value)[:60]}{' ' + UNITS[key] if key in UNITS else ''}"


class History:
    def __init__(self, store, names):
        self.s, self.names = store, {**names, **FIELDS, **DETAIL}

    @staticmethod
    def flat(site):
        """One level, without what is not a setting"""
        return {**{k: site[k] for k in FIELDS}, **{k: v for k, v in site["options"].items() if k != "dev_until"}}

    def diff(self, a, b):
        a, b = self.flat(a), self.flat(b)
        return [{"name": self.names.get(k, k), "from": words(k, a[k]), "to": words(k, b[k])} for k in b if k in a and a[k] != b[k]]

    def keep(self, old, new, actor):
        """Called for every change with the site before and after it"""
        changes = self.diff(old, new)
        if changes:
            site = {k: v for k, v in old.items() if k in FIELDS or k == "options"}
            self.s.run("INSERT INTO history(ts,domain,actor,site,changes) VALUES(?,?,?,?,?)", int(time.time()), old["domain"], actor,
                       json.dumps(site), json.dumps(changes, ensure_ascii=False))
            self.s.run("DELETE FROM history WHERE domain=? AND id NOT IN (SELECT id FROM history WHERE domain=? ORDER BY id DESC LIMIT ?)", old["domain"], old["domain"], KEEP)

    def view(self, domain):
        return [{"id": r["id"], "ts": r["ts"], "actor": r["actor"], "changes": json.loads(r["changes"])}
                for r in self.s.all("SELECT * FROM history WHERE domain=? ORDER BY id DESC", domain)]

    def before(self, domain, number):
        """-> the settings before this change, or None"""
        row = self.s.one("SELECT site FROM history WHERE domain=? AND id=?", domain, number)
        return json.loads(row["site"]) if row else None
