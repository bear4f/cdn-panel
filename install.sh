#!/bin/bash
# 自建 CDN 面板：安装、更新、卸载和日常管理。安装后直接运行 cdn-panel 打开菜单。
# https://github.com/bear4f/cdn-panel
set -uo pipefail

APP=/opt/cdn-panel DATA=/var/lib/cdn-panel ENV=/etc/cdn-panel.env
UPDATES=/var/lib/cdn-panel-update
BACKUPS=/var/backups/cdn-panel
WEB=/etc/nginx/conf.d/cdn-panel-web.conf
NODE=/opt/cdn-node NODE_CONF=/etc/cdn-node/config.json
SELF=/usr/local/bin/cdn-panel
LOG=/var/log/cdn-panel-setup.log
YES=0 TMP="" SRC="" DOMAIN="" URL="" LISTEN="" PROXY="" PURGE=0 FORCE=0

if [ -t 1 ]; then B=$'\e[1m' G=$'\e[32m' R=$'\e[31m' Y=$'\e[33m' C=$'\e[36m' D=$'\e[2m' N=$'\e[0m'; else B="" G="" R="" Y="" C="" D="" N=""; fi
say() { printf '%s\n' "$*"; }
ok() { printf '%s\n' "${G}✓${N} $*"; }
warn() { printf '%s\n' "${Y}!${N} $*"; }
die() { printf '%s\n' "${R}✗ $*${N}" >&2; exit 1; }
trap '[ -z "$TMP" ] || rm -rf "$TMP"' EXIT

# Works for "bash <(curl …)" and for "curl … | bash": answers always come from the terminal.
answer() {  # answer <变量名> <提示> [默认值]
  local reply=""
  if [ "$YES" = 0 ]; then
    { exec 3</dev/tty; } 2>/dev/null || die "没有可输入的终端。请用 SSH 登录后运行，或者加 --yes 和对应参数"
    printf '%s' "$2${3:+ [$3]}：" > /dev/tty
    IFS= read -r reply <&3 || { exec 3<&-; die "已取消"; }
    exec 3<&-
  fi
  reply="${reply#"${reply%%[![:space:]]*}"}"; reply="${reply%"${reply##*[![:space:]]}"}"
  printf -v "$1" '%s' "${reply:-${3:-}}"
}
sure() { local a; [ "$YES" = 1 ] && return 0; answer a "$1（y/n）" "${2:-n}"; [[ "$a" =~ ^[Yy] ]]; }

need_root() { [ "$(id -u)" = 0 ] || die "请用 root 运行（先执行 sudo -i）"; }
has_panel() { [ -f "$APP/cdn_panel.py" ] && [ -f "$ENV" ]; }
has_node() { [ -f "$NODE/cdn_agent.py" ] && [ -f "$NODE_CONF" ]; }
need_panel() { has_panel || die "这台机器还没有安装面板"; }
need_node() { has_node || die "这台机器还不是节点"; }
setting() { sed -n "s/^$1=//p" "$ENV" 2>/dev/null; }
REPO="${CDN_REPO:-$(setting CDN_REPO)}"; REPO="${REPO:-bear4f/cdn-panel}"
BRANCH="${CDN_BRANCH:-$(setting CDN_BRANCH)}"; BRANCH="${BRANCH:-main}"
MIRROR="${CDN_MIRROR:-$(setting CDN_MIRROR)}"
version() { cat "$1/VERSION" 2>/dev/null || echo 旧版; }
free_port() { ! ss -ltnH "( sport = :$1 )" | grep -q .; }

packages() {
  command -v apt-get >/dev/null && command -v systemctl >/dev/null || die "目前只支持使用 systemd 的 Debian 12+ 和 Ubuntu 22.04+"
  local need=() p
  for p in python3 curl tar "$@"; do command -v "$p" >/dev/null || need+=("$p"); done
  command -v ss >/dev/null || need+=(iproute2)
  [ -d /etc/ssl/certs ] && [ -n "$(ls -A /etc/ssl/certs 2>/dev/null)" ] || need+=(ca-certificates)
  if [ ${#need[@]} -gt 0 ]; then
    say "正在安装：${need[*]}"
    export DEBIAN_FRONTEND=noninteractive
    { apt-get update -q && apt-get install -y -q "${need[@]}"; } >"$LOG" 2>&1 || { tail -5 "$LOG"; die "依赖安装失败，完整记录在 $LOG"; }
  fi
  /usr/bin/python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || die "Python 版本过低，需要 3.10 以上（Debian 12+ 或 Ubuntu 22.04+）"
}

fetch() {  # puts a checked copy of the program in $SRC
  if [ -n "${CDN_SRC:-}" ]; then SRC="$CDN_SRC"
  else
    TMP="$(mktemp -d)"; SRC="$TMP/src"; mkdir "$SRC"
    say "正在下载程序…"
    curl -fsSL --retry 3 --connect-timeout 15 -m 180 "${MIRROR}https://github.com/$REPO/archive/refs/heads/$BRANCH.tar.gz" -o "$TMP/src.tgz" ||
      die "下载失败，请检查这台机器能否访问 github.com，以及 $REPO 是不是公开仓库"
    tar -xzf "$TMP/src.tgz" -C "$SRC" --strip-components=1 --no-same-owner || die "下载的文件不完整，请重试"
    # GitHub records in the archive which commit it was made from
    /usr/bin/python3 -c 'import sys, tarfile; print(tarfile.open(sys.argv[1]).pax_headers.get("comment", ""))' "$TMP/src.tgz" | grep -Ex '[0-9a-f]{40}' > "$SRC/COMMIT" || rm -f "$SRC/COMMIT"
  fi
  [ -f "$SRC/VERSION" ] && [ -f "$SRC/deploy/install-panel.sh" ] || die "下载的文件不完整，请重试"
  /usr/bin/python3 - "$SRC"/cdn_*.py <<'P' || die "下载的程序有错误，已停止，没有做任何改动"
import ast, sys
for name in sys.argv[1:]:
    ast.parse(open(name, encoding="utf-8").read())
P
}

place() {  # place <监听地址> [网址]
  bash "$SRC/deploy/install-panel.sh" "$1" "${2:-}"
}

healthy() {
  local i; for i in $(seq 1 20); do
    curl -fsS --noproxy '*' -m 3 "http://$(setting CDN_LISTEN)/healthz" >/dev/null 2>&1 && return 0; sleep 1
  done; return 1
}

save() {  # save [说明]: a consistent copy of data, settings and program
  local dir
  dir="$BACKUPS/$(date +%Y%m%d-%H%M%S)${1:+-$1}"
  install -d -m 700 "$BACKUPS" && mkdir -m 700 "$dir" || return 1
  cp -a "$APP" "$dir/app" && cp -a "$ENV" "$dir/env" || return 1
  if [ -f "$DATA/panel.db" ]; then
    /usr/bin/python3 - "$DATA/panel.db" "$dir/panel.db" <<'P' || return 1
import os, sqlite3, sys
os.umask(0o077)
a, b = sqlite3.connect(sys.argv[1]), sqlite3.connect(sys.argv[2])
a.backup(b)
sys.exit(b.execute("PRAGMA integrity_check").fetchone()[0] != "ok")
P
  fi
  SAVED="$dir"
}

put_back() {  # put_back <备份目录>
  [ -f "$1/env" ] && [ -f "$1/app/cdn_panel.py" ] && [ -f "$1/panel.db" ] || return 1
  systemctl stop cdn-panel
  rm -rf "$APP" && cp -a "$1/app" "$APP" && cp -a "$1/env" "$ENV" || return 1
  rm -f "$DATA/panel.db-wal" "$DATA/panel.db-shm"
  install -m 600 -o cdnpanel -g cdnpanel "$1/panel.db" "$DATA/panel.db" || return 1
  systemctl start cdn-panel && healthy
}

# ---------- address and HTTPS ----------
clean_domain() {
  DOMAIN="${1#*://}"; DOMAIN="${DOMAIN%%/*}"; DOMAIN="${DOMAIN,,}"
  [[ "$DOMAIN" =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$ ]] || die "域名格式不对：$1"
}

check_listen() {
  [[ "$1" =~ ^(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)[0-9.]+:[0-9]{2,5}$ ]] ||
    die "监听地址只能是本机或内网地址，例如 127.0.0.1:9400。面板要通过 HTTPS 反向代理访问，不能直接暴露到公网"
}

check_dns() {
  local mine there
  mine="$(curl -4fsS -m 8 https://1.1.1.1/cdn-cgi/trace 2>/dev/null | sed -n 's/^ip=//p')"
  there="$(getent ahostsv4 "$DOMAIN" | awk '{print $1}' | sort -u | tr '\n' ' ')"
  if [ -z "$there" ]; then warn "$DOMAIN 还没有解析。请先添加 A 记录${mine:+，指向 $mine}"
  elif [ -n "$mine" ] && [[ " $there" != *" $mine "* ]]; then warn "$DOMAIN 解析到 ${there}，不是这台机器（$mine）。用 Cloudflare 时请先关闭代理（灰云）"
  else return 0; fi
  sure "解析不对时证书会申请失败，仍要继续吗？"
}

web_conf() {  # web_conf [有证书时传 tls]
  local six="" six_tls=""
  if [ -s /proc/net/if_inet6 ]; then six=$'\n    listen [::]:80;'; six_tls=$'\n    listen [::]:443 ssl;'; fi
  cat <<X
# 由 cdn-panel 创建，卸载面板时会删除
server {
    listen 80;$six
    server_name $DOMAIN;
    location ^~ /.well-known/acme-challenge/ { root /var/www/acme; }
    location / { return 301 https://\$host\$request_uri; }
}
X
  [ "${1:-}" = tls ] || return 0
  cat <<X
server {
    listen 443 ssl;$six_tls
    server_name $DOMAIN;
    ssl_certificate /etc/letsencrypt/live/$DOMAIN/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$DOMAIN/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 10m;
    location / {
        proxy_pass http://$(setting CDN_LISTEN);
        proxy_set_header Host \$http_host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_read_timeout 60s;
    }
}
X
}

put_web() {  # writes the nginx file, and restores the old one if nginx refuses it
  local old=""; [ -f "$WEB" ] && old="$(cat "$WEB")"
  web_conf "${1:-}" > "$WEB"
  if nginx -t >"$LOG" 2>&1 && { systemctl enable -q nginx; systemctl reload-or-restart nginx; }; then return 0; fi
  if [ -n "$old" ]; then printf '%s\n' "$old" > "$WEB"; else rm -f "$WEB"; fi
  tail -4 "$LOG"; return 1
}

https_on() {  # nginx + Let's Encrypt for $DOMAIN
  if [ -s "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ]; then put_web tls; return; fi
  mkdir -p /var/www/acme
  put_web || return 1
  say "正在向 Let's Encrypt 申请证书…"
  certbot certonly -n --agree-tos --register-unsafely-without-email --webroot -w /var/www/acme -d "$DOMAIN" \
    --deploy-hook "systemctl reload nginx" >"$LOG" 2>&1 || { tail -8 "$LOG"; return 1; }
  put_web tls
}

ports_ready() {  # 80/443 must be free or already served by the system's nginx
  local who
  who="$(ss -ltnpH '( sport = :80 or sport = :443 )' 2>/dev/null | grep -v '"nginx"' || true)"
  [ -z "$who" ] || return 1
  ! command -v nginx >/dev/null || [ -d /etc/nginx/conf.d ]
}

choose_address() {
  local a=""
  if [ -z "$PROXY" ]; then
    if [ -n "$URL" ]; then PROXY=own
    elif [ -n "$DOMAIN" ] || [ "$YES" = 1 ]; then PROXY=nginx
    else
      say; say "${B}面板用什么方式提供 HTTPS？${N}"
      say "  1) 自动配置 Nginx 和证书（80、443 端口需要空闲，或已在用系统 Nginx）"
      say "  2) 我自己有反向代理（Nginx Proxy Manager、宝塔、Caddy 等）"
      if ports_ready; then answer a "请选择" 1; else warn "80 或 443 端口已被其他程序使用"; answer a "请选择" 2; fi
      case "$a" in 1) PROXY=nginx;; 2) PROXY=own;; *) die "没有这个选项";; esac
    fi
  fi
  if [ "$PROXY" = nginx ]; then
    ports_ready || die "80 或 443 端口已被其他程序使用，请改用自己的反向代理。没有做任何改动"
    [ -n "$DOMAIN" ] || answer DOMAIN "面板域名（例如 cdn.example.com）"
    clean_domain "$DOMAIN"; URL="https://$DOMAIN"
    check_dns || die "已取消，没有做任何改动"
  else
    [ -n "$URL" ] || answer URL "面板网址（例如 https://cdn.example.com）"
    [[ "$URL" == *://* ]] || URL="https://$URL"
    [[ "$URL" =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?/?$ ]] || die "网址要以 https:// 开头，不带路径"
    URL="${URL%/}"
  fi
}

proxy_help() {
  say; say "${B}请在你的反向代理里添加：${N}"
  say "  域名        ${URL#https://}"
  say "  转发到      http://$(setting CDN_LISTEN)"
  say "  请求头      Host 保持原样，X-Real-IP 传访客 IP（Nginx Proxy Manager 默认已带）"
  say "  证书        必须启用 HTTPS，否则无法登录，节点也接不进来"
}

# ---------- panel ----------
do_install() {
  need_root
  if has_panel; then warn "面板已经安装（$(version "$APP")），需要更新请选“更新面板”"; return 0; fi
  packages
  choose_address
  if [ -z "$LISTEN" ]; then
    LISTEN=127.0.0.1:9400
    if [ "$PROXY" = own ]; then
      local bridge; bridge="$(ip -4 -o addr show docker0 2>/dev/null | awk '{sub("/.*","",$4); print $4}')"
      [ -z "$bridge" ] || say "${D}反向代理装在 Docker 里时，用 $bridge 才能访问到面板${N}"
      answer LISTEN "面板监听地址" "${bridge:-127.0.0.1}:9400"
    fi
  fi
  check_listen "$LISTEN"
  free_port "${LISTEN##*:}" || die "端口 ${LISTEN##*:} 已被占用，请换一个（--listen 127.0.0.1:端口）"
  [ "$PROXY" = own ] || packages nginx certbot
  fetch
  place "$LISTEN" "$URL" || die "安装失败"
  healthy || { journalctl -u cdn-panel -n 15 --no-pager; die "面板没有正常启动，上面是最近的日志"; }
  ok "面板 $(version "$APP") 已安装"
  local tls=1
  if [ "$PROXY" = nginx ]; then
    if https_on; then ok "HTTPS 已启用，证书会自动续期"
    else tls=0; warn "证书没有申请成功。确认域名解析正确后，运行 cdn-panel domain 重试"; fi
  fi
  if [ -n "${CDN_PASSWORD:-}" ]; then printf '%s\n' "$CDN_PASSWORD" | cdnctl passwd - || die "密码设置失败"
  elif [ "$YES" = 0 ]; then say; say "${B}设置网页登录密码${N}"; set_password
  else say "第一次安装请运行 cdn-panel passwd 设置登录密码"; fi
  [ "$PROXY" = nginx ] || proxy_help
  say; [ "$tls" = 0 ] || ok "打开 ${C}$URL${N} 登录"
  say "以后运行 ${B}cdn-panel${N} 打开管理菜单"
}

set_password() {
  local _; for _ in 1 2 3; do cdnctl passwd </dev/tty && return 0; done
  warn "密码还没有设置，之后运行 cdn-panel passwd"
}

do_update() {
  need_root; need_panel; packages; fetch
  local old new; old="$(version "$APP")"; new="$(version "$SRC")"
  if [ "$FORCE" = 0 ] && [ "$old" = "$new" ] && same_files; then
    [ ! -f "$SRC/COMMIT" ] || install -m 644 "$SRC/COMMIT" "$APP/COMMIT"
    ok "已经是最新版（$new）"; return 0
  fi
  if [ "$FORCE" = 0 ] && [ "$old" != "$new" ] && [ "$(printf '%s\n' "$old" "$new" | sort -V | tail -1)" = "$old" ] && [ "$old" != 旧版 ]; then
    die "下载到的版本（$new）比现在用的（$old）还旧，没有更新。确实要换回旧版请加 --force"
  fi
  say "当前 $old → 新版 $new"
  sure "现在更新吗？网站访问不受影响" y || return 0
  save update || die "备份失败，没有更新"
  ok "已备份到 $SAVED"
  if place "$(setting CDN_LISTEN)" && healthy; then
    ok "已更新到 $new"
    prune
    if has_node; then update_node; fi
    say "其他节点可以在面板“自建节点”页一键更新"
  else
    warn "新版没有正常启动，正在恢复"
    if put_back "$SAVED"; then die "已恢复到更新前的版本（$old）"; fi
    die "自动恢复失败，备份在 $SAVED，请查看 journalctl -u cdn-panel"
  fi
}

# Started by cdn-panel-update.path after someone presses "更新面板" on the web page. The page can only ask;
# what happens is always the official update above. Its progress goes to a directory only root can write.
do_self_update() {
  need_root; need_panel
  local out="$UPDATES/last.log"
  install -d -m 755 "$UPDATES"
  report applying "正在下载并更新面板"
  rm -rf "$DATA/update-request"  # before the update, so that a restart cannot loop it
  if "$SELF" update --yes >"$out" 2>&1; then report "done" "$(grep -E '^✓ 已(更新到|经是)' "$out" | tail -1 | sed 's/^[^ ]* //')"
  else report failed "$(grep '^✗' "$out" | tail -1 | sed 's/^[^ ]* //' | grep . || echo '更新失败，请用 SSH 登录后运行 cdn-panel update 查看原因')"; return 1; fi
}
report() {
  /usr/bin/python3 - "$UPDATES/status.json" "$1" "$2" <<'P'
import json, os, sys, time
path, state, message = sys.argv[1:]
with open(path + ".new", "w", encoding="utf-8") as f:
    json.dump({"state": state, "message": message[:300], "at": int(time.time())}, f)
os.chmod(path + ".new", 0o644)
os.replace(path + ".new", path)
P
}

same_files() {
  local f
  for f in "$SRC"/cdn_*.py "$SRC"/install-node.sh "$SRC"/install.sh; do cmp -s "$f" "$APP/${f##*/}" || return 1; done
  for f in "$SRC"/web/*; do cmp -s "$f" "$APP/web/${f##*/}" || return 1; done
}

prune() {  # keep the last five automatic copies; copies made by hand are never removed
  find "$BACKUPS" -mindepth 1 -maxdepth 1 -type d -name '*-update' | sort -r | tail -n +6 | while IFS= read -r d; do rm -rf "$d"; done
}

do_uninstall() {
  need_root; need_panel
  say "会停止并删除面板程序。已接入的节点和网站继续工作，但不能再修改设置，也不能续发证书到其他节点。"
  sure "确定卸载面板吗？" || { say "已取消"; return 0; }
  save uninstall || die "备份失败，没有卸载"
  ok "数据已备份到 $SAVED"
  systemctl disable -q --now cdn-panel cdn-panel-update.path
  rm -f /etc/systemd/system/cdn-panel.service /etc/systemd/system/cdn-panel-update.{path,service} /usr/local/bin/cdnctl "$ENV"
  systemctl daemon-reload
  rm -rf "$APP" "$UPDATES"
  if [ -f "$WEB" ]; then rm -f "$WEB"; nginx -t >/dev/null 2>&1 && systemctl reload nginx; fi
  if [ "$PURGE" = 0 ] && [ "$YES" = 0 ]; then
    local a; answer a "数据还保留着，重新安装可以接着用。要一起删除请输入“删除”，否则直接回车"
    [ "$a" != 删除 ] || PURGE=1
  fi
  if [ "$PURGE" = 1 ]; then
    rm -rf "$DATA"; userdel cdnpanel 2>/dev/null
    ok "面板和数据已删除。备份仍在 $BACKUPS，不需要时可自行删除"
  else ok "面板已卸载，数据保留在 $DATA"; fi
  has_node || rm -f "$SELF"
  say "${D}Nginx、certbot 和已申请的证书没有删除${N}"
}

do_domain() {
  need_root; need_panel; packages
  local old count; old="$(setting CDN_URL)"
  say "当前网址：${old:-未设置}"
  count="$(cdnctl list 2>/dev/null | grep -c '^节点' || true)"
  choose_address
  if [ "$URL" != "$old" ] && [ "${count:-0}" -gt 0 ]; then
    warn "已有 $count 台节点按旧网址连接面板。换网址后请保留旧域名，或给每台节点重新执行接入命令"
    sure "继续吗？" || return 0
  fi
  if [ "$PROXY" = nginx ]; then
    packages nginx certbot
    https_on || die "没有成功，网址没有修改"
  elif [ -f "$WEB" ]; then rm -f "$WEB"; nginx -t >/dev/null 2>&1 && systemctl reload nginx; fi
  sed -i "s|^CDN_URL=.*|CDN_URL=$URL|" "$ENV"
  systemctl restart cdn-panel; healthy || die "面板没有正常启动，请查看日志"
  ok "面板网址：$URL"
  [ "$PROXY" = nginx ] || proxy_help
}

do_backup() { need_root; need_panel; save || die "备份失败"; ok "已备份到 $SAVED"; warn "备份里有证书私钥，请妥善保管"; }

do_restore() {
  need_root; need_panel
  local list=() i a dir="${1:-}"
  if [ -z "$dir" ]; then
    while IFS= read -r a; do list+=("$a"); done < <(find "$BACKUPS" -mindepth 2 -maxdepth 2 -name panel.db 2>/dev/null | sort -r | head -20)
    [ ${#list[@]} -gt 0 ] || die "还没有备份"
    for i in "${!list[@]}"; do dir="${list[$i]%/panel.db}"; say "  $((i + 1))) ${dir##*/}  $(version "$dir/app")"; done
    answer a "恢复哪一个"
    [[ "$a" =~ ^[0-9]{1,2}$ ]] && [ "$((10#$a))" -ge 1 ] && [ "$((10#$a))" -le ${#list[@]} ] || die "没有这个选项"
    dir="${list[$((10#$a - 1))]%/panel.db}"
  fi
  [ -f "$dir/panel.db" ] || die "这不是面板备份：$dir"
  sure "用 ${dir##*/} 覆盖当前的面板和数据吗？" || { say "已取消"; return 0; }
  save before-restore || die "当前数据备份失败，没有恢复"
  put_back "$dir" || die "恢复后没有正常启动。恢复前的数据在 $SAVED"
  ok "已恢复。恢复前的数据也留了一份：$SAVED"
}

do_status() {
  local shown=0
  if has_panel; then
    shown=1; say "${B}面板${N}  $(version "$APP")  $(state cdn-panel)  $(setting CDN_URL)"
    [ "$(id -u)" != 0 ] || cdnctl list
  fi
  if has_node; then shown=1; say "${B}本机节点${N}  $(state cdn-node)  Nginx $(state nginx)"; fi
  [ $shown = 1 ] || say "这台机器还没有安装面板，也不是节点"
}
state() { if systemctl is-active -q "$1"; then printf '%s' "${G}运行中${N}"; else printf '%s' "${R}已停止${N}"; fi; }

units() { UNITS=(); has_panel && UNITS+=(cdn-panel); has_node && UNITS+=(cdn-node); [ ${#UNITS[@]} -gt 0 ] || die "这台机器还没有安装面板，也不是节点"; }
do_restart() { need_root; units; systemctl restart "${UNITS[@]}" || die "重启失败"; ok "已重启：${UNITS[*]}"; }
do_logs() { units; local a=() u; for u in "${UNITS[@]}"; do a+=(-u "$u"); done; journalctl "${a[@]}" -n "${1:-60}" --no-pager; }
do_passwd() { need_root; need_panel; cdnctl passwd </dev/tty; }

add_node() {
  need_root; need_panel
  local name ip region
  answer name "节点名称"; answer ip "节点公网 IP"; answer region "地区（可不填）"
  say; cdnctl node-add "$name" "$ip" "$region" || return 1
  say; say "在新机器上用 root 运行上面这条命令，1 小时内有效"
}

# ---------- this machine as a node ----------
do_join() {
  need_root
  local line="$*" url code
  if has_node; then warn "这台机器已经是节点，继续会重新接入"; sure "继续吗？" || return 0; fi
  [ -n "$line" ] || answer line "粘贴面板里“添加节点”给出的完整命令"
  [[ "$line" =~ (https://[A-Za-z0-9.:-]+)/install\.sh.*[[:space:]]([A-Za-z0-9_-]{20,})[[:space:]]*$ ]] || die "没有识别到接入命令，请从面板完整复制"
  url="${BASH_REMATCH[1]}"; code="${BASH_REMATCH[2]}"
  TMP="$(mktemp -d)"
  curl -fsS -m 30 --proto '=https' "$url/install.sh" -o "$TMP/node.sh" || die "连不上面板 $url"
  bash "$TMP/node.sh" "$code"
}

update_node() {
  local url tmp f
  url="$(/usr/bin/python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["url"])' "$NODE_CONF")" || return 1
  tmp="$(mktemp -d)"
  for f in cdn_agent.py cdn_common.py; do
    if ! curl -fsS --retry 5 --retry-delay 2 --retry-all-errors -m 30 "$url/$f" -o "$tmp/$f" ||
       ! /usr/bin/python3 -c 'import ast,sys; ast.parse(open(sys.argv[1]).read())' "$tmp/$f"; then
      rm -rf "$tmp"; warn "没能从面板下载节点程序，节点保持原样"; return 1
    fi
  done
  if cmp -s "$tmp/cdn_agent.py" "$NODE/cdn_agent.py" && cmp -s "$tmp/cdn_common.py" "$NODE/cdn_common.py"; then
    rm -rf "$tmp"; ok "节点程序已经是最新版"; return 0
  fi
  command -v nft >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -q nftables >/dev/null 2>&1 || warn "没能安装 nftables，不能自动封禁 IP"
  mkdir "$tmp/old"; cp -a "$NODE"/cdn_*.py "$tmp/old/"
  install -m 644 "$tmp"/cdn_*.py "$NODE/"
  systemctl restart cdn-node; sleep 6
  if systemctl is-active -q cdn-node && [ "$(systemctl show -p NRestarts --value cdn-node)" = 0 ]; then
    rm -rf "$tmp"; ok "节点程序已更新"
  else
    cp -a "$tmp"/old/cdn_*.py "$NODE/"; systemctl restart cdn-node; rm -rf "$tmp"
    warn "新版节点程序没有正常启动，已恢复旧版"; return 1
  fi
}
do_node_update() { need_root; need_node; update_node; }

do_node_uninstall() {
  need_root; need_node
  warn "解析到这台机器的网站会立即无法访问。请先把域名解析改到其他节点"
  sure "确定卸载节点吗？" || { say "已取消"; return 0; }
  systemctl disable -q --now cdn-node
  rm -f /etc/systemd/system/cdn-node.service; systemctl daemon-reload
  local f
  for f in /etc/nginx/sites-enabled/cdn-*.conf /etc/nginx/conf.d/cdn-http.conf; do
    if [ -f "$f" ] && grep -q '# managed-by: cdn-node' "$f"; then rm -f "$f"; fi
  done
  ! command -v nft >/dev/null || nft delete table inet cdn_guard 2>/dev/null || true
  sed -i -e 's/worker_connections 8192; # cdn-node: was 768/worker_connections 768;/' -e '/# cdn-node$/d' /etc/nginx/nginx.conf
  if nginx -t >/dev/null 2>&1; then systemctl reload nginx; else warn "Nginx 配置检查没有通过，请运行 nginx -t 查看"; fi
  if ls /var/lib/cdn-node/backup/*.cdnbak >/dev/null 2>&1; then  # perhaps the last copies there are
    install -d -m 700 /root/cdn-panel-copies; cp -p /var/lib/cdn-node/backup/*.cdnbak /root/cdn-panel-copies/
    say "面板的异地备份留在 /root/cdn-panel-copies，不需要的话可以删除"
  fi
  rm -rf "$NODE" /etc/cdn-node /var/lib/cdn-node /var/cache/nginx/cdn /etc/nginx/cdn-lists /etc/nginx/cdn-pages; rm -f /var/log/nginx/cdn-stats.log*
  has_panel || rm -f "$SELF"
  ok "节点已卸载。记得在面板里也删除这台节点"
  say "${D}Nginx、certbot 和已申请的证书没有删除${N}"
}

# ---------- menu ----------
act() { ( trap '[ -z "$TMP" ] || rm -rf "$TMP"' EXIT; "$@" ); }  # a failed step returns to the menu
menu() {
  need_root
  local a
  while true; do
    say; say "${B}${C}自建 CDN 管理${N}"
    if has_panel; then say "  面板  $(state cdn-panel)  $(version "$APP")  $(setting CDN_URL)"; else say "  面板  ${D}未安装${N}"; fi
    if has_node; then say "  节点  $(state cdn-node)"; else say "  节点  ${D}这台机器不是节点${N}"; fi
    say
    say "${B}面板${N}"
    say "   1) 安装            2) 更新            3) 卸载"
    say "   4) 修改登录密码    5) 修改网址        6) 添加节点"
    say "   7) 备份            8) 恢复备份        9) 节点和域名状态"
    say "${B}本机节点${N}"
    say "  11) 接入面板       12) 更新节点程序   13) 卸载节点"
    say "${B}服务${N}"
    say "  21) 重启           22) 最近日志        0) 退出"
    say
    answer a "请选择"
    case "$a" in
      1) act do_install;; 2) act do_update;; 3) act do_uninstall;; 4) act do_passwd;; 5) act do_domain;; 6) act add_node;;
      7) act do_backup;; 8) act do_restore;; 9) act do_status;;
      11) act do_join;; 12) act do_node_update;; 13) act do_node_uninstall;;
      21) act do_restart;; 22) act do_logs;;
      0|q) return 0;; "") continue;; *) warn "没有这个选项"; continue;;
    esac
    answer a "按回车返回菜单"
    [ "$a" != 0 ] || return 0
    # after an update, carry on with the new version of this menu
    [ ! -f "$SELF" ] || exec bash "$SELF"
  done
}

usage() {
  cat <<X
用法：cdn-panel [命令]      不带命令时打开菜单

面板
  install                  安装。可用参数：
                             --domain 域名          自动配置 Nginx 和证书
                             --url https://网址     使用自己的反向代理
                             --listen 127.0.0.1:9400
  update                   更新，启动失败会自动恢复（--force 重新安装同一版本）
  uninstall                卸载，默认保留数据（--purge 同时删除数据）
  passwd | domain | backup | restore | node-add | status

本机节点
  node-join | node-update | node-uninstall

服务
  restart | logs [行数]

通用参数 --yes 表示不再询问
X
}

main() {
  local cmd="" rest=()
  while [ $# -gt 0 ]; do
    case "$1" in
      --yes|-y) YES=1;; --purge) PURGE=1;; --force) FORCE=1;;
      --domain|--url|--listen) [ $# -gt 1 ] || die "$1 后面缺少内容"
        case "$1" in --domain) DOMAIN="$2";; --url) URL="$2";; --listen) LISTEN="$2";; esac; shift;;
      -h|--help) usage; return 0;;
      -*) die "不认识的参数：$1";;
      *) if [ -z "$cmd" ]; then cmd="$1"; else rest+=("$1"); fi;;
    esac; shift
  done
  case "$cmd" in
    "") menu;; install) do_install;; update) do_update;; self-update) do_self_update;; uninstall) do_uninstall;; passwd) do_passwd;; domain) do_domain;;
    backup) do_backup;; restore) do_restore "${rest[@]:-}";; status) do_status;; restart) do_restart;; logs) do_logs "${rest[@]:-}";;
    node-add) add_node;; node-join) do_join "${rest[@]:-}";; node-update) do_node_update;; node-uninstall) do_node_uninstall;;
    help) usage;; *) usage; exit 1;;
  esac
}
main "$@"; exit $?
