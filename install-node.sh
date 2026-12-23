#!/bin/bash
# Joins this machine to the CDN. Usage: bash install.sh <join code>
set -euo pipefail
URL="@PANEL_URL@"
CODE="${1:-}"
[ -n "$CODE" ] || { echo "缺少接入码，请从面板复制完整命令"; exit 1; }
[ "$(id -u)" = 0 ] || { echo "请用 root 运行"; exit 1; }
command -v apt-get >/dev/null || { echo "目前只支持 Debian / Ubuntu"; exit 1; }
export DEBIAN_FRONTEND=noninteractive
need=()
for p in nginx certbot python3 openssl curl; do command -v "$p" >/dev/null || need+=("$p"); done
command -v ping >/dev/null || need+=(iputils-ping)
command -v nft >/dev/null || need+=(nftables)
if [ ${#need[@]} -gt 0 ]; then
  if ! command -v nginx >/dev/null && ss -ltnH '( sport = :80 or sport = :443 )' | grep -q .; then
    echo "80 或 443 端口已被其他程序占用，已停止，没有做任何改动"; exit 1
  fi
  apt-get update -q && apt-get install -y -q "${need[@]}"
fi
grep -Rqs 'sites-enabled' /etc/nginx/nginx.conf || { echo "这台机器的 Nginx 不是系统自带版本，已停止"; exit 1; }
install -d -m 755 /opt/cdn-node /var/www/acme /var/cache/nginx
install -d -m 700 /etc/cdn-node /var/lib/cdn-node
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
for f in cdn_agent.py cdn_common.py cdn-panel.sh; do
  curl -fsS --retry 8 --retry-delay 2 --retry-all-errors -m 20 --proto '=https' "$URL/$f" -o "$tmp/$f"
  [ "$f" = cdn-panel.sh ] || python3 -c 'import ast,sys; ast.parse(open(sys.argv[1]).read())' "$tmp/$f"
done
install -m 644 "$tmp"/cdn_*.py /opt/cdn-node/
install -m 755 "$tmp"/cdn-panel.sh /usr/local/bin/cdn-panel
python3 /opt/cdn-node/cdn_agent.py join "$URL" "$CODE"
cat > /etc/systemd/system/cdn-node.service <<'UNIT'
[Unit]
Description=CDN node agent
After=network-online.target nginx.service
Wants=network-online.target
[Service]
ExecStart=/usr/bin/python3 /opt/cdn-node/cdn_agent.py
Restart=always
RestartSec=10
MemoryMax=150M
NoNewPrivileges=no
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable -q cdn-node
systemctl restart cdn-node
echo "完成，约半分钟后面板会显示在线。以后在这台机器上运行 cdn-panel 可以更新或卸载节点"
