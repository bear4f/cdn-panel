#!/bin/bash
# Installs or updates the panel from the current directory. Usage: install-panel.sh <listen ip:port> [https url]
set -euo pipefail
LISTEN="$1"; URL="${2:-}"
SRC="$(cd "$(dirname "$0")/.." && pwd)"
id cdnpanel >/dev/null 2>&1 || useradd --system --home-dir /var/lib/cdn-panel --shell /usr/sbin/nologin cdnpanel
install -d -m 755 /opt/cdn-panel /opt/cdn-panel/web
install -d -m 700 -o cdnpanel -g cdnpanel /var/lib/cdn-panel
install -m 644 "$SRC"/cdn_*.py "$SRC"/install-node.sh "$SRC"/install.sh "$SRC"/VERSION /opt/cdn-panel/
install -m 644 "$SRC"/web/* /opt/cdn-panel/web/
install -m 755 "$SRC"/install.sh /usr/local/bin/cdn-panel
[ -n "$URL" ] || URL="$(sed -n 's/^CDN_URL=//p' /etc/cdn-panel.env 2>/dev/null || true)"
printf 'CDN_LISTEN=%s\nCDN_URL=%s\nCDN_DB=/var/lib/cdn-panel/panel.db\n' "$LISTEN" "$URL" > /etc/cdn-panel.env
cat > /usr/local/bin/cdnctl <<'X'
#!/bin/bash
[ $# -gt 0 ] || set -- help
exec runuser -u cdnpanel -- env $(cat /etc/cdn-panel.env) /usr/bin/python3 -B /opt/cdn-panel/cdn_panel.py "$@"
X
chmod 755 /usr/local/bin/cdnctl
cat > /etc/systemd/system/cdn-panel.service <<'X'
[Unit]
Description=CDN control panel
After=network-online.target docker.service
Wants=network-online.target
[Service]
User=cdnpanel
Group=cdnpanel
EnvironmentFile=/etc/cdn-panel.env
ExecStart=/usr/bin/python3 -B /opt/cdn-panel/cdn_panel.py
Restart=always
RestartSec=5
MemoryMax=300M
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
ReadWritePaths=/var/lib/cdn-panel
UMask=0077
[Install]
WantedBy=multi-user.target
X
systemctl daemon-reload
systemctl enable -q cdn-panel
systemctl restart cdn-panel
