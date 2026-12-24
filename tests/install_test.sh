#!/bin/bash
# Installs, updates, restores and removes the real thing. Only for a throwaway machine: CI runs it.
set -euo pipefail
[ "${THROWAWAY:-}" = 1 ] || { echo "只能在一次性测试机上运行（THROWAWAY=1）"; exit 1; }
cd "$(dirname "$0")/.."; export CDN_SRC="$PWD"
D=panel.cdn-test.net
step() { echo; echo "=== $*"; }
no() { if "$@"; then echo "should have failed: $*"; exit 1; fi; }
gone() { for x in "$@"; do [ ! -e "$x" ] || { echo "left behind: $x"; exit 1; }; done; }
get() { curl -fsS -m 10 "$@"; }
login() { get -o /dev/null -H 'Content-Type: application/json' -H 'X-CDN-Panel: 1' -d "{\"password\":\"$1\"}" "$2/api/login"; }

step "stand-in for Let's Encrypt: a local CA that this machine trusts"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q >/dev/null; apt-get install -y -q openssl ca-certificates curl python3 iproute2 >/dev/null
echo "127.0.0.1 $D" >> /etc/hosts
mkdir -p /etc/letsencrypt/live/$D /root/ca; cd /root/ca
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 9 -subj /CN=test-ca -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout k -out r -subj /CN=$D 2>/dev/null
openssl x509 -req -in r -CA ca.crt -CAkey ca.key -CAcreateserial -days 9 -extfile <(echo "subjectAltName=DNS:$D") -out crt 2>/dev/null
cp ca.crt /usr/local/share/ca-certificates/cdn-test.crt; update-ca-certificates >/dev/null
cat > /usr/local/bin/certbot <<X
#!/bin/bash
case " \$* " in *" -d $D "*) cp /root/ca/crt /etc/letsencrypt/live/$D/fullchain.pem; cp /root/ca/k /etc/letsencrypt/live/$D/privkey.pem;; *) echo "stand-in: refused"; exit 1;; esac
X
chmod +x /usr/local/bin/certbot; cd "$CDN_SRC"

step "bad input changes nothing"
no bash install.sh install --yes --domain 'bad domain'
no bash install.sh install --yes --url https://$D --listen 0.0.0.0:9400
no bash install.sh install --yes --url http://$D
no bash install.sh update --yes
gone /opt/cdn-panel /etc/cdn-panel.env /usr/local/bin/cdn-panel

step "install with nginx and a certificate"
ss -ltnpH "( sport = :80 or sport = :443 )"  # who is in the way, if the next line fails
CDN_PASSWORD=first-password-1 bash install.sh install --yes --domain $D
get https://$D/healthz; login first-password-1 https://$D; no login wrong-password-1 https://$D
[ "$(curl -s -o /dev/null -w '%{http_code}' http://$D/)" = 301 ]
[ "$(stat -c %a /var/lib/cdn-panel)" = 700 ]
cdn-panel status

step "join this machine as a node"
CMD="$(cdnctl node-add 本机 203.0.113.9 测试 | grep install.sh)"
cdn-panel node-join --yes "$CMD"
for i in $(seq 30); do cdnctl list | grep -q '在线' && break; sleep 2; done
cdnctl list | tee /dev/stderr | grep -q '在线'
cdn-panel node-update

step "how much of the machine this takes"
grep -q '^worker_shutdown_timeout 2h; # cdn-node$' /etc/nginx/nginx.conf
ticks() { awk '{print $14 + $15 + $16 + $17}' "/proc/$(systemctl show -p MainPID --value "$1")/stat"; }
sleep 45; A1=$(ticks cdn-node); B1=$(ticks cdn-panel)  # after the first reports
exec 9<>/dev/tcp/127.0.0.1/80; printf 'GET / HTTP/1.1\r\nHost: %s\r\n' $D >&9; sleep 1; nginx -s reload  # an open connection keeps the worker from before
sleep 60; echo "cpu ms per minute: node $((($(ticks cdn-node) - A1) * 10)), panel $((($(ticks cdn-panel) - B1) * 10))"
grep -h VmRSS "/proc/$(systemctl show -p MainPID --value cdn-panel)/status"
python3 - <<'P'
import json, sqlite3
own = json.loads(sqlite3.connect("file:/var/lib/cdn-panel/panel.db?mode=ro", uri=True).execute("SELECT stats FROM nodes").fetchone()[0])["own"]
print("own:", own)
assert 5 << 20 < own["agent"] < 60 << 20 and 1 << 20 < own["nginx"] < 200 << 20 and own["old"] >= 1, own
P
exec 9<&- 9>&-

step "settings backup by command"
cdnctl backup | grep '已备份到'; cdnctl backup - > /root/settings.gz; gzip -t /root/settings.gz
[ "$(stat -c %a /var/lib/cdn-panel/backups)" = 700 ]
cdnctl restore - < /root/settings.gz | grep '1 个节点'; cdnctl totp-off
no cdnctl restore - < /etc/passwd
sleep 25; cdnctl list | grep -q '在线'

step "update: nothing to do, then a new version, then a broken one"
cdn-panel update --yes | grep '已经是最新版'
cp -a "$CDN_SRC" /root/next; echo 9.9.9 > /root/next/VERSION; echo "# next" >> /root/next/cdn_agent.py
CDN_SRC=/root/next cdn-panel update --yes
[ "$(cat /opt/cdn-panel/VERSION)" = 9.9.9 ]; tail -1 /opt/cdn-node/cdn_agent.py | grep '# next'
systemctl is-active cdn-node; login first-password-1 https://$D
echo 10.0.0 > /root/next/VERSION; echo 'raise SystemExit("broken")' > /root/next/cdn_rules.py
no env CDN_SRC=/root/next cdn-panel update --yes
[ "$(cat /opt/cdn-panel/VERSION)" = 9.9.9 ]; get https://$D/healthz; login first-password-1 https://$D
echo 'def broken(:' > /root/next/cdn_rules.py; no env CDN_SRC=/root/next cdn-panel update --yes; get https://$D/healthz
no env CDN_SRC="$CDN_SRC" cdn-panel update --yes; [ "$(cat /opt/cdn-panel/VERSION)" = 9.9.9 ]  # never an older one

step "update asked for on the web page: good, then broken"
told() { for _ in $(seq 60); do grep -q "\"$1\"" /var/lib/cdn-panel-update/status.json 2>/dev/null && return 0; sleep 1; done; cat /var/lib/cdn-panel-update/*; return 1; }
ask() { rm -f /var/lib/cdn-panel-update/status.json; runuser -u cdnpanel -- touch /var/lib/cdn-panel/update-request; }
mkdir -p /etc/systemd/system/cdn-panel-update.service.d
printf '[Service]\nEnvironment=CDN_SRC=/root/next\n' > /etc/systemd/system/cdn-panel-update.service.d/test.conf; systemctl daemon-reload
no runuser -u cdnpanel -- touch /var/lib/cdn-panel-update/status.json
cp "$CDN_SRC/cdn_rules.py" /root/next/; echo 11.0.0 > /root/next/VERSION
ask; told "done"; [ "$(cat /opt/cdn-panel/VERSION)" = 11.0.0 ]; gone /var/lib/cdn-panel/update-request; login first-password-1 https://$D
echo 12.0.0 > /root/next/VERSION; echo 'raise SystemExit("broken")' > /root/next/cdn_rules.py
ask; told failed; [ "$(cat /opt/cdn-panel/VERSION)" = 11.0.0 ]; login first-password-1 https://$D
rm -r /etc/systemd/system/cdn-panel-update.service.d; systemctl daemon-reload

step "update the node from the panel: good, then broken"
node_is() { for _ in $(seq 90); do cdnctl status | grep -q "\"state\": \"$1\"" && return 0; sleep 2; done; cdnctl status | grep -A6 '"update"'; return 1; }
sleep 25; cp /opt/cdn-panel/cdn_agent.py /root/agent; echo '# web' >> /opt/cdn-panel/cdn_agent.py
cdnctl node-update; node_is "done"; tail -1 /opt/cdn-node/cdn_agent.py | grep '# web'
echo 'raise SystemExit("broken")' > /opt/cdn-panel/cdn_agent.py; cdnctl node-update; node_is failed
tail -1 /opt/cdn-node/cdn_agent.py | grep '# web'; systemctl is-active cdn-node; cp /root/agent /opt/cdn-panel/cdn_agent.py

step "back up, change, restore"
cdn-panel backup; SAVED="$(ls -d /var/backups/cdn-panel/* | grep -v -- '-update$' | tail -1)"
[ "$(stat -c %a "$SAVED")" = 700 ]
echo second-password-2 | cdnctl passwd -; no login first-password-1 https://$D
cdn-panel restore --yes "$SAVED"; login first-password-1 https://$D
cdn-panel restart; cdn-panel logs 5 >/dev/null

step "remove the node, keep the panel"
cdn-panel node-uninstall --yes
no grep -q cdn-node /etc/nginx/nginx.conf
gone /opt/cdn-node /etc/cdn-node /var/lib/cdn-node /etc/nginx/conf.d/cdn-http.conf /etc/systemd/system/cdn-node.service
sleep 1; get https://$D/healthz

step "remove the panel, install again with the kept data, remove everything"
cdn-panel uninstall --yes
gone /var/lib/cdn-panel-update /etc/systemd/system/cdn-panel-update.path /opt/cdn-panel /etc/cdn-panel.env /usr/local/bin/cdnctl /usr/local/bin/cdn-panel /etc/nginx/conf.d/cdn-panel-web.conf
[ -f /var/lib/cdn-panel/panel.db ]
bash install.sh install --yes --url https://$D --listen 127.0.0.1:9500
login first-password-1 http://127.0.0.1:9500
cdn-panel uninstall --yes --purge; gone /var/lib/cdn-panel; no id cdnpanel

step "the menu, typed by hand, started through a pipe"
python3 - <<'P'
import os, pty, select, sys, time
def talk(command, steps):
    pid, fd = pty.fork()
    if not pid: os.execvp("bash", ["bash", "-c", command])
    seen = ""
    for wait, reply in steps:
        end = time.time() + 120
        while wait not in seen:
            if time.time() > end: sys.exit(f"\nnever saw {wait!r}")
            if select.select([fd], [], [], 1)[0]:
                try: new = os.read(fd, 65536).decode(errors="replace")
                except OSError: sys.exit(f"\nended before {wait!r}")
                sys.stdout.write(new); sys.stdout.flush(); seen += new
        seen = seen.split(wait, 1)[1]; time.sleep(.3)
        if reply is not None: os.write(fd, (reply + "\n").encode())
    try:
        while os.read(fd, 65536): pass
    except OSError: pass
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    if code: sys.exit(f"\nexit code {code}")
talk("cat install.sh | bash", [("请选择", "77"), ("没有这个选项", None), ("请选择", "2"), ("还没有安装", None), ("返回菜单", ""), ("请选择", "1"), ("请选择", "2"),
    ("面板网址", "panel.cdn-test.net"), ("监听地址", "127.0.0.1:9400"), ("新密码", "short"), ("再输入一次", "short"), ("至少 10 位", None),
    ("新密码", "typed-password-3"), ("再输入一次", "typed-password-3"), ("密码已设置", None), ("返回菜单", ""),
    ("请选择", "6"), ("节点名称", "东京"), ("公网 IP", "203.0.113.20"), ("地区", "日本"), ("install.sh | bash", None), ("返回菜单", ""),
    ("请选择", "9"), ("203.0.113.20", None), ("返回菜单", ""), ("请选择", "3"), ("确定卸载", "n"), ("已取消", None), ("返回菜单", ""),
    ("请选择", "3"), ("确定卸载", "y"), ("删除", "删除"), ("面板和数据已删除", None), ("返回菜单", ""), ("请选择", "0")])
P
gone /opt/cdn-panel /var/lib/cdn-panel /usr/local/bin/cdn-panel
nginx -t; echo; echo "ALL PASSED"
