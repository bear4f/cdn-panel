# 自建 CDN 面板

把自己手里的几台 VPS 组成一套 CDN，在一个网页里管理节点、域名、证书和流量。

纯 Python 标准库，没有第三方依赖，面板常驻内存约 20 MB。

![总览](docs/overview.jpg)

## 安装

准备一台 Debian 12+ 或 Ubuntu 22.04+ 的机器和一个域名（先把 A 记录指向这台机器），用 root 运行：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/bear4f/cdn-panel/main/install.sh)
```

选“安装”，按提示填写域名和登录密码。以后在 SSH 里运行 `cdn-panel` 就能打开菜单：

```
自建 CDN 管理
  面板  运行中  1.0.0  https://cdn.example.com
  节点  这台机器不是节点

面板
   1) 安装            2) 更新            3) 卸载
   4) 修改登录密码    5) 修改网址        6) 添加节点
   7) 备份            8) 恢复备份        9) 节点和域名状态
本机节点
  11) 接入面板       12) 更新节点程序   13) 卸载节点
服务
  21) 重启           22) 最近日志        0) 退出
```

安装时有两种 HTTPS 方式：

- **自动配置**：装好 Nginx，用 Let's Encrypt 申请证书并自动续期，80 和 443 端口需要空闲。选择它即表示同意 Let's Encrypt 的服务条款。
- **自己的反向代理**：Nginx Proxy Manager、宝塔、Caddy 等。面板只监听内网地址，安装结束后会显示要转发到哪里。

面板必须通过 HTTPS 访问，否则无法登录。

## 开始使用

1. **添加节点**：在“自建节点”里填写名称和公网 IP，把得到的命令拿到新机器上运行。节点需要空闲的 80、443 端口。
2. **添加域名**：填写域名和源站地址。
3. **改解析**：在你的 DNS 服务商那里，把域名指向面板建议的节点 IP。
4. 证书会自动申请并分发到每台节点。

面板只给出解析建议，不会替你修改 DNS。

## 功能

- **节点分配**：按三网延迟、丢包、回源耗时、剩余流量和在线状态给每台机器打分，增删改机器后自动重算。新机器先测量 24 小时再参与分配。
- **探针流量**：填写自己的探针网址，读取每台机器的剩余流量、重置日和到期日；可以为每台机器设置用到多少就切走。
- **缓存**：按类型和路径缓存、清除、预热、开发模式。
- **安全**：攻击拦截、IP 黑白名单、限速、防盗链、安全响应头。
- **规则**：跳转、按路径缓存或不缓存、拦截、自定义请求头和响应头。
- **源站**：多源站、备用源站、健康检查。
- **统计**：流量、命中率、访客、来源、状态码、访问日志（保留 7 天）。

![节点](docs/nodes.jpg)

### 支持的探针

| 探针 | 说明 |
|---|---|
| 极简探针（monitor） | 已在真实站点验证 |
| Komari | 按公开接口格式适配，未在真实站点验证 |
| 哪吒 V1 | 需要设置周期流量规则；未在真实站点验证 |
| CF-Server-Monitor | 未在真实站点验证 |
| cf-vps-monitor | 未在真实站点验证 |
| ServerStatus | 未在真实站点验证 |

遇到读不出来的情况，欢迎提 issue，附上探针名称和版本。

## 命令

| 命令 | 作用 |
|---|---|
| `cdn-panel` | 打开菜单 |
| `cdn-panel update` | 更新面板。更新前自动备份，新版启动失败会自动恢复 |
| `cdn-panel uninstall` | 卸载面板，默认保留数据；加 `--purge` 同时删除数据 |
| `cdn-panel passwd` | 修改登录密码 |
| `cdn-panel domain` | 修改面板网址 |
| `cdn-panel backup` / `restore` | 备份和恢复 |
| `cdn-panel status` / `logs` / `restart` | 状态、日志、重启 |
| `cdn-panel node-update` | 在节点上运行，从面板更新节点程序 |
| `cdn-panel node-uninstall` | 在节点上运行，卸载节点 |

不想交互时：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/bear4f/cdn-panel/main/install.sh) install --yes --domain cdn.example.com
```

```bash
cdn-panel passwd
```

更细的操作用 `cdnctl`，直接运行可以看到用法。

## 更新

先更新面板，再到每台节点上运行 `cdn-panel node-update`。节点从面板下载程序，版本始终一致。更新和重启面板时，网站访问不受影响。

## 文件位置

| 位置 | 内容 |
|---|---|
| `/opt/cdn-panel` | 面板程序 |
| `/var/lib/cdn-panel/panel.db` | 全部数据，含证书私钥 |
| `/etc/cdn-panel.env` | 监听地址和网址 |
| `/var/backups/cdn-panel` | 备份，含证书私钥；更新前的自动备份保留最近 5 份 |
| `/opt/cdn-node`、`/etc/cdn-node` | 节点程序和设置 |

## 开发

```bash
python3 -m unittest tests.test_all
```

```bash
python3 tests/demo.py
```

第二条会用示例数据启动本地预览：<http://localhost:9455>，密码 `demo-preview-only`。

`tests/install_test.sh` 会真实安装和卸载，只能在一次性测试机上运行。
