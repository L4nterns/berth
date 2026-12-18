# Berth 运维手册

[快速开始](../README.md#quick-start) · [切换到 HTTPS](#https) · [初始化](#init) · [重置密码](#password) · [应用日志与版本](#apps) · [服务状态与排错](#troubleshooting) · [安装参数](#options) · [核对身份](#identity) · [Harness 凭证](#credentials) · [数据卷](#volumes) · [卸载](#uninstall)

先确认操作对象。本文使用默认安装路径。Linux 的服务命令适用于 systemd 安装，macOS 的命令适用于安装 Hub 的登录用户，Windows 的 Hub 命令在解压目录执行。

| 操作对象 | 在哪台机器 | 默认配置和数据 |
| --- | --- | --- |
| Hub · Linux | 控制台主机，SSH 或本机终端 | `/etc/berth/hub.env`、`/var/lib/berth-hub/` |
| Hub · macOS | 控制台主机，终端，用安装时的用户 | `~/.config/berth/hub.env`、`~/.local/share/berth-hub/` |
| Hub · Windows | 控制台主机，PowerShell，用启动时的账号 | `serve` 启动参数、`%LOCALAPPDATA%\Berth\hub-data\` |
| Node · Linux | 运行应用的服务器，SSH 或本机终端 | `/etc/berth/node.env` 含长期凭证，应用数据在 Docker 卷中 |
| Harness | 运行对应 Harness 的开发机和系统账号 | [每个名称一份凭证，共享 CLI](#credentials) |

**备份**。卸载前先停止写入，备份整个 Hub 数据目录，保留配套的 `berth.db` 和 `master.key`，妥善保护备份。应用的 `/data` 位于各 Node，需要另行备份。自定义了 `--data-dir` 的 Hub，后续初始化、重置密码和卸载都要指向同一目录。Unix 上预建的专用数据目录权限应为 `0700`。

<a id="https"></a>

## 将 Hub 切换到 HTTPS

[快速开始](../README.md#quick-start) 使用本机 HTTP 入口。只在本机使用可跳过本节。

1. 在 **网络与域名** 分别保存控制台 HTTPS 地址和应用地址模板。
2. 在 **DNS 与反向代理** 选择 Nginx、Caddy 或 Cloudflare。在 DNS 服务商处添加表中记录，按页面示例配置对应的代理和证书。若应用也使用 HTTPS，确保证书覆盖应用泛域名。
3. 公开访问前，在 **原 Hub 主机** 运行下方对应命令。Linux 和 macOS 的安装脚本会保存设置并重启服务。

**Linux · Bash，使用 sudo**

```sh
curl -fsSL https://github.com/L4nterns/berth/releases/latest/download/install.sh | sudo sh -s -- hub --public-scheme https
```

**macOS · 终端，使用原安装账号**

```sh
curl -fsSL https://github.com/L4nterns/berth/releases/latest/download/install.sh | sh -s -- hub --public-scheme https
```

**Windows · PowerShell，解压目录**。在原窗口按 `Ctrl+C` 停止 Hub，再启动。

```powershell
.\berth-hub.exe serve --public-scheme https
```

通过新的 HTTPS 地址重新登录控制台。之后再生成服务器和 Harness 的接入命令，这样它们会使用新地址。

<a id="init"></a>

## 首次创建所有者

仅在尚未通过网页创建账号时使用。先安装 Hub，在对外开放控制台前选一条执行。将 `https://console.example.com` 换成你的控制台地址，不带路径。默认用户名为 `admin`，可追加 `--username` 指定其他用户名。

**Hub 主机 · Linux · sh / Bash，以服务用户 berth 初始化**

```sh
sudo -u berth /opt/berth/bin/berth-hub init --hub-public-url https://console.example.com
```

**Hub 主机 · macOS · zsh，安装 Hub 的用户**

```sh
"$HOME/.local/bin/berth-hub" init --hub-public-url https://console.example.com
```

**Hub 主机 · Windows · PowerShell，解压目录**

```powershell
.\berth-hub.exe init --hub-public-url https://console.example.com
```

按终端提示输入 10–128 个字符的密码。若 Hub 尚未启动，使用与控制台地址协议一致的启动参数。用浏览器打开控制台，使用刚创建的账号登录。

<a id="password"></a>

## 忘记所有者密码

仅对已有账号执行。重置会使已有所有者会话失效。和首次初始化一样，交互操作时在无回显提示中输入密码，自动化可由密钥管理工具注入 `BERTH_PASSWORD`。

**Hub 主机 · Linux · sh / Bash，以服务用户 berth 重置**

```sh
sudo -u berth /opt/berth/bin/berth-hub reset-password
```

**Hub 主机 · macOS · zsh，安装 Hub 的用户**

```sh
"$HOME/.local/bin/berth-hub" reset-password
```

**Hub 主机 · Windows · PowerShell，解压目录**

```powershell
.\berth-hub.exe reset-password
```

<a id="apps"></a>

## 从开发机查看应用日志和版本

以下命令使用[手动部署示例](../examples/node-http/README.md)中的应用 `demo`。替换本机名称 `codex` 和应用名 `demo` 即可查看其他应用。依次列出可见应用、查看最近 100 行日志、列出发布记录。

**开发机 · Windows · PowerShell，运行 Harness 的账号**

```powershell
& "$env:USERPROFILE\.config\berth\bin\berth.exe" --harness codex ps
& "$env:USERPROFILE\.config\berth\bin\berth.exe" --harness codex logs demo -n 100
& "$env:USERPROFILE\.config\berth\bin\berth.exe" --harness codex releases demo
```

**开发机 · macOS / Linux · zsh / Bash，运行 Harness 的账号**

```sh
"$HOME/.config/berth/bin/berth" --harness codex ps
"$HOME/.config/berth/bin/berth" --harness codex logs demo -n 100
"$HOME/.config/berth/bin/berth" --harness codex releases demo
```

如需实时跟踪日志，在 `-n 100` 后加 `-f`，按 `Ctrl+C` 退出。回滚前查看 `CACHE` 列，选择仍为 `cached` 的版本。

<a id="troubleshooting"></a>

## 在服务所在机器查状态、日志和连接问题

**Hub 主机 · Linux · sh / Bash**

```sh
sudo systemctl status berth-hub --no-pager
sudo journalctl -u berth-hub -n 100 --no-pager
curl -fsS http://127.0.0.1:8081/api/v1/health
```

**Hub 主机 · macOS · zsh，安装 Hub 的用户**

```sh
launchctl print "gui/$(id -u)/io.berth.hub"
tail -n 100 "$HOME/Library/Logs/berth-hub.log"
curl -fsS http://127.0.0.1:8081/api/v1/health
```

**Hub 主机 · Windows · 第二个 PowerShell 窗口**。日志在原来运行 `serve` 的窗口。

```powershell
Invoke-RestMethod http://127.0.0.1:8081/api/v1/health
```

**Node 主机 · Linux · sh / Bash**。最后一条直接查询本机 Docker，即使 Hub 离线也可使用。去掉 `--json` 可读表格。

```sh
sudo systemctl status berth-node --no-pager
sudo journalctl -u berth-node -n 100 --no-pager
sudo berth-node status --json
```

| 看到的现象 | 先去哪里检查 |
| --- | --- |
| 本机健康检查成功，外部打不开控制台 | 反向代理上检查控制台域名、TLS、上游 `8081`。在开发机浏览器访问控制台域名下的 `/api/v1/health` |
| 登录后又回到登录页或提示 `Non-HTTPS Origin rejected` | 检查浏览器地址协议和 Hub 的 `--public-scheme`。按[快速开始](../README.md#hub)启动的 Hub 使用本机 HTTP 地址，[切换到 HTTPS](#https) 后改用控制台域名登录 |
| Node 接入时粘贴密钥后看不到字符 | 输入默认隐藏，粘贴后按一次回车。若密钥明文显示，请停止操作，在控制台重置密钥，打开新的 SSH 终端整段执行安装命令 |
| 服务器一直 `pending` 或 `offline` | 在 Node 上看日志，确认 Docker 已运行，Node 能访问 Hub。异机部署时不能勾选“与 Hub 同机部署” |
| 服务器为 `online(no-tun)` | 检查控制台域名的反向代理是否支持 WebSocket，查看 Node 的隧道连接日志 |
| 服务器为 `draining` | 在控制台检查是否暂停部署。主机设置了 `--drain` 时，还需解除 Node 本地配置中的暂停 |
| Harness 返回 `401` 或 `403` | 在开发机[核对身份和服务器](#identity)。检查密钥是否已重置或到期，以及权限、服务器范围、应用配额和镜像来源 |
| 返回 HTML 质询页面 | 在 Cloudflare 等边缘服务查看命中的规则。仅对控制台域名下的 `/api/v1/` 调整交互式质询规则，保留 API 鉴权 |
| 本地推送返回 `413` | 在控制台域名的代理上检查请求体大小限制。每个上传分块为 16 MiB，[Nginx 模板](../deploy/host-nginx.conf.tmpl) 使用 `32m` |
| 应用已启动但域名打不开 | 核对应用域名模板、泛域名解析和证书、上游 `8082`、原始 `Host`、Node 隧道，以及应用是否监听 `0.0.0.0` 上声明的端口 |

<a id="options"></a>

## 安装参数速查

以下是参数片段。Linux / macOS 把它们加到对应安装命令末尾。Windows Hub 在 PowerShell 中加到 `.\berth-hub.exe serve` 后面，仅支持下表中标为“Hub 服务”的参数。

| 适用范围 | 参数或示例 | 用途 |
| --- | --- | --- |
| Hub 服务 | `--listen 127.0.0.1:8081` | 控制台、API、服务器连接 |
| Hub 服务 | `--gateway-listen 127.0.0.1:8082` | 应用 HTTP / WebSocket 入口 |
| Hub 服务 | `--public-scheme https` | 外部协议，TLS 由反向代理终止 |
| Hub 服务 | `--trusted-proxies 10.0.0.5/32` | 允许指定代理传递客户端地址，默认信任回环 |
| Hub 服务 | `--gateway-timeout-secs 120` | 网关等待上游首次响应的秒数，范围 10–3600 |
| Hub 服务 | `--image-cache-mb 4096` | 本地推送缓存上限，设为 0 关闭本地推送 |
| Hub 安装器 · macOS | `--install-dir` | 指定二进制目录，普通用户默认 `~/.local/bin` |
| Node 安装器 · Linux | `--hub-url https://console.example.com` | 首次接入的 Hub 地址，优先使用控制台生成的命令 |
| Node 安装器 · Linux | `--join-token-file` | 从受保护的文件读取一次性密钥。手动运行守护程序时，`--node-token-file` 指向已注册的长期凭证文件 |
| Node 安装器 · Linux | `--allowed-images none` | 禁止远程拉取，只接受本地推送。也可提供逗号分隔的可信仓库名单 |
| Node 安装器 · Linux | `--max-image-size-mb 2048` | 镜像解压大小上限，设为 0 取消限制 |
| Node 安装器 · Linux | `--require-gvisor` | 要求 Docker 已配置 runsc，否则安装失败。默认优先用 gVisor，新装节点缺少 gVisor 时使用加固的 runc |
| Node 安装器 · Linux | `--drain` | 在本机暂停接收新部署 |
| Node 安装器 · Linux | `--foreground` | 前台运行，无需 systemd |
| Hub / Node 安装脚本 | `--no-start`、`--version v1.0.0` | 分别用于安装后暂不启动、固定版本 |

代理和 Hub 分机部署时，把两个监听地址改成 Hub 的受保护内网地址，只允许代理访问相应端口。`--trusted-proxies` 控制转发头的信任范围，访问限制要在网络或防火墙中配置。

<a id="identity"></a>

## 核对 Harness 身份和服务器

在运行 Harness 的开发机上，用同一个系统账号操作。将示例中的 `codex` 换成接入时填写的本机名称。

**Windows 开发机 · PowerShell，运行 Harness 的账号**

```powershell
& "$env:USERPROFILE\.config\berth\bin\berth.exe" --harness codex whoami
& "$env:USERPROFILE\.config\berth\bin\berth.exe" --harness codex nodes
```

**macOS / Linux 开发机 · zsh / Bash，运行 Harness 的账号**。不要使用 `sudo`。

```sh
"$HOME/.config/berth/bin/berth" --harness codex whoami
"$HOME/.config/berth/bin/berth" --harness codex nodes
```

核对 `Principal` 是否为预期密钥，部署需要 `access=full`。在服务器列表中找到 `STATUS` 为 `online` 的目标，`PLATFORM` 显示构建镜像时要选择的系统和架构。

首次部署由 Harness 用 `nodes --json` 查看授权范围内的服务器，结合应用需求、地区、资源余量和隔离方式选机。手动部署时用 `--node '服务器名'` 指定目标。更新沿用原服务器，目标不可用时部署会失败。

<a id="credentials"></a>

## Harness 凭证、轮换与断开

| 开发机系统 | 共享执行器 | 每个 Harness 的凭证 |
| --- | --- | --- |
| Windows | `%USERPROFILE%\.config\berth\bin\berth.exe` | `%USERPROFILE%\.config\berth\harnesses\<name>.toml` |
| macOS / Linux | `~/.config/berth/bin/berth` | `~/.config/berth/harnesses/<name>.toml` |

- **独立接入**。同一系统账号下，每把密钥只能绑定一个本机名称。例如，为 Codex 和 Claude Code 分别创建密钥，使用 `codex` 和 `claude-code`。两者共用 CLI。
- **命名**。本机名称为 1–63 个小写英文字母、数字或中间的连字符，避开 `con`、`nul`、`com1` 等系统保留名。控制台显示名可以用中文。
- **权限**。凭证包含明文令牌。同一系统账号下的进程能读取彼此的文件。互不信任的 Harness 应使用不同系统账号。
- **轮换**。在 **Harness** 页面重置密钥后，用原本机名称重新[接入](../README.md#harness)。重置会立即使原令牌失效。
- **更名**。先按下方命令断开原名称，再用新名称接入。若要接入另一个助手，请为它单独创建密钥。
- **吊销**。在浏览器删除这把 Harness 密钥，所有设备都会失去该密钥的访问权限，已部署应用继续运行。

**仅断开本机的一个 Harness** 时，先把示例中的 `codex` 改为要移除的名称。此操作只删除对应的本地凭证，保留其他名称、共享 CLI、Skill 和 Hub 上的密钥。

**开发机 · Windows · PowerShell，运行该 Harness 的账号**

```powershell
& "$env:USERPROFILE\.config\berth\bin\berth.exe" --harness codex disconnect
```

**开发机 · macOS / Linux · zsh / Bash，运行该 Harness 的账号**

```sh
"$HOME/.config/berth/bin/berth" --harness codex disconnect
```

<a id="volumes"></a>

## 清理保留的应用数据卷

优先在浏览器的 **服务器** 详情中检查和清理孤立卷。Hub 可以核对应用记录和进行中的部署。本机命令只检查 Docker，无法核对 Hub 数据库。

**Node 主机 · Linux · sh / Bash，先只读查看**

```sh
sudo berth-node status
```

**危险操作 · Node 主机 · Linux · sh / Bash**。确认已备份且所有列出的孤立卷都可以删除后才执行。此命令直接删除全部符合条件的卷，**没有二次确认**。仅需删除部分卷时，用一个或多个核对过的卷名替换 `--all`。

```sh
sudo berth-node prune-volumes --all
```

<a id="uninstall"></a>

## 卸载服务

只执行要卸载的组件对应的命令。卸载 Hub 会清理控制台数据，卸载 Node 会清理该机上 Berth 管理的 Docker 资源，包括数据卷。先完成备份，阅读终端列出的清单再确认。仅移除某个 Harness 时请用[断开命令](#credentials)。

**卸载 Hub · Linux 控制台主机 · sh / Bash**

```sh
sudo berth-hub uninstall
```

**卸载 Hub · macOS 控制台主机 · zsh，原安装用户**

```sh
"$HOME/.local/bin/berth-hub" uninstall
```

**卸载 Hub · Windows 控制台主机 · PowerShell，解压目录**。先在运行 `serve` 的窗口按 `Ctrl+C`。

```powershell
.\berth-hub.exe uninstall
```

**卸载 Node · Linux 应用服务器 · sh / Bash**

```sh
sudo berth-node uninstall
```
