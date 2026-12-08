# Berth

Berth v1.0.0 是面向个人开发者的自托管容器部署平台，专为接入 AI Harness（如 Claude Code、Cursor、Codex、Antigravity 等）设计。开发者在 Web 控制台管理服务器、域名模板与受限的 Harness 密钥；日常构建镜像、上线、查看日志、配置加密环境变量与版本回滚均由 Harness 自动执行，无需向 Harness 开放服务器 SSH 或 Docker Socket。

## 组件与平台支持

| 组件 | 职责 | 发布架构 |
| :--- | :--- | :--- |
| **`berth-hub`** | 控制中心：单所有者 Web 控制台、本地镜像分层缓存、`{app}` 域名 HTTP/WebSocket 网关与审计日志（不依赖 Docker，单二进制内嵌前端） | Windows `amd64`、Linux `amd64` / `arm64`、macOS `arm64` |
| **`berth-node`** | 计算节点守护进程：容器隔离运行、反向流量隧道、健康检查与数据卷管理（依赖 Linux Docker，无常驻监听端口，仅主动出站连接 Hub，支持 NAT / 内网主机） | Linux `amd64` / `arm64` |
| **`berth-deploy` Skill** | Harness 技能规范与私有底层执行器（自动下载至 `~/.config/berth/bin/`，不写入系统 `PATH`） | Windows `amd64`、Linux `amd64` / `arm64`、macOS `arm64` |

## 核心设计

镜像交付提供两条路径：开发机本地 Docker 构建后直接按层去重推送至 `berth-hub` 并下发节点运行（无需 Docker Hub、GHCR 或节点 SSH）；或直接部署预构建镜像（节点默认放行 `docker.io`、`ghcr.io`、`quay.io`、`gcr.io`、`mcr.microsoft.com`、`public.ecr.aws`，可在添加服务器时关闭远程拉取或配置自定义私库白名单）。

运行隔离方面，`berth-node` 不修改宿主机 `nftables` / `iptables`。每个应用独占一个 Docker `internal: true` 内网桥，应用间无横向网络且默认断网；按需开启出网时，仅由节点内置的 SSRF 过滤代理放行公网 HTTP/HTTPS（`80/443`），阻断私网、宿主机回环与云元数据地址。容器强制启用 `CapDrop=ALL`、`no-new-privileges`、禁用 swap 与 CPU / 内存 / 进程数限额（优先使用 `gVisor`，未安装时回退至加固 `runc`），默认根文件系统可写，声明持久化时挂载 `/data` 数据卷。

权限委托采用不可变 Harness 密钥：创建时即锁定读写权限、有效期（`7 / 30 / 90 天` 或 `无限制`）、服务器范围与资源配额；凭证由本地终端无回显写入 `~/.config/berth/config.toml`，密钥明文不经过大模型上下文。

## 快速开始

### 1. 安装控制中心 `berth-hub`

安装脚本自动校验 `SHA256SUMS.txt`，重复执行同一命令即可原地升级并保留现有数据：

- **Linux（`amd64` / `arm64`，自动注册 `systemd` 服务）**：
  ```bash
  curl -fsSL https://github.com/L4nterns/berth/releases/latest/download/install.sh | sudo sh -s -- hub
  ```
- **macOS（`arm64`，自动注册用户 `LaunchAgent`）**：
  ```bash
  curl -fsSL https://github.com/L4nterns/berth/releases/latest/download/install.sh | sh -s -- hub
  ```
- **Windows（`amd64`）**：从 [GitHub Releases](https://github.com/L4nterns/berth/releases/latest) 下载 `berth-hub-windows-amd64.zip`，解压运行 `berth-hub.exe serve`（本机纯 HTTP 测试附加 `--public-scheme http`）。

启动后，将边缘反向代理（Nginx / Caddy / Cloudflare Tunnel）指向控制台 `127.0.0.1:8081` 与应用网关 `127.0.0.1:8082`，打开浏览器创建所有者密码，并在 **「网络与域名」** 页面保存控制台公网地址与应用访问地址模板（如 `https://{app}.apps.example.com`，页面会自动生成对应反代配置）。

若控制台域名启用了 Cloudflare 自定义拦截或质询规则，请在 `not (...)` 条件中排除控制台域名的 `/api/v1/`（覆盖 `berth-node`、`berth` CLI 与内嵌 Skill 文档接口）：

```text
not (
  ip.src in {203.0.113.10}
  or
  (http.host eq "berth.example.com" and starts_with(http.request.uri.path, "/api/v1/"))
)
```

### 2. 接入 Linux 服务器（`berth-node`）

1. 在 Web 控制台进入 **「服务器 → 添加服务器」**，按需勾选是否与 Hub 同机部署、远程镜像拉取策略等选项，生成一次性接入配置；
2. 在目标 Linux 主机粘贴控制台生成的安装命令，并在终端提示时无回显粘贴一次性接入密钥（首次注册成功后该密钥立即失效）。

### 3. 接入 Harness 并部署应用

1. 在 Web 控制台进入 **「Harness → 新建 Harness 密钥」**，创建密钥后点击 **「接入配置」**；
2. 按弹窗引导把第 1 步提示词发给 Harness（自动安装 `berth-deploy` Skill 并下载校验私有 `berth` 执行器），再在本机终端执行第 2 步命令无回显写入密钥。

接入完成后，日常部署与运维直接用自然语言交给 Harness 即可：
- 「把这个项目部署到 Berth，暴露 8080 端口」
- 「开启 `/data` 持久化并允许访问公网 API 后重新部署」
- 「查看应用最新日志；如果启动异常就回滚到上一版」

## 卸载

卸载命令在执行前会列出待清理清单并请求确认（自动化脚本可附加 `-y`），确认后一次性清理服务、二进制、配置与相关数据，不留半残状态：

- **卸载 Hub**：
  - Linux：`sudo berth-hub uninstall`
  - macOS / Windows：`berth-hub uninstall`
- **卸载 Node（Linux）**：
  ```bash
  sudo berth-node uninstall
  ```
- **卸载 Harness Skill**：
  直接对 Harness 说「卸载 Berth」（自动移除 `~/.config/berth/` 下的本地凭证、私有执行器与 `berth-deploy` Skill）；在控制台 **「Harness」** 中删除对应密钥即可吊销服务端访问权限。

<details>
<summary>进阶运维、源码构建与仓库结构</summary>

### `install.sh` 可选参数

- **`install.sh hub`**：`--listen 127.0.0.1:8081`、`--gateway-listen 127.0.0.1:8082`、`--public-scheme https|http`、`--gateway-timeout-secs 120`、`--image-cache-mb 4096`、`--trusted-proxies 10.0.0.0/24`、`--version v1.0.0`、`--no-start`。
- **`install.sh node`**：`--hub-url <url>`、`--join-token-file <path>`、`--allowed-images <csv|none>`、`--max-image-size-mb 2048`、`--require-gvisor`、`--drain`、`--foreground`、`--version v1.0.0`、`--no-start`（原地升级已有节点直接执行 `curl -fsSL https://github.com/L4nterns/berth/releases/latest/download/install.sh | sudo sh -s -- node`）。

### 服务端本地命令

- **无交互初始化或重置 Hub 密码**：
  ```bash
  sudo -u berth BERTH_PASSWORD='<至少10位密码>' BERTH_HUB_PUBLIC_URL='https://console.example.com' berth-hub init
  sudo -u berth BERTH_PASSWORD='<新密码>' berth-hub reset-password
  ```
- **节点本地巡检与孤立 `/data` 卷清理**（不依赖 Hub 在线）：
  ```bash
  sudo berth-node status [--json]
  sudo berth-node prune-volumes --all
  ```

### 从源码构建

```bash
cargo build --release --bins
```

编译产物位于 `target/release/`（`berth-hub`、`berth-node`、`berth`）。systemd 服务模板位于 [deploy/berth-hub.service](deploy/berth-hub.service) 与 [deploy/berth-node.service](deploy/berth-node.service)。

### 仓库结构

```text
crates/
  berth-common/   # 共享协议 DTO、反向隧道多路复用协议、{app} 域名模板与输入/镜像/CIDR 校验
  berth-runtime/  # Docker / gVisor 容器隔离运行时、SSRF 出网代理、127.0.0.1 临时 OCI 拉取代理与卷管理
  berth-hub/      # 单所有者控制面、内嵌 Web 控制台、分层镜像缓存、SQLite 与 {app} 域名网关
  berth-node/     # Linux 计算节点守护进程与本地运维命令（status / prune-volumes / uninstall）
  berth-cli/      # 供 berth-deploy Skill 调用的底层执行器（push / deploy --local 与应用运维）
web/              # 无外部构建依赖的双语 ES Module 前端（编译期内嵌进 berth-hub）
skills/           # Harness Skill 规范与按需参考文档（skills/berth-deploy/，亦挂载于 Hub /api/v1/skill/SKILL.md）
deploy/           # systemd / Nginx / Cloudflare Tunnel 配置模板
examples/         # 非特权容器 Dockerfile 与 berth.json 示例
```

</details>

## 安全设计

威胁模型与隔离细节见 [SECURITY.md](SECURITY.md)。

## License

MIT — 见 [LICENSE](LICENSE)。
