# Berth v1.0.0

面向 AI 编程工具（Harness）的自托管多服务器、多租户 **gVisor (`runsc`) 容器部署平台**。Berth 将「构建」完全留在外部（本机 Docker / CI / GitHub Actions），控制面 **`berth-hub`** 与计算节点 **`berth-node`** 专注安全交付与强隔离运行——既支持**内置零外部仓库的本地镜像直推（Local Push）**，也支持从**默认 6 个受信任公网 OCI 仓库**拉取预构建镜像，开箱即用且彻底收敛攻击面。

## 两种零摩擦镜像交付路径

| 路径 | 适用场景 | 工作流 |
| :--- | :--- | :--- |
| **路径 1：内置本地推送（推荐，零外部仓库）** | 个人 VPS、私有项目、AI 本地 `docker build` 后秒级上线（无需 GHCR / Docker Hub / 节点 SSH） | `docker build --platform linux/<arch> -t my-app:dev .` → `berth deploy my-app my-app:dev --local`（或 `berth push` / 本地 `berth mcp` 传 `local: true`）→ 16 MiB 分片去重上传到 `berth-hub` → 节点通过本机 `127.0.0.1` 临时 OCI 代理按层拉取 |
| **路径 2：受信任公网 OCI 仓库** | 已有 CI/CD 产物或开源预构建镜像（零本地 CLI，纯 Remote HTTP MCP） | 直接向 `/mcp` 或 REST API 传递预构建镜像（`berth-node` 默认放行 6 个受信任公网仓库：`docker.io`、`ghcr.io`、`quay.io`、`gcr.io`、`mcr.microsoft.com`、`public.ecr.aws`） |

> - 如需**仅允许本地推送**（彻底禁止任何远程公网拉取），在节点传入 `--allowed-images ""` 或 `--allowed-images none`。
> - 如需接入自建私网/Tailscale 仓库或放开为 `*`，可在 `berth-node` 显式配置 `--allowed-images`（详见 [SECURITY.md](SECURITY.md) 的显式退出信任边界说明）。

## 平台与 AI 工具的边界（双控制面主权）

| 角色 | 负责范围 |
| :--- | :--- |
| **外部构建（本机 / CI）** | 编译源码、构建非特权 Linux 容器镜像（本地 `docker build --platform linux/<arch>` 后直接 `--local` 推送，或经 CI 推送至受信任 OCI 仓库） |
| **Hub 控制面（`Admin → User → Harness Key`）** | `Admin` 管理计算服务器、全局域名与无冲突端口池（默认 `20000–29999`）、用户账号与硬性配额上限、审计日志；`User` 登录控制台自助管理名下隔离应用与 AI 密钥（所有密钥跨密钥累计受 User 上限钳制；单人部署中首位 `admin` 即开即用，零额外步骤） |
| **节点本地主权（`berth-node`）** | 计算节点自带仅限环回（`127.0.0.1:8083`）的本地运维控制台与 `berth-node status` CLI，直接查询本机 Docker 容器（不依赖 Hub），支持本地一键切换暂停接入（Drain 模式）与紧急停止受管容器 |
| **AI 工具 / CLI（声明式部署）** | 通过 Remote HTTP MCP（`/mcp`）、本地 stdio MCP（`berth mcp`，支持 `local: true`）、内置 `/skill.md`（REST API）或 `berth` CLI 交付 `berth://` 或远程 OCI 镜像，并在 `routes` 中声明单端口或多端口/多协议暴露 |

## 架构概览

| 组件 | 职责 | 特点 |
| :--- | :--- | :--- |
| **`berth-hub`** | Web 控制台（`Admin` / `User` 角色分离视图）、REST/SSE API、内置 Remote HTTP MCP（`/mcp`）与 `/skill.md`、内容寻址本地镜像缓存（16 MiB 分片上传 + 按调用者所有权证明隔离 + LRU 淘汰）、HTTP/TCP/UDP 公网网关、用户与 AI 密钥管理及审计日志 | 不依赖 Docker，单二进制内嵌前端，支持纯 IP、Nginx、Caddy 与 Cloudflare Tunnel（16 MiB 分片兼容 Cloudflare 100 MB 限制） |
| **`berth-node`** | 运行 gVisor 沙箱容器的计算服务器（`berth://` 环回 `127.0.0.1` 临时 OCI 拉取代理、受信任仓库策略与防 SSRF 拉取、体积上限校验、健康检查、孤儿清理、主动反向隧道）+ 内置环回本地 GUI（`127.0.0.1:8083`）与 `berth-node status` CLI | 支持接入 1 台或多台 Linux 服务器（自动上报 `os/arch` 与 `accepting_deploys` Drain 状态），仅需主动出站连接 `berth-hub`，支持 NAT 与内网主机 |
| **`berth` CLI & `berth mcp`** | 命令行工具与并发 stdio MCP 桥接（内置 `berth push`、`berth deploy --local` 与 `berth_deploy(local: true)` 透明拦截） | 秒级本机平台/体积/Drain 前置检查、跳过未改动镜像的 `docker save`、确定性 gzip 层级去重上传 |

## 核心特性

- **零外部仓库的内置本地镜像推送（`berth://`）**：通过标准 Berth HTTP(S) API 分片上传（每片 `16 MiB`，天然兼容纯 IP、Nginx `32m` 与 Cloudflare Tunnel 100 MB 请求上限），无需额外暴露 Docker Registry 端口、无需节点 SSH。支持毫秒级 `os/arch` 架构与 Drain 状态前置校验（例如在 Apple Silicon 上直接提示 `docker build --platform linux/amd64`）、未变更镜像跳过 `docker save`、确定性 gzip 压缩实现跨次部署按层去重，并按调用者身份做 Proof-of-Possession 隔离。计算节点优先命中本机 Docker 缓存，否则启动临时 `127.0.0.1` 环回 OCI v2 代理流式校验压缩哈希与 `diff_id`，多节点增量更新可减少 95–99% Hub 出口流量。
- **默认锁定 6 个受信任公网仓库（零宿主机构建攻击面）**：计算节点不执行 `docker build`、不解压源码包、不执行 `git clone`。`berth-node` 默认仅允许从 6 个主流受信任公网仓库（`docker.io,ghcr.io,quay.io,gcr.io,mcr.microsoft.com,public.ecr.aws`）拉取远程镜像，并校验解压后体积上限（`--max-image-size-mb`，默认 `2048` MiB）；传 `--allowed-images ""` 可切换为**纯本地推送模式**；仅在运维显式配置自定义仓库或 `*` 时才退出默认受信任边界。
- **默认 gVisor 内核沙箱 + 零磁盘耗尽**：`berth-node` 启动时强制校验 `runsc` 可用（仅受信任的本地开发机可显式附加 `--allow-runc`）。所有容器强制 `CapDrop=ALL`、`no-new-privileges`、禁用 swap、独立每应用 L3 Docker 网桥（`berth-net-<app_id>`，无跨应用横向流量）。默认密钥强制开启只读根文件系统且关闭持久化卷，容器仅允许向内存计费的 `/tmp`（64m）与 `/run`（16m）写入，无法打满宿主机磁盘。
- **`Admin → User → Harness Key` 三层隔离与累计配额钳制**：首次初始化创建 `Admin` 账号（个人单人使用零额外门槛）；团队或多租户场景下，管理员可在 **「用户管理」** 为每位成员分配独立登录账号、服务器白名单与硬性资源/安全上限（`guardrails`）。普通用户登录控制台后可自助管理自己的应用与 `full` / `read` 级 AI 密钥，但**无法通过多签发密钥绕过账号累计的 `max_apps` 与总内存上限**，且禁用用户或收紧上限立即对所有会话与 AI 密钥生效；控制台同时支持一键急停密钥名下全部运行中应用。
- **节点本地主权（仅限环回 GUI + `berth-node status` + 本地 Drain 暂停）**：每台计算节点内置双语暗色环回运维台（默认 `--ui-listen 127.0.0.1:8083`，强制拒绝非环回绑定，远程通过 `ssh -L 8083:127.0.0.1:8083 user@node` 访问，传 `off` 可关闭）以及脱离 Hub 也可运行的 `berth-node status` CLI。节点运维人员可直接查看本机受管容器实时状态、一键开启/关闭暂停接入（Drain 模式，自动通知 Hub 跳过新部署且不影响已有容器）或紧急停止指定受管容器。
- **单容器多端口 / 多协议无冲突暴露（`routes`）**：单个应用可同时声明多个 `HTTP`、`TCP`、`UDP` 端口（上限 16 条/应用、32 公网端口/密钥），或传 `routes: []` 作为无入站暴露的后台 Worker（节点侧 `allowed_ports` 严格为空，拒绝任何反向隧道拨号）。
- **开箱即用的 Web 控制台**：单二进制编译期嵌入（无需 Node.js），支持严格 CSP（`script-src 'self'`）、首次启动初始化与在线修改账号密码（自动吊销旧会话）、按角色自适应侧边栏、中英双语、明暗主题、`Ctrl+K` / `⌘K` 命令面板与实时 SSE 同步，自动生成可直接粘贴的 Nginx（`client_max_body_size 32m`）/ Caddy / Cloudflare Tunnel 配置。

## 路由与暴露方式（`routes`）

| 路由类型 | 协议 | 公网入口分配规则 | 适用场景 |
| :--- | :--- | :--- | :--- |
| **泛域名（`domain`）** | HTTP / WebSocket | 经 `berth-hub` 网关（`--gateway-listen`），由外部 Nginx / Caddy / Cloudflare 终止 TLS；首个 HTTP 端口分配 `<app>.<base_domain>`，额外 HTTP 端口自动分配 `<app>-<container_port>.<base_domain>` | Web 应用、REST/GraphQL API、全栈多端服务 |
| **公网端口池（`port`）** | HTTP / TCP / UDP | `berth-hub` 从公网端口池（默认 `20000–29999`）无冲突自动分配并双栈监听 `[::]:<公网端口>`（回退 `0.0.0.0:<公网端口>`），经节点反向隧道直通容器（需密钥开启 `allow_public_ports`） | 游戏服、数据库、MQTT/DNS，或**无域名纯 IP 部署** |
| **无公网入口（`routes: []`）** | — | 不绑定任何域名或公网端口；节点侧拒绝任何隧道入站连接，容器运行在独立 L3 隔离网络内 | 队列消费、定时任务等纯后台 Worker |

## 快速开始

### 1. 构建二进制

```bash
cargo build --release --bins
```

产物位于 `target/release/`：`berth-hub`（控制面）、`berth-node`（计算节点）、`berth`（CLI & 本地 stdio MCP 桥接）。

### 2. 启动控制中心 `berth-hub`（无需 Docker）

```bash
# 直接启动（自动以 0700/0600 权限创建数据目录、master.key 与 berth.db，默认 4096 MiB 本地镜像缓存）
./target/release/berth-hub serve --data-dir /var/lib/berth-hub --listen 127.0.0.1:8081 --gateway-listen 127.0.0.1:8082
```

> - 调整本地镜像缓存容量：`--image-cache-mb 4096`（环境变量 `BERTH_IMAGE_CACHE_MB`，默认 `4096` MiB，设为 `0` 可关闭本地镜像推送）。
> - 无交互初始化：`BERTH_PASSWORD='<至少10位强密码>' berth-hub init --data-dir /var/lib/berth-hub`
> - 重置管理员密码（同时吊销已有登录会话）：`BERTH_PASSWORD='<新密码>' berth-hub reset-password --data-dir /var/lib/berth-hub`
> - 本地纯 HTTP 调试请附加 `--public-scheme http`（关闭 `Secure` Cookie 标志并默认将新建网关设为 `http`）。
> - 若上游反代位于其他私网主机，可附加 `--trusted-proxies 10.0.0.0/24`（环回地址始终受信任）。
> - 生产 systemd 模板见 [deploy/berth-hub.service](deploy/berth-hub.service)。

### 3. 添加计算服务器与配置网络

1. 在目标 Linux 服务器安装 Docker 与 [gVisor (`runsc`)](https://gvisor.dev/docs/user_guide/install/)（仅受信任的本地开发机可附加 `--allow-runc`）。
2. 在 Web 控制台进入 **「服务器 → 添加服务器」** 获取一次性节点令牌，然后在目标主机通过标准输入或 `0600` 环境文件启动（不留 shell 历史）：
   ```bash
   # 快速验证（无回显输入令牌，支持 NAT 后运行）
   printf 'Paste join token: '; stty -echo; IFS= read -r T; stty echo; printf '\n'
   printf '%s\n' "$T" | berth-node --hub-url https://console.example.com --join-token-stdin; unset T
   ```
   > **同机部署最佳实践**：如果 `berth-hub` 与 `berth-node` 运行在同一台 VPS 上，强烈推荐将 `--hub-url` 设为 `http://127.0.0.1:8081`，既可避免云厂商公网 IP 回环（hairpinning）问题，也能让 `berth://` 镜像层直接走本机环回高速拉取（`berth-hub` 默认使用 `8081` 控制面 / `8082` 网关，`berth-node` 本地 GUI 默认使用 `8083`，零冲突开箱即用）。
   生产环境推荐使用 [deploy/berth-node.service](deploy/berth-node.service) 搭配 `chmod 600 /etc/berth/node.env` 托管运行。
   可选镜像策略与节点本地运维参数：
   - `--allowed-images`（默认：`docker.io,ghcr.io,quay.io,gcr.io,mcr.microsoft.com,public.ecr.aws`；传 `""` 或 `none` 启用**纯本地推送模式**；仅在需要时显式追加自定义私网仓库或 `*`）
   - `--max-image-size-mb 2048`（默认 `2048` MiB，`0` 表示不限制）
   - `--ui-listen 127.0.0.1:8083`（默认开启仅限环回的本地运维台，传 `off` 可关闭；远程访问使用 `ssh -L 8083:127.0.0.1:8083 user@node`）
   - `--drain`（启动即进入暂停接入模式；也可在本地 GUI 中实时切换，或用 `berth-node status [--json]` 直接巡检本机 Docker 受管容器）
3. **多租户出站防火墙（重要）**：如果任一 AI 密钥开启了 `allow_egress`，务必在计算节点宿主机加载 [deploy/egress-firewall.nft](deploy/egress-firewall.nft)（`sudo nft -f /etc/berth/egress-firewall.nft`，支持幂等重载），阻断容器探测宿主机服务、内网私网与云元数据（`169.254.169.254`）。
4. 在 Web 控制台 **「网络与域名」** 填写应用基础域名（推荐独立子域如 `apps.example.com`，自动分配 `<app>.apps.example.com`）或纯公网 IP，并按需粘贴生成的 Nginx / Caddy / Cloudflare Tunnel 反代配置。

### 4. 签发 AI 密钥并部署应用

在 Web 控制台进入 **「AI 接入 → 新建 AI 密钥」**，选择预设（严格沙箱 / 标准应用 / 只读观察者；纯 IP 模式下会自动开启 `allow_public_ports`），随后按需接入：

- **本地 Docker 推送 + 并发 stdio MCP（推荐，零外部仓库）**：
  ```bash
  # 交互式无回显登录（不留 shell 历史；退出登录可执行 berth logout）
  berth login https://console.example.com

  # 为 Claude Code 注册本地 MCP（自动向 AI 广播 local_push_available: true，支持 berth_deploy(local: true)）
  claude mcp add berth -- berth mcp

  # 或直接用 CLI 构建并推送本地镜像（无需 GHCR / Docker Hub）
  docker build --platform linux/amd64 -t my-app:dev ./examples/node-http
  berth deploy my-app my-app:dev --local --manifest ./examples/node-http/berth.json

  # 也支持先 push 再部署（stdout 仅输出 canonical berth:// 引用，方便脚本编排）
  IMG=$(berth push my-app:dev)
  berth deploy my-app "$IMG"
  ```
  通用客户端（Cursor / Windsurf / Antigravity）的本地 MCP JSON 配置：
  ```json
  {
    "mcpServers": {
      "berth": {
        "command": "berth",
        "args": ["mcp"]
      }
    }
  }
  ```
- **Remote HTTP MCP（零本地安装，拉取受信任公网镜像）**：
  ```json
  {
    "mcpServers": {
      "berth": {
        "url": "https://console.example.com/mcp",
        "headers": {
          "Authorization": "Bearer <AGENT_KEY>"
        }
      }
    }
  }
  ```
- **通用 `SKILL.md`（纯 HTTP / cURL）**：每个 `berth-hub` 自动在 `https://console.example.com/skill.md` 提供最新规范（源码见 [skills/berth-deploy/SKILL.md](skills/berth-deploy/SKILL.md)），凭证保存在本机 `0600` 权限的 `~/.config/berth/auth.curl`。
- **多端口 / 多协议暴露示例**（TCP/UDP 端口池需密钥开启 `allow_public_ports`）：
  ```bash
  berth deploy game-srv ghcr.io/your-org/game:v1 --expose http:8080 --expose tcp:25565 --expose udp:19132
  ```

## 仓库结构

```text
crates/
  berth-common/   # 共享协议 DTO、优先级反向隧道多路复用协议、本地推送与 OCI 镜像/输入/CIDR 校验
  berth-runtime/  # Docker / gVisor 容器隔离运行时、127.0.0.1 临时 OCI 拉取代理、防 SSRF 拉取、健康检查与孤儿/卷清理
  berth-hub/      # 控制面（auth/apps/nodes/agents/gateway/images/mcp/skill.md）、内容寻址镜像缓存、SQLite、HTTP/TCP/UDP 网关
  berth-node/     # Linux 计算节点守护进程（主动反向 WebSocket 隧道连接 berth-hub）
  berth-cli/      # 命令行工具（berth push / deploy --local）与并发 stdio MCP 桥接（透明拦截 local: true）
web/              # 零构建依赖 ES Module 双语 Web 控制台（由 berth-hub 编译期嵌入）
skills/           # 通用 Agent Skill 规范 (skills/berth-deploy/SKILL.md，亦挂载于 /skill.md)
deploy/           # systemd / Nginx / Cloudflare Tunnel / nftables 出站防火墙模板
examples/         # 非特权只读沙箱容器镜像 Dockerfile 与 berth.json 示例
```

## 安全设计

详见 [SECURITY.md](SECURITY.md)。

## License

MIT — 见 [LICENSE](LICENSE)。
