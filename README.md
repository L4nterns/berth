# Berth

Berth v1.0.0 让 Codex、Claude Code 等 AI 助手把应用部署到你自己的服务器上。

## Quick Start

<a id="hub"></a>

### 1. 启动控制台（Hub）

在安装 Hub 的机器上，按系统选一条命令。启动 Hub 无需 Docker，域名和反向代理可以登录后再配。

**Linux x64 / ARM64 · Bash，需 systemd 和 sudo**

```sh
curl -fsSL https://github.com/L4nterns/berth/releases/latest/download/install.sh | sudo sh -s -- hub --public-scheme http
```

**macOS（Apple 芯片）· 终端**

```sh
curl -fsSL https://github.com/L4nterns/berth/releases/latest/download/install.sh | sh -s -- hub --public-scheme http
```

**Windows x64 · PowerShell**

[下载 Hub](https://github.com/L4nterns/berth/releases/latest/download/berth-hub-windows-amd64.zip)，解压后在该目录运行以下命令，保持窗口开启。

```powershell
.\berth-hub.exe serve --public-scheme http
```

### 2. 打开控制台

<details>
<summary>如果 Hub 装在远程服务器上，先点这里设置 SSH 转发</summary>

在自己电脑的 PowerShell 或 macOS / Linux 终端运行以下命令。将 `user@server` 换成服务器的 SSH 登录地址，保持窗口开启。

```sh
ssh -N -L 127.0.0.1:8081:127.0.0.1:8081 user@server
```

</details>

在自己电脑的浏览器打开 **[http://127.0.0.1:8081](http://127.0.0.1:8081)**。

首次打开时，设置用户名和密码（至少 10 个字符），点击 **填入当前地址**，再点 **完成初始化并进入**。

<a id="network"></a>

### 3. 部署第一个应用

在 **概览** 找到 **初始配置（3 步）**，跟着页面指引操作。

- 在 **网络与域名** 保存控制台地址和应用模板，照页面生成的记录表和示例配置 DNS 与反向代理。对外开放前[将 Hub 切换到 HTTPS](docs/operations.md#https)。
- <a id="node"></a>在 **服务器** 点击 **添加服务器**，到装有 Docker 的 Linux 服务器上运行页面生成的命令。
- <a id="harness"></a>在 **Harness** 为每个助手创建独立密钥。打开 **接入配置**，为它取一个本机名称。把提示词发给助手，在运行助手的电脑上执行接入命令。**密钥只粘贴到终端，不要发到聊天里。**

<a id="deploy"></a>

接入后，打开你的项目，试试这句提示词。助手会在授权范围内为新应用选择服务器，也可以直接告诉它用哪一台。

> 用 Berth 部署当前项目，检查服务能否访问，然后把网址发给我。

[手动部署示例](examples/node-http/README.md) · [运维与卸载](docs/operations.md) · [源码构建](docs/development.md) · [安全说明](SECURITY.md) · [MIT 许可证](LICENSE)
