# 用命令行部署 node-http

这个示例会把一个小型 HTTP 服务部署成 `demo`。如果习惯用 AI 助手，可以直接按[快速开始](../../README.md#quick-start)操作。

## 准备

- 按[控制台指引](../../README.md#network)接入一台 Linux 服务器和一个有部署权限的 Harness。
- 在开发机安装并启动 Docker，打开 Berth 仓库根目录。下文命令使用 `examples/node-http` 作为构建目录。
- [核对身份和服务器](../../docs/operations.md#identity)。示例使用本机名称 `codex`，目标平台为 `linux/amd64`。按实际情况替换，ARM64 服务器使用 `linux/arm64`。
- 确认应用名 `demo` 尚未占用。示例需要 128 MB 内存和 0.5 CPU。

## 构建、推送并查看状态

选择开发机对应的一组命令。首次部署必须指定服务器，把 `vps-1` 换成 `nodes` 列出的目标服务器名。

### Windows 开发机 · PowerShell · Berth 仓库根目录

```powershell
docker build --platform linux/amd64 -t berth-demo:dev .\examples\node-http
if ($LASTEXITCODE -ne 0) { throw 'Docker build failed' }
& "$env:USERPROFILE\.config\berth\bin\berth.exe" --harness codex deploy demo berth-demo:dev --node 'vps-1' --local --manifest .\examples\node-http\berth.json
if ($LASTEXITCODE -ne 0) { throw 'Deploy failed' }
& "$env:USERPROFILE\.config\berth\bin\berth.exe" --harness codex status demo
```

**Windows 开发机 · PowerShell · 仅在 Docker 装在 WSL 且 Windows 找不到 `docker.exe` 时**，用下面这行替换第一行。其余命令仍在 PowerShell 执行，Windows 版 CLI 会调用 WSL 的 Docker。

```powershell
wsl --exec docker build --platform linux/amd64 -t berth-demo:dev ./examples/node-http
```

### macOS / Linux 开发机 · zsh / Bash · Berth 仓库根目录

```sh
docker build --platform linux/amd64 -t berth-demo:dev ./examples/node-http &&
  "$HOME/.config/berth/bin/berth" --harness codex deploy demo berth-demo:dev --node 'vps-1' --local --manifest ./examples/node-http/berth.json &&
  "$HOME/.config/berth/bin/berth" --harness codex status demo
```

## 验证部署

在浏览器打开 `status demo` 显示的应用地址，访问 `/health`，应返回 `{"status":"ok"}`。应用已运行但无法访问时，请查看[应用日志](../../docs/operations.md#apps)或[排查连接问题](../../docs/operations.md#troubleshooting)。

[Dockerfile](Dockerfile) · [部署清单](berth.json) · [配置项说明](../../skills/berth-deploy/references/runtime-and-api.md)
