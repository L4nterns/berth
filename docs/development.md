# 从源码构建和测试 Berth

这里只涉及开发 Berth 本身。要安装服务或部署自己的应用，请从[快速开始](../README.md)进入。

## 本地构建

在存放 Berth 源码的开发机上打开终端，进入同时包含 `Cargo.toml`、`crates/`、`web/` 的仓库根目录。使用 Rust 1.89 或更高版本。控制台资源和 Skill 文档会打包进 Hub，修改后要重新构建 Hub。

以下是本机架构的构建命令，选对应平台的一组。默认产物目录是 `target/release/`，设置过 `CARGO_TARGET_DIR` 时，把下文的 `target` 换成该目录。

**Linux x64 / ARM64 · Bash · 仓库根目录**，构建 Hub、Node 和 CLI。

```sh
cargo build --locked --release --bins
./target/release/berth-hub --version
./target/release/berth-node --version
./target/release/berth --version
```

**macOS Apple 芯片 · zsh · 仓库根目录**，构建 Hub 和 CLI。

```sh
cargo build --locked --release --bins -p berth-hub -p berth-cli
./target/release/berth-hub --version
./target/release/berth --version
```

**Windows x64 · PowerShell · 仓库根目录**，构建 Hub 和 CLI。

```powershell
cargo build --locked --release --bins -p berth-hub -p berth-cli
.\target\release\berth-hub.exe --version
.\target\release\berth.exe --version
```

## 单元测试和控制台测试

控制台测试使用 Node.js 22。版本检查需要 Python 3.11 或更高版本。这里的 Node.js 用于运行 JavaScript 测试，与部署应用的 Linux 服务 `berth-node` 无关。

**Windows 开发机 · PowerShell · 仓库根目录**，使用 Python 启动器 `py`。

```powershell
cargo test --locked --workspace
node --test tests/console.test.mjs
py -3 .github/scripts/check-version.py
```

**Linux / macOS 开发机 · Bash / zsh · 仓库根目录**

```sh
cargo test --locked --workspace
node --test tests/console.test.mjs
python3 .github/scripts/check-version.py
```

## Linux 集成测试

**Linux 开发机 · Bash · 仓库根目录**。先生成测试脚本要用的 `debug` 二进制，再启动临时 Hub，验证独立身份接入和凭证隔离。安装器测试在临时目录中检查配置生成，无需安装系统服务。

```sh
cargo build --locked --bins
python3 tests/harness.py
sh -n install.sh
sh tests/installer.sh
```

**Linux 开发机 · Bash · 仓库根目录，当前用户可访问 Docker**。需要连同本地镜像推送和缓存命中一起验证时，在构建 `debug` 二进制后运行下面的扩展测试。

```sh
python3 tests/harness.py --docker
```

**Linux 开发机 · Bash · 仓库根目录**。安装 rustfmt、Clippy 和 ShellCheck 后可执行与 [CI](../.github/workflows/ci.yml) 一致的静态检查。

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
shellcheck -S warning install.sh tests/installer.sh
```

## 代码位置

| 路径 | 内容 |
| --- | --- |
| [crates/berth-common](../crates/berth-common) | 共享类型、隧道协议、域名模板和输入校验 |
| [crates/berth-hub](../crates/berth-hub) | 控制台、API、SQLite、镜像缓存和应用网关 |
| [crates/berth-node](../crates/berth-node) | Linux 节点服务、本地巡检与卸载命令 |
| [crates/berth-runtime](../crates/berth-runtime) | Docker / gVisor、网络隔离、出网代理、镜像与数据卷 |
| [crates/berth-cli](../crates/berth-cli) | 开发机使用的 `berth` 可执行程序 |
| [web](../web) | 中英文控制台，使用原生 ES 模块 |
| [skills/berth-deploy](../skills/berth-deploy) | Harness 技能和引用文档，Hub 也通过 `/api/v1/skill/SKILL.md` 提供入口 |
| [deploy](../deploy) | [Hub](../deploy/berth-hub.service) 和 [Node](../deploy/berth-node.service) 的 systemd 单元、反向代理模板 |
| [examples](../examples) | 示例项目、Dockerfile 和 `berth.json` |
| [.github/workflows/release.yml](../.github/workflows/release.yml) | 各发布平台的目标架构、压缩包命名和校验和生成 |
