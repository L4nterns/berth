---
name: berth-deploy
description: >-
  Deploy, update, inspect, debug, and manage isolated container apps on Berth v1.0.0,
  push local Docker images without an external registry, or install, upgrade, and
  uninstall the private berth CLI. Use whenever the user mentions Berth, berth-hub,
  berth-node, or deploying and operating apps on Berth.
---

# Deploying Apps to Berth

Berth separates control (`berth-hub`) from compute (`berth-node`), runs each container on a dedicated Docker `internal: true` bridge (air-gapped by default, with optional public HTTP/HTTPS `80/443` via `berth-node`'s SSRF-filtering proxy), and routes web/API traffic through `{app}` reverse-proxy domains. Deliver images either by **local Docker push** (`--local`, no external registry or node SSH) or from an **allowed OCI registry**.

> Install globally via `npx -y skills add L4nterns/berth -g` (also served by every Hub at `<BERTH_URL>/api/v1/skill/SKILL.md`).

## 1. Execution & Security Rules

- Always run the private CLI on the Harness host OS (`~/.config/berth/bin/berth` on macOS/Linux, or `& "$env:USERPROFILE\.config\berth\bin\berth.exe"` in Windows PowerShell), and never add it to `PATH`. On Windows hosts running Docker Engine inside WSL2 without Windows `docker.exe`, build via `wsl --exec docker build ...` and invoke the Windows host `berth.exe` directly (`berth.exe` bridges to `wsl --exec docker` automatically; never install a second `berth` binary inside WSL2).
- Verify `--version` before your first Berth command in a session (`"$BERTH" --version` in POSIX shells; `& $BERTH --version` in PowerShell). If the binary is missing or does not print `berth 1.0.0`, read [references/lifecycle.md](references/lifecycle.md) to install or upgrade it.
- Never read, `cat`, `head`, `echo`, print, log, or commit `~/.config/berth/config.toml` or any `bt_...` key (`berth` loads `config.toml` automatically). If credentials are missing, ask the user to run the local terminal command from **Hub Web Console → Harness → Connect**.

## 2. Standard Workflow & Commands

In macOS/Linux shells, set `BERTH="$HOME/.config/berth/bin/berth"` and invoke `"$BERTH" ...`; in Windows PowerShell, set `$BERTH = "$env:USERPROFILE\.config\berth\bin\berth.exe"` and invoke `& $BERTH ...` (the examples below show POSIX `"$BERTH"` syntax).

1. **Preflight identity & target server**:
   ```bash
   "$BERTH" whoami
   "$BERTH" nodes
   ```
   Check `access` (`full` vs `read`), quotas, target `os`/`arch` (`linux/amd64` or `linux/arm64`), `accepting_deploys` (skip servers where `false`), `allowed_images`, and `max_image_size_mb`.
2. **Build image (local push path)**:
   Run as a non-root `USER`, listen on `0.0.0.0:<port>` (`<port> >= 1024`), and never bake secrets into images. Match the target server architecture:
   ```bash
   docker build --platform linux/amd64 -t my-app:dev .
   ```
3. **Deploy** (omit `--node` to auto-select the least-loaded eligible server, or pass `--node <server>` to target a specific server):
   ```bash
   # Local push with a single public HTTP/WebSocket entry
   "$BERTH" deploy my-app my-app:dev --local --expose 8080 [--node <server>]

   # Stateful app (/data volume) with outbound HTTP/HTTPS 80/443 enabled
   "$BERTH" deploy my-app my-app:dev --local --expose 8080 --persistent-data --allow-egress [--node <server>]

   # Internal background worker with no public domain entry
   "$BERTH" deploy worker my-worker:dev --local --no-expose --health-mode none [--node <server>]

   # Prebuilt image from an allowed OCI registry (or canonical berth:// ref from `berth push`)
   "$BERTH" deploy my-app ghcr.io/org/my-app:1.2.0 --expose 8080 [--node <server>]
   ```
4. **Verify & operate**:
   ```bash
   "$BERTH" ps
   "$BERTH" status my-app
   "$BERTH" logs my-app -n 100 [-f]
   "$BERTH" env list my-app
   "$BERTH" env set my-app API_URL=https://api.example.com [--no-restart]
   "$BERTH" env set my-app --stdin < .env   # PowerShell: Get-Content .env | & $BERTH env set my-app --stdin
   "$BERTH" env unset my-app API_URL [--no-restart]
   "$BERTH" releases my-app
   "$BERTH" rollback my-app [release-id]
   "$BERTH" start my-app
   "$BERTH" stop my-app
   "$BERTH" restart my-app
   "$BERTH" rm my-app [--purge-data]
   ```

## 3. On-Demand References (Read Only When Needed)

Do not load reference files during routine deployments unless your task matches one of the conditions below:

| Situation | Reference |
| :--- | :--- |
| `berth` is missing or not `1.0.0`, credentials are unconfigured, or the user asks to **uninstall Berth** | [references/lifecycle.md](references/lifecycle.md) |
| Authoring `berth.json` manifests, configuring `{app}` routes / healthchecks / `/data` / read-only RootFS / SSRF egress proxy, calling `/api/v1/*` directly, or troubleshooting `401`/`403`/`409`/WAF errors | [references/runtime-and-api.md](references/runtime-and-api.md) |
