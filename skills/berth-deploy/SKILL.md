---
name: berth-deploy
description: Deploy, push local Docker images, inspect, debug, and manage gVisor-sandboxed container services on Berth v1.0.0 via MCP (local `berth mcp` or remote `/mcp`), `berth` CLI, or HTTP REST API.
---

# Deploying Apps to Berth

Berth separates **control (`berth-hub`)** from **compute (`berth-node`)** and runs container images inside hardened gVisor (`runsc`) sandboxes. You can deliver images via **two clean paths**:
1. **Built-in Local Push (zero external registry, zero node SSH)**: Build locally with `docker build --platform linux/<node_arch> -t <tag> .` and deploy directly via local `berth mcp` (`berth_deploy(..., local: true)`), `berth deploy <app> <tag> --local`, or `berth push <tag>` -> `berth://<name>@sha256:<hex>`.
2. **Curated Trusted Public Registries**: Pull a prebuilt OCI image from one of the node's allowed registries (default: `docker.io`, `ghcr.io`, `quay.io`, `gcr.io`, `mcr.microsoft.com`, `public.ecr.aws`) directly via Remote HTTP MCP (`/mcp`) or REST API.

> This skill document is also served directly by every Berth Hub instance at `<BERTH_URL>/skill.md`.

## 1. Preferred: MCP (`berth mcp` or Remote `/mcp`)
When the Berth MCP server is configured in your client, call these tools directly:
- `berth_status` — **call first** to inspect `identity` (`principal_type: "admin" | "user" | "agent"`, `username`, `role: "admin" | "user"`, `agent_name`, `access: "read" | "full"`, `guardrails` — clamped against the owning user's ceiling, `allowed_nodes`, `shared_apps`, `gateway: { base_domain, gateway_public_host, gateway_public_scheme, gateway_public_port, port_pool_start, port_pool_end }`), online `nodes` (including `os`, `arch`, `accepting_deploys`, `tunnel_connected`, `runtime_enforced_sandbox`, `allowed_images`, `max_image_size_mb`), `apps`, and `local_push_available` (`true` when running via local `berth mcp`).
- `berth_deploy` — deploy or update an app:
  - **Local Docker image** (when `berth_status` reports `local_push_available: true`): build for the target server's `linux/<arch>` (e.g. `docker build --platform linux/amd64 -t my-app:dev .`), then call `berth_deploy` with `image: "my-app:dev"` and `local: true`. The local `berth mcp` bridge preflights arch/size, deduplicates layers, uploads chunks to Hub, and deploys the resulting `berth://` ref automatically.
  - **Remote OCI or pre-pushed `berth://` image**: pass `image` (e.g. `ghcr.io/org/app:v1.0.0`, `docker.io/hashicorp/http-echo:1.0`, or `berth://my-app@sha256:...`) with `local: false` (default). Calling remote `/mcp` directly with `local: true` returns an error instructing you to use `berth mcp` or `berth push`.
  - Optional parameters: `node`, `port`, `health_mode` (`"http" | "tcp" | "none"`), `health_path`, `health_timeout`, `memory_mb`, `cpus`, `readonly_rootfs`, `egress_disabled`, `persistent_data`, and `routes`. Returns `app` (including allocated `routes`), `release_id`, `duration_ms`, and deploy/healthcheck `logs`.
- `berth_logs` — fetch recent stdout/stderr lines from the active container (`tail`, default `100`, max `1000`).
- `berth_env` — `list` (`entries: [{key, updated_at}]`), `set` (`vars` non-empty map, AES-256-GCM encrypted at rest), or `unset` (`keys` array), with `restart` (default `true`).
- `berth_app_action` — `start`, `stop`, `restart`, `rollback` (optional `release_id`), or `delete` (optional `purge_data`).
- `berth_releases` — list release history (`image_cached: true | false`); `deploy_log` is omitted by default to save context — pass `release_id` or `include_logs: true` to fetch transcripts.

## 2. Local Push via `berth` CLI & Direct HTTP REST API (`curl`)

### Using `berth` CLI (recommended when building locally without MCP)
```bash
# 1. Check servers (os/arch, image policy, tunnel status) & guardrails
berth nodes
berth whoami

# 2. Build for the target server's architecture and push+deploy directly (no external registry!)
docker build --platform linux/amd64 -t my-app:dev .
berth deploy my-app my-app:dev --local --expose http:8080

# Or push first (stdout prints ONLY the canonical berth:// ref) and deploy separately
IMG=$(berth push my-app:dev)
berth deploy my-app "$IMG" --manifest ./berth.json
```

### Fallback: Direct HTTP REST API (`curl`)
When MCP and `berth` CLI are unavailable, credentials live locally in `~/.config/berth/auth.curl` (`chmod 600`, formatted as `header = "Authorization: Bearer bt_..."`).

**Strict credential hygiene:**
- **NEVER** read, `cat`, `head`, `echo`, log, commit, or paste `~/.config/berth/auth.curl` or any `bt_...` token into chat, memory, or project files.
- **NEVER** pass the bearer token on the command line; always use `curl -K ~/.config/berth/auth.curl` so `curl` reads the `0600` file directly without exposing credentials in process args or shell history.

```bash
# 1. Inspect key access level, guardrails, shared apps, gateway config, nodes (os/arch/allowed_images), and apps
curl -sS -K ~/.config/berth/auth.curl "<BERTH_URL>/api/v1/me"
curl -sS -K ~/.config/berth/auth.curl "<BERTH_URL>/api/v1/nodes"
curl -sS -K ~/.config/berth/auth.curl "<BERTH_URL>/api/v1/apps"

# 2. Deploy a prebuilt OCI image (or berth:// ref pushed via `berth push`) — NDJSON stream
curl -sSN -X POST -K ~/.config/berth/auth.curl -H "Content-Type: application/json" \
  -d '{"image":"ghcr.io/your-org/app:v1.0.0","manifest":{"port":8080,"health_path":"/health","readonly_rootfs":true}}' \
  "<BERTH_URL>/api/v1/apps/<app-name>/deploy"

# 3. Logs, encrypted env vars, releases, lifecycle & delete
curl -sS -K ~/.config/berth/auth.curl "<BERTH_URL>/api/v1/apps/<app-name>/logs?tail=100&follow=false"
curl -sS -K ~/.config/berth/auth.curl "<BERTH_URL>/api/v1/apps/<app-name>/env"
curl -sS -X PUT -K ~/.config/berth/auth.curl -H "Content-Type: application/json" \
  -d '{"set":{"API_URL":"https://api.example.com"},"restart":true}' \
  "<BERTH_URL>/api/v1/apps/<app-name>/env"
curl -sS -X DELETE -K ~/.config/berth/auth.curl -H "Content-Type: application/json" \
  -d '{"keys":["API_URL"],"restart":true}' \
  "<BERTH_URL>/api/v1/apps/<app-name>/env"
curl -sS -K ~/.config/berth/auth.curl "<BERTH_URL>/api/v1/apps/<app-name>/releases"
curl -sS -X POST -K ~/.config/berth/auth.curl "<BERTH_URL>/api/v1/apps/<app-name>/restart"
curl -sS -X POST -K ~/.config/berth/auth.curl -H "Content-Type: application/json" \
  -d '{}' "<BERTH_URL>/api/v1/apps/<app-name>/rollback"
curl -sS -X DELETE -K ~/.config/berth/auth.curl -H "Content-Type: application/json" \
  -d '{"purge_data":false}' "<BERTH_URL>/api/v1/apps/<app-name>"
```

## 3. Exposing Ports & Protocols (`routes`)

Berth manages the global ingress envelope (wildcard domain `<app>.<base_domain>` + collision-free public port pool `port_pool_start`–`port_pool_end`), while your deploy `manifest` (or `berth_deploy` arguments) declares up to 16 `routes`:

- **Default single HTTP route** (omit `routes` on first deploy): exposes `"port"` (default `8080`) on `<app>.<base_domain>` when `base_domain` is configured, or allocates an HTTP port from the port pool in IP-only mode (requires `allow_public_ports: true`). Omit `routes` on redeploy to preserve existing routes.
- **Multi-port / multi-protocol (`routes` array)**:
  ```json
  {
    "port": 8080,
    "health_mode": "http",
    "health_path": "/health",
    "routes": [
      { "protocol": "http", "container_port": 8080 },
      { "protocol": "http", "container_port": 3000 },
      { "protocol": "tcp", "container_port": 25565 },
      { "protocol": "udp", "container_port": 19132 }
    ]
  }
  ```
  - **HTTP wildcard subdomains**: The first HTTP domain route gets `<app>.<base_domain>`; additional HTTP domain routes get `<app>-<container_port>.<base_domain>`.
  - **Collision-free TCP / UDP port pool**: Omit `public_port` (or set `0`) to auto-allocate a free port from Berth's port pool (stably reused across redeploys regardless of route ordering), or request a specific `public_port` inside the pool. Port-mode routes require `allow_public_ports: true`.
- **Pure UDP service**: Set `"health_mode": "none"` so Berth verifies process liveness without TCP/HTTP probing.
- **Background worker with no public exposure**: Pass `"routes": []` and `"health_mode": "none"` — `berth-node` refuses all inbound tunnel connections to the container.

## 4. Guardrails, Image Policy & Container Rules
- **Respect key access & guardrails (`berth_status` / `/api/v1/me`)**:
  - `access: "read"` -> read-only observer; write calls (`berth_deploy`, `berth_env` set/unset, `berth_app_action`, image push) return `403`.
  - `max_apps: 0` -> key cannot create new apps; it may only operate on `shared_apps`.
  - `require_readonly_rootfs: true` (default) -> root filesystem is mounted read-only; write temporary runtime files only to `/tmp` (`64m` tmpfs) or `/run` (`16m` tmpfs). Setting `readonly_rootfs: false` will be rejected (`403`). Note: stock `nginx` / `nginx-unprivileged` images write to `/var/cache/nginx` and must redirect temp paths to `/tmp` (see `examples/static-site/Dockerfile`).
  - `allow_egress: false` (default) -> container runs on an air-gapped Docker `internal` network with no outbound internet.
  - `allow_persistent_data: false` (default) -> `/data` volume is not mounted; requesting `persistent_data: true` will be rejected (`403`).
  - `allow_public_ports: false` (default when `base_domain` is set) -> only HTTP wildcard domain routes (or `routes: []`) are permitted.
- **Target platform, drain mode & node image policy**:
  - Always check `nodes[].os` / `nodes[].arch` (typically `linux/amd64` or `linux/arm64`) and `nodes[].accepting_deploys` before building or deploying — skip servers where `accepting_deploys: false` (paused/drain mode by node operator; targeting them explicitly returns `409 Conflict`). On macOS Apple Silicon targeting an x86_64 server, build with `docker build --platform linux/amd64 -t <tag> .`.
  - `berth://` local-push images are always allowed on every node (even when `nodes[].allowed_images` is `[]`, i.e. local-push-only mode), subject to `nodes[].max_image_size_mb` (default `2048 MiB`).
  - Remote pulls are checked against `nodes[].allowed_images` (default: 6 curated trusted public registries `docker.io`, `ghcr.io`, `quay.io`, `gcr.io`, `mcr.microsoft.com`, `public.ecr.aws`).
  - For non-admin users, `guardrails` (`max_apps`, `max_total_memory_mb`, etc.) are enforced **cumulatively** across all apps owned by that user's account across all of their Harness Keys.
- **Rollback cache**: Nodes retain the 3 most recent local release images (`image_cached: true` in `berth_releases`). Rolling back to a pruned release returns `409 Conflict` — redeploy (or re-push with `--local`) instead.
- **Hardened non-root runtime (`CapDrop=ALL`, `no-new-privileges`)**: Images should run as a non-root `USER` and listen on `0.0.0.0:<port>` with `<port> >= 1024`. Never bake secrets into images — inject them via `berth_env` / `/env` (`PORT`, `BERTH_APP`, `BERTH_RELEASE` are reserved and injected automatically).
