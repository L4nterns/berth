# Berth Manifests, Sandbox Rules, REST API & Troubleshooting

Load this reference when authoring `berth.json` manifests, configuring routes/healthchecks/storage/egress, calling `/api/v1/*` directly, or diagnosing deployment errors.

## 1. `berth.json` Manifest Schema & Deploy Flags

Pass `--manifest ./berth.json` to `berth deploy`. Explicit CLI flags always override manifest fields: `--node <server>` (alias `--server`), `--port <u16>`, `--expose <port>` / `--no-expose`, `--health-mode <http|tcp|none>`, `--health-path <path>`, `--health-timeout <5..300>`, `--memory-mb <u32>`, `--cpus <f64>`, `--pids-limit <32..1024>`, `--readonly-rootfs` / `--writable-rootfs`, `--allow-egress` / `--no-egress`, `--persistent-data` / `--no-persistent-data`.

```json
{
  "port": 8080,
  "routes": [{ "container_port": 8080 }],
  "health_mode": "http",
  "health_path": "/healthz",
  "health_timeout": 30,
  "memory_mb": 512,
  "cpus": 1.0,
  "pids_limit": 256,
  "readonly_rootfs": false,
  "egress_disabled": true,
  "persistent_data": false
}
```

- **Single-HTTP-entry routing (`routes`, `maxItems: 1`)**:
  - Each app exposes **0 (background worker) or 1** public HTTP/WebSocket endpoint derived by substituting `{app}` with `<app>` in Hub's app URL template (e.g. `https://{app}.apps.example.com` or `https://app-{app}.example.com`).
  - Omit `routes` on initial deploy to expose `"port"` (default `8080`); omit `routes` on redeploy to preserve existing exposure.
  - Pass `--expose <port>` (or `"routes": [{ "container_port": <port> }]`) to set the exposed container port, or `--no-expose --health-mode none` (or `"routes": []`) for an internal worker (`berth-node` rejects all inbound tunnel traffic when `routes` is empty).
  - For multi-service apps (e.g. web + `/api`), route by path on one port or deploy separate apps.
- **Healthchecks (`health_mode`)**: `http` (GET `health_path` on `port`, default `/`), `tcp` (TCP connect to `port`), or `none` (`health_timeout` range: `5..=300` seconds).

## 2. Sandbox, Storage, Network & Image Policies

Every container runs with `CapDrop=ALL`, `no-new-privileges`, swap disabled, `/tmp` (`64m`) & `/run` (`16m`) `nosuid,nodev,noexec` tmpfs, and bounded `memory_mb` / `cpus` / `pids_limit` (`32..=1024` for Harness keys, default `256`). Images should declare a non-root `USER` and bind `0.0.0.0:<port>` (`<port> >= 1024`). RootFS is writable by default (`--readonly-rootfs` hardens stateless apps); `--persistent-data` (`persistent_data: true`) mounts a persistent Docker volume at `/data` across restarts and redeploys.

Network isolation uses a dedicated `internal: true` bridge per app:
- `egress_disabled: true` (default): air-gapped with zero outbound internet or inter-app traffic.
- `egress_disabled: false` (`--allow-egress`): keeps the `internal: true` bridge and injects authenticated `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, and `NODE_USE_ENV_PROXY=1` pointing to `berth-node`'s SSRF-filtering proxy (public HTTP/HTTPS ports `80` and `443` only; private LANs, loopback, cloud metadata `169.254.169.254`, and raw TCP/UDP are blocked). Standard HTTP clients (`curl`, Node 22+ `fetch`, Python `requests`/`httpx`, Go `net/http`, Rust `reqwest`) honor these variables automatically.
- `PORT`, `BERTH_APP`, and `BERTH_RELEASE` are reserved and rejected by `berth env set`; when `egress_disabled: false`, `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`/`NODE_USE_ENV_PROXY` are managed by `berth-node`.

Local pushes (`berth deploy <app> <local-tag> --local` or standalone `berth push <local-tag> [--name <name>] [--node <server>]`, which prints only `berth://<name>@sha256:<hex>` on stdout) work on every node even when remote pulls are disabled (`allowed_images: []`), up to `max_image_size_mb` (default `2048 MiB`) and `128` layers. Remote pulls must match the target node's `allowed_images` (default: `docker.io`, `ghcr.io`, `quay.io`, `gcr.io`, `mcr.microsoft.com`, `public.ecr.aws`). Nodes cache the 3 most recent local release images (`image_cached: true` in `berth releases`).

## 3. Direct REST API (`/api/v1/*`)

All endpoints accept `Authorization: Bearer <harness_key>`:

- `GET /api/v1/me` — key identity, `access` (`full` | `read`), guardrails, `shared_apps`, and gateway template.
- `GET /api/v1/nodes` — servers with `os`, `arch`, `online`, `accepting_deploys`, `allowed_images`, and `max_image_size_mb`.
- `POST /api/v1/apps/{name}/deploy` — deploy or update (`{ "image": "<oci-or-berth-ref>", "node": "<optional-server>", "manifest": { ... } }`, returns NDJSON progress stream).
- `GET /api/v1/apps` / `GET /api/v1/apps/{name}` / `DELETE /api/v1/apps/{name}` (`{ "purge_data": bool }`).
- `GET /api/v1/apps/{name}/logs?tail=100&follow=false` — SSE stdout/stderr stream.
- `GET|PUT|DELETE /api/v1/apps/{name}/env` — list keys, upsert (`{ "set": { ... }, "restart": true }`), or unset (`{ "keys": [...], "restart": true }`).
- `GET /api/v1/apps/{name}/releases` & `POST /api/v1/apps/{name}/start|stop|restart|rollback`.

## 4. Troubleshooting Common Errors

| Error / Status | Cause & Resolution |
| :--- | :--- |
| `HTTP 401` | Key is invalid, rotated, expired, or deleted; ask the user to issue or re-save a valid key via Hub Web Console. |
| `HTTP 403` (key scope) | `access: "read"` key running a write command, `max_apps: 0` key creating a new app outside `shared_apps`, or server/app outside key scope. |
| `HTTP 403` (image policy) | Remote OCI image is not in the node's `allowed_images`; push locally with `--local` or use an allowed registry. |
| `HTTP 403` (WAF HTML) | Edge WAF challenged the request; ask the Hub owner to exclude `/api/v1/` on the Hub console host. |
| `HTTP 409` | Target server is draining (`accepting_deploys: false`), or `rollback` targeted a pruned release (`image_cached: false`; redeploy instead). |
| Platform mismatch | Local image `os`/`arch` differs from target server; rebuild with `docker build --platform linux/<node_arch> -t <tag> .`. |
