# App manifests, runtime and API

Use this page for `berth.json`, app isolation, Hub API integration and troubleshooting. For normal deployments, start with the [Harness workflow](../SKILL.md).

## Prepare the manifest on the development computer

Save the following JSON in the app project as `berth.json`. This example expects a web server listening on `0.0.0.0:8080` with a successful GET response at `/health`. Adjust the resource limits to fit the key's quota.

```json
{
  "port": 8080,
  "routes": [{ "container_port": 8080 }],
  "health_mode": "http",
  "health_path": "/health",
  "health_timeout": 30,
  "memory_mb": 512,
  "cpus": 1.0,
  "pids_limit": 256,
  "readonly_rootfs": false,
  "egress_disabled": true,
  "persistent_data": false
}
```

## Deploy the local image from the Harness host

Build `my-app:dev` for the target Linux architecture first. Use the local Harness name agreed with the user in place of `codex`. Pass the manifest explicitly. The CLI does not auto-discover it.

**Windows · PowerShell · project directory containing berth.json**

```powershell
& "$env:USERPROFILE\.config\berth\bin\berth.exe" --harness codex deploy my-app my-app:dev --node 'vps-1' --local --manifest .\berth.json
```

**macOS / Linux · zsh / Bash · project directory containing berth.json**

```sh
"$HOME/.config/berth/bin/berth" --harness codex deploy my-app my-app:dev --node 'vps-1' --local --manifest ./berth.json
```

Replace `vps-1` with the selected name from `nodes --json`. Every new app requires `--node`. Updates keep the assigned server. All manifest fields are optional. Explicit flags override matching fields. Unknown fields are rejected.

| JSON field | CLI example | Behavior |
| --- | --- | --- |
| `port` | `--port 8080` | Main container and health-check port. Default 8080 for a new app with no explicit route |
| `routes` | `--expose 8080` or `--no-expose` | One public HTTP/WebSocket endpoint or no endpoint |
| `health_mode` | `--health-mode http` | HTTP GET, TCP connection (`tcp`), or disabled (`none`) |
| `health_path` | `--health-path /health` | HTTP path, default `/` on a new app |
| `health_timeout` | `--health-timeout 30` | 5–300 seconds |
| `memory_mb`, `cpus` | `--memory-mb 512 --cpus 1` | Per-app limits within the key's guardrails |
| `pids_limit` | `--pids-limit 256` | Default 256, range 32–1024 for a Harness key |
| `readonly_rootfs` | `--readonly-rootfs` or `--writable-rootfs` | Writable by default |
| `persistent_data` | `--persistent-data` or `--no-persistent-data` | Mount a named volume at `/data` across restarts and redeploys |
| `egress_disabled` | `--no-egress` or `--allow-egress` | Internet access disabled by default |

## Routing and health checks

- A web app needs the owner to configure the app URL template under **Network** in the Hub console. For example, `https://{app}.apps.example.com` routes `my-app` to `https://my-app.apps.example.com`.
- Omitting `routes` on the first deployment exposes the app port. On redeploy, omission keeps the existing exposure. When the existing route follows the main port, it follows a change to `port` too.
- For an internal worker with no listener, set `"routes": []` and `"health_mode": "none"`. The Node rejects inbound tunnel traffic for that app.
- To run a UI and API together, route by path inside the container on a single public port or deploy separate apps.

## Runtime and image delivery

Containers run with `CapDrop=ALL`, `no-new-privileges`, swap disabled and bounded CPU, memory and process counts. Use a non-root `USER` and prefer ports above 1023. Temporary filesystems at `/tmp` (64 MiB) and `/run` (16 MiB) use `nosuid,nodev,noexec`. Put durable files in `/data` with persistence enabled.

Each app uses a separate Docker internal bridge. With `egress_disabled: false`, the Node injects authenticated proxy settings for public HTTP/HTTPS on ports 80 and 443. Use an HTTP client that honors the proxy environment. Private IPs, loopback, cloud metadata and arbitrary outbound TCP/UDP remain blocked.

The runtime reserves `PORT`, `BERTH_APP` and `BERTH_RELEASE`. When egress is enabled, the Node manages `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` and `NODE_USE_ENV_PROXY`.

| Image source | What to check |
| --- | --- |
| Local Docker image with `--local` | The Hub must have image caching enabled. Match the Node platform, uncompressed image limit (default 2048 MiB) and 128-layer limit. Remote pulls can be disabled |
| Reference from `push` | The command prints a canonical `berth://` reference on stdout. Optional `--name` sets the uploaded image name and `--node` checks a target server. Omit `--local` when deploying this reference |
| Remote OCI image | The Node's allowlist must match. Defaults are `docker.io`, `ghcr.io`, `quay.io`, `gcr.io`, `mcr.microsoft.com` and `public.ecr.aws` |

## Hub API for integrations

The following are HTTP routes on the **Hub console origin**. Use a scoped bearer credential supplied securely by the integration. Harnesses should use the CLI and never extract keys from local files. The key's server and app scope applies to every operation. Mutations require full access.

| Method and path | Result or request |
| --- | --- |
| `GET /api/v1/me` | Identity, access, quotas, shared apps and gateway settings including `gateway_timeout_secs` |
| `GET /api/v1/nodes` | Node architecture, availability, `accepting_deploys`, `allowed_images` and `max_image_size_mb` |
| `GET /api/v1/apps` or `GET /api/v1/apps/{name}` | Visible apps or a single app |
| `POST /api/v1/apps/{name}/deploy` | Send `image` and the selected server name in `node`. Only updates may omit `node`. The `manifest` is optional. Read the NDJSON progress stream through completion |
| `GET /api/v1/apps/{name}/logs?tail=100&follow=false` | Server-sent events for stdout and stderr |
| `GET /api/v1/apps/{name}/env` | List variable names |
| `PUT /api/v1/apps/{name}/env` | Upsert variables, e.g. `{"set":{"MODE":"prod"},"restart":true}` |
| `DELETE /api/v1/apps/{name}/env` | Remove keys, e.g. `{"keys":["MODE"],"restart":true}` |
| `GET /api/v1/apps/{name}/releases` | Release history and `image_cached` |
| `POST /api/v1/apps/{name}/{action}` | Replace `{action}` with `start`, `stop`, `restart` or `rollback` |
| `DELETE /api/v1/apps/{name}` | Use `{"purge_data":false}` to preserve the data volume |

## Troubleshooting by location

| Symptom | Where to check | Next action |
| --- | --- | --- |
| HTTP 401 | Harness host and Hub console | Check the selected local name. Ask the owner to reconnect a rotated key or replace an expired or deleted key |
| HTTP 403, scope | Harness host | Check `whoami` for read-only access, shared apps, server scope and available quota |
| HTTP 403, registry | Node policy in Hub console | Choose an allowed registry or push a local image |
| HTTP 403, HTML challenge | Edge proxy | Check interactive challenge rules for `/api/v1/` on the console hostname |
| HTTP 409 | Harness host | Check `nodes` for draining and `releases` for pruned images. Redeploy if the requested release is no longer cached |
| Platform mismatch | Docker build on the development computer | Match the Node's `PLATFORM` using `--platform linux/amd64` or `--platform linux/arm64` |
| App healthy but unreachable | DNS, edge proxy and Hub | Check wildcard DNS, TLS, forwarded Host, the gateway upstream and the Node tunnel |
