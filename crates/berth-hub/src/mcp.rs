use crate::routes::apps::{
    deploy_and_collect, env_set_core, env_unset_core, fetch_app_logs_once, list_apps_data,
    remove_app_core, require_app_and_node_access, restart_app_core, rollback_app_core,
    stop_app_core,
};
use crate::routes::auth::identity_view;
use crate::routes::nodes::list_nodes_data;
use crate::state::AppState;
use anyhow::{anyhow, Result};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use berth_common::{
    validate_app_name, AccessLevel, AppManifest, AppRouteSpec, DeployRequest, EnvListResponse,
    HealthMode,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";

fn tool_definitions() -> Value {
    json!([
        {
            "name": "berth_status",
            "description": "Show this agent key's access level, resource guardrails, shared apps, gateway domain/port-pool boundaries, online Linux compute servers (berth-node) with their image policies and tunnel health, and all accessible deployed apps with live CPU/memory metrics and endpoints.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "berth_deploy",
            "description": "Deploy or update a prebuilt OCI container image inside a hardened gVisor sandbox on a connected berth-node. Build and push the image externally (e.g. Docker/CI -> ghcr.io, docker.io, quay.io, or any allowed registry), then pass `image` here. Returns allocated routes, release ID, and pull/healthcheck logs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "app": { "type": "string", "description": "Lowercase app slug (e.g. web-api, preview-1)" },
                    "image": { "type": "string", "description": "Prebuilt OCI image reference (from a trusted registry) or pushed berth://... reference (or local Docker image tag when local=true via local `berth mcp`)" },
                    "local": { "type": "boolean", "description": "Upload a local Docker image via the local `berth mcp` stdio bridge before deploying (default: false; not supported when calling remote HTTP `/mcp` directly)" },
                    "node": { "type": "string", "description": "Optional target server name (auto-selects best compatible online node if omitted)" },
                    "port": { "type": "integer", "description": "Primary container port for healthchecks and default HTTP exposure (default: 8080)" },
                    "health_path": { "type": "string", "description": "HTTP healthcheck path (default: /)" },
                    "health_mode": { "type": "string", "enum": ["http", "tcp", "none"], "description": "Healthcheck protocol (default: http for HTTP, tcp for TCP, none for UDP/workers)" },
                    "health_timeout": { "type": "integer", "description": "Healthcheck timeout in seconds (5-300, default: 45)" },
                    "memory_mb": { "type": "integer", "description": "Memory cap in MB within agent guardrails" },
                    "cpus": { "type": "number", "description": "CPU limit within agent guardrails" },
                    "readonly_rootfs": { "type": "boolean", "description": "Mount container root filesystem read-only (/tmp and /run remain RAM-backed writable; forced true when agent guardrail require_readonly_rootfs=true)" },
                    "egress_disabled": { "type": "boolean", "description": "Block all outbound internet access from the container (forced true when agent guardrail allow_egress=false)" },
                    "persistent_data": { "type": "boolean", "description": "Mount a persistent Docker volume at /data (default: false; requires agent guardrail allow_persistent_data=true)" },
                    "routes": {
                        "type": "array",
                        "description": "Declare exposed ports/protocols for this app (`[]` = background worker with no public exposure; omit on first deploy for 1 default HTTP route; omit on redeploy to preserve existing routes). Berth assigns `{app}.{base_domain}` for HTTP and collision-free ports from its port pool for TCP/UDP.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "protocol": { "type": "string", "enum": ["http", "tcp", "udp"] },
                                "container_port": { "type": "integer" },
                                "kind": { "type": "string", "enum": ["domain", "port"], "description": "Optional; HTTP defaults to domain when base_domain is configured, TCP/UDP always use port" },
                                "public_port": { "type": "integer", "description": "Optional requested port inside Berth's port pool; omit or 0 for auto-allocation" }
                            },
                            "required": ["container_port"]
                        }
                    }
                },
                "required": ["app", "image"],
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": true
            }
        },
        {
            "name": "berth_logs",
            "description": "Fetch recent stdout/stderr logs from a deployed app's active container for debugging.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "app": { "type": "string", "description": "App name" },
                    "tail": { "type": "integer", "description": "Number of recent log lines (default: 100, max: 1000)" }
                },
                "required": ["app"],
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "berth_app_action",
            "description": "Control an existing app lifecycle: start, stop, restart, rollback, or delete.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "app": { "type": "string", "description": "App name" },
                    "action": { "type": "string", "enum": ["start", "stop", "restart", "rollback", "delete"] },
                    "release_id": { "type": "string", "description": "Optional target release ID when action=rollback" },
                    "purge_data": { "type": "boolean", "description": "When action=delete, also erase persistent /data volume (default: false)" }
                },
                "required": ["app", "action"],
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": false
            }
        },
        {
            "name": "berth_env",
            "description": "Manage encrypted environment variables for an app (list keys, set key-value pairs, or unset keys).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "app": { "type": "string", "description": "App name" },
                    "action": { "type": "string", "enum": ["list", "set", "unset"] },
                    "vars": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Key-value map when action=set" },
                    "keys": { "type": "array", "items": { "type": "string" }, "description": "Key names when action=unset" },
                    "restart": { "type": "boolean", "description": "Restart container to apply changes (default: true)" }
                },
                "required": ["app", "action"],
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "berth_releases",
            "description": "List deployment releases for an app (omitting verbose deploy_log by default; pass release_id or include_logs=true to fetch logs).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "app": { "type": "string", "description": "App name" },
                    "release_id": { "type": "string", "description": "Optional single release ID to inspect (automatically includes its deploy_log)" },
                    "include_logs": { "type": "boolean", "description": "Include deploy_log transcripts for all releases (default: false)" }
                },
                "required": ["app"],
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }
    ])
}

fn parse_opt_str(args: &Value, key: &str) -> Result<Option<String>> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let s = val
        .as_str()
        .ok_or_else(|| anyhow!("'{key}' must be a string"))?;
    Ok(Some(s.to_string()))
}

fn parse_opt_bool(args: &Value, key: &str) -> Result<Option<bool>> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let b = val
        .as_bool()
        .ok_or_else(|| anyhow!("'{key}' must be a boolean"))?;
    Ok(Some(b))
}

fn parse_opt_f64(args: &Value, key: &str) -> Result<Option<f64>> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let n = val
        .as_f64()
        .ok_or_else(|| anyhow!("'{key}' must be a number"))?;
    Ok(Some(n))
}

fn parse_u16_field(args: &Value, key: &str) -> Result<Option<u16>> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let raw = val
        .as_u64()
        .ok_or_else(|| anyhow!("'{key}' must be an integer between 1 and 65535"))?;
    let port =
        u16::try_from(raw).map_err(|_| anyhow!("'{key}' ({raw}) must be between 1 and 65535"))?;
    if port == 0 {
        return Err(anyhow!("'{key}' must be between 1 and 65535"));
    }
    Ok(Some(port))
}

fn parse_positive_u32_field(args: &Value, key: &str) -> Result<Option<u32>> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let raw = val
        .as_u64()
        .ok_or_else(|| anyhow!("'{key}' must be a positive integer"))?;
    let parsed =
        u32::try_from(raw).map_err(|_| anyhow!("'{key}' ({raw}) exceeds maximum value"))?;
    if parsed == 0 {
        return Err(anyhow!("'{key}' must be greater than 0"));
    }
    Ok(Some(parsed))
}

async fn call_tool(
    state: &AppState,
    ctx: &crate::auth::AuthContext,
    name: &str,
    args: &Value,
) -> Result<Value> {
    match name {
        "berth_status" => {
            ctx.require_access(AccessLevel::Read)
                .map_err(|(_, m)| anyhow!(m))?;
            let me = identity_view(&state.store, ctx).map_err(|e| anyhow!(e.1))?;
            let nodes = list_nodes_data(state, ctx)
                .await
                .map_err(|e| anyhow!(e.1))?;
            let apps = list_apps_data(state, ctx).map_err(|e| anyhow!(e.1))?;
            Ok(json!({
                "identity": me,
                "nodes": nodes,
                "apps": apps
            }))
        }
        "berth_deploy" => {
            if parse_opt_bool(args, "local")?.unwrap_or(false) {
                return Err(anyhow!(
                    "Uploading a local Docker image (`local: true`) requires the local `berth mcp` stdio bridge (or run `berth push <local-image>` locally and pass the returned `berth://...` reference)."
                ));
            }
            let app_raw =
                parse_opt_str(args, "app")?.ok_or_else(|| anyhow!("'app' is required"))?;
            let image = parse_opt_str(args, "image")?
                .ok_or_else(|| anyhow!("'image' is required (prebuilt OCI image reference)"))?;

            let mut manifest = AppManifest {
                port: parse_u16_field(args, "port")?,
                health_path: parse_opt_str(args, "health_path")?,
                health_timeout: parse_positive_u32_field(args, "health_timeout")?,
                memory_mb: parse_positive_u32_field(args, "memory_mb")?,
                cpus: parse_opt_f64(args, "cpus")?,
                readonly_rootfs: parse_opt_bool(args, "readonly_rootfs")?,
                egress_disabled: parse_opt_bool(args, "egress_disabled")?,
                persistent_data: parse_opt_bool(args, "persistent_data")?,
                ..AppManifest::default()
            };
            if let Some(hm) = parse_opt_str(args, "health_mode")? {
                manifest.health_mode = Some(match hm.to_ascii_lowercase().as_str() {
                    "http" => HealthMode::Http,
                    "tcp" => HealthMode::Tcp,
                    "none" => HealthMode::None,
                    other => {
                        return Err(anyhow!(
                            "Invalid 'health_mode' '{other}': expected 'http', 'tcp', or 'none'."
                        ))
                    }
                });
            }
            if let Some(routes_val) = args.get("routes").filter(|v| !v.is_null()) {
                let parsed: Vec<AppRouteSpec> = serde_json::from_value(routes_val.clone())
                    .map_err(|e| anyhow!("Invalid 'routes' array: {e}"))?;
                manifest.routes = Some(parsed);
            }

            let req = DeployRequest {
                node: parse_opt_str(args, "node")?,
                image,
                manifest,
            };

            let (app, release, logs) = deploy_and_collect(state, ctx, &app_raw, req)
                .await
                .map_err(|m| anyhow!(m))?;
            Ok(json!({
                "status": "deployed",
                "app": app,
                "release_id": release.id,
                "duration_ms": release.duration_ms,
                "logs": logs
            }))
        }
        "berth_logs" => {
            let app = parse_opt_str(args, "app")?.ok_or_else(|| anyhow!("'app' is required"))?;
            let tail = parse_positive_u32_field(args, "tail")?
                .unwrap_or(100)
                .min(1000);
            let lines = fetch_app_logs_once(state, ctx, &app, tail)
                .await
                .map_err(|e| anyhow!(e.1))?;
            Ok(json!({ "app": app, "lines": lines }))
        }
        "berth_app_action" => {
            let app = parse_opt_str(args, "app")?.ok_or_else(|| anyhow!("'app' is required"))?;
            let action =
                parse_opt_str(args, "action")?.ok_or_else(|| anyhow!("'action' is required"))?;
            let release_id = parse_opt_str(args, "release_id")?;
            let purge_data = parse_opt_bool(args, "purge_data")?.unwrap_or(false);
            match action.as_str() {
                "start" | "restart" => {
                    let view = restart_app_core(state, ctx, &app)
                        .await
                        .map_err(|e| anyhow!(e.1))?;
                    Ok(json!({ "status": "ok", "action": action, "app": view }))
                }
                "stop" => {
                    let view = stop_app_core(state, ctx, &app)
                        .await
                        .map_err(|e| anyhow!(e.1))?;
                    Ok(json!({ "status": "stopped", "app": view }))
                }
                "rollback" => {
                    let view = rollback_app_core(state, ctx, &app, release_id)
                        .await
                        .map_err(|e| anyhow!(e.1))?;
                    Ok(json!({ "status": "rolled_back", "app": view }))
                }
                "delete" => {
                    remove_app_core(state, ctx, &app, purge_data)
                        .await
                        .map_err(|e| anyhow!(e.1))?;
                    Ok(json!({ "status": "deleted", "app": app, "purge_data": purge_data }))
                }
                other => Err(anyhow!("Unknown action '{other}'")),
            }
        }
        "berth_env" => {
            let app_raw =
                parse_opt_str(args, "app")?.ok_or_else(|| anyhow!("'app' is required"))?;
            let action =
                parse_opt_str(args, "action")?.ok_or_else(|| anyhow!("'action' is required"))?;
            let restart = parse_opt_bool(args, "restart")?.unwrap_or(true);
            match action.as_str() {
                "list" => {
                    ctx.require_access(AccessLevel::Read)
                        .map_err(|(_, m)| anyhow!(m))?;
                    let app_name = validate_app_name(&app_raw)?;
                    let app = state
                        .store
                        .get_app_by_name(&app_name)?
                        .ok_or_else(|| anyhow!("App '{app_name}' not found."))?;
                    require_app_and_node_access(&state.store, ctx, &app)
                        .map_err(|e| anyhow!(e.1))?;
                    let entries = state.store.list_env_entries(&app.id)?;
                    Ok(serde_json::to_value(EnvListResponse { entries })?)
                }
                "set" => {
                    let obj = args
                        .get("vars")
                        .and_then(Value::as_object)
                        .ok_or_else(|| anyhow!("'vars' object is required for action=set"))?;
                    let mut set = BTreeMap::new();
                    for (k, v) in obj {
                        let s = v
                            .as_str()
                            .ok_or_else(|| anyhow!("Value for '{k}' must be a string"))?;
                        set.insert(k.clone(), s.to_string());
                    }
                    let updated = env_set_core(state, ctx, &app_raw, set, restart)
                        .await
                        .map_err(|e| anyhow!(e.1))?;
                    Ok(json!({ "updated": updated }))
                }
                "unset" => {
                    let arr = args
                        .get("keys")
                        .and_then(Value::as_array)
                        .ok_or_else(|| anyhow!("'keys' array is required for action=unset"))?;
                    let mut keys = Vec::with_capacity(arr.len());
                    for item in arr {
                        let k = item
                            .as_str()
                            .ok_or_else(|| anyhow!("Every entry in 'keys' must be a string"))?;
                        keys.push(k.to_string());
                    }
                    let removed = env_unset_core(state, ctx, &app_raw, keys, restart)
                        .await
                        .map_err(|e| anyhow!(e.1))?;
                    Ok(json!({ "removed": removed }))
                }
                other => Err(anyhow!("Unknown env action '{other}'")),
            }
        }
        "berth_releases" => {
            ctx.require_access(AccessLevel::Read)
                .map_err(|(_, m)| anyhow!(m))?;
            let app_raw =
                parse_opt_str(args, "app")?.ok_or_else(|| anyhow!("'app' is required"))?;
            let app_name = validate_app_name(&app_raw)?;
            let release_id = parse_opt_str(args, "release_id")?
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let include_logs = parse_opt_bool(args, "include_logs")?.unwrap_or(false);
            let app = state
                .store
                .get_app_by_name(&app_name)?
                .ok_or_else(|| anyhow!("App '{app_name}' not found."))?;
            require_app_and_node_access(&state.store, ctx, &app).map_err(|e| anyhow!(e.1))?;

            if let Some(rid) = release_id {
                let rel = state
                    .store
                    .get_release(&app.id, &rid)?
                    .ok_or_else(|| anyhow!("Release '{rid}' not found for app '{app_name}'."))?;
                return Ok(json!({ "app": app_name, "release": rel }));
            }

            let rels = state.store.list_releases(&app.id)?;
            let out: Vec<Value> = rels
                .into_iter()
                .map(|r| {
                    if include_logs {
                        serde_json::to_value(r).unwrap_or(Value::Null)
                    } else {
                        json!({
                            "id": r.id,
                            "app_id": r.app_id,
                            "kind": r.kind,
                            "image": r.image,
                            "image_tag": r.image_tag,
                            "status": r.status,
                            "image_cached": r.image_cached,
                            "duration_ms": r.duration_ms,
                            "created_at": r.created_at
                        })
                    }
                })
                .collect();
            Ok(json!({ "app": app_name, "releases": out }))
        }
        other => Err(anyhow!("Unknown MCP tool '{other}'")),
    }
}

/// Stateless Streamable HTTP MCP servers that do not expose SSE or sessions return `405` with `Allow: POST`.
pub async fn mcp_method_not_allowed() -> impl IntoResponse {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, "POST")],
        "Method Not Allowed",
    )
}

/// Built-in Remote HTTP MCP endpoint (`POST /mcp`) authenticated by Agent Key (`Authorization: Bearer <key>`).
pub async fn mcp_http_handler(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let ctx = match state.authenticate(&method, &headers) {
        Ok(c) => c,
        Err(err) => return err.into_response(),
    };

    let req: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": "Parse error: invalid JSON" }
                })),
            )
                .into_response();
        }
    };

    if !req.is_object() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "Invalid Request: expected JSON-RPC object" }
            })),
        )
            .into_response();
    }

    let id = req.get("id").cloned();
    let method_name = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(Value::Null);

    let Some(id) = id else {
        return StatusCode::ACCEPTED.into_response();
    };
    if id.is_null() && method_name.starts_with("notifications/") {
        return StatusCode::ACCEPTED.into_response();
    }

    let resp = match method_name {
        "initialize" => {
            let requested = params.get("protocolVersion").and_then(Value::as_str);
            let negotiated = match requested {
                Some("2024-11-05") => "2024-11-05",
                Some("2025-03-26") => "2025-03-26",
                Some("2025-06-18") => "2025-06-18",
                _ => DEFAULT_PROTOCOL_VERSION,
            };
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": negotiated,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "berth-hub",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            })
        }
        "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": tool_definitions() }
        }),
        "tools/call" => {
            let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let tool_args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match call_tool(&state, &ctx, tool_name, &tool_args).await {
                Ok(data) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{
                            "type": "text",
                            "text": serde_json::to_string_pretty(&data).unwrap_or_default()
                        }],
                        "isError": false
                    }
                }),
                Err(e) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{
                            "type": "text",
                            "text": format!("Error: {e:#}")
                        }],
                        "isError": true
                    }
                }),
            }
        }
        other => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {other}") }
        }),
    };

    (StatusCode::OK, Json(resp)).into_response()
}
