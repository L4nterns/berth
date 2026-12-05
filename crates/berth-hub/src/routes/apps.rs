use crate::auth::{AppTarget, AuthContext, Principal};
use crate::db::{
    now_iso, routing_from_records, AppDbRecord, AppRouteDbRecord, ImageManifestRecord, NodeRecord,
    PortAllocError, PortAllocItem, Store,
};
use crate::state::{
    blob_file_path, AllocPlanContext, ApiErr, ApiResult, AppState, ImagePinGuard, QuotaReservation,
    QuotaReserveRequest,
};
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, Method, Response, StatusCode};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::IntoResponse;
use axum::Json;
use berth_common::{
    check_deploy_image_allowed, format_app_domain, is_berth_image_ref, normalize_oci_arch,
    normalize_oci_os, parse_berth_image_ref, validate_app_name, validate_env_key,
    validate_env_value, validate_health_path, validate_hostname, validate_image_ref,
    validate_node_name, validate_port, AccessLevel, AppProtocol, AppView, ContainerSpec,
    DeployRequest, EnvListResponse, EnvUnsetRequest, EnvUpdateRequest, HealthMode, LiveEvent,
    NodeCommand, NodeCommandResult, ReleaseView, RemoveAppRequest, RollbackRequest, RouteKind,
    StreamEvent, DEFAULT_OWNER_PIDS_LIMIT, MAX_PUBLIC_PORTS_PER_KEY, MAX_ROUTES_PER_APP,
    MIN_CONTAINER_CPUS, MIN_CONTAINER_MEMORY_MB,
};
use chrono::Utc;
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::{ReceiverStream, UnboundedReceiverStream};
use uuid::Uuid;

const MAX_COLLECTED_LOG_LINES: usize = 200;
const MAX_COLLECTED_LOG_BYTES: usize = 32 * 1024;
const MAX_ONCE_LOG_BYTES: usize = 256 * 1024;
const MAX_ENV_VARS_PER_APP: usize = 256;
const DEPLOY_PROGRESS_MIN_INTERVAL: Duration = Duration::from_millis(150);

fn new_release_id() -> String {
    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
    let short = &Uuid::new_v4().simple().to_string()[..6];
    format!("{stamp}-{short}")
}

pub async fn sync_node_routes(state: &AppState, node_id: &str) {
    if state.hub.is_online(node_id).await {
        if let Ok(routes) = state.store.routes_for_node(node_id) {
            let _ = state.hub.sync_routes(node_id, routes).await;
        }
    }
}

pub fn require_app_and_node_access(
    store: &Store,
    ctx: &AuthContext,
    app: &AppDbRecord,
) -> ApiResult<()> {
    ctx.require_app_access(
        &app.name,
        AppTarget::Existing {
            owner_user_id: &app.owner_user_id,
            owner_key_id: app.agent_key_id.as_deref(),
        },
    )?;
    if !ctx.is_admin() {
        let node = store.get_node_by_id(&app.node_id)?.ok_or_else(|| {
            ApiErr(
                StatusCode::FORBIDDEN,
                "App's assigned server no longer exists.".into(),
            )
        })?;
        ctx.require_node_access(&node.name)?;
    }
    Ok(())
}

/// Re-checks the caller's current effective guardrails (including aggregate `max_total_memory_mb`
/// for `UserSession`, owned `AgentKey`, and an `AgentKey`'s non-admin owning `User`) before
/// mutating `app_env` or activating (`start`/`restart`/`rollback`/`env-restart`) an existing app,
/// so tightening guardrails fails cleanly without taking down a live running container.
fn verify_guardrails_for_activation(
    store: &Store,
    ctx: &AuthContext,
    app: &AppDbRecord,
    routes: &[AppRouteDbRecord],
) -> ApiResult<()> {
    let Some(g) = ctx.effective_guardrails() else {
        return Ok(());
    };
    let subject = if ctx.agent_key_id().is_some() {
        "this agent key"
    } else {
        "your account"
    };
    if app.memory_mb > g.max_memory_mb {
        return Err(ApiErr(
            StatusCode::FORBIDDEN,
            format!(
                "App memory ({} MB) exceeds {subject}'s limit ({} MB). Redeploy within current guardrails.",
                app.memory_mb, g.max_memory_mb
            ),
        ));
    }
    if app.cpus > g.max_cpus {
        return Err(ApiErr(
            StatusCode::FORBIDDEN,
            format!(
                "App CPU limit ({}) exceeds {subject}'s limit ({}). Redeploy within current guardrails.",
                app.cpus, g.max_cpus
            ),
        ));
    }
    if app.pids_limit > g.max_pids {
        return Err(ApiErr(
            StatusCode::FORBIDDEN,
            format!(
                "App PIDs limit ({}) exceeds {subject}'s limit ({}). Redeploy within current guardrails.",
                app.pids_limit, g.max_pids
            ),
        ));
    }
    if !g.allow_public_ports && routes.iter().any(|r| r.kind == RouteKind::Port) {
        return Err(ApiErr(
            StatusCode::FORBIDDEN,
            format!("This app exposes public ports, which is disabled for {subject} (allow_public_ports is false)."),
        ));
    }
    if !g.allow_egress && !app.egress_disabled {
        return Err(ApiErr(
            StatusCode::FORBIDDEN,
            format!("This app has outbound internet egress enabled, which is disabled for {subject} (allow_egress is false)."),
        ));
    }
    if !g.allow_persistent_data && app.persistent_data {
        return Err(ApiErr(
            StatusCode::FORBIDDEN,
            format!("This app mounts a persistent /data volume, which is disabled for {subject} (allow_persistent_data is false)."),
        ));
    }
    if g.require_readonly_rootfs && !app.readonly_rootfs {
        return Err(ApiErr(
            StatusCode::FORBIDDEN,
            format!("This app uses a writable root filesystem, but {subject} requires read-only rootfs (require_readonly_rootfs is true)."),
        ));
    }

    // Aggregate total-memory pool checks matching `reverify_principal_before_commit`.
    let exclude_id = Some(app.id.as_str());
    match &ctx.principal {
        Principal::AdminSession { .. } => {}
        Principal::UserSession { user, .. } => {
            if !user.role.is_admin() {
                let (_, user_mem) = store.user_resource_usage(&user.id, exclude_id)?;
                let total_mem = user_mem.saturating_add(app.memory_mb);
                if total_mem > user.guardrails.max_total_memory_mb {
                    return Err(ApiErr(
                        StatusCode::FORBIDDEN,
                        format!(
                            "User total memory limit ({} MB) exceeded ({total_mem} MB allocated across apps). Scale down or remove apps first.",
                            user.guardrails.max_total_memory_mb
                        ),
                    ));
                }
            }
        }
        Principal::AgentKey { key, owner_user } => {
            if app.agent_key_id.as_deref() == Some(key.id.as_str()) {
                let (_, key_mem) = store.resource_usage(Some(&key.id), exclude_id)?;
                let total_mem = key_mem.saturating_add(app.memory_mb);
                if total_mem > g.max_total_memory_mb {
                    return Err(ApiErr(
                        StatusCode::FORBIDDEN,
                        format!(
                            "Total memory limit ({} MB) exceeded for this agent key ({total_mem} MB allocated across apps). Scale down or remove apps first.",
                            g.max_total_memory_mb
                        ),
                    ));
                }
            }
            if !owner_user.role.is_admin() {
                let (_, user_mem) = store.user_resource_usage(&owner_user.id, exclude_id)?;
                let total_mem = user_mem.saturating_add(app.memory_mb);
                if total_mem > owner_user.guardrails.max_total_memory_mb {
                    return Err(ApiErr(
                        StatusCode::FORBIDDEN,
                        format!(
                            "User total memory limit ({} MB) exceeded ({total_mem} MB allocated across apps). Scale down or remove apps first.",
                            owner_user.guardrails.max_total_memory_mb
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

pub fn list_apps_data(state: &AppState, ctx: &AuthContext) -> ApiResult<Vec<AppView>> {
    let mut apps = state.store.list_apps(None)?;
    match &ctx.principal {
        Principal::AdminSession { .. } => {}
        Principal::UserSession { user, .. } => {
            apps.retain(|a| a.owner_user_id == user.id && ctx.is_node_allowed(&a.node_name));
        }
        Principal::AgentKey { key, owner_user } => {
            apps.retain(|a| {
                let node_ok = ctx.is_node_allowed(&a.node_name);
                let tenant_ok = owner_user.role.is_admin() || a.owner_user_id == owner_user.id;
                let owned = a.agent_key_id.as_deref() == Some(key.id.as_str());
                let shared = key.shared_apps.iter().any(|name| name == &a.name);
                node_ok && tenant_ok && (owned || shared)
            });
        }
    }
    Ok(apps.into_iter().map(|a| state.enrich_app(a)).collect())
}

pub async fn list_apps(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_access(AccessLevel::Read)?;
    Ok(Json(list_apps_data(&state, &ctx)?))
}

pub async fn get_app(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_access(AccessLevel::Read)?;
    let app_name = validate_app_name(&name)?;
    let view = state.store.get_app_view(&app_name)?.ok_or_else(|| {
        ApiErr(
            StatusCode::NOT_FOUND,
            format!("App '{app_name}' not found."),
        )
    })?;
    ctx.require_app_access(
        &app_name,
        AppTarget::Existing {
            owner_user_id: &view.owner_user_id,
            owner_key_id: view.agent_key_id.as_deref(),
        },
    )?;
    ctx.require_node_access(&view.node_name)?;
    Ok(Json(state.enrich_app(view)))
}

fn validate_berth_manifest_for_node(
    node: &NodeRecord,
    manifest: &ImageManifestRecord,
) -> ApiResult<()> {
    let node_os = normalize_oci_os(&node.os);
    if !node_os.is_empty() && node_os != manifest.os {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            format!(
                "Uploaded image '{}' is {}/{}, but server '{}' runs OS '{node_os}'.",
                manifest.image_ref(),
                manifest.os,
                manifest.arch,
                node.name
            ),
        ));
    }
    let node_arch = normalize_oci_arch(&node.arch);
    if !node_arch.is_empty() && node_arch != manifest.arch {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            format!(
                "Uploaded image '{}' is {}/{}, but server '{}' is linux/{node_arch}. Rebuild with: docker build --platform linux/{node_arch} -t {} .",
                manifest.image_ref(),
                manifest.os,
                manifest.arch,
                node.name,
                manifest.name
            ),
        ));
    }
    if node.max_image_size_mb > 0 {
        let max_bytes = node.max_image_size_mb.saturating_mul(1024 * 1024);
        if manifest.uncompressed_size_bytes > max_bytes {
            let size_mb = manifest.uncompressed_size_bytes / (1024 * 1024);
            return Err(ApiErr(
                StatusCode::BAD_REQUEST,
                format!(
                    "Uploaded image '{}' ({size_mb} MiB uncompressed) exceeds server '{}' limit ({} MiB).",
                    manifest.image_ref(),
                    node.name,
                    node.max_image_size_mb
                ),
            ));
        }
    }
    Ok(())
}

async fn select_node_for_deploy(
    state: &AppState,
    ctx: &AuthContext,
    requested_node: Option<&str>,
    existing_app: Option<&AppDbRecord>,
    clean_image: &str,
    local_manifest: Option<&ImageManifestRecord>,
) -> ApiResult<NodeRecord> {
    let requested_node = requested_node.map(str::trim).filter(|s| !s.is_empty());
    if let Some(app) = existing_app {
        let node = state.store.get_node_by_id(&app.node_id)?.ok_or_else(|| {
            ApiErr(
                StatusCode::BAD_REQUEST,
                "App's assigned server no longer exists.".into(),
            )
        })?;
        ctx.require_node_access(&node.name)?;
        if let Some(req_name) = requested_node {
            let trimmed_req = validate_node_name(req_name)?;
            if trimmed_req != node.name {
                return Err(ApiErr(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "App '{}' is pinned to server '{}'; cannot move across servers in-place.",
                        app.name, node.name
                    ),
                ));
            }
        }
        if !state.hub.is_online(&node.id).await {
            return Err(ApiErr(
                StatusCode::SERVICE_UNAVAILABLE,
                format!("Target server '{}' is currently offline.", node.name),
            ));
        }
        if !node.accepting_deploys {
            return Err(ApiErr(
                StatusCode::CONFLICT,
                format!(
                    "Server '{}' is paused (drain mode) by the node operator and is not accepting new deployments.",
                    node.name
                ),
            ));
        }
        if let Err(err) = check_deploy_image_allowed(&node.allowed_images, clean_image) {
            return Err(ApiErr(
                StatusCode::FORBIDDEN,
                format!("Server '{}' image policy rejected deploy: {err}", node.name),
            ));
        }
        if let Some(manifest) = local_manifest {
            validate_berth_manifest_for_node(&node, manifest)?;
        }
        return Ok(node);
    }

    let online_ids = state.hub.online_node_ids().await;
    if let Some(req_name) = requested_node {
        let name = validate_node_name(req_name)?;
        ctx.require_node_access(&name)?;
        let node = state
            .store
            .get_node_by_name(&name)?
            .ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, format!("Server '{name}' not found.")))?;
        if !online_ids.contains(&node.id) {
            return Err(ApiErr(
                StatusCode::SERVICE_UNAVAILABLE,
                format!("Server '{name}' is currently offline."),
            ));
        }
        if !node.accepting_deploys {
            return Err(ApiErr(
                StatusCode::CONFLICT,
                format!(
                    "Server '{name}' is paused (drain mode) by the node operator and is not accepting new deployments."
                ),
            ));
        }
        if let Err(err) = check_deploy_image_allowed(&node.allowed_images, clean_image) {
            return Err(ApiErr(
                StatusCode::FORBIDDEN,
                format!("Server '{name}' image policy rejected deploy: {err}"),
            ));
        }
        if let Some(manifest) = local_manifest {
            validate_berth_manifest_for_node(&node, manifest)?;
        }
        return Ok(node);
    }

    let tunnel_ids = state.hub.connected_tunnel_ids().await;
    let nodes = state.store.list_nodes()?;
    let online_allowed: Vec<(NodeRecord, u32)> = nodes
        .into_iter()
        .filter(|(n, _)| online_ids.contains(&n.id) && ctx.is_node_allowed(&n.name))
        .collect();
    if online_allowed.is_empty() {
        let allowed = ctx.allowed_nodes_for_view();
        let msg = if allowed.is_empty() {
            "No online berth-node servers available. Add a server and start berth-node first."
                .to_string()
        } else {
            format!(
                "No online servers available among allowed servers ({}).",
                allowed.join(", ")
            )
        };
        return Err(ApiErr(StatusCode::SERVICE_UNAVAILABLE, msg));
    }

    let accepting: Vec<(NodeRecord, u32)> = online_allowed
        .into_iter()
        .filter(|(n, _)| n.accepting_deploys)
        .collect();
    if accepting.is_empty() {
        return Err(ApiErr(
            StatusCode::CONFLICT,
            "All matching online servers are currently paused (drain mode) by their node operators and are not accepting new deployments.".into(),
        ));
    }

    let mut candidates: Vec<(NodeRecord, u32)> = accepting
        .into_iter()
        .filter(|(n, _)| check_deploy_image_allowed(&n.allowed_images, clean_image).is_ok())
        .collect();
    if candidates.is_empty() {
        return Err(ApiErr(
            StatusCode::FORBIDDEN,
            format!(
                "No online server permits image '{clean_image}' under its --allowed-images policy."
            ),
        ));
    }
    if let Some(manifest) = local_manifest {
        let mut compatible = Vec::new();
        let mut first_err: Option<ApiErr> = None;
        for (n, count) in candidates {
            match validate_berth_manifest_for_node(&n, manifest) {
                Ok(()) => compatible.push((n, count)),
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        if compatible.is_empty() {
            return Err(first_err.unwrap_or_else(|| {
                ApiErr(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "No online server matches image '{}' ({}/{}).",
                        manifest.image_ref(),
                        manifest.os,
                        manifest.arch
                    ),
                )
            }));
        }
        candidates = compatible;
    }
    candidates.sort_by_key(|(n, count)| {
        let arch_rank = match local_manifest {
            Some(m) => usize::from(normalize_oci_arch(&n.arch) != m.arch),
            None => 0,
        };
        (
            !tunnel_ids.contains(&n.id),
            arch_rank,
            !n.runtime_enforced_sandbox,
            *count,
        )
    });
    Ok(candidates.into_iter().next().unwrap().0)
}

fn validate_and_reserve_guardrails(
    state: &AppState,
    ctx: &AuthContext,
    existing: Option<&AppDbRecord>,
    req_mem_mb: u32,
    req_cpus: f64,
) -> ApiResult<QuotaReservation> {
    let g = ctx.guardrails();
    if req_mem_mb < MIN_CONTAINER_MEMORY_MB || req_mem_mb > g.max_memory_mb {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            format!(
                "Requested memory ({req_mem_mb} MB) must be between {MIN_CONTAINER_MEMORY_MB} MB and limit ({} MB).",
                g.max_memory_mb
            ),
        ));
    }
    if !(MIN_CONTAINER_CPUS..=g.max_cpus).contains(&req_cpus) {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            format!(
                "Requested CPUs ({req_cpus}) must be between {MIN_CONTAINER_CPUS} and limit ({}).",
                g.max_cpus
            ),
        ));
    }
    let shared_apps = ctx.shared_apps();
    let owner_user_id = existing
        .map(|e| e.owner_user_id.as_str())
        .unwrap_or_else(|| ctx.user_id());
    let reservation = state.inflight_quotas.reserve(
        &state.store,
        &QuotaReserveRequest {
            is_admin: ctx.is_admin(),
            agent_key_id: ctx.agent_key_id(),
            owner_user_id,
            user_ceiling: ctx.user_ceiling_guardrails(),
            shared_apps: &shared_apps,
            guardrails: &g,
            existing_app_id: existing.map(|e| e.id.as_str()),
            existing_owner_key_id: existing.and_then(|e| e.agent_key_id.as_deref()),
            existing_memory_mb: existing.map(|e| e.memory_mb).unwrap_or(0),
            req_mem_mb,
        },
    )?;
    Ok(reservation)
}

struct CommitVerifyContext<'a> {
    node_id: &'a str,
    app_name: &'a str,
    existing_owner_user_id: &'a str,
    existing_owner_key_id: Option<&'a str>,
    existing_memory_mb: u32,
    existing_port_count: usize,
    is_new: bool,
    db_rec: &'a AppDbRecord,
    routes: &'a [AppRouteDbRecord],
}

/// Reloads the live target node and caller's latest auth/user/key record right before committing
/// a deploy or activation so mid-flight node renames/deletes, session revocation, user disable,
/// key revocation/rotation/expiry, access downgrade, unsharing, or guardrail tightening take
/// immediate effect. Returns the live target server name on success.
fn reverify_principal_before_commit(
    store: &Store,
    ctx: &AuthContext,
    check: &CommitVerifyContext<'_>,
) -> Result<String, (StatusCode, String)> {
    let live_node = store
        .get_node_by_id(check.node_id)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to re-verify target server: {e}"),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::CONFLICT,
                "Target server was removed during operation.".into(),
            )
        })?;
    let exclude_id = if check.is_new {
        None
    } else {
        Some(check.db_rec.id.as_str())
    };
    let target = if check.is_new {
        AppTarget::New
    } else {
        AppTarget::Existing {
            owner_user_id: check.existing_owner_user_id,
            owner_key_id: check.existing_owner_key_id,
        }
    };

    match &ctx.principal {
        Principal::AdminSession { session_token, .. } => {
            let Some(fresh_user) = store.authenticate_session(session_token).ok().flatten() else {
                return Err((
                    StatusCode::FORBIDDEN,
                    "Admin session expired or was revoked during operation.".into(),
                ));
            };
            if !fresh_user.role.is_admin() {
                return Err((
                    StatusCode::FORBIDDEN,
                    "Admin privileges were revoked during operation.".into(),
                ));
            }
            Ok(live_node.name)
        }
        Principal::UserSession { session_token, .. } => {
            let Some(fresh_user) = store.authenticate_session(session_token).ok().flatten() else {
                return Err((
                    StatusCode::FORBIDDEN,
                    "User session expired, was revoked, or account was disabled during operation."
                        .into(),
                ));
            };
            let fresh_ctx = AuthContext {
                principal: if fresh_user.role.is_admin() {
                    Principal::AdminSession {
                        session_token: session_token.clone(),
                        user: fresh_user.clone(),
                    }
                } else {
                    Principal::UserSession {
                        session_token: session_token.clone(),
                        user: fresh_user.clone(),
                    }
                },
                remote_ip: ctx.remote_ip.clone(),
            };
            fresh_ctx.require_node_access(&live_node.name)?;
            fresh_ctx.require_app_access(check.app_name, target)?;
            verify_guardrails_for_activation(store, &fresh_ctx, check.db_rec, check.routes)
                .map_err(|e| (e.0, e.1))?;

            if !fresh_user.role.is_admin() {
                let (user_apps, user_mem) = store
                    .user_resource_usage(&fresh_user.id, exclude_id)
                    .map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("Failed to re-verify user resource usage: {e}"),
                    )
                })?;
                if check.is_new && user_apps >= fresh_user.guardrails.max_apps {
                    return Err((
                        StatusCode::FORBIDDEN,
                        format!(
                            "User app limit ({}) reached after guardrail update during deployment.",
                            fresh_user.guardrails.max_apps
                        ),
                    ));
                }
                if user_mem.saturating_add(check.db_rec.memory_mb)
                    > fresh_user.guardrails.max_total_memory_mb
                {
                    return Err((
                        StatusCode::FORBIDDEN,
                        format!(
                            "User total memory limit ({} MB) exceeded after guardrail update during deployment.",
                            fresh_user.guardrails.max_total_memory_mb
                        ),
                    ));
                }
                let new_port_count = check
                    .routes
                    .iter()
                    .filter(|r| r.kind == RouteKind::Port)
                    .count();
                if new_port_count > check.existing_port_count {
                    let user_ports = store
                        .count_user_public_ports(&fresh_user.id, exclude_id)
                        .map_err(|e| {
                            (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                format!("Failed to re-verify user public port usage: {e}"),
                            )
                        })?;
                    if user_ports.saturating_add(new_port_count) > MAX_PUBLIC_PORTS_PER_KEY {
                        return Err((
                            StatusCode::FORBIDDEN,
                            format!(
                                "User public port limit ({MAX_PUBLIC_PORTS_PER_KEY}) exceeded during deployment."
                            ),
                        ));
                    }
                }
            }
            Ok(live_node.name)
        }
        Principal::AgentKey { key: orig, .. } => {
            let Some((fresh_agent, fresh_owner_user)) = store
                .get_active_agent_key_for_token(&orig.id, &orig.token_hash)
                .ok()
                .flatten()
            else {
                return Err((
                    StatusCode::FORBIDDEN,
                    "Agent key was revoked, rotated, expired, or its owner was disabled during operation."
                        .into(),
                ));
            };
            let fresh_ctx = AuthContext {
                principal: Principal::AgentKey {
                    key: fresh_agent.clone(),
                    owner_user: fresh_owner_user.clone(),
                },
                remote_ip: ctx.remote_ip.clone(),
            };
            fresh_ctx.require_access(AccessLevel::Full)?;
            fresh_ctx.require_node_access(&live_node.name)?;
            fresh_ctx.require_app_access(check.app_name, target)?;
            verify_guardrails_for_activation(store, &fresh_ctx, check.db_rec, check.routes)
                .map_err(|e| (e.0, e.1))?;

            let eff = fresh_ctx.guardrails();

            // Re-check Harness Key aggregate app count, memory pool, and public port caps.
            let (db_apps, db_mem) = store
                .resource_usage(Some(&fresh_agent.id), exclude_id)
                .map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("Failed to re-verify resource usage: {e}"),
                    )
                })?;
            if check.is_new && db_apps >= eff.max_apps {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!(
                        "App limit ({}) reached after guardrail update during deployment.",
                        eff.max_apps
                    ),
                ));
            }
            let is_owned_or_new =
                check.is_new || check.existing_owner_key_id == Some(fresh_agent.id.as_str());
            if is_owned_or_new {
                if db_mem.saturating_add(check.db_rec.memory_mb) > eff.max_total_memory_mb {
                    return Err((
                        StatusCode::FORBIDDEN,
                        format!(
                            "Total memory limit ({} MB) exceeded after guardrail update during deployment.",
                            eff.max_total_memory_mb
                        ),
                    ));
                }
            } else if check.db_rec.memory_mb > check.existing_memory_mb {
                let (accessible_mem, _) = store
                    .accessible_resource_usage(
                        &fresh_agent.id,
                        &fresh_agent.shared_apps,
                        Some(check.db_rec.id.as_str()),
                    )
                    .map_err(|e| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("Failed to re-verify accessible memory usage: {e}"),
                        )
                    })?;
                if accessible_mem.saturating_add(check.db_rec.memory_mb) > eff.max_total_memory_mb {
                    return Err((
                        StatusCode::FORBIDDEN,
                        format!(
                            "Total memory limit ({} MB) exceeded after guardrail update during deployment.",
                            eff.max_total_memory_mb
                        ),
                    ));
                }
                if let Some(owner_id) = check.existing_owner_key_id {
                    if let Some(owner_key) = store.get_agent_key_by_id(owner_id).map_err(|e| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("Failed to re-verify owning key: {e}"),
                        )
                    })? {
                        let (_, owner_db_mem) = store
                            .resource_usage(Some(owner_id), Some(check.db_rec.id.as_str()))
                            .map_err(|e| {
                                (
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    format!("Failed to re-verify owning key usage: {e}"),
                                )
                            })?;
                        if owner_db_mem.saturating_add(check.db_rec.memory_mb)
                            > owner_key.guardrails.max_total_memory_mb
                        {
                            return Err((
                                StatusCode::FORBIDDEN,
                                format!(
                                    "Owning agent key's total memory limit ({} MB) exceeded during deployment.",
                                    owner_key.guardrails.max_total_memory_mb
                                ),
                            ));
                        }
                    }
                }
            }

            // Re-check owning User cumulative app count and total memory ceiling.
            if !fresh_owner_user.role.is_admin() {
                let (user_apps, user_mem) = store
                    .user_resource_usage(&fresh_owner_user.id, exclude_id)
                    .map_err(|e| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("Failed to re-verify user resource usage: {e}"),
                        )
                    })?;
                if check.is_new && user_apps >= fresh_owner_user.guardrails.max_apps {
                    return Err((
                        StatusCode::FORBIDDEN,
                        format!(
                            "User app limit ({}) reached after guardrail update during deployment.",
                            fresh_owner_user.guardrails.max_apps
                        ),
                    ));
                }
                if user_mem.saturating_add(check.db_rec.memory_mb)
                    > fresh_owner_user.guardrails.max_total_memory_mb
                {
                    return Err((
                        StatusCode::FORBIDDEN,
                        format!(
                            "User total memory limit ({} MB) exceeded after guardrail update during deployment.",
                            fresh_owner_user.guardrails.max_total_memory_mb
                        ),
                    ));
                }
            }

            let new_port_count = check
                .routes
                .iter()
                .filter(|r| r.kind == RouteKind::Port)
                .count();
            if new_port_count > check.existing_port_count {
                if !fresh_owner_user.role.is_admin() {
                    let user_ports = store
                        .count_user_public_ports(&fresh_owner_user.id, exclude_id)
                        .map_err(|e| {
                            (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                format!("Failed to re-verify user public port usage: {e}"),
                            )
                        })?;
                    if user_ports.saturating_add(new_port_count) > MAX_PUBLIC_PORTS_PER_KEY {
                        return Err((
                            StatusCode::FORBIDDEN,
                            format!(
                                "User public port limit ({MAX_PUBLIC_PORTS_PER_KEY}) exceeded during deployment."
                            ),
                        ));
                    }
                }
                let (_, accessible_ports) = store
                    .accessible_resource_usage(
                        &fresh_agent.id,
                        &fresh_agent.shared_apps,
                        exclude_id,
                    )
                    .map_err(|e| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("Failed to re-verify public port usage: {e}"),
                        )
                    })?;
                if accessible_ports.saturating_add(new_port_count) > MAX_PUBLIC_PORTS_PER_KEY {
                    return Err((
                        StatusCode::FORBIDDEN,
                        format!(
                            "Public port limit ({MAX_PUBLIC_PORTS_PER_KEY}) exceeded during deployment."
                        ),
                    ));
                }
                if let Some(owner_id) = check.existing_owner_key_id {
                    if owner_id != fresh_agent.id {
                        let owner_ports = store
                            .count_agent_public_ports(owner_id, exclude_id)
                            .map_err(|e| {
                                (
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    format!("Failed to re-verify owning key port usage: {e}"),
                                )
                            })?;
                        if owner_ports.saturating_add(new_port_count) > MAX_PUBLIC_PORTS_PER_KEY {
                            return Err((
                                StatusCode::FORBIDDEN,
                                format!(
                                    "Owning agent key's public port limit ({MAX_PUBLIC_PORTS_PER_KEY}) exceeded during deployment."
                                ),
                            ));
                        }
                    }
                }
            }

            Ok(live_node.name)
        }
    }
}

/// Tears down a candidate release container + image tag when commit is aborted (mid-flight
/// revocation, guardrail tightening, or DB persistence failure) and reconciles Hub DB/gateways
/// to `"stopped"` if an existing app's previous container was already retired by `berth-node`.
#[allow(clippy::too_many_arguments)]
async fn cleanup_aborted_release(
    state: &AppState,
    node_id: &str,
    node_name: &str,
    existing: Option<&AppDbRecord>,
    app_id: &str,
    app_name: &str,
    new_release_id: &str,
    image_tag: String,
) {
    let (cleanup_tx, _) = mpsc::unbounded_channel();
    let cleanup_cmd = if existing.is_some() {
        NodeCommand::CleanupRelease {
            app_id: app_id.to_string(),
            app_name: app_name.to_string(),
            release_id: new_release_id.to_string(),
            image_tag,
        }
    } else {
        NodeCommand::Remove {
            app_id: app_id.to_string(),
            app_name: app_name.to_string(),
            release_ids: vec![new_release_id.to_string()],
            image_tags: vec![image_tag],
            purge_data: false,
        }
    };
    let _ = state.hub.execute(node_id, cleanup_cmd, cleanup_tx).await;

    if let Some(ex) = existing {
        let mut stopped = ex.clone();
        stopped.status = "stopped".into();
        stopped.upstream_ip = None;
        stopped.updated_at = now_iso();
        let _ = state.store.upsert_app(&stopped);
        state.refresh_domain_routes();
        sync_node_routes(state, node_id).await;
        state.clear_metric(app_name);
        state.notify_port_gateways();
        state.emit_admin(LiveEvent::GatewayUpdated);
        state.emit_app(
            LiveEvent::AppUpdated {
                app_name: app_name.to_string(),
                status: "stopped".into(),
            },
            app_name.to_string(),
            node_name.to_string(),
            ex.owner_user_id.clone(),
            ex.agent_key_id.clone(),
            Vec::new(),
        );
    } else {
        sync_node_routes(state, node_id).await;
    }
}

async fn start_deploy_stream(
    state: &AppState,
    ctx: AuthContext,
    raw_name: &str,
    req: DeployRequest,
) -> ApiResult<mpsc::UnboundedReceiver<StreamEvent>> {
    ctx.require_access(AccessLevel::Full)?;
    let app_name = validate_app_name(raw_name)?;
    let clean_image = validate_image_ref(&req.image)?;

    // Serialize the full read-reserve-deploy sequence per app and verify app/node access before
    // checking Hub-cached `berth://` manifests so unauthorized callers cannot probe manifest cache state.
    let app_lock = state.lock_app(&app_name).await;
    let app_guard = app_lock.lock_owned().await;

    let existing = state.store.get_app_by_name(&app_name)?;
    if let Some(ref ex) = existing {
        require_app_and_node_access(&state.store, &ctx, ex)?;
    } else {
        ctx.require_app_access(&app_name, AppTarget::New)?;
    }

    let local_manifest = if is_berth_image_ref(&clean_image) {
        let berth_ref = parse_berth_image_ref(&clean_image)?;
        if !ctx.is_admin() {
            let shared = ctx.shared_apps();
            if !state.store.principal_can_use_manifest(
                &berth_ref.digest,
                false,
                ctx.user_id(),
                ctx.owner_is_admin(),
                ctx.agent_key_id(),
                &shared,
            )? {
                return Err(ApiErr(
                    StatusCode::FORBIDDEN,
                    format!(
                        "Local image '{}' is not available to this credential or is no longer cached on Hub. Re-push with 'berth push' or 'berth deploy --local'.",
                        berth_ref.canonical_ref
                    ),
                ));
            }
        }
        let manifest = state
            .store
            .get_image_manifest(&berth_ref.digest)?
            .ok_or_else(|| {
                ApiErr(
                    StatusCode::CONFLICT,
                    format!(
                        "Uploaded image '{}' is missing or was evicted from Hub cache. Re-push it with `berth push` or `berth deploy --local`.",
                        berth_ref.canonical_ref
                    ),
                )
            })?;
        let blobs_present = manifest.all_blob_digests().iter().all(|d| {
            blob_file_path(&state.blobs_dir, d)
                .map(|p| p.is_file())
                .unwrap_or(false)
        });
        if !blobs_present {
            return Err(ApiErr(
                StatusCode::CONFLICT,
                format!(
                    "One or more blobs for '{}' were evicted from Hub cache. Re-push it with `berth push` or `berth deploy --local`.",
                    berth_ref.canonical_ref
                ),
            ));
        }
        Some(manifest)
    } else {
        None
    };

    let guardrails = ctx.guardrails();
    let initial_port = match req.manifest.port {
        Some(port) => validate_port(port)?,
        None => existing.as_ref().map(|app| app.port).unwrap_or(8080),
    };
    let health_timeout = match req.manifest.health_timeout {
        Some(timeout) => timeout.clamp(5, 300),
        None => existing
            .as_ref()
            .map(|app| app.health_timeout)
            .unwrap_or(45),
    };
    let mem_mb = req
        .manifest
        .memory_mb
        .or_else(|| existing.as_ref().map(|app| app.memory_mb))
        .unwrap_or_else(|| guardrails.max_memory_mb.min(256));
    let cpus = req
        .manifest
        .cpus
        .or_else(|| existing.as_ref().map(|app| app.cpus))
        .unwrap_or_else(|| guardrails.max_cpus.min(1.0));
    let pids_limit = if ctx.is_admin() {
        existing
            .as_ref()
            .map(|app| app.pids_limit)
            .unwrap_or(DEFAULT_OWNER_PIDS_LIMIT)
    } else {
        guardrails.max_pids
    };

    let subject_cap = if ctx.agent_key_id().is_some() {
        "This agent key"
    } else {
        "Your account"
    };
    let subject_lower = if ctx.agent_key_id().is_some() {
        "this agent key"
    } else {
        "your account"
    };

    let readonly_rootfs = if guardrails.require_readonly_rootfs {
        if req.manifest.readonly_rootfs == Some(false) {
            return Err(ApiErr(
                StatusCode::FORBIDDEN,
                format!(
                    "{subject_cap} requires read-only root filesystems (require_readonly_rootfs is enabled)."
                ),
            ));
        }
        true
    } else {
        req.manifest
            .readonly_rootfs
            .or_else(|| existing.as_ref().map(|app| app.readonly_rootfs))
            .unwrap_or(false)
    };

    let egress_disabled = if !guardrails.allow_egress {
        if req.manifest.egress_disabled == Some(false) {
            return Err(ApiErr(
                StatusCode::FORBIDDEN,
                format!(
                    "{subject_cap} is not allowed outbound internet egress (allow_egress is disabled)."
                ),
            ));
        }
        true
    } else {
        req.manifest
            .egress_disabled
            .or_else(|| existing.as_ref().map(|app| app.egress_disabled))
            .unwrap_or(false)
    };

    let persistent_data = req
        .manifest
        .persistent_data
        .or_else(|| existing.as_ref().map(|app| app.persistent_data))
        .unwrap_or(false);
    if persistent_data && !guardrails.allow_persistent_data {
        return Err(ApiErr(
            StatusCode::FORBIDDEN,
            format!(
                "{subject_cap} is not allowed to mount persistent /data volumes (allow_persistent_data is disabled)."
            ),
        ));
    }

    let requested_node = req.node.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let Some(req_node) = requested_node {
        let valid_node = validate_node_name(req_node)?;
        ctx.require_node_access(&valid_node)?;
    }

    let app_id = existing
        .as_ref()
        .map(|e| e.id.clone())
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let map_port_err = |err: PortAllocError| match err {
        PortAllocError::BadRequest(msg) => ApiErr(StatusCode::BAD_REQUEST, msg),
        PortAllocError::Conflict(msg) => ApiErr(StatusCode::CONFLICT, msg),
    };

    let owner_user_id = existing
        .as_ref()
        .map(|e| e.owner_user_id.as_str())
        .unwrap_or_else(|| ctx.user_id());
    let owner_agent_id = match &existing {
        Some(ex) => ex.agent_key_id.as_deref(),
        None => ctx.agent_key_id(),
    };
    let caller_agent_id = ctx.agent_key_id();
    let caller_shared_apps = ctx.shared_apps();
    let existing_port_count = if existing.is_some() {
        state
            .store
            .list_app_route_records(&app_id)?
            .iter()
            .filter(|r| r.kind == RouteKind::Port)
            .count()
    } else {
        0
    };

    // Atomically plan and reserve all exposed ports and wildcard domains across concurrent deploys.
    let (effective_routes, alloc_reservation) = state.inflight_allocations.plan_and_reserve(
        &AllocPlanContext {
            app_id: &app_id,
            app_name: &app_name,
            owner_user_id,
            owner_agent_id,
            caller_agent_id,
            caller_shared_apps: &caller_shared_apps,
            existing_port_count,
        },
        |inflight| {
            let gw = state.store.gateway_settings()?;
            let planned = if let Some(specs) = &req.manifest.routes {
                if specs.len() > MAX_ROUTES_PER_APP {
                    return Err(ApiErr(
                        StatusCode::BAD_REQUEST,
                        format!(
                            "An app may declare at most {MAX_ROUTES_PER_APP} routes (got {}).",
                            specs.len()
                        ),
                    ));
                }
                let mut resolved_specs: Vec<(RouteKind, AppProtocol, u16, u16)> =
                    Vec::with_capacity(specs.len());
                let mut seen_route_keys = HashSet::new();
                let mut port_alloc_items = Vec::new();
                for spec in specs {
                    let cport = validate_port(spec.container_port)?;
                    let proto = spec.protocol;
                    let effective_kind = match spec.kind {
                        Some(RouteKind::Domain) => {
                            if proto != AppProtocol::Http {
                                return Err(ApiErr(
                                    StatusCode::BAD_REQUEST,
                                    "Domain exposure only supports HTTP/WebSocket; omit kind or use 'port' for TCP/UDP.".into(),
                                ));
                            }
                            RouteKind::Domain
                        }
                        Some(RouteKind::Port) => RouteKind::Port,
                        None => {
                            if proto == AppProtocol::Http
                                && spec.public_port == 0
                                && !gw.base_domain.is_empty()
                            {
                                RouteKind::Domain
                            } else {
                                RouteKind::Port
                            }
                        }
                    };
                    if !seen_route_keys.insert((effective_kind, proto, cport)) {
                        return Err(ApiErr(
                            StatusCode::BAD_REQUEST,
                            format!(
                                "Duplicate {:?} route for container port {cport}.",
                                proto
                            ),
                        ));
                    }
                    if effective_kind == RouteKind::Port {
                        if !guardrails.allow_public_ports {
                            return Err(ApiErr(
                                StatusCode::FORBIDDEN,
                                format!(
                                    "{subject_cap} is not allowed to expose public ports (allow_public_ports is disabled)."
                                ),
                            ));
                        }
                        port_alloc_items.push(PortAllocItem {
                            protocol: proto,
                            container_port: cport,
                            requested_port: spec.public_port,
                        });
                    }
                    resolved_specs.push((effective_kind, proto, cport, spec.public_port));
                }

                // Batched 3-phase port allocation: explicit ports -> stable reuse -> lowest free pool port.
                let allocated_ports = state
                    .store
                    .plan_public_ports(
                        &app_id,
                        &port_alloc_items,
                        &state.reserved_ports,
                        inflight.used_ports,
                    )
                    .map_err(map_port_err)?;

                let now = now_iso();
                let mut out = Vec::with_capacity(resolved_specs.len());
                let mut seen_domains = HashSet::new();
                let mut domain_count = 0usize;
                let mut port_cursor = 0usize;
                for (effective_kind, proto, cport, _) in resolved_specs {
                    match effective_kind {
                        RouteKind::Domain => {
                            if gw.base_domain.is_empty() {
                                return Err(ApiErr(
                                    StatusCode::BAD_REQUEST,
                                    "Configure a base domain under Network before deploying HTTP domain routes (or use port mode).".into(),
                                ));
                            }
                            let extra_port = if domain_count == 0 {
                                None
                            } else {
                                Some(cport)
                            };
                            domain_count += 1;
                            let dom = validate_hostname(&format_app_domain(
                                &gw.base_domain,
                                &app_name,
                                extra_port,
                            ))?;
                            if !seen_domains.insert(dom.clone()) {
                                return Err(ApiErr(
                                    StatusCode::BAD_REQUEST,
                                    format!(
                                        "Duplicate HTTP domain route for container port {cport}."
                                    ),
                                ));
                            }
                            if inflight.used_domains.contains(&dom)
                                || state.store.domain_in_use_by_other(&dom, &app_id)?
                            {
                                return Err(ApiErr(
                                    StatusCode::CONFLICT,
                                    format!(
                                        "Domain '{dom}' is already assigned to another app."
                                    ),
                                ));
                            }
                            out.push(AppRouteDbRecord {
                                id: Uuid::new_v4().to_string(),
                                app_id: app_id.clone(),
                                kind: RouteKind::Domain,
                                protocol: AppProtocol::Http,
                                domain: Some(dom),
                                public_port: 0,
                                container_port: cport,
                                created_at: now.clone(),
                            });
                        }
                        RouteKind::Port => {
                            let allocated = allocated_ports[port_cursor];
                            port_cursor += 1;
                            out.push(AppRouteDbRecord {
                                id: Uuid::new_v4().to_string(),
                                app_id: app_id.clone(),
                                kind: RouteKind::Port,
                                protocol: proto,
                                domain: None,
                                public_port: allocated,
                                container_port: cport,
                                created_at: now.clone(),
                            });
                        }
                    }
                }
                out
            } else if let Some(ref ex) = existing {
                let mut current = state.store.list_app_route_records(&app_id)?;
                if current.iter().any(|r| r.kind == RouteKind::Port)
                    && !guardrails.allow_public_ports
                {
                    return Err(ApiErr(
                        StatusCode::FORBIDDEN,
                        format!(
                            "This app exposes public ports, which is disabled for {subject_lower} (allow_public_ports is false)."
                        ),
                    ));
                }
                if req.manifest.port.is_some()
                    && current.len() == 1
                    && current[0].container_port == ex.port
                {
                    current[0].container_port = initial_port;
                }
                current
            } else if !gw.base_domain.is_empty() {
                let dom = validate_hostname(&format_app_domain(&gw.base_domain, &app_name, None))?;
                if inflight.used_domains.contains(&dom)
                    || state.store.domain_in_use_by_other(&dom, &app_id)?
                {
                    return Err(ApiErr(
                        StatusCode::CONFLICT,
                        format!("Domain '{dom}' is already assigned to another app."),
                    ));
                }
                vec![AppRouteDbRecord {
                    id: Uuid::new_v4().to_string(),
                    app_id: app_id.clone(),
                    kind: RouteKind::Domain,
                    protocol: AppProtocol::Http,
                    domain: Some(dom),
                    public_port: 0,
                    container_port: initial_port,
                    created_at: now_iso(),
                }]
            } else if !gw.public_host.is_empty() {
                if !guardrails.allow_public_ports {
                    return Err(ApiErr(
                        StatusCode::FORBIDDEN,
                        format!(
                            "No wildcard base domain is configured on this Hub, and {subject_lower} is not allowed to expose public ports (allow_public_ports is disabled)."
                        ),
                    ));
                }
                let allocated = state
                    .store
                    .allocate_public_port(
                        AppProtocol::Http,
                        &app_id,
                        initial_port,
                        0,
                        &state.reserved_ports,
                        inflight.used_ports,
                    )
                    .map_err(map_port_err)?;
                vec![AppRouteDbRecord {
                    id: Uuid::new_v4().to_string(),
                    app_id: app_id.clone(),
                    kind: RouteKind::Port,
                    protocol: AppProtocol::Http,
                    domain: None,
                    public_port: allocated,
                    container_port: initial_port,
                    created_at: now_iso(),
                }]
            } else {
                return Err(ApiErr(
                    StatusCode::BAD_REQUEST,
                    "Configure a base domain or public host under Network before deploying HTTP apps (or pass `routes: []` for a background worker).".into(),
                ));
            };

            let new_port_count = planned.iter().filter(|r| r.kind == RouteKind::Port).count();
            if new_port_count > 0 {
                if !guardrails.allow_public_ports {
                    return Err(ApiErr(
                        StatusCode::FORBIDDEN,
                        format!(
                            "{subject_cap} is not allowed to expose public ports (allow_public_ports is disabled)."
                        ),
                    ));
                }
                if new_port_count > existing_port_count {
                    // Enforce cumulative per-User public-port ceiling for all non-admin principals
                    // (both direct UserSession and Harness Keys owned by a non-admin User);
                    // only Hub Admin sessions are exempt.
                    if !ctx.owner_is_admin() {
                        let user_ports = state.store.count_user_public_ports(
                            owner_user_id,
                            existing.as_ref().map(|e| e.id.as_str()),
                        )?;
                        let user_projected = user_ports
                            .saturating_add(inflight.owner_user_ports)
                            .saturating_add(new_port_count);
                        if user_projected > MAX_PUBLIC_PORTS_PER_KEY {
                            return Err(ApiErr(
                                StatusCode::FORBIDDEN,
                                format!(
                                    "User public port limit exceeded ({user_projected}/{MAX_PUBLIC_PORTS_PER_KEY})."
                                ),
                            ));
                        }
                    }
                    // Also enforce per-key public-port cap (covers Admin-owned keys & shared apps).
                    if let Some(caller_aid) = caller_agent_id {
                        let (_, accessible_ports) = state.store.accessible_resource_usage(
                            caller_aid,
                            &caller_shared_apps,
                            existing.as_ref().map(|e| e.id.as_str()),
                        )?;
                        let caller_projected = accessible_ports
                            .saturating_add(inflight.caller_agent_ports)
                            .saturating_add(new_port_count);
                        if caller_projected > MAX_PUBLIC_PORTS_PER_KEY {
                            return Err(ApiErr(
                                StatusCode::FORBIDDEN,
                                format!(
                                    "Public port limit exceeded ({caller_projected}/{MAX_PUBLIC_PORTS_PER_KEY} for this agent key)."
                                ),
                            ));
                        }
                        if let Some(owner_aid) = owner_agent_id {
                            if owner_aid != caller_aid {
                                let owner_ports = state.store.count_agent_public_ports(
                                    owner_aid,
                                    existing.as_ref().map(|e| e.id.as_str()),
                                )?;
                                let owner_projected = owner_ports
                                    .saturating_add(inflight.owner_agent_ports)
                                    .saturating_add(new_port_count);
                                if owner_projected > MAX_PUBLIC_PORTS_PER_KEY {
                                    return Err(ApiErr(
                                        StatusCode::FORBIDDEN,
                                        format!(
                                            "Owning agent key's public port limit exceeded ({owner_projected}/{MAX_PUBLIC_PORTS_PER_KEY})."
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                }
            }

            Ok(planned)
        },
    )?;

    // Prefer first HTTP > first TCP > first route for default PORT and healthcheck inference
    // so mixed UDP+HTTP/TCP apps automatically healthcheck their stream endpoint.
    let health_route = effective_routes
        .iter()
        .find(|r| r.protocol == AppProtocol::Http)
        .or_else(|| {
            effective_routes
                .iter()
                .find(|r| r.protocol == AppProtocol::Tcp)
        })
        .or_else(|| effective_routes.first());
    let port = if req.manifest.port.is_some() {
        initial_port
    } else {
        health_route
            .map(|r| r.container_port)
            .unwrap_or(initial_port)
    };
    let default_health_mode = match health_route.map(|r| r.protocol) {
        Some(AppProtocol::Udp) => HealthMode::None,
        Some(AppProtocol::Tcp) => HealthMode::Tcp,
        Some(AppProtocol::Http) => HealthMode::Http,
        None => {
            if req.manifest.port.is_some() {
                HealthMode::Http
            } else {
                HealthMode::None
            }
        }
    };
    let health_mode = req
        .manifest
        .health_mode
        .or_else(|| {
            if req.manifest.routes.is_some() {
                None
            } else {
                existing.as_ref().map(|app| app.health_mode)
            }
        })
        .unwrap_or(default_health_mode);
    let health_path = match health_mode {
        HealthMode::Http => match req.manifest.health_path.as_deref() {
            Some(path) => validate_health_path(path)?,
            None => existing
                .as_ref()
                .map(|app| app.health_path.clone())
                .filter(|path| !path.is_empty())
                .unwrap_or_else(|| "/".to_string()),
        },
        HealthMode::Tcp | HealthMode::None => String::new(),
    };
    let allowed_ports = routing_from_records(&effective_routes);

    let quota_reservation =
        validate_and_reserve_guardrails(state, &ctx, existing.as_ref(), mem_mb, cpus)?;
    let node = select_node_for_deploy(
        state,
        &ctx,
        requested_node,
        existing.as_ref(),
        &clean_image,
        local_manifest.as_ref(),
    )
    .await?;

    // Atomically re-verify manifest + blob existence and register the in-flight pin inside
    // `gc_mutex` so concurrent LRU GC cannot evict the image between check and pin.
    let image_pin_guard: Option<ImagePinGuard> = if let Some(ref manifest) = local_manifest {
        let _gc_guard = state.gc_mutex.lock().unwrap();
        let fresh = state
            .store
            .get_image_manifest(&manifest.digest)?
            .ok_or_else(|| {
                ApiErr(
                    StatusCode::CONFLICT,
                    format!(
                        "Uploaded image '{}' was evicted from Hub cache. Re-push it with `berth push` or `berth deploy --local`.",
                        manifest.image_ref()
                    ),
                )
            })?;
        let blob_digests = fresh.all_blob_digests();
        let all_on_disk = blob_digests.iter().all(|d| {
            blob_file_path(&state.blobs_dir, d)
                .map(|p| p.is_file())
                .unwrap_or(false)
        });
        if !all_on_disk {
            return Err(ApiErr(
                StatusCode::CONFLICT,
                format!(
                    "One or more blobs for '{}' were evicted from Hub cache. Re-push it with `berth push` or `berth deploy --local`.",
                    fresh.image_ref()
                ),
            ));
        }
        let _ = state.store.touch_image_manifest_and_blobs(&fresh.digest);
        Some(
            state
                .in_flight_image_pins
                .pin(node.id.clone(), fresh.digest, blob_digests),
        )
    } else {
        None
    };

    let release_id = new_release_id();
    let previous_release_id = existing.as_ref().and_then(|e| e.active_release.clone());
    let env_map = if existing.is_some() {
        state.store.get_decrypted_env(&app_id)?
    } else {
        BTreeMap::new()
    };
    let all_releases = if existing.is_some() {
        state.store.list_releases(&app_id)?
    } else {
        Vec::new()
    };
    let previous_image_tag = previous_release_id.as_deref().and_then(|prev_id| {
        all_releases
            .iter()
            .find(|r| r.id == prev_id && !r.image_tag.is_empty())
            .map(|r| r.image_tag.clone())
    });
    // `all_releases` is ordered newest-first; deduplicate newest-first then reverse to chronological
    // (oldest -> newest) so reused/rolled-back tags retain their newest recency slot.
    let mut known_image_tags = Vec::new();
    let mut seen_tags = HashSet::new();
    for rel in &all_releases {
        if !rel.image_tag.is_empty() && seen_tags.insert(rel.image_tag.clone()) {
            known_image_tags.push(rel.image_tag.clone());
        }
    }
    known_image_tags.reverse();

    let spec = ContainerSpec {
        app_id: app_id.clone(),
        app_name: app_name.clone(),
        release_id: release_id.clone(),
        port,
        allowed_ports,
        health_mode,
        health_path: health_path.clone(),
        health_timeout,
        memory_mb: mem_mb,
        cpus,
        pids_limit,
        readonly_rootfs,
        egress_disabled,
        persistent_data,
        env: env_map,
    };

    let (ev_tx, ev_rx) = mpsc::unbounded_channel::<StreamEvent>();
    let state_bg = state.clone();

    tokio::spawn(async move {
        let _image_pin_guard = image_pin_guard;
        let _alloc_guard = alloc_reservation;
        let _quota_guard = quota_reservation;
        let _guard = app_guard;
        let deploy_started = Instant::now();
        let (log_tx, mut log_rx) = mpsc::unbounded_channel::<String>();

        let log_buf = Arc::new(StdMutex::new(String::new()));
        let log_buf_bg = log_buf.clone();
        let fwd_tx = ev_tx.clone();
        let state_ev = state_bg.clone();
        let app_ev_name = app_name.clone();
        let rel_ev_id = release_id.clone();
        let node_ev_name = node.name.clone();
        let event_owner_user_id = match &existing {
            Some(ex) => ex.owner_user_id.clone(),
            None => ctx.user_id().to_string(),
        };
        let event_owner_user_for_fwd = event_owner_user_id.clone();
        let event_owner_key_id = match &existing {
            Some(ex) => ex.agent_key_id.clone(),
            None => ctx.agent_key_id().map(ToString::to_string),
        };
        let event_owner_for_fwd = event_owner_key_id.clone();

        state_ev.emit_app(
            LiveEvent::DeployProgress {
                app_name: app_ev_name.clone(),
                release_id: rel_ev_id.clone(),
                stage: "pulling".into(),
                line: format!("Starting deployment of {app_ev_name} ({rel_ev_id})"),
            },
            app_ev_name.clone(),
            node_ev_name.clone(),
            event_owner_user_for_fwd.clone(),
            event_owner_for_fwd.clone(),
            Vec::new(),
        );

        let fwd = tokio::spawn(async move {
            let mut last_stage = "pulling";
            let mut last_emit = Instant::now();
            while let Some(line) = log_rx.recv().await {
                if let Ok(mut b) = log_buf_bg.lock() {
                    if b.len() < 128 * 1024 {
                        b.push_str(&line);
                        b.push('\n');
                    }
                }
                let stage = if line.contains("Health check") {
                    "healthcheck"
                } else if line.contains("Starting hardened") {
                    "starting"
                } else if line.contains("Pulling") || line.contains("Importing") {
                    "pulling"
                } else {
                    last_stage
                };
                if stage != last_stage || last_emit.elapsed() >= DEPLOY_PROGRESS_MIN_INTERVAL {
                    last_stage = stage;
                    last_emit = Instant::now();
                    state_ev.emit_app(
                        LiveEvent::DeployProgress {
                            app_name: app_ev_name.clone(),
                            release_id: rel_ev_id.clone(),
                            stage: stage.into(),
                            line: line.clone(),
                        },
                        app_ev_name.clone(),
                        node_ev_name.clone(),
                        event_owner_user_for_fwd.clone(),
                        event_owner_for_fwd.clone(),
                        Vec::new(),
                    );
                }
                let _ = fwd_tx.send(StreamEvent::Log { line });
            }
        });

        let cmd = NodeCommand::Deploy {
            spec: spec.clone(),
            image: clean_image.clone(),
            previous_release_id: previous_release_id.clone(),
            previous_image_tag,
            keep_releases: state_bg.keep_releases,
            known_image_tags,
        };

        let outcome = state_bg.hub.execute(&node.id, cmd, log_tx).await;
        let _ = fwd.await;
        let duration_ms = deploy_started.elapsed().as_millis() as u64;
        let collected_log = log_buf.lock().map(|b| b.clone()).unwrap_or_default();

        match outcome {
            Ok(NodeCommandResult::Deployed {
                image_tag,
                container_ip,
                health_ms,
                pruned_image_tags,
            }) => {
                let now = now_iso();
                // Ownership (`owner_user_id` and `agent_key_id`) is immutable once an app is created.
                let immutable_owner_user_id = event_owner_user_id.clone();
                let immutable_owner_key_id = event_owner_key_id.clone();
                let db_rec = AppDbRecord {
                    id: app_id.clone(),
                    name: app_name.clone(),
                    owner_user_id: immutable_owner_user_id.clone(),
                    agent_key_id: immutable_owner_key_id.clone(),
                    deployed_by: ctx.deployed_by_label(),
                    node_id: node.id.clone(),
                    status: "running".to_string(),
                    active_release: Some(release_id.clone()),
                    previous_release: previous_release_id.clone(),
                    port,
                    health_mode,
                    health_path,
                    health_timeout,
                    memory_mb: mem_mb,
                    cpus,
                    pids_limit,
                    readonly_rootfs,
                    egress_disabled,
                    persistent_data,
                    upstream_ip: Some(container_ip),
                    created_at: existing
                        .as_ref()
                        .map(|e| e.created_at.clone())
                        .unwrap_or_else(|| now.clone()),
                    updated_at: now.clone(),
                };

                let rel_view = ReleaseView {
                    id: release_id.clone(),
                    app_id: app_id.clone(),
                    kind: "deploy".to_string(),
                    image: clean_image,
                    image_tag: image_tag.clone(),
                    status: "active".to_string(),
                    image_cached: true,
                    duration_ms,
                    deploy_log: collected_log,
                    created_at: now,
                };

                // Atomically re-verify live target node, principal validity, access, guardrails,
                // and aggregate quotas with DB persistence so concurrent renames or tightened limits
                // cannot race past authorization.
                let commit_result: Result<String, String> = {
                    let _commit_lock = state_bg.commit_mutex.lock().unwrap();
                    match reverify_principal_before_commit(
                        &state_bg.store,
                        &ctx,
                        &CommitVerifyContext {
                            node_id: &node.id,
                            app_name: &app_name,
                            existing_owner_user_id: &immutable_owner_user_id,
                            existing_owner_key_id: existing
                                .as_ref()
                                .and_then(|e| e.agent_key_id.as_deref()),
                            existing_memory_mb: existing.as_ref().map(|e| e.memory_mb).unwrap_or(0),
                            existing_port_count,
                            is_new: existing.is_none(),
                            db_rec: &db_rec,
                            routes: &effective_routes,
                        },
                    ) {
                        Err((_, reason)) => Err(reason),
                        Ok(live_node_name) => {
                            if let Err(e) =
                                state_bg
                                    .store
                                    .commit_deploy(&db_rec, &effective_routes, &rel_view)
                            {
                                Err(format!("Failed to persist deployment: {e}"))
                            } else {
                                Ok(live_node_name)
                            }
                        }
                    }
                };
                let live_node_name = match commit_result {
                    Ok(name) => name,
                    Err(message) => {
                        let abort_node_name = state_bg
                            .store
                            .get_node_by_id(&node.id)
                            .ok()
                            .flatten()
                            .map(|n| n.name)
                            .unwrap_or_else(|| node.name.clone());
                        cleanup_aborted_release(
                            &state_bg,
                            &node.id,
                            &abort_node_name,
                            existing.as_ref(),
                            &app_id,
                            &app_name,
                            &release_id,
                            image_tag,
                        )
                        .await;
                        state_bg.emit_app(
                            LiveEvent::DeployProgress {
                                app_name: app_name.clone(),
                                release_id: release_id.clone(),
                                stage: "failed".into(),
                                line: message.clone(),
                            },
                            app_name.clone(),
                            abort_node_name,
                            immutable_owner_user_id,
                            immutable_owner_key_id,
                            Vec::new(),
                        );
                        let _ = ev_tx.send(StreamEvent::Error { message });
                        return;
                    }
                };
                if !pruned_image_tags.is_empty() {
                    let _ = state_bg
                        .store
                        .mark_image_tags_pruned(&app_id, &pruned_image_tags);
                }
                drop(_alloc_guard);
                drop(_quota_guard);
                state_bg.refresh_domain_routes();
                sync_node_routes(&state_bg, &node.id).await;
                state_bg.store.record_audit(
                    &ctx.actor_label(),
                    "app.deploy",
                    &app_name,
                    &format!(
                        "server={} release={} health={}ms",
                        live_node_name, release_id, health_ms
                    ),
                    &ctx.remote_ip,
                );
                state_bg.clear_metric(&app_name);
                state_bg.notify_port_gateways();
                state_bg.emit_admin(LiveEvent::GatewayUpdated);
                state_bg.emit_app(
                    LiveEvent::AppUpdated {
                        app_name: app_name.clone(),
                        status: "running".into(),
                    },
                    app_name.clone(),
                    live_node_name,
                    immutable_owner_user_id,
                    immutable_owner_key_id,
                    Vec::new(),
                );
                match state_bg.store.get_app_view(&app_name) {
                    Ok(Some(app_view)) => {
                        let _ = ev_tx.send(StreamEvent::Done {
                            app: Box::new(state_bg.enrich_app(app_view)),
                            release: rel_view,
                        });
                    }
                    Ok(None) => {
                        let _ = ev_tx.send(StreamEvent::Error {
                            message: "Deployment committed, but app view lookup returned empty."
                                .into(),
                        });
                    }
                    Err(e) => {
                        let _ = ev_tx.send(StreamEvent::Error {
                            message: format!(
                                "Deployment committed, but app view lookup failed: {e}"
                            ),
                        });
                    }
                }
            }
            other => {
                let message = match other {
                    Ok(NodeCommandResult::Error { message })
                    | Ok(NodeCommandResult::ImageNotFound { message }) => message,
                    Ok(_) => "Unexpected server response".into(),
                    Err(e) => format!("{e:#}"),
                };
                if existing.is_some() {
                    let _ = state_bg.store.record_release(&ReleaseView {
                        id: release_id.clone(),
                        app_id: app_id.clone(),
                        kind: "deploy".to_string(),
                        image: clean_image,
                        image_tag: String::new(),
                        status: "failed".to_string(),
                        image_cached: false,
                        duration_ms,
                        deploy_log: format!("{collected_log}\nERROR: {message}\n"),
                        created_at: now_iso(),
                    });
                }
                state_bg.emit_app(
                    LiveEvent::DeployProgress {
                        app_name: app_name.clone(),
                        release_id,
                        stage: "failed".into(),
                        line: message.clone(),
                    },
                    app_name.clone(),
                    node.name.clone(),
                    event_owner_user_id,
                    event_owner_key_id,
                    Vec::new(),
                );
                let _ = ev_tx.send(StreamEvent::Error { message });
            }
        }
    });

    Ok(ev_rx)
}

pub async fn deploy_and_collect(
    state: &AppState,
    ctx: &AuthContext,
    app_name: &str,
    req: DeployRequest,
) -> Result<(AppView, ReleaseView, Vec<String>), String> {
    let mut rx = start_deploy_stream(state, ctx.clone(), app_name, req)
        .await
        .map_err(|e| e.1)?;
    let mut logs: VecDeque<String> = VecDeque::new();
    let mut total_bytes = 0usize;
    let mut truncated = false;

    while let Some(ev) = rx.recv().await {
        match ev {
            StreamEvent::Log { line } => {
                total_bytes += line.len() + 1;
                logs.push_back(line);
                while logs.len() > MAX_COLLECTED_LOG_LINES || total_bytes > MAX_COLLECTED_LOG_BYTES
                {
                    if let Some(removed) = logs.pop_front() {
                        total_bytes = total_bytes.saturating_sub(removed.len() + 1);
                        truncated = true;
                    } else {
                        break;
                    }
                }
            }
            StreamEvent::Done { app, release } => {
                let mut out: Vec<String> = logs.into_iter().collect();
                if truncated {
                    out.insert(0, "... (earlier log lines truncated)".into());
                }
                return Ok((*app, release, out));
            }
            StreamEvent::Error { message } => {
                let mut out: Vec<String> = logs.into_iter().collect();
                if truncated {
                    out.insert(0, "... (earlier log lines truncated)".into());
                }
                return Err(format!(
                    "{message}\n\nDeploy & healthcheck transcript:\n{}",
                    out.join("\n")
                ));
            }
        }
    }
    let out: Vec<String> = logs.into_iter().collect();
    Err(format!(
        "Deploy stream ended unexpectedly.\n{}",
        out.join("\n")
    ))
}

pub async fn deploy_app(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<DeployRequest>,
) -> ApiResult<Response<Body>> {
    let ctx = state.authenticate(&method, &headers)?;
    let ev_rx = start_deploy_stream(&state, ctx, &name, req).await?;
    let stream = UnboundedReceiverStream::new(ev_rx).filter_map(|ev| {
        let out = serde_json::to_string(&ev)
            .ok()
            .map(|js| Ok::<String, Infallible>(format!("{js}\n")));
        std::future::ready(out)
    });
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-ndjson")
        .header(header::CACHE_CONTROL, "no-store, no-cache")
        .body(Body::from_stream(stream))
        .unwrap())
}

pub async fn list_releases(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_access(AccessLevel::Read)?;
    let app_name = validate_app_name(&name)?;
    let app = state.store.get_app_by_name(&app_name)?.ok_or_else(|| {
        ApiErr(
            StatusCode::NOT_FOUND,
            format!("App '{app_name}' not found."),
        )
    })?;
    require_app_and_node_access(&state.store, &ctx, &app)?;
    Ok(Json(state.store.list_releases(&app.id)?))
}

/// Caller MUST already hold `state.lock_app(&app.name)` before calling this function.
async fn activate_existing_release_locked(
    state: &AppState,
    ctx: &AuthContext,
    app: &AppDbRecord,
    target_rel: &ReleaseView,
    audit_action: &str,
) -> ApiResult<AppView> {
    if target_rel.status == "failed" || target_rel.image_tag.is_empty() {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            format!(
                "Release '{}' failed or has no container image to activate.",
                target_rel.id
            ),
        ));
    }
    if !target_rel.image_cached {
        return Err(ApiErr(
            StatusCode::CONFLICT,
            format!(
                "Release '{}' local image was pruned on the node. Redeploy '{}' to restore this version.",
                target_rel.id, target_rel.image
            ),
        ));
    }

    let route_records = state.store.list_app_route_records(&app.id)?;
    verify_guardrails_for_activation(&state.store, ctx, app, &route_records)?;

    let env_map = state.store.get_decrypted_env(&app.id)?;
    let allowed_ports = routing_from_records(&route_records);
    let node_name = state
        .store
        .get_node_by_id(&app.node_id)?
        .map(|n| n.name)
        .unwrap_or_default();
    let current_active_image_tag = app
        .active_release
        .as_deref()
        .and_then(|id| state.store.get_release(&app.id, id).ok().flatten())
        .map(|r| r.image_tag)
        .unwrap_or_default();

    let new_release = new_release_id();
    let spec = ContainerSpec {
        app_id: app.id.clone(),
        app_name: app.name.clone(),
        release_id: new_release.clone(),
        port: app.port,
        allowed_ports,
        health_mode: app.health_mode,
        health_path: app.health_path.clone(),
        health_timeout: app.health_timeout,
        memory_mb: app.memory_mb,
        cpus: app.cpus,
        pids_limit: app.pids_limit,
        readonly_rootfs: app.readonly_rootfs,
        egress_disabled: app.egress_disabled,
        persistent_data: app.persistent_data,
        env: env_map,
    };

    let (log_tx, _log_rx) = mpsc::unbounded_channel();
    let outcome = state
        .hub
        .execute(
            &app.node_id,
            NodeCommand::ActivateRelease {
                spec,
                source_image: target_rel.image.clone(),
                image_tag: target_rel.image_tag.clone(),
                previous_release_id: app.active_release.clone(),
            },
            log_tx,
        )
        .await
        .map_err(|e| ApiErr(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;

    match outcome {
        NodeCommandResult::Deployed {
            image_tag: img,
            container_ip,
            ..
        } => {
            let mut updated = app.clone();
            // Only advance `previous_release` when the activated image actually changed so
            // restarts and env-var restarts never clobber one-click rollback history.
            if !target_rel.image_tag.is_empty() && target_rel.image_tag != current_active_image_tag
            {
                updated.previous_release = app.active_release.clone();
            }
            updated.active_release = Some(new_release.clone());
            updated.status = "running".into();
            updated.upstream_ip = Some(container_ip);
            updated.updated_at = now_iso();
            let rel_view = ReleaseView {
                id: new_release.clone(),
                app_id: app.id.clone(),
                kind: audit_action.into(),
                image: target_rel.image.clone(),
                image_tag: img,
                status: "active".into(),
                image_cached: true,
                duration_ms: 0,
                deploy_log: format!(
                    "Activated existing release image from {} ({})\n",
                    target_rel.id, target_rel.image
                ),
                created_at: updated.updated_at.clone(),
            };
            let existing_ports = route_records
                .iter()
                .filter(|r| r.kind == RouteKind::Port)
                .count();
            let commit_result: Result<String, ApiErr> = {
                let _commit_lock = state.commit_mutex.lock().unwrap();
                match reverify_principal_before_commit(
                    &state.store,
                    ctx,
                    &CommitVerifyContext {
                        node_id: &app.node_id,
                        app_name: &app.name,
                        existing_owner_user_id: &app.owner_user_id,
                        existing_owner_key_id: app.agent_key_id.as_deref(),
                        existing_memory_mb: app.memory_mb,
                        existing_port_count: existing_ports,
                        is_new: false,
                        db_rec: app,
                        routes: &route_records,
                    },
                ) {
                    Err((code, reason)) => Err(ApiErr(code, reason)),
                    Ok(live_node_name) => {
                        if let Err(e) = state.store.commit_release_activation(&updated, &rel_view) {
                            Err(e.into())
                        } else {
                            Ok(live_node_name)
                        }
                    }
                }
            };
            let live_node_name = match commit_result {
                Ok(name) => name,
                Err(err) => {
                    let abort_node_name = state
                        .store
                        .get_node_by_id(&app.node_id)
                        .ok()
                        .flatten()
                        .map(|n| n.name)
                        .unwrap_or(node_name);
                    // Do not pass `img` (an existing release image tag still referenced by `target_rel`)
                    // for deletion; only remove the newly created candidate container.
                    cleanup_aborted_release(
                        state,
                        &app.node_id,
                        &abort_node_name,
                        Some(app),
                        &app.id,
                        &app.name,
                        &new_release,
                        String::new(),
                    )
                    .await;
                    return Err(err);
                }
            };
            state.refresh_domain_routes();
            sync_node_routes(state, &app.node_id).await;
            state.clear_metric(&app.name);
            state.notify_port_gateways();
            state.emit_admin(LiveEvent::GatewayUpdated);
            state.emit_app(
                LiveEvent::AppUpdated {
                    app_name: app.name.clone(),
                    status: "running".into(),
                },
                app.name.clone(),
                live_node_name,
                app.owner_user_id.clone(),
                app.agent_key_id.clone(),
                Vec::new(),
            );
            state.store.record_audit(
                &ctx.actor_label(),
                audit_action,
                &app.name,
                &format!("target={} new_release={new_release}", target_rel.id),
                &ctx.remote_ip,
            );
            state
                .store
                .get_app_view(&app.name)?
                .map(|v| state.enrich_app(v))
                .ok_or_else(|| {
                    ApiErr(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "App lookup failed".into(),
                    )
                })
        }
        NodeCommandResult::ImageNotFound { message } => {
            if !target_rel.image_tag.is_empty() {
                let _ = state
                    .store
                    .mark_image_tags_pruned(&app.id, std::slice::from_ref(&target_rel.image_tag));
            }
            let _ = state
                .store
                .mark_release_image_uncached(&app.id, &target_rel.id);
            Err(ApiErr(
                StatusCode::CONFLICT,
                format!(
                    "{message} Redeploy '{}' to restore this version.",
                    target_rel.image
                ),
            ))
        }
        NodeCommandResult::Error { message } => Err(ApiErr(StatusCode::BAD_GATEWAY, message)),
        _ => Err(ApiErr(
            StatusCode::BAD_GATEWAY,
            "Unexpected server response".into(),
        )),
    }
}

pub async fn rollback_app_core(
    state: &AppState,
    ctx: &AuthContext,
    raw_name: &str,
    release_id: Option<String>,
) -> ApiResult<AppView> {
    ctx.require_access(AccessLevel::Full)?;
    let app_name = validate_app_name(raw_name)?;
    let lock = state.lock_app(&app_name).await;
    let _guard = lock.lock().await;

    let app = state.store.get_app_by_name(&app_name)?.ok_or_else(|| {
        ApiErr(
            StatusCode::NOT_FOUND,
            format!("App '{app_name}' not found."),
        )
    })?;
    require_app_and_node_access(&state.store, ctx, &app)?;

    let requested_id = release_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let rel = if let Some(target_rel_id) = requested_id {
        state
            .store
            .get_release(&app.id, &target_rel_id)?
            .ok_or_else(|| {
                ApiErr(
                    StatusCode::NOT_FOUND,
                    format!("Release '{target_rel_id}' not found."),
                )
            })?
    } else {
        let current_active_tag = app
            .active_release
            .as_deref()
            .and_then(|id| state.store.get_release(&app.id, id).ok().flatten())
            .map(|r| r.image_tag)
            .unwrap_or_default();
        let prev_candidate = app
            .previous_release
            .as_deref()
            .and_then(|id| state.store.get_release(&app.id, id).ok().flatten())
            .filter(|r| {
                r.status != "failed"
                    && !r.image_tag.is_empty()
                    && r.image_cached
                    && r.image_tag != current_active_tag
            });
        match prev_candidate {
            Some(r) => r,
            None => state
                .store
                .list_releases(&app.id)?
                .into_iter()
                .find(|r| {
                    r.status != "failed"
                        && !r.image_tag.is_empty()
                        && r.image_cached
                        && r.image_tag != current_active_tag
                })
                .ok_or_else(|| {
                    ApiErr(
                        StatusCode::BAD_REQUEST,
                        "No cached previous release available to roll back to.".into(),
                    )
                })?,
        }
    };

    activate_existing_release_locked(state, ctx, &app, &rel, "app.rollback").await
}

pub async fn rollback_app(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<RollbackRequest>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    Ok(Json(
        rollback_app_core(&state, &ctx, &name, req.release_id).await?,
    ))
}

pub async fn restart_app_core(
    state: &AppState,
    ctx: &AuthContext,
    raw_name: &str,
) -> ApiResult<AppView> {
    ctx.require_access(AccessLevel::Full)?;
    let app_name = validate_app_name(raw_name)?;
    let lock = state.lock_app(&app_name).await;
    let _guard = lock.lock().await;

    let app = state.store.get_app_by_name(&app_name)?.ok_or_else(|| {
        ApiErr(
            StatusCode::NOT_FOUND,
            format!("App '{app_name}' not found."),
        )
    })?;
    require_app_and_node_access(&state.store, ctx, &app)?;

    let active_id = app
        .active_release
        .clone()
        .ok_or_else(|| ApiErr(StatusCode::BAD_REQUEST, "App has no active release.".into()))?;
    let rel = state
        .store
        .get_release(&app.id, &active_id)?
        .ok_or_else(|| {
            ApiErr(
                StatusCode::NOT_FOUND,
                "Active release record missing.".into(),
            )
        })?;

    activate_existing_release_locked(state, ctx, &app, &rel, "app.restart").await
}

pub async fn restart_app(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    Ok(Json(restart_app_core(&state, &ctx, &name).await?))
}

pub async fn start_app(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<impl IntoResponse> {
    restart_app(State(state), method, headers, Path(name)).await
}

pub async fn stop_app_core(
    state: &AppState,
    ctx: &AuthContext,
    raw_name: &str,
) -> ApiResult<Option<AppView>> {
    ctx.require_access(AccessLevel::Full)?;
    let app_name = validate_app_name(raw_name)?;
    let lock = state.lock_app(&app_name).await;
    let _guard = lock.lock().await;

    let mut app = state.store.get_app_by_name(&app_name)?.ok_or_else(|| {
        ApiErr(
            StatusCode::NOT_FOUND,
            format!("App '{app_name}' not found."),
        )
    })?;
    require_app_and_node_access(&state.store, ctx, &app)?;
    let node_name = state
        .store
        .get_node_by_id(&app.node_id)?
        .map(|n| n.name)
        .unwrap_or_default();

    let (log_tx, _) = mpsc::unbounded_channel();
    let outcome = state
        .hub
        .execute(
            &app.node_id,
            NodeCommand::Stop {
                app_id: app.id.clone(),
                app_name: app.name.clone(),
                release_id: app.active_release.clone(),
            },
            log_tx,
        )
        .await
        .map_err(|e| ApiErr(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;
    match outcome {
        NodeCommandResult::Stopped => {}
        NodeCommandResult::Error { message } => {
            return Err(ApiErr(StatusCode::BAD_GATEWAY, message))
        }
        _ => {
            return Err(ApiErr(
                StatusCode::BAD_GATEWAY,
                "Unexpected server response while stopping the app.".into(),
            ))
        }
    }

    app.status = "stopped".into();
    app.upstream_ip = None;
    app.updated_at = now_iso();
    state.store.upsert_app(&app)?;
    state.refresh_domain_routes();
    sync_node_routes(state, &app.node_id).await;
    state.store.record_audit(
        &ctx.actor_label(),
        "app.stop",
        &app_name,
        "stopped",
        &ctx.remote_ip,
    );
    state.clear_metric(&app_name);
    state.notify_port_gateways();
    state.emit_admin(LiveEvent::GatewayUpdated);
    state.emit_app(
        LiveEvent::AppUpdated {
            app_name: app_name.clone(),
            status: "stopped".into(),
        },
        app_name.clone(),
        node_name,
        app.owner_user_id.clone(),
        app.agent_key_id.clone(),
        Vec::new(),
    );
    Ok(state
        .store
        .get_app_view(&app_name)?
        .map(|v| state.enrich_app(v)))
}

pub async fn stop_app(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    Ok(Json(stop_app_core(&state, &ctx, &name).await?))
}

pub async fn remove_app_core(
    state: &AppState,
    ctx: &AuthContext,
    raw_name: &str,
    purge_data: bool,
) -> ApiResult<()> {
    ctx.require_access(AccessLevel::Full)?;
    let app_name = validate_app_name(raw_name)?;
    let lock = state.lock_app(&app_name).await;
    let guard = lock.lock().await;

    let app = state.store.get_app_by_name(&app_name)?.ok_or_else(|| {
        ApiErr(
            StatusCode::NOT_FOUND,
            format!("App '{app_name}' not found."),
        )
    })?;
    require_app_and_node_access(&state.store, ctx, &app)?;
    let node_name = state
        .store
        .get_node_by_id(&app.node_id)?
        .map(|n| n.name)
        .unwrap_or_default();

    let releases = state.store.list_releases(&app.id)?;
    let release_ids: Vec<String> = releases.iter().map(|r| r.id.clone()).collect();
    let mut image_tags = Vec::new();
    let mut seen_tags = HashSet::new();
    for rel in &releases {
        if !rel.image_tag.is_empty() && seen_tags.insert(rel.image_tag.clone()) {
            image_tags.push(rel.image_tag.clone());
        }
    }

    let node_online = state.hub.is_online(&app.node_id).await;
    if node_online {
        let (log_tx, _) = mpsc::unbounded_channel();
        let outcome = state
            .hub
            .execute(
                &app.node_id,
                NodeCommand::Remove {
                    app_id: app.id.clone(),
                    app_name: app.name.clone(),
                    release_ids: release_ids.clone(),
                    image_tags: image_tags.clone(),
                    purge_data,
                },
                log_tx,
            )
            .await
            .map_err(|e| ApiErr(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;
        match outcome {
            NodeCommandResult::Removed => {}
            NodeCommandResult::Error { message } => {
                return Err(ApiErr(StatusCode::BAD_GATEWAY, message))
            }
            _ => {
                return Err(ApiErr(
                    StatusCode::BAD_GATEWAY,
                    "Unexpected server response while removing the app.".into(),
                ))
            }
        }
    }

    let deleted_shared_agent_ids = {
        let _commit_guard = state.commit_mutex.lock().unwrap();
        state
            .store
            .delete_app(&app.id, !node_online && purge_data)?
    };
    state.notify_auth_changed();
    state.refresh_domain_routes();
    if node_online {
        sync_node_routes(state, &app.node_id).await;
    } else if state.hub.is_online(&app.node_id).await {
        // Reconnect race guard: node came online between initial online check and DB deletion.
        let (log_tx, _) = mpsc::unbounded_channel();
        if let Ok(NodeCommandResult::Removed) = state
            .hub
            .execute(
                &app.node_id,
                NodeCommand::Remove {
                    app_id: app.id.clone(),
                    app_name: app.name.clone(),
                    release_ids,
                    image_tags,
                    purge_data,
                },
                log_tx,
            )
            .await
        {
            if purge_data {
                let _ = state
                    .store
                    .clear_pending_volume_purges(&app.node_id, std::slice::from_ref(&app.id));
            }
        }
        sync_node_routes(state, &app.node_id).await;
    }
    let detail = if node_online {
        format!("purge_data={purge_data}")
    } else {
        format!("purge_data={purge_data} node_offline=true")
    };
    state.store.record_audit(
        &ctx.actor_label(),
        "app.remove",
        &app_name,
        &detail,
        &ctx.remote_ip,
    );
    state.clear_metric(&app_name);
    state.notify_port_gateways();
    state.emit_admin(LiveEvent::GatewayUpdated);
    state.emit_app(
        LiveEvent::AppUpdated {
            app_name: app_name.clone(),
            status: "removed".into(),
        },
        app_name.clone(),
        node_name,
        app.owner_user_id.clone(),
        app.agent_key_id.clone(),
        deleted_shared_agent_ids,
    );
    drop(guard);
    drop(lock);
    Ok(())
}

pub async fn remove_app(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path(name): Path<String>,
    req_opt: Option<Json<RemoveAppRequest>>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    let purge_data = req_opt.map(|j| j.0.purge_data).unwrap_or(false);
    remove_app_core(&state, &ctx, &name, purge_data).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct LogsQuery {
    #[serde(default = "default_tail")]
    tail: u32,
    #[serde(default)]
    follow: bool,
}

fn default_tail() -> u32 {
    100
}

pub async fn fetch_app_logs_once(
    state: &AppState,
    ctx: &AuthContext,
    raw_name: &str,
    tail: u32,
) -> ApiResult<Vec<String>> {
    ctx.require_access(AccessLevel::Read)?;
    let app_name = validate_app_name(raw_name)?;
    let app = state.store.get_app_by_name(&app_name)?.ok_or_else(|| {
        ApiErr(
            StatusCode::NOT_FOUND,
            format!("App '{app_name}' not found."),
        )
    })?;
    require_app_and_node_access(&state.store, ctx, &app)?;

    let release_id = app
        .active_release
        .ok_or_else(|| ApiErr(StatusCode::BAD_REQUEST, "App has no active release.".into()))?;

    let (log_tx, mut log_rx) = mpsc::unbounded_channel::<String>();
    let outcome = state
        .hub
        .execute(
            &app.node_id,
            NodeCommand::Logs {
                app_name,
                release_id,
                tail: tail.min(2000),
                follow: false,
            },
            log_tx,
        )
        .await
        .map_err(|e| ApiErr(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;

    if let NodeCommandResult::Error { message } = outcome {
        return Err(ApiErr(StatusCode::BAD_GATEWAY, message));
    }

    let mut lines = Vec::new();
    let mut total_bytes = 0usize;
    while let Ok(line) = log_rx.try_recv() {
        total_bytes = total_bytes.saturating_add(line.len() + 1);
        if total_bytes > MAX_ONCE_LOG_BYTES {
            lines.push("...[log output truncated at 256 KiB]".to_string());
            break;
        }
        lines.push(line);
    }
    Ok(lines)
}

fn check_logs_stream_auth(store: &Store, ctx: &AuthContext, app_name: &str) -> bool {
    match &ctx.principal {
        Principal::AdminSession { session_token, .. } => store
            .authenticate_session(session_token)
            .ok()
            .flatten()
            .is_some_and(|u| u.role.is_admin()),
        Principal::UserSession { session_token, .. } => {
            let Some(fresh_user) = store.authenticate_session(session_token).ok().flatten() else {
                return false;
            };
            let fresh_ctx = AuthContext {
                principal: if fresh_user.role.is_admin() {
                    Principal::AdminSession {
                        session_token: session_token.clone(),
                        user: fresh_user,
                    }
                } else {
                    Principal::UserSession {
                        session_token: session_token.clone(),
                        user: fresh_user,
                    }
                },
                remote_ip: String::new(),
            };
            let Ok(Some(app)) = store.get_app_by_name(app_name) else {
                return false;
            };
            require_app_and_node_access(store, &fresh_ctx, &app).is_ok()
        }
        Principal::AgentKey { key: orig, .. } => {
            let Some((fresh_agent, fresh_owner_user)) = store
                .get_active_agent_key_for_token(&orig.id, &orig.token_hash)
                .ok()
                .flatten()
            else {
                return false;
            };
            let fresh_ctx = AuthContext {
                principal: Principal::AgentKey {
                    key: fresh_agent,
                    owner_user: fresh_owner_user,
                },
                remote_ip: String::new(),
            };
            if fresh_ctx.require_access(AccessLevel::Read).is_err() {
                return false;
            }
            let Ok(Some(app)) = store.get_app_by_name(app_name) else {
                return false;
            };
            require_app_and_node_access(store, &fresh_ctx, &app).is_ok()
        }
    }
}

fn extract_logs_cmd_error(
    res: Result<anyhow::Result<NodeCommandResult>, tokio::task::JoinError>,
) -> Option<String> {
    match res {
        Ok(Ok(NodeCommandResult::LogsComplete)) => None,
        Ok(Ok(NodeCommandResult::Error { message })) => Some(message),
        Ok(Ok(_)) => Some("Unexpected server response while streaming logs.".into()),
        Ok(Err(e)) => Some(format!("{e:#}")),
        Err(e) => Some(format!("Log stream task failed: {e}")),
    }
}

pub async fn app_logs(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<LogsQuery>,
) -> ApiResult<Sse<impl futures_util::Stream<Item = Result<SseEvent, Infallible>>>> {
    let mut auth_epoch = state.subscribe_auth_epoch();
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_access(AccessLevel::Read)?;
    let app_name = validate_app_name(&name)?;
    let app = state.store.get_app_by_name(&app_name)?.ok_or_else(|| {
        ApiErr(
            StatusCode::NOT_FOUND,
            format!("App '{app_name}' not found."),
        )
    })?;
    require_app_and_node_access(&state.store, &ctx, &app)?;

    let release_id = app
        .active_release
        .ok_or_else(|| ApiErr(StatusCode::BAD_REQUEST, "App has no active release.".into()))?;
    if !state.hub.is_online(&app.node_id).await {
        return Err(ApiErr(
            StatusCode::SERVICE_UNAVAILABLE,
            "Target server is currently offline.".into(),
        ));
    }

    let (log_tx, mut log_rx) = mpsc::unbounded_channel::<String>();
    let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
    let (sse_tx, sse_rx) = mpsc::channel::<Result<SseEvent, Infallible>>(256);
    let hub = state.hub.clone();
    let store = state.store.clone();
    let node_id = app.node_id.clone();
    let mut shutdown_rx = state.shutdown_rx.clone();
    let app_for_cmd = app_name.clone();

    let mut cmd_handle = tokio::spawn(async move {
        hub.execute_cancellable(
            &node_id,
            NodeCommand::Logs {
                app_name: app_for_cmd,
                release_id,
                tail: q.tail.min(2000),
                follow: q.follow,
            },
            log_tx,
            Some(cancel_rx),
        )
        .await
    });

    tokio::spawn(async move {
        let mut cancel_opt = Some(cancel_tx);
        let mut auth_tick = tokio::time::interval(Duration::from_secs(30));
        auth_tick.tick().await;
        loop {
            if *shutdown_rx.borrow() || sse_tx.is_closed() {
                if let Some(tx) = cancel_opt.take() {
                    let _ = tx.send(());
                }
                break;
            }
            tokio::select! {
                biased;
                _ = sse_tx.closed() => {
                    if let Some(tx) = cancel_opt.take() {
                        let _ = tx.send(());
                    }
                    break;
                }
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        if let Some(tx) = cancel_opt.take() {
                            let _ = tx.send(());
                        }
                        break;
                    }
                }
                res = auth_epoch.changed() => {
                    if res.is_err() || !check_logs_stream_auth(&store, &ctx, &app_name) {
                        if let Some(tx) = cancel_opt.take() {
                            let _ = tx.send(());
                        }
                        break;
                    }
                }
                _ = auth_tick.tick() => {
                    if !check_logs_stream_auth(&store, &ctx, &app_name) {
                        if let Some(tx) = cancel_opt.take() {
                            let _ = tx.send(());
                        }
                        break;
                    }
                }
                maybe_line = log_rx.recv() => {
                    match maybe_line {
                        Some(line) => {
                            if sse_tx.send(Ok(SseEvent::default().data(line))).await.is_err() {
                                if let Some(tx) = cancel_opt.take() {
                                    let _ = tx.send(());
                                }
                                break;
                            }
                        }
                        None => {
                            // `log_tx` closed first; always await `cmd_handle` so a terminal
                            // `NodeCommandResult::Error` or transport failure is emitted as
                            // `event: error` rather than silently truncated.
                            let res = (&mut cmd_handle).await;
                            if let Some(msg) = extract_logs_cmd_error(res) {
                                let _ = sse_tx
                                    .send(Ok(SseEvent::default().event("error").data(msg)))
                                    .await;
                            }
                            break;
                        }
                    }
                }
                res = &mut cmd_handle => {
                    while let Ok(line) = log_rx.try_recv() {
                        if sse_tx.send(Ok(SseEvent::default().data(line))).await.is_err() {
                            break;
                        }
                    }
                    if let Some(msg) = extract_logs_cmd_error(res) {
                        let _ = sse_tx
                            .send(Ok(SseEvent::default().event("error").data(msg)))
                            .await;
                    }
                    break;
                }
            }
        }
    });

    Ok(Sse::new(ReceiverStream::new(sse_rx)).keep_alive(KeepAlive::default()))
}

// ---------------------------------------------------------------------------
// Encrypted Environment Variables
// ---------------------------------------------------------------------------

pub async fn env_list(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_access(AccessLevel::Read)?;
    let app_name = validate_app_name(&name)?;
    let app = state.store.get_app_by_name(&app_name)?.ok_or_else(|| {
        ApiErr(
            StatusCode::NOT_FOUND,
            format!("App '{app_name}' not found."),
        )
    })?;
    require_app_and_node_access(&state.store, &ctx, &app)?;
    let entries = state.store.list_env_entries(&app.id)?;
    Ok(Json(EnvListResponse { entries }))
}

pub async fn env_set_core(
    state: &AppState,
    ctx: &AuthContext,
    raw_name: &str,
    vars: BTreeMap<String, String>,
    restart: bool,
) -> ApiResult<Vec<String>> {
    ctx.require_access(AccessLevel::Full)?;
    if vars.is_empty() {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            "At least one environment variable is required.".into(),
        ));
    }
    let app_name = validate_app_name(raw_name)?;
    let lock = state.lock_app(&app_name).await;
    let _guard = lock.lock().await;

    let app = state.store.get_app_by_name(&app_name)?.ok_or_else(|| {
        ApiErr(
            StatusCode::NOT_FOUND,
            format!("App '{app_name}' not found."),
        )
    })?;
    require_app_and_node_access(&state.store, ctx, &app)?;

    let mut validated = BTreeMap::new();
    for (k, v) in &vars {
        validated.insert(validate_env_key(k)?, validate_env_value(v)?);
    }
    let existing_keys: HashSet<String> = state
        .store
        .list_env_entries(&app.id)?
        .into_iter()
        .map(|e| e.key)
        .collect();
    let added_keys = validated
        .keys()
        .filter(|k| !existing_keys.contains(*k))
        .count();
    if existing_keys.len().saturating_add(added_keys) > MAX_ENV_VARS_PER_APP {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            format!("An app may store at most {MAX_ENV_VARS_PER_APP} environment variables."),
        ));
    }

    let restart_release = if restart && app.status == "running" {
        let route_records = state.store.list_app_route_records(&app.id)?;
        verify_guardrails_for_activation(&state.store, ctx, &app, &route_records)?;
        if let Some(ref active_id) = app.active_release {
            state.store.get_release(&app.id, active_id)?
        } else {
            None
        }
    } else {
        None
    };

    state.store.set_env_vars(&app.id, &validated)?;
    let keys_list: Vec<String> = validated.keys().cloned().collect();
    state.store.record_audit(
        &ctx.actor_label(),
        "app.env_set",
        &app_name,
        &format!("keys={}", keys_list.join(",")),
        &ctx.remote_ip,
    );

    if let Some(rel) = restart_release {
        let _ = activate_existing_release_locked(state, ctx, &app, &rel, "app.env_restart").await?;
    }
    Ok(keys_list)
}

pub async fn env_set(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<EnvUpdateRequest>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    let keys_list = env_set_core(&state, &ctx, &name, req.set, req.restart).await?;
    Ok(Json(json!({ "updated": keys_list })))
}

pub async fn env_unset_core(
    state: &AppState,
    ctx: &AuthContext,
    raw_name: &str,
    keys: Vec<String>,
    restart: bool,
) -> ApiResult<usize> {
    ctx.require_access(AccessLevel::Full)?;
    let app_name = validate_app_name(raw_name)?;
    let lock = state.lock_app(&app_name).await;
    let _guard = lock.lock().await;

    let app = state.store.get_app_by_name(&app_name)?.ok_or_else(|| {
        ApiErr(
            StatusCode::NOT_FOUND,
            format!("App '{app_name}' not found."),
        )
    })?;
    require_app_and_node_access(&state.store, ctx, &app)?;

    let mut clean_keys = Vec::new();
    for k in &keys {
        clean_keys.push(validate_env_key(k)?);
    }

    let restart_release = if restart && app.status == "running" {
        let route_records = state.store.list_app_route_records(&app.id)?;
        verify_guardrails_for_activation(&state.store, ctx, &app, &route_records)?;
        if let Some(ref active_id) = app.active_release {
            state.store.get_release(&app.id, active_id)?
        } else {
            None
        }
    } else {
        None
    };

    let removed = state.store.unset_env_vars(&app.id, &clean_keys)?;
    state.store.record_audit(
        &ctx.actor_label(),
        "app.env_unset",
        &app_name,
        &format!("keys={}", clean_keys.join(",")),
        &ctx.remote_ip,
    );

    if removed > 0 {
        if let Some(rel) = restart_release {
            let _ =
                activate_existing_release_locked(state, ctx, &app, &rel, "app.env_restart").await?;
        }
    }
    Ok(removed)
}

pub async fn env_unset(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<EnvUnsetRequest>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    let removed = env_unset_core(&state, &ctx, &name, req.keys, req.restart).await?;
    Ok(Json(json!({ "removed": removed })))
}

// ---------------------------------------------------------------------------
// Activity Audit Log (Owner Only)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct AuditQuery {
    #[serde(default = "default_audit_limit")]
    limit: u32,
}

fn default_audit_limit() -> u32 {
    100
}

pub async fn activity_logs(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_admin()?;
    Ok(Json(state.store.list_audit_logs(q.limit)?))
}
