use crate::auth::{
    bearer_token, extract_remote_ip, reload_live_auth_context, AuthContext, PeerAddr,
};
use crate::crypto::sha256_hex;
use crate::db::NodeRecord;
use crate::hub::PendingRequest;
use crate::routes::apps::sync_node_routes;
use crate::state::{ApiErr, ApiResult, AppState, AuthRateLimiter};
use axum::body::Body;
use axum::extract::ws::{Message as WsMsg, WebSocket, WebSocketUpgrade};
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, Method, Response, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use berth_common::{
    validate_node_name, AccessLevel, AgentToControl, ControlToAgent, CreateNodeRequest,
    CreatedNodeResponse, EnrollNodeResponse, NodeCommand, NodeCommandResult, NodeView,
    PruneOrphanVolumesRequest, PruneOrphanVolumesResponse, SetNodeDrainRequest, TunnelMux,
    UpdateNodeRequest,
};
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, RwLock};
use tracing::{info, warn};
use uuid::Uuid;

const MAX_CONTROL_WS_BYTES: usize = 4 * 1024 * 1024;
const MAX_TUNNEL_FRAME_BYTES: usize = 256 * 1024;

pub(crate) fn authenticate_node_bearer(
    state: &AppState,
    headers: &HeaderMap,
) -> ApiResult<(NodeRecord, String)> {
    let token = bearer_token(headers)?.ok_or_else(|| {
        ApiErr(
            StatusCode::UNAUTHORIZED,
            "Missing server credential.".into(),
        )
    })?;
    let node = state.store.authenticate_node_token(token)?.ok_or_else(|| {
        ApiErr(
            StatusCode::UNAUTHORIZED,
            "Invalid server credential.".into(),
        )
    })?;
    Ok((node, sha256_hex(token)))
}

/// Atomically exchanges a single-use server join token for a persistent machine-bound node
/// credential. Once consumed, the join token is permanently erased and cannot be reused.
pub async fn enroll_node(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    headers: HeaderMap,
) -> ApiResult<impl IntoResponse> {
    let remote_ip = extract_remote_ip(&headers, peer, &state.trusted_proxies);
    let rate_ip = AuthRateLimiter::normalize_ip(&remote_ip);
    if !state.auth_limiter.check_and_record(
        &format!("node-enroll:{rate_ip}"),
        20,
        Duration::from_secs(60),
    ) {
        return Err(ApiErr(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many node enrollment attempts; try again in a minute.".into(),
        ));
    }
    let join_token = bearer_token(&headers)?.ok_or_else(|| {
        ApiErr(
            StatusCode::UNAUTHORIZED,
            "Missing server join token.".into(),
        )
    })?;

    let enrolled = {
        let _lifecycle = state.node_lifecycle_mutex.lock().await;
        let _commit_lock = state.commit_mutex.lock().unwrap();
        state.store.enroll_node_with_join_token(join_token)?
    };
    let Some((node, node_token)) = enrolled else {
        return Err(ApiErr(
            StatusCode::UNAUTHORIZED,
            "Invalid or already used server join token.".into(),
        ));
    };

    info!(
        server = %node.name,
        id = %node.id,
        %remote_ip,
        "berth-node enrolled; one-time join token invalidated"
    );
    state.store.record_audit(
        &format!("server:{}", node.name),
        "server.enroll",
        &node.name,
        "enrolled; one-time join token invalidated",
        &remote_ip,
    );
    state.emit_node(node.name.clone(), false);
    Ok(Json(EnrollNodeResponse {
        node_id: node.id,
        node_name: node.name,
        node_token,
    }))
}

pub async fn list_nodes_data(state: &AppState, ctx: &AuthContext) -> ApiResult<Vec<NodeView>> {
    let online_ids = state.hub.online_node_ids().await;
    let tunnel_ids = state.hub.connected_tunnel_ids().await;
    let nodes = state.store.list_nodes()?;
    // Agent Keys must see only their own visible app counts per node.
    let visible_counts: Option<HashMap<String, u32>> = if ctx.is_owner() {
        None
    } else {
        let mut by_node: HashMap<String, u32> = HashMap::new();
        for app in crate::routes::apps::list_apps_data(state, ctx)? {
            *by_node.entry(app.node_id).or_insert(0) += 1;
        }
        Some(by_node)
    };
    Ok(nodes
        .into_iter()
        .filter(|(n, _)| ctx.is_node_allowed(&n.name))
        .map(|(n, global_count)| {
            let online = online_ids.contains(&n.id);
            let tunnel_connected = tunnel_ids.contains(&n.id);
            let count = match visible_counts {
                Some(ref map) => map.get(&n.id).copied().unwrap_or(0),
                None => global_count,
            };
            state
                .store
                .node_to_view(&n, count, online, tunnel_connected)
        })
        .collect())
}

pub async fn list_nodes(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_access(AccessLevel::Read)?;
    Ok(Json(list_nodes_data(&state, &ctx).await?))
}

fn is_valid_explicit_image_rule(rule: &str) -> bool {
    if rule.is_empty() || rule.contains("..") || rule.contains('*') {
        return false;
    }
    let is_repo_char = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/');
    if let Some(after_open) = rule.strip_prefix('[') {
        let (reg_after_open, repo_opt) = match after_open.split_once('/') {
            Some((reg, repo)) => (reg, Some(repo)),
            None => (after_open, None),
        };
        let Some((v6_part, rem)) = reg_after_open.split_once(']') else {
            return false;
        };
        if v6_part
            .trim_end_matches('.')
            .parse::<std::net::Ipv6Addr>()
            .is_err()
        {
            return false;
        }
        if !rem.is_empty() {
            let Some(port_str) = rem.strip_prefix(':') else {
                return false;
            };
            if port_str.is_empty()
                || !port_str.bytes().all(|b| b.is_ascii_digit())
                || matches!(port_str.parse::<u16>(), Err(_) | Ok(0))
            {
                return false;
            }
        }
        return match repo_opt {
            None => true,
            Some(repo) => !repo.is_empty() && repo.bytes().all(is_repo_char),
        };
    }
    rule.bytes().all(|b| is_repo_char(b) || b == b':')
}

fn validate_allowed_images_rules(raw: &[String]) -> ApiResult<Vec<String>> {
    if raw.len() > 64 {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            "At most 64 image registry rules are allowed.".into(),
        ));
    }
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let rule = item.trim();
        if rule.is_empty() {
            continue;
        }
        if rule.len() > 253 {
            return Err(ApiErr(
                StatusCode::BAD_REQUEST,
                "Each image registry rule must be at most 253 characters.".into(),
            ));
        }
        if rule == "*" {
            if !out.iter().any(|existing| existing == "*") {
                out.push("*".to_string());
            }
            continue;
        }
        if !is_valid_explicit_image_rule(rule) {
            return Err(ApiErr(
                StatusCode::BAD_REQUEST,
                format!("Invalid image registry rule '{rule}'."),
            ));
        }
        if !out
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(rule))
        {
            out.push(rule.to_string());
        }
    }
    Ok(out)
}

pub async fn create_node(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<CreateNodeRequest>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_owner()?;
    let name = validate_node_name(&req.name)?;
    let region = req.region.trim();
    if region.is_empty() || region.chars().count() > 32 || region.chars().any(char::is_control) {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            "Label must be 1-32 characters.".into(),
        ));
    }
    let validated_images = match req.allowed_images.as_deref() {
        Some(rules) => Some(validate_allowed_images_rules(rules)?),
        None => None,
    };
    if let Some(max_mb) = req.max_image_size_mb {
        if max_mb > 1_048_576 {
            return Err(ApiErr(
                StatusCode::BAD_REQUEST,
                "Max image size must be between 0 (unlimited) and 1048576 MB.".into(),
            ));
        }
    }

    let (rec, join_token) = {
        let _guard = state.commit_mutex.lock().unwrap();
        reload_live_auth_context(&state.store, &ctx)?.require_owner()?;
        state.store.create_node_with_policy(
            &name,
            region,
            validated_images.as_deref(),
            req.max_image_size_mb,
            req.colocated,
            req.require_gvisor,
        )?
    };
    let view = state.store.node_to_view(&rec, 0, false, false);
    state.store.record_audit(
        &ctx.actor_label(),
        "server.create",
        &name,
        &format!("region={region}"),
        &ctx.remote_ip,
    );
    Ok((
        StatusCode::CREATED,
        Json(CreatedNodeResponse {
            node: view,
            join_token,
        }),
    ))
}

pub async fn reveal_node_token(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_owner()?;
    let node = state
        .store
        .get_node_by_id(&id)?
        .ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "Server not found.".into()))?;
    let join_token = match state.store.node_join_token(&id)? {
        None => return Err(ApiErr(StatusCode::NOT_FOUND, "Server not found.".into())),
        Some(None) => {
            return Err(ApiErr(
                StatusCode::CONFLICT,
                "Server is already enrolled; its one-time join token has been invalidated.".into(),
            ));
        }
        Some(Some(tok)) => tok,
    };
    state.store.record_audit(
        &ctx.actor_label(),
        "server.token_view",
        &node.name,
        "join token revealed",
        &ctx.remote_ip,
    );
    Ok(Json(serde_json::json!({
        "id": node.id,
        "name": node.name,
        "join_token": join_token,
    })))
}

pub async fn rotate_node_token(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_owner()?;
    let (node, join_token) = {
        let _lifecycle = state.node_lifecycle_mutex.lock().await;
        let _commit_lock = state.commit_mutex.lock().unwrap();
        let live_ctx = reload_live_auth_context(&state.store, &ctx)?;
        live_ctx.require_owner()?;
        state
            .store
            .rotate_node_join_token(&id)?
            .ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "Server not found.".into()))?
    };
    let app_count = state.store.node_app_count(&node.id)?;
    state.store.record_audit(
        &ctx.actor_label(),
        "server.token_rotate",
        &node.name,
        "unused join token rotated",
        &ctx.remote_ip,
    );
    Ok(Json(CreatedNodeResponse {
        node: state.store.node_to_view(&node, app_count, false, false),
        join_token,
    }))
}

pub async fn delete_node(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_owner()?;
    let target_name = {
        let _lifecycle = state.node_lifecycle_mutex.lock().await;
        let target_name = {
            let _commit_lock = state.commit_mutex.lock().unwrap();
            let live_ctx = reload_live_auth_context(&state.store, &ctx)?;
            live_ctx.require_owner()?;
            let target_name = state
                .store
                .get_node_by_id(&id)?
                .map(|node| node.name)
                .ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "Server not found.".into()))?;
            let app_count = state.store.node_app_count(&id)?;
            if app_count > 0 {
                return Err(ApiErr(
                    StatusCode::CONFLICT,
                    format!("Remove the {app_count} app(s) on this server first."),
                ));
            }
            state.store.delete_node(&id)?;
            target_name
        };
        state.hub.kick(&id).await;
        target_name
    };
    state.notify_auth_changed();
    state.clear_node_metrics(&id);
    state.store.record_audit(
        &ctx.actor_label(),
        "server.remove",
        &target_name,
        "removed",
        &ctx.remote_ip,
    );
    Ok(StatusCode::NO_CONTENT)
}

pub async fn update_node(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdateNodeRequest>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_owner()?;
    let name = validate_node_name(&req.name)?;
    let region = req.region.trim();
    if region.is_empty() || region.chars().count() > 32 || region.chars().any(char::is_control) {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            "Label must be 1-32 characters.".into(),
        ));
    }
    {
        let _commit_lock = state.commit_mutex.lock().unwrap();
        let live_ctx = reload_live_auth_context(&state.store, &ctx)?;
        live_ctx.require_owner()?;
        state.store.update_node_meta(&id, &name, region)?;
    }
    state.notify_auth_changed();
    let online = state.hub.is_online(&id).await;
    state.emit_node(name.clone(), online);
    state.store.record_audit(
        &ctx.actor_label(),
        "server.update",
        &name,
        &format!("region={region}"),
        &ctx.remote_ip,
    );
    Ok(StatusCode::NO_CONTENT)
}

/// Pauses or resumes deployments (drain mode) on a compute server directly from Hub.
pub async fn set_node_drain(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<SetNodeDrainRequest>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_owner()?;

    let drain_lock = state.lock_node_drain(&id).await;
    let _drain_guard = drain_lock.lock().await;
    let ctx = reload_live_auth_context(&state.store, &ctx)?;
    ctx.require_owner()?;

    // Converge Hub DB (`hub_drained`) and live `berth-node` state across potential reconnects
    // during the RPC (max 2 attempts; lock order: `_drain_guard` -> `node_lifecycle_mutex`).
    let mut desired_accepting = req.accepting_deploys;
    for attempt in 0..2 {
        let lifecycle = state.node_lifecycle_mutex.lock().await;
        let existing = state
            .store
            .get_node_by_id(&id)?
            .ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "Server not found.".into()))?;
        let conn_before = state.hub.current_conn_id(&id).await;
        if let Some(conn_id_before) = conn_before {
            // Drop node_lifecycle_mutex before awaiting node RPC so reconnects/other control ops do not block.
            drop(lifecycle);
            let (log_tx, _) = mpsc::channel(1);
            let outcome = state
                .hub
                .execute(
                    &id,
                    NodeCommand::SetAcceptingDeploys {
                        accepting: desired_accepting,
                    },
                    log_tx,
                )
                .await
                .map_err(|e| ApiErr(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;
            let final_accepting = match outcome {
                NodeCommandResult::DrainUpdated { accepting_deploys } => accepting_deploys,
                NodeCommandResult::Error { message } => {
                    return Err(ApiErr(StatusCode::CONFLICT, message));
                }
                _ => {
                    return Err(ApiErr(
                        StatusCode::BAD_GATEWAY,
                        "Unexpected server response while updating drain mode.".into(),
                    ));
                }
            };
            desired_accepting = final_accepting;
            let lifecycle_after = state.node_lifecycle_mutex.lock().await;
            if !state.store.set_node_hub_drained(&id, !final_accepting)? {
                return Err(ApiErr(StatusCode::NOT_FOUND, "Server not found.".into()));
            }
            let conn_after = state.hub.current_conn_id(&id).await;
            drop(lifecycle_after);
            // If the node reconnected with a brand-new `conn_id` while our RPC was in flight, its
            // `Welcome` carried the pre-update `hub_drained` snapshot — re-dispatch once to converge.
            if conn_after.is_none() || conn_after == Some(conn_id_before) || attempt == 1 {
                break;
            }
        } else {
            if desired_accepting && existing.host_drained {
                return Err(ApiErr(
                    StatusCode::CONFLICT,
                    "Server was started with --drain; restart berth-node without --drain to resume deployments."
                        .into(),
                ));
            }
            // Re-verify live Owner session and persist while holding `node_lifecycle_mutex` so a
            // concurrent reconnect sees the updated `hub_drained` in its `Welcome` snapshot.
            let live_ctx = reload_live_auth_context(&state.store, &ctx)?;
            live_ctx.require_owner()?;
            if !state.store.set_node_hub_drained(&id, !desired_accepting)? {
                return Err(ApiErr(StatusCode::NOT_FOUND, "Server not found.".into()));
            }
            drop(lifecycle);
            break;
        }
    }

    let updated = state
        .store
        .get_node_by_id(&id)?
        .ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "Server not found.".into()))?;
    let app_count = state.store.node_app_count(&id)?;
    let now_online = state.hub.is_online(&id).await;
    let tunnel_connected = state.hub.is_tunnel_connected(&id).await;

    let action = if updated.accepting_deploys {
        "server.resume"
    } else {
        "server.drain"
    };
    state.store.record_audit(
        &ctx.actor_label(),
        action,
        &updated.name,
        if updated.accepting_deploys {
            "accepting new deployments"
        } else {
            "paused new deployments (drain mode)"
        },
        &ctx.remote_ip,
    );
    state.emit_node(updated.name.clone(), now_online);
    Ok(Json(state.store.node_to_view(
        &updated,
        app_count,
        now_online,
        tunnel_connected,
    )))
}

/// Lists orphaned Berth-managed `/data` Docker volumes on an online server.
pub async fn list_node_orphan_volumes(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_owner()?;

    let node = state
        .store
        .get_node_by_id(&id)?
        .ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "Server not found.".into()))?;
    if !state.hub.is_online(&id).await {
        return Err(ApiErr(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("Server '{}' is currently offline.", node.name),
        ));
    }

    reload_live_auth_context(&state.store, &ctx)?.require_owner()?;
    let known_app_ids = state.inflight_allocations.protected_app_ids(&state.store)?;
    let (log_tx, _) = mpsc::channel(1);
    let outcome = state
        .hub
        .execute(
            &id,
            NodeCommand::ListOrphanVolumes { known_app_ids },
            log_tx,
        )
        .await
        .map_err(|e| ApiErr(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;

    match outcome {
        NodeCommandResult::OrphanVolumes { volumes } => Ok(Json(volumes)),
        NodeCommandResult::Error { message } => Err(ApiErr(StatusCode::BAD_GATEWAY, message)),
        _ => Err(ApiErr(
            StatusCode::BAD_GATEWAY,
            "Unexpected server response while listing orphan volumes.".into(),
        )),
    }
}

/// Prunes selected (or all) orphaned Berth-managed `/data` volumes on an online server.
pub async fn prune_node_orphan_volumes(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<PruneOrphanVolumesRequest>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_owner()?;

    if !req.all && req.volume_names.is_empty() {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            "Specify volume_names or set all=true to prune orphaned volumes.".into(),
        ));
    }

    let node = state
        .store
        .get_node_by_id(&id)?
        .ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "Server not found.".into()))?;
    if !state.hub.is_online(&id).await {
        return Err(ApiErr(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("Server '{}' is currently offline.", node.name),
        ));
    }

    reload_live_auth_context(&state.store, &ctx)?.require_owner()?;
    let known_app_ids = state.inflight_allocations.protected_app_ids(&state.store)?;
    let (log_tx, _) = mpsc::channel(1);
    let outcome = state
        .hub
        .execute(
            &id,
            NodeCommand::PruneOrphanVolumes {
                known_app_ids,
                volume_names: req.volume_names,
                all: req.all,
            },
            log_tx,
        )
        .await
        .map_err(|e| ApiErr(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;

    match outcome {
        NodeCommandResult::PrunedVolumes { removed, failed } => {
            state.store.record_audit(
                &ctx.actor_label(),
                "server.volumes_prune",
                &node.name,
                &format!("removed={} failed={}", removed.len(), failed.len()),
                &ctx.remote_ip,
            );
            Ok(Json(PruneOrphanVolumesResponse { removed, failed }))
        }
        NodeCommandResult::Error { message } => Err(ApiErr(StatusCode::BAD_GATEWAY, message)),
        _ => Err(ApiErr(
            StatusCode::BAD_GATEWAY,
            "Unexpected server response while pruning orphan volumes.".into(),
        )),
    }
}

// ---------------------------------------------------------------------------
// Compute Node WebSocket Hub (berth-node <-> berth-hub)
// ---------------------------------------------------------------------------

pub async fn node_ws_connect(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> ApiResult<Response<Body>> {
    let (node, token_hash) = authenticate_node_bearer(&state, &headers)?;
    let remote_ip = extract_remote_ip(&headers, peer, &state.trusted_proxies);
    Ok(ws
        .max_message_size(MAX_CONTROL_WS_BYTES)
        .max_frame_size(MAX_CONTROL_WS_BYTES)
        .on_upgrade(move |socket| handle_node_socket(state, node, token_hash, remote_ip, socket)))
}

type ControlRegistration = (Arc<RwLock<HashMap<String, PendingRequest>>>, Uuid, String);

/// Atomically re-verifies the node credential hash, enqueues `ControlToAgent::Welcome` at
/// index 0 of `ctrl_tx`, and registers the control channel under `node_lifecycle_mutex` so:
/// - a concurrent `rotate_node_token` or `delete_node` cannot be raced across WS upgrade,
/// - an offline `set_node_drain` toggle cannot race with the `Welcome` snapshot, and
/// - concurrent `Execute` / `SyncRoutes` frames can never overtake `Welcome`.
pub(crate) async fn register_verified_node_control(
    state: &AppState,
    node: &NodeRecord,
    token_hash: &str,
    ctrl_tx: mpsc::Sender<ControlToAgent>,
) -> Option<ControlRegistration> {
    let _lifecycle = state.node_lifecycle_mutex.lock().await;
    match state.store.verify_node_token_hash(&node.id, token_hash) {
        Ok(true) => {
            // An incomplete snapshot can make a healthy deployment look orphaned.
            let (live_name, welcome) = {
                let _guard = state.commit_mutex.lock().unwrap();
                let live = state.store.get_node_by_id(&node.id).ok()??;
                let welcome = ControlToAgent::Welcome {
                    node_id: node.id.clone(),
                    routes: state.store.routes_for_node(&node.id).ok()?,
                    known_apps: state.store.list_node_known_apps(&node.id).ok()?,
                    purge_volume_app_ids: state.store.list_pending_volume_purges(&node.id).ok()?,
                    accepting_deploys: !live.hub_drained,
                };
                (live.name, welcome)
            };
            ctrl_tx.try_send(welcome).ok()?;
            let (pending_map, conn_id) = state.hub.register(node.id.clone(), ctrl_tx).await;
            Some((pending_map, conn_id, live_name))
        }
        Ok(false) | Err(_) => None,
    }
}

/// Atomically re-verifies the node credential hash and registers its reverse tunnel under
/// `node_lifecycle_mutex` so a concurrent `rotate_node_token` or `delete_node` cannot be raced
/// across the HTTP-auth-to-WebSocket-upgrade window.
pub(crate) async fn register_verified_node_tunnel(
    state: &AppState,
    node: &NodeRecord,
    token_hash: &str,
    mux: Arc<TunnelMux>,
) -> Option<(Uuid, String)> {
    let _lifecycle = state.node_lifecycle_mutex.lock().await;
    match state.store.verify_node_token_hash(&node.id, token_hash) {
        Ok(true) => {
            let live_name = state.store.get_node_by_id(&node.id).ok()??.name;
            let conn_id = state.hub.register_tunnel(node.id.clone(), mux).await;
            Some((conn_id, live_name))
        }
        Ok(false) | Err(_) => None,
    }
}

async fn handle_node_socket(
    state: AppState,
    node: NodeRecord,
    token_hash: String,
    remote_ip: String,
    socket: WebSocket,
) {
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ControlToAgent>(128);
    let Some((pending_map, conn_id, live_name)) =
        register_verified_node_control(&state, &node, &token_hash, ctrl_tx).await
    else {
        warn!(
            server = %node.name,
            id = %node.id,
            %remote_ip,
            "rejecting berth-node control upgrade: invalid credential or unavailable server state"
        );
        return;
    };

    info!(server = %live_name, id = %node.id, %remote_ip, "berth-node connected");
    state.store.record_audit(
        &format!("server:{live_name}"),
        "server.connect",
        &live_name,
        "connected",
        &remote_ip,
    );

    let (mut ws_tx, mut ws_rx) = socket.split();
    state.emit_node(live_name.clone(), true);

    let mut writer = tokio::spawn(async move {
        let mut ping = tokio::time::interval(Duration::from_secs(20));
        ping.tick().await;
        loop {
            tokio::select! {
                msg = ctrl_rx.recv() => {
                    let Some(msg) = msg else { break };
                    let Ok(text) = serde_json::to_string(&msg) else { break };
                    let send = ws_tx.send(WsMsg::Text(text.into()));
                    if !matches!(tokio::time::timeout(Duration::from_secs(20), send).await, Ok(Ok(()))) {
                        break;
                    }
                }
                _ = ping.tick() => {
                    if ws_tx.send(WsMsg::Ping(bytes::Bytes::new())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    loop {
        let frame = tokio::select! {
            _ = &mut writer => break,
            res = tokio::time::timeout(Duration::from_secs(35), ws_rx.next()) => {
                match res {
                    Ok(Some(frame)) => frame,
                    Ok(None) => break,
                    Err(_) => {
                        warn!(server = %node.name, "node heartbeat timed out");
                        break;
                    }
                }
            }
        };
        let msg = match frame {
            Ok(m) => m,
            Err(e) => {
                warn!(server = %node.name, error = %e, "node ws read error");
                break;
            }
        };
        let text = match msg {
            WsMsg::Text(t) => t.to_string(),
            WsMsg::Close(_) => break,
            _ => continue,
        };
        let event: AgentToControl = match serde_json::from_str(&text) {
            Ok(ev) => ev,
            Err(e) => {
                warn!(server = %node.name, error = %e, "malformed node message");
                break;
            }
        };

        if state.hub.current_conn_id(&node.id).await != Some(conn_id) {
            break;
        }
        match event {
            AgentToControl::Hello { capabilities } => {
                let cur_name = state
                    .store
                    .update_node_heartbeat(&node.id, &capabilities)
                    .ok()
                    .and_then(|(_, name)| name)
                    .unwrap_or_else(|| node.name.clone());
                state.emit_node(cur_name, true);
            }
            AgentToControl::Heartbeat {
                capabilities,
                metrics,
            } => {
                if let Ok((changed, cur_name)) =
                    state.store.update_node_heartbeat(&node.id, &capabilities)
                {
                    if changed {
                        state.emit_node(cur_name.unwrap_or_else(|| node.name.clone()), true);
                    }
                }
                let mut any_ip_changed = false;
                for m in &metrics {
                    if m.state == "running" {
                        if let Some(ref ip) = m.live_ip {
                            let cached = state.cached_live_ip(&node.id, &m.app_name, &m.release_id);
                            if cached.as_deref() != Some(ip.as_str())
                                && state
                                    .store
                                    .update_app_upstream_ip(
                                        &node.id,
                                        &m.app_name,
                                        &m.release_id,
                                        ip,
                                    )
                                    .unwrap_or(false)
                            {
                                any_ip_changed = true;
                                info!(
                                    server = %node.name,
                                    app = %m.app_name,
                                    new_ip = %ip,
                                    "synced refreshed container IP from heartbeat"
                                );
                            }
                        }
                    }
                }
                if any_ip_changed {
                    sync_node_routes(&state, &node.id).await;
                }
                state.update_node_metrics(&node.id, metrics);
            }
            AgentToControl::VolumesPurged { app_ids } => {
                if !app_ids.is_empty() {
                    if let Err(e) = state.store.clear_pending_volume_purges(&node.id, &app_ids) {
                        warn!(server = %node.name, error = %e, "failed to clear purged volume tombstones");
                    } else {
                        info!(server = %node.name, count = app_ids.len(), "cleared deferred volume purge tombstones");
                    }
                }
            }
            AgentToControl::LogLine { request_id, line } => {
                if line.len() > 16 * 1024 {
                    warn!(server = %node.name, "oversized node log line");
                    break;
                }
                let map = pending_map.read().await;
                if let Some(req) = map.get(&request_id) {
                    // Never stall this node's entire control channel for one slow log reader.
                    match req.log_tx.capacity() {
                        0 => {}
                        1 => {
                            let _ = req
                                .log_tx
                                .try_send("[Berth: log lines omitted due to a slow reader]".into());
                        }
                        _ => {
                            let _ = req.log_tx.try_send(line);
                        }
                    }
                }
            }
            AgentToControl::Result {
                request_id,
                outcome,
            } => {
                let maybe = pending_map.write().await.remove(&request_id);
                if let Some(req) = maybe {
                    let _ = req.result_tx.send(outcome);
                }
            }
        }
    }

    writer.abort();
    state.hub.unregister(&node.id, conn_id).await;
    if state.hub.is_online(&node.id).await {
        info!(server = %node.name, "superseded node connection closed");
        return;
    }
    state.clear_node_metrics(&node.id);
    let current_name = state
        .store
        .get_node_by_id(&node.id)
        .ok()
        .flatten()
        .map(|n| n.name)
        .unwrap_or_else(|| node.name.clone());
    state.emit_node(current_name.clone(), false);
    info!(server = %current_name, "berth-node disconnected");
}

pub async fn node_ws_tunnel(
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> ApiResult<Response<Body>> {
    let (node, token_hash) = authenticate_node_bearer(&state, &headers)?;
    Ok(ws
        .max_message_size(MAX_TUNNEL_FRAME_BYTES)
        .max_frame_size(MAX_TUNNEL_FRAME_BYTES)
        .on_upgrade(move |socket| handle_node_tunnel_socket(state, node, token_hash, socket)))
}

async fn handle_node_tunnel_socket(
    state: AppState,
    node: NodeRecord,
    token_hash: String,
    socket: WebSocket,
) {
    let (mux, mut out_rx) = TunnelMux::new(true);
    let Some((conn_id, live_name)) =
        register_verified_node_tunnel(&state, &node, &token_hash, mux.clone()).await
    else {
        warn!(
            server = %node.name,
            id = %node.id,
            "rejecting berth-node tunnel upgrade: invalid credential or unavailable server state"
        );
        return;
    };
    info!(server = %live_name, id = %node.id, "berth-node reverse tunnel connected");
    let (mut ws_tx, mut ws_rx) = socket.split();
    state.emit_node(live_name, state.hub.is_online(&node.id).await);

    let mut writer = tokio::spawn(async move {
        let mut ping_interval = tokio::time::interval(Duration::from_secs(25));
        ping_interval.tick().await;
        loop {
            tokio::select! {
                maybe_frame = out_rx.recv() => {
                    match maybe_frame {
                        Some(frame) => {
                            if ws_tx.send(WsMsg::Binary(frame)).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                _ = ping_interval.tick() => {
                    if ws_tx.send(WsMsg::Ping(bytes::Bytes::new())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    loop {
        let frame = tokio::select! {
            _ = mux.closed() => break,
            _ = &mut writer => break,
            res = tokio::time::timeout(Duration::from_secs(75), ws_rx.next()) => {
                match res {
                    Ok(Some(Ok(m))) => m,
                    Ok(Some(Err(e))) => {
                        warn!(server = %node.name, error = %e, "node tunnel ws read error");
                        break;
                    }
                    Ok(None) => break,
                    Err(_) => {
                        warn!(server = %node.name, "node tunnel timed out");
                        break;
                    }
                }
            }
        };
        match frame {
            WsMsg::Binary(data) => {
                let _ = mux.handle_frame(&data);
            }
            WsMsg::Close(_) => break,
            WsMsg::Ping(_) | WsMsg::Pong(_) | WsMsg::Text(_) => {}
        }
    }

    writer.abort();
    mux.close_all();
    state.hub.unregister_tunnel(&node.id, conn_id).await;
    if state.hub.is_tunnel_connected(&node.id).await {
        info!(server = %node.name, "superseded node reverse tunnel closed");
        return;
    }
    let live_name = state
        .store
        .get_node_by_id(&node.id)
        .ok()
        .flatten()
        .map(|n| n.name)
        .unwrap_or_else(|| node.name.clone());
    state.emit_node(live_name.clone(), state.hub.is_online(&node.id).await);
    info!(server = %live_name, "berth-node reverse tunnel disconnected");
}

#[cfg(test)]
mod tests {
    use super::validate_allowed_images_rules;

    #[test]
    fn allowed_images_rules_accept_bracketed_ipv6_and_reject_malformed_brackets() {
        let ok = validate_allowed_images_rules(&[
            "ghcr.io/org".into(),
            "[::1]:5000".into(),
            "[fd00::5]:5000/team/app".into(),
            "[2001:db8::1]/repo".into(),
            "*".into(),
        ])
        .unwrap_or_else(|e| panic!("unexpected rejection: {}", e.1));
        assert_eq!(ok.len(), 5);

        for bad in [
            "[not-an-ip]:5000",
            "[8.8.8.8]:5000",
            "[::1]:0",
            "[::1]:70000",
            "[::1]:abc",
            "[::1]extra",
            "[::1]:5000/",
            "ghcr.io/[bad]",
            "ghcr.io/*",
            "ghcr.io/a..b",
        ] {
            assert!(
                validate_allowed_images_rules(&[bad.into()]).is_err(),
                "expected rejection for {bad}"
            );
        }
    }
}
