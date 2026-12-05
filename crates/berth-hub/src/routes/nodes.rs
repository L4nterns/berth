use crate::auth::{extract_remote_ip, AuthContext};
use crate::crypto::sha256_hex;
use crate::db::NodeRecord;
use crate::hub::PendingRequest;
use crate::routes::apps::sync_node_routes;
use crate::state::{ApiErr, ApiResult, AppState};
use axum::body::Body;
use axum::extract::ws::{Message as WsMsg, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, Method, Response, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use berth_common::{
    validate_node_name, AccessLevel, AgentToControl, ControlToAgent, CreateNodeRequest,
    CreatedNodeResponse, NodeView, TunnelMux, UpdateNodeRequest,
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
const NO_STORE: &str = "no-store, no-cache, must-revalidate";

pub async fn list_nodes_data(state: &AppState, ctx: &AuthContext) -> ApiResult<Vec<NodeView>> {
    let online_ids = state.hub.online_node_ids().await;
    let tunnel_ids = state.hub.connected_tunnel_ids().await;
    let nodes = state.store.list_nodes()?;
    Ok(nodes
        .into_iter()
        .filter(|(n, _)| ctx.is_node_allowed(&n.name))
        .map(|(n, count)| {
            let online = online_ids.contains(&n.id);
            let tunnel_connected = tunnel_ids.contains(&n.id);
            state
                .store
                .node_to_view(&n, count, online, tunnel_connected)
        })
        .collect())
}

pub async fn list_nodes(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_access(AccessLevel::Read)?;
    Ok(Json(list_nodes_data(&state, &ctx).await?))
}

pub async fn create_node(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<CreateNodeRequest>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_admin()?;
    let name = validate_node_name(&req.name)?;
    let region = req.region.trim();
    if region.is_empty() || region.len() > 32 {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            "Region must be 1-32 characters.".into(),
        ));
    }

    let (rec, join_token) = state.store.create_node(&name, region)?;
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
        [(header::CACHE_CONTROL, NO_STORE)],
        Json(CreatedNodeResponse {
            node: view,
            join_token,
        }),
    ))
}

pub async fn rotate_node_token(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_admin()?;
    let (node, join_token) = {
        let _lifecycle = state.node_lifecycle_mutex.lock().await;
        let (node, join_token) = {
            let _commit_lock = state.commit_mutex.lock().unwrap();
            state
                .store
                .rotate_node_join_token(&id)?
                .ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "Server not found.".into()))?
        };
        // Immediately sever active control & reverse-tunnel sessions authenticated with the old
        // token while holding `node_lifecycle_mutex`, preventing any in-flight WS upgrade with the
        // rotated token from registering after `kick()` finishes.
        state.hub.kick(&node.id).await;
        (node, join_token)
    };
    state.clear_node_metrics(&node.id);
    state.emit_node(node.name.clone(), false);
    let app_count = state.store.node_app_count(&node.id)?;
    state.store.record_audit(
        &ctx.actor_label(),
        "server.token_rotate",
        &node.name,
        "join token rotated; active sessions disconnected",
        &ctx.remote_ip,
    );
    Ok((
        [(header::CACHE_CONTROL, NO_STORE)],
        Json(CreatedNodeResponse {
            node: state.store.node_to_view(&node, app_count, false, false),
            join_token,
        }),
    ))
}

pub async fn delete_node(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_admin()?;
    let target_name = {
        let _lifecycle = state.node_lifecycle_mutex.lock().await;
        let target_name = {
            let _commit_lock = state.commit_mutex.lock().unwrap();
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
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdateNodeRequest>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_admin()?;
    let name = validate_node_name(&req.name)?;
    let region = req.region.trim();
    if region.is_empty() || region.len() > 32 {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            "Region must be 1-32 characters.".into(),
        ));
    }
    {
        let _commit_lock = state.commit_mutex.lock().unwrap();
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

// ---------------------------------------------------------------------------
// Compute Node WebSocket Hub (berth-node <-> berth-hub)
// ---------------------------------------------------------------------------

pub async fn node_ws_connect(
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> ApiResult<Response<Body>> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .ok_or_else(|| {
            ApiErr(
                StatusCode::UNAUTHORIZED,
                "Missing server join token.".into(),
            )
        })?;

    let node = state.store.authenticate_node_token(token)?.ok_or_else(|| {
        ApiErr(
            StatusCode::UNAUTHORIZED,
            "Invalid server join token.".into(),
        )
    })?;

    let token_hash = sha256_hex(token);
    let remote_ip = extract_remote_ip(&headers, &state.trusted_proxies);
    Ok(ws
        .max_message_size(MAX_CONTROL_WS_BYTES)
        .max_frame_size(MAX_CONTROL_WS_BYTES)
        .on_upgrade(move |socket| handle_node_socket(state, node, token_hash, remote_ip, socket)))
}

type ControlRegistration = (Arc<RwLock<HashMap<String, PendingRequest>>>, Uuid, String);

/// Atomically re-verifies the node's join-token hash and registers its control channel under
/// `node_lifecycle_mutex` so a concurrent `rotate_node_token` or `delete_node` cannot be raced
/// across the HTTP-auth-to-WebSocket-upgrade window.
pub(crate) async fn register_verified_node_control(
    state: &AppState,
    node: &NodeRecord,
    token_hash: &str,
    ctrl_tx: mpsc::UnboundedSender<ControlToAgent>,
) -> Option<ControlRegistration> {
    let _lifecycle = state.node_lifecycle_mutex.lock().await;
    match state.store.verify_node_token_hash(&node.id, token_hash) {
        Ok(true) => {
            let live_name = state
                .store
                .get_node_by_id(&node.id)
                .ok()
                .flatten()
                .map(|n| n.name)
                .unwrap_or_else(|| node.name.clone());
            let (pending_map, conn_id) = state.hub.register(node.id.clone(), ctrl_tx).await;
            Some((pending_map, conn_id, live_name))
        }
        Ok(false) | Err(_) => None,
    }
}

/// Atomically re-verifies the node's join-token hash and registers its reverse tunnel under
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
            let live_name = state
                .store
                .get_node_by_id(&node.id)
                .ok()
                .flatten()
                .map(|n| n.name)
                .unwrap_or_else(|| node.name.clone());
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
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ControlToAgent>();
    let Some((pending_map, conn_id, live_name)) =
        register_verified_node_control(&state, &node, &token_hash, ctrl_tx.clone()).await
    else {
        warn!(
            server = %node.name,
            id = %node.id,
            %remote_ip,
            "rejecting berth-node control upgrade: join token rotated or server deleted"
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

    let routes = state.store.routes_for_node(&node.id).unwrap_or_default();
    let known_apps = state
        .store
        .list_node_known_apps(&node.id)
        .unwrap_or_default();
    let purge_volume_app_ids = state
        .store
        .list_pending_volume_purges(&node.id)
        .unwrap_or_default();
    let _ = ctrl_tx.send(ControlToAgent::Welcome {
        node_id: node.id.clone(),
        routes,
        known_apps,
        purge_volume_app_ids,
    });
    // Drop our local sender so `hub.kick()` or a superseding reconnect closes `ctrl_rx`
    // immediately, ending the writer task and waking the read loop below.
    drop(ctrl_tx);

    let mut writer = tokio::spawn(async move {
        let mut ping = tokio::time::interval(Duration::from_secs(20));
        ping.tick().await;
        loop {
            tokio::select! {
                msg = ctrl_rx.recv() => {
                    let Some(msg) = msg else { break };
                    if let Ok(text) = serde_json::to_string(&msg) {
                        if ws_tx.send(WsMsg::Text(text.into())).await.is_err() {
                            break;
                        }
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
                continue;
            }
        };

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
                let map = pending_map.read().await;
                if let Some(req) = map.get(&request_id) {
                    let _ = req.log_tx.send(line);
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
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .ok_or_else(|| {
            ApiErr(
                StatusCode::UNAUTHORIZED,
                "Missing server join token.".into(),
            )
        })?;

    let node = state.store.authenticate_node_token(token)?.ok_or_else(|| {
        ApiErr(
            StatusCode::UNAUTHORIZED,
            "Invalid server join token.".into(),
        )
    })?;

    let token_hash = sha256_hex(token);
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
            "rejecting berth-node tunnel upgrade: join token rotated or server deleted"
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
