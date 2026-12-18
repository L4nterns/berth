use crate::auth::{reload_live_auth_context, PeerAddr};
use crate::db::{now_iso, Store};
use crate::routes::apps::sync_node_routes;
use crate::state::{ApiErr, ApiResult, AppState};
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use berth_common::{
    validate_app_name, validate_node_name, AgentGuardrails, CreateAgentKeyRequest,
    CreatedAgentKeyResponse, LiveEvent, NodeCommand, NodeCommandResult, StopAgentAppsFailure,
    StopAgentAppsResponse, MAX_AGENT_APPS, MAX_AGENT_KEY_EXPIRY_DAYS, MAX_AGENT_TOTAL_MEMORY_MB,
    MAX_CONTAINER_CPUS, MAX_CONTAINER_MEMORY_MB, MIN_CONTAINER_CPUS, MIN_CONTAINER_MEMORY_MB,
};
use serde_json::json;
use std::collections::HashSet;
use tokio::sync::mpsc;

fn validate_expiry_days(days: Option<u64>) -> ApiResult<Option<u64>> {
    let Some(value) = days else {
        return Ok(None);
    };
    if !(1..=MAX_AGENT_KEY_EXPIRY_DAYS).contains(&value) {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            format!("expires_in_days must be 1-{MAX_AGENT_KEY_EXPIRY_DAYS} or null (unlimited)."),
        ));
    }
    Ok(Some(value))
}

pub fn validate_guardrails(g: &AgentGuardrails) -> ApiResult<()> {
    if g.max_apps > MAX_AGENT_APPS {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            format!("max_apps must be 0-{MAX_AGENT_APPS} (0 = shared apps only)."),
        ));
    }
    if g.max_memory_mb < MIN_CONTAINER_MEMORY_MB
        || g.max_memory_mb > MAX_CONTAINER_MEMORY_MB
        || g.max_total_memory_mb < g.max_memory_mb
        || g.max_total_memory_mb > MAX_AGENT_TOTAL_MEMORY_MB
    {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            format!(
                "Invalid memory guardrail bounds (per-app {MIN_CONTAINER_MEMORY_MB}-{MAX_CONTAINER_MEMORY_MB} MB, pool <= {MAX_AGENT_TOTAL_MEMORY_MB} MB)."
            ),
        ));
    }
    if !(MIN_CONTAINER_CPUS..=MAX_CONTAINER_CPUS).contains(&g.max_cpus) {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            format!("max_cpus must be {MIN_CONTAINER_CPUS}-{MAX_CONTAINER_CPUS}."),
        ));
    }
    Ok(())
}

fn validate_shared_apps(raw_apps: &[String]) -> ApiResult<Vec<String>> {
    let mut apps = Vec::new();
    for raw in raw_apps {
        let clean = validate_app_name(raw)?;
        if !apps.contains(&clean) {
            apps.push(clean);
        }
    }
    Ok(apps)
}

pub fn validate_allowed_nodes(store: &Store, raw_nodes: &[String]) -> ApiResult<Vec<String>> {
    let mut nodes = Vec::new();
    for raw in raw_nodes {
        let name = validate_node_name(raw)?;
        if store.get_node_by_name(&name)?.is_none() {
            return Err(ApiErr(
                StatusCode::BAD_REQUEST,
                format!("Server '{name}' does not exist."),
            ));
        }
        if !nodes.contains(&name) {
            nodes.push(name);
        }
    }
    Ok(nodes)
}

pub async fn list_agents(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_owner()?;
    Ok(Json(state.store.list_agent_keys()?))
}

pub async fn create_agent(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<CreateAgentKeyRequest>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_owner()?;
    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            "Harness key name must be 1-64 characters.".into(),
        ));
    }
    validate_guardrails(&req.guardrails)?;
    let shared_apps = validate_shared_apps(&req.shared_apps)?;
    let expires_in_days = validate_expiry_days(req.expires_in_days)?;

    let (agent, plaintext, nodes) = {
        let _commit_guard = state.commit_mutex.lock().unwrap();
        let live_ctx = reload_live_auth_context(&state.store, &ctx)?;
        live_ctx.require_owner()?;
        let nodes = validate_allowed_nodes(&state.store, &req.allowed_nodes)?;
        let (agent, plaintext) = state.store.create_agent_key(
            name,
            req.access,
            &shared_apps,
            &nodes,
            &req.guardrails,
            expires_in_days,
        )?;
        (agent, plaintext, nodes)
    };
    let nodes_desc = if nodes.is_empty() {
        "*".to_string()
    } else {
        nodes.join(",")
    };
    state.store.record_audit(
        &ctx.actor_label(),
        "agent.create",
        &agent.name,
        &format!(
            "access={} servers={} max_apps={} max_mem={}MB",
            req.access.as_str(),
            nodes_desc,
            req.guardrails.max_apps,
            req.guardrails.max_total_memory_mb
        ),
        &ctx.remote_ip,
    );
    Ok((
        StatusCode::CREATED,
        Json(CreatedAgentKeyResponse { agent, plaintext }),
    ))
}

pub async fn revoke_agent(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_owner()?;
    let existing = {
        let _commit_guard = state.commit_mutex.lock().unwrap();
        let live_ctx = reload_live_auth_context(&state.store, &ctx)?;
        live_ctx.require_owner()?;
        let existing = state
            .store
            .get_agent_key_by_id(&id)?
            .ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "Harness key not found.".into()))?;
        let revoked = state.store.revoke_agent_key(&id)?;
        if !revoked {
            return Err(ApiErr(
                StatusCode::NOT_FOUND,
                "Harness key not found.".into(),
            ));
        }
        existing
    };
    state.notify_auth_changed();
    state.store.record_audit(
        &ctx.actor_label(),
        "agent.revoke",
        &existing.name,
        "revoked",
        &ctx.remote_ip,
    );
    Ok(StatusCode::NO_CONTENT)
}

pub async fn reveal_agent_token(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_owner()?;
    let existing = state
        .store
        .get_agent_key_by_id(&id)?
        .ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "Harness key not found.".into()))?;
    if existing.revoked || existing.is_expired() {
        return Err(ApiErr(
            StatusCode::CONFLICT,
            "Harness key is revoked or expired; create a new key instead.".into(),
        ));
    }
    let token = state
        .store
        .agent_key_token(&id)?
        .ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "Harness key not found.".into()))?;
    state.store.record_audit(
        &ctx.actor_label(),
        "agent.token_view",
        &existing.name,
        "token revealed",
        &ctx.remote_ip,
    );
    Ok(Json(json!({ "token": token })))
}

pub async fn rotate_agent_token(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_owner()?;
    let (existing, token) = {
        let _commit_guard = state.commit_mutex.lock().unwrap();
        let live_ctx = reload_live_auth_context(&state.store, &ctx)?;
        live_ctx.require_owner()?;
        let existing = state
            .store
            .get_agent_key_by_id(&id)?
            .ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "Harness key not found.".into()))?;
        if existing.revoked || existing.is_expired() {
            return Err(ApiErr(
                StatusCode::CONFLICT,
                "Harness key is revoked or expired; create a new key instead.".into(),
            ));
        }
        let token = state.store.rotate_agent_key_token(&id)?.ok_or_else(|| {
            ApiErr(
                StatusCode::NOT_FOUND,
                "Harness key not found or revoked.".into(),
            )
        })?;
        (existing, token)
    };
    state.notify_auth_changed();
    state.store.record_audit(
        &ctx.actor_label(),
        "agent.rotate",
        &existing.name,
        "token rotated",
        &ctx.remote_ip,
    );
    Ok(Json(json!({ "token": token })))
}

pub async fn stop_agent_apps(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_owner()?;
    let existing = state
        .store
        .get_agent_key_by_id(&id)?
        .ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "Agent key not found.".into()))?;

    let apps = state.store.list_app_records_by_agent(&id)?;
    let mut stopped = Vec::new();
    let mut failed = Vec::new();
    let mut affected_nodes = HashSet::new();
    let mut abort_err: Option<ApiErr> = None;

    for candidate in apps {
        let lock = state.lock_app(&candidate.name).await;
        let _guard = lock.lock().await;
        // Re-verify live Owner session after waiting on app_lock so logout-all / password change
        // halts the kill-switch immediately while still reconciling any apps already stopped.
        if let Err(err) = reload_live_auth_context(&state.store, &ctx).map_err(ApiErr::from) {
            abort_err = Some(err);
            break;
        }
        let mut app = match state.store.get_app_by_name(&candidate.name) {
            Ok(Some(app)) => app,
            Ok(None) => continue,
            Err(err) => {
                abort_err = Some(err.into());
                break;
            }
        };
        if app.agent_key_id.as_deref() != Some(id.as_str()) || app.status != "running" {
            continue;
        }
        let (log_tx, _) = mpsc::channel(1);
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
            .await;
        let failure = match outcome {
            Ok(NodeCommandResult::Stopped) => None,
            Ok(NodeCommandResult::Error { message }) => Some(message),
            Ok(_) => Some("Unexpected server response.".into()),
            Err(err) => Some(format!("{err:#}")),
        };
        if let Some(message) = failure {
            failed.push(StopAgentAppsFailure {
                app_name: app.name.clone(),
                message,
            });
            continue;
        }
        app.status = "stopped".into();
        app.upstream_ip = None;
        app.updated_at = now_iso();
        if let Err(error) = state.store.upsert_app(&app) {
            abort_err = Some(error.into());
            break;
        }
        let node_name = state
            .store
            .get_node_by_id(&app.node_id)
            .ok()
            .flatten()
            .map(|n| n.name)
            .unwrap_or_default();
        affected_nodes.insert(app.node_id.clone());
        state.clear_metric(&app.name);
        state.emit_app(
            LiveEvent::AppUpdated {
                app_name: app.name.clone(),
                status: "stopped".into(),
            },
            app.name.clone(),
            node_name,
            app.agent_key_id.clone(),
            Vec::new(),
        );
        stopped.push(app.name);
    }

    if !stopped.is_empty() {
        state.refresh_domain_routes();
        for node_id in affected_nodes {
            sync_node_routes(&state, &node_id).await;
        }
        state.emit_owner(LiveEvent::GatewayUpdated);
    }

    if !stopped.is_empty() || abort_err.is_none() {
        let detail = if abort_err.is_some() {
            format!(
                "stopped={} failed={} aborted=true",
                stopped.len(),
                failed.len()
            )
        } else {
            format!("stopped={} failed={}", stopped.len(), failed.len())
        };
        state.store.record_audit(
            &ctx.actor_label(),
            "agent.stop_apps",
            &existing.name,
            &detail,
            &ctx.remote_ip,
        );
    }
    if let Some(err) = abort_err {
        return Err(err);
    }
    Ok(Json(StopAgentAppsResponse { stopped, failed }))
}
