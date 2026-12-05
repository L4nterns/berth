use crate::auth::{AuthContext, Principal};
use crate::db::{now_iso, AgentKeyUpdate, ExpiryUpdate, Store};
use crate::routes::apps::{require_app_and_node_access, sync_node_routes};
use crate::state::{ApiErr, ApiResult, AppState};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use berth_common::{
    validate_allowed_nodes_within_ceiling, validate_app_name, validate_guardrails_within_ceiling,
    validate_node_name, AccessLevel, AgentGuardrails, CreateAgentKeyRequest,
    CreatedAgentKeyResponse, LiveEvent, NodeCommand, NodeCommandResult, StopAgentAppsFailure,
    StopAgentAppsResponse, UpdateAgentKeyRequest, MAX_AGENT_APPS, MAX_AGENT_TOTAL_MEMORY_MB,
    MAX_CONTAINER_CPUS, MAX_CONTAINER_MEMORY_MB, MAX_CONTAINER_PIDS, MIN_CONTAINER_CPUS,
    MIN_CONTAINER_MEMORY_MB, MIN_CONTAINER_PIDS, NO_ALLOWED_NODES_SENTINEL,
};
use serde_json::json;
use std::collections::HashSet;
use tokio::sync::mpsc;

const NO_STORE: &str = "no-store, no-cache, must-revalidate";

fn validate_expiry_days(days: Option<u64>) -> ApiResult<Option<u64>> {
    if let Some(value) = days {
        if !(1..=3650).contains(&value) {
            return Err(ApiErr(
                StatusCode::BAD_REQUEST,
                "expires_in_days must be 1-3650.".into(),
            ));
        }
    }
    Ok(days)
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
    if !(MIN_CONTAINER_PIDS..=MAX_CONTAINER_PIDS).contains(&g.max_pids) {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            format!("max_pids must be {MIN_CONTAINER_PIDS}-{MAX_CONTAINER_PIDS}."),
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

/// Rejects Harness Key creation/updates when the owning non-Admin User's server allowlist was
/// reduced to the fail-closed `["(none)"]` sentinel (e.g. after their only assigned server was
/// deleted).
fn require_owner_has_allowed_servers(
    owner: &crate::db::UserRecord,
    is_self: bool,
) -> ApiResult<()> {
    if !owner.role.is_admin()
        && owner
            .allowed_nodes
            .iter()
            .any(|n| n.eq_ignore_ascii_case(NO_ALLOWED_NODES_SENTINEL))
    {
        let msg = if is_self {
            "Your account has no allowed servers assigned; contact an admin.".into()
        } else {
            format!(
                "User '{}' has no allowed servers assigned; assign a server to their account first.",
                owner.username
            )
        };
        return Err(ApiErr(StatusCode::FORBIDDEN, msg));
    }
    Ok(())
}

/// Reloads the live caller session and key-owning user record inside `commit_mutex` (so concurrent
/// user updates, revocations, or server deletions cannot race) and enforces that whenever the
/// key's owning user is a non-Admin User, the key's guardrails, allowed servers (including
/// `NO_ALLOWED_NODES_SENTINEL`), and `shared_apps` ownership remain strictly within the owner's
/// ceiling — even when an Admin is editing that User's key.
fn enforce_live_user_ceiling_for_key(
    store: &Store,
    ctx: &AuthContext,
    owner_user_id: &str,
    guardrails: &AgentGuardrails,
    raw_nodes: &[String],
    shared_apps: &[String],
) -> ApiResult<Vec<String>> {
    let session_token = match &ctx.principal {
        Principal::AdminSession { session_token, .. }
        | Principal::UserSession { session_token, .. } => session_token.as_str(),
        Principal::AgentKey { .. } => {
            return Err(ApiErr(
                StatusCode::FORBIDDEN,
                "Session authentication required.".into(),
            ));
        }
    };
    let caller = store
        .authenticate_session(session_token)?
        .filter(|u| u.id == ctx.user_id() && !u.disabled)
        .ok_or_else(|| ApiErr(StatusCode::UNAUTHORIZED, "Account no longer active.".into()))?;
    if ctx.is_admin() && !caller.role.is_admin() {
        return Err(ApiErr(
            StatusCode::UNAUTHORIZED,
            "Account no longer active.".into(),
        ));
    }

    let is_self = owner_user_id == caller.id;
    let owner = if is_self {
        caller
    } else {
        store
            .get_user_by_id(owner_user_id)?
            .ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "Key owner account not found.".into()))?
    };

    require_owner_has_allowed_servers(&owner, is_self)?;
    let nodes = validate_allowed_nodes(store, raw_nodes)?;
    if !owner.role.is_admin() {
        validate_guardrails_within_ceiling(guardrails, &owner.guardrails)
            .map_err(|msg| ApiErr(StatusCode::BAD_REQUEST, msg))?;
        validate_allowed_nodes_within_ceiling(&nodes, &owner.allowed_nodes)
            .map_err(|msg| ApiErr(StatusCode::BAD_REQUEST, msg))?;
        for app_name in shared_apps {
            let app = store.get_app_by_name(app_name)?;
            let owned = app.as_ref().is_some_and(|a| a.owner_user_id == owner.id);
            if !owned {
                let msg = if is_self {
                    format!("Cannot share app '{app_name}': you may only share apps that you own.")
                } else {
                    format!(
                        "Cannot share app '{app_name}' with this key: '{}' does not own that app.",
                        owner.username
                    )
                };
                return Err(ApiErr(StatusCode::FORBIDDEN, msg));
            }
        }
    }
    Ok(nodes)
}

fn require_key_ownership(
    store: &Store,
    ctx: &AuthContext,
    key_id: &str,
) -> ApiResult<crate::db::AgentKeyRecord> {
    let existing = store
        .get_agent_key_by_id(key_id)?
        .ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "Agent key not found.".into()))?;
    if !ctx.is_admin() && existing.owner_user_id != ctx.user_id() {
        return Err(ApiErr(
            StatusCode::FORBIDDEN,
            "You are not permitted to access this agent key.".into(),
        ));
    }
    Ok(existing)
}

pub async fn list_agents(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_session()?;
    let scope = if ctx.is_admin() {
        None
    } else {
        Some(ctx.user_id())
    };
    Ok(Json(state.store.list_agent_keys(scope)?))
}

pub async fn create_agent(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<CreateAgentKeyRequest>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_session()?;
    let name = req.name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            "Agent key name must be 1-64 characters.".into(),
        ));
    }
    validate_guardrails(&req.guardrails)?;
    let shared_apps = validate_shared_apps(&req.shared_apps)?;
    let expires_in_days = validate_expiry_days(req.expires_in_days)?;

    let (agent, plaintext, nodes) = {
        let _commit_guard = state.commit_mutex.lock().unwrap();
        let nodes = enforce_live_user_ceiling_for_key(
            &state.store,
            &ctx,
            ctx.user_id(),
            &req.guardrails,
            &req.allowed_nodes,
            &shared_apps,
        )?;
        let (agent, plaintext) = state.store.create_agent_key(
            ctx.user_id(),
            ctx.username(),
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
            "owner={} access={} servers={} max_apps={} max_mem={}MB",
            ctx.username(),
            req.access.as_str(),
            nodes_desc,
            req.guardrails.max_apps,
            req.guardrails.max_total_memory_mb
        ),
        &ctx.remote_ip,
    );
    Ok((
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, NO_STORE)],
        Json(CreatedAgentKeyResponse { agent, plaintext }),
    ))
}

pub async fn update_agent_key(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdateAgentKeyRequest>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_session()?;
    let name = req.name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            "Agent key name must be 1-64 characters.".into(),
        ));
    }
    validate_guardrails(&req.guardrails)?;
    let shared_apps = validate_shared_apps(&req.shared_apps)?;
    let expiry = if req.clear_expiry {
        ExpiryUpdate::Clear
    } else if let Some(days) = validate_expiry_days(req.expires_in_days)? {
        ExpiryUpdate::Days(days)
    } else {
        ExpiryUpdate::Keep
    };

    let nodes = {
        let _commit_guard = state.commit_mutex.lock().unwrap();
        let existing_rec = require_key_ownership(&state.store, &ctx, &id)?;
        if existing_rec.revoked {
            return Err(ApiErr(StatusCode::NOT_FOUND, "Agent key not found.".into()));
        }
        let (existing_app_count, existing_alloc_mem) =
            state.store.resource_usage(Some(&id), None)?;
        if req.access == AccessLevel::Full && req.guardrails.max_apps < existing_app_count {
            return Err(ApiErr(
                StatusCode::BAD_REQUEST,
                format!(
                    "max_apps cannot be lower than the {existing_app_count} app(s) already in use."
                ),
            ));
        }
        if req.access == AccessLevel::Full
            && req.guardrails.max_total_memory_mb < existing_alloc_mem
        {
            return Err(ApiErr(
                StatusCode::BAD_REQUEST,
                format!(
                    "Total memory pool cannot be lower than the {existing_alloc_mem} MB already allocated."
                ),
            ));
        }

        let nodes = enforce_live_user_ceiling_for_key(
            &state.store,
            &ctx,
            &existing_rec.owner_user_id,
            &req.guardrails,
            &req.allowed_nodes,
            &shared_apps,
        )?;
        let updated = state.store.update_agent_key_metadata(
            &id,
            &AgentKeyUpdate {
                name,
                access: req.access,
                shared_apps: &shared_apps,
                allowed_nodes: &nodes,
                guardrails: &req.guardrails,
                expiry,
            },
        )?;
        if !updated {
            return Err(ApiErr(StatusCode::NOT_FOUND, "Agent key not found.".into()));
        }
        nodes
    };
    state.notify_auth_changed();
    let nodes_desc = if nodes.is_empty() {
        "*".to_string()
    } else {
        nodes.join(",")
    };
    state.store.record_audit(
        &ctx.actor_label(),
        "agent.update",
        name,
        &format!(
            "access={} servers={} max_apps={} max_mem={}MB",
            req.access.as_str(),
            nodes_desc,
            req.guardrails.max_apps,
            req.guardrails.max_total_memory_mb
        ),
        &ctx.remote_ip,
    );
    Ok(StatusCode::NO_CONTENT)
}

pub async fn revoke_agent(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_session()?;
    let existing = {
        let _commit_guard = state.commit_mutex.lock().unwrap();
        let existing = require_key_ownership(&state.store, &ctx, &id)?;
        let revoked = state.store.revoke_agent_key(&id)?;
        if !revoked {
            return Err(ApiErr(StatusCode::NOT_FOUND, "Agent key not found.".into()));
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
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_session()?;
    let existing = require_key_ownership(&state.store, &ctx, &id)?;
    let token = state
        .store
        .agent_key_token(&id)?
        .ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "Agent key not found.".into()))?;
    state.store.record_audit(
        &ctx.actor_label(),
        "agent.token_view",
        &existing.name,
        "token revealed",
        &ctx.remote_ip,
    );
    Ok((
        [(header::CACHE_CONTROL, NO_STORE)],
        Json(json!({ "token": token })),
    ))
}

pub async fn rotate_agent_token(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_session()?;
    let (existing, token) = {
        let _commit_guard = state.commit_mutex.lock().unwrap();
        let existing = require_key_ownership(&state.store, &ctx, &id)?;
        let token = state.store.rotate_agent_key_token(&id)?.ok_or_else(|| {
            ApiErr(
                StatusCode::NOT_FOUND,
                "Agent key not found or revoked.".into(),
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
    Ok((
        [(header::CACHE_CONTROL, NO_STORE)],
        Json(json!({ "token": token })),
    ))
}

pub async fn stop_agent_apps(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_session()?;
    let existing = require_key_ownership(&state.store, &ctx, &id)?;

    let apps = state.store.list_app_records_by_agent(&id)?;
    let mut stopped = Vec::new();
    let mut failed = Vec::new();
    let mut affected_nodes = HashSet::new();

    for candidate in apps {
        let lock = state.lock_app(&candidate.name).await;
        let _guard = lock.lock().await;
        let Some(mut app) = state.store.get_app_by_name(&candidate.name)? else {
            continue;
        };
        if app.agent_key_id.as_deref() != Some(id.as_str()) || app.status != "running" {
            continue;
        }
        if require_app_and_node_access(&state.store, &ctx, &app).is_err() {
            continue;
        }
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
        let _ = state.store.upsert_app(&app);
        let node_name = state
            .store
            .get_node_by_id(&app.node_id)?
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
            app.owner_user_id.clone(),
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
        state.notify_port_gateways();
        state.emit_admin(LiveEvent::GatewayUpdated);
    }

    state.store.record_audit(
        &ctx.actor_label(),
        "agent.stop_apps",
        &existing.name,
        &format!("stopped={} failed={}", stopped.len(), failed.len()),
        &ctx.remote_ip,
    );
    Ok(Json(StopAgentAppsResponse { stopped, failed }))
}
