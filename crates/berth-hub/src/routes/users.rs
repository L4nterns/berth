use crate::auth::{AuthContext, Principal};
use crate::crypto::hash_password;
use crate::routes::agents::{validate_allowed_nodes, validate_guardrails};
use crate::routes::auth::acquire_argon2_permit;
use crate::state::{ApiErr, ApiResult, AppState};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use berth_common::{
    validate_password, validate_username, AgentGuardrails, CreateUserRequest, UpdateUserRequest,
};

const NO_STORE: &str = "no-store, no-cache, must-revalidate";

/// Re-verifies under `commit_mutex` that the calling Admin's session is still active,
/// non-disabled, and holds Admin role (preventing a session revoked or disabled during
/// Argon2 hashing from committing user creation or password reset).
fn verify_admin_session_active(state: &AppState, ctx: &AuthContext) -> ApiResult<()> {
    let Principal::AdminSession { session_token, .. } = &ctx.principal else {
        return Err(ApiErr(
            StatusCode::FORBIDDEN,
            "This action requires an Admin account.".into(),
        ));
    };
    let still_active = state
        .store
        .authenticate_session(session_token)?
        .is_some_and(|u| u.id == ctx.user_id() && !u.disabled && u.role.is_admin());
    if !still_active {
        return Err(ApiErr(
            StatusCode::UNAUTHORIZED,
            "Admin session expired or was revoked.".into(),
        ));
    }
    Ok(())
}

pub async fn list_users(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_admin()?;
    Ok(Json(state.store.list_users()?))
}

pub async fn create_user(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<CreateUserRequest>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_admin()?;

    let username = validate_username(&req.username)?;
    validate_password(&req.password)?;

    let guardrails = if req.role.is_admin() {
        AgentGuardrails::owner_defaults()
    } else {
        let g = req.guardrails.unwrap_or_default();
        validate_guardrails(&g)?;
        // Fast pre-check before spending an Argon2 permit; re-validated inside commit_mutex below.
        let _ = validate_allowed_nodes(&state.store, &req.allowed_nodes)?;
        g
    };

    let _permit = acquire_argon2_permit(&state).await?;
    let password = req.password;
    let password_hash = tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|e| {
            ApiErr(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Password hashing failed: {e}"),
            )
        })??;
    drop(_permit);

    let (view, allowed_nodes) = {
        let _commit_guard = state.commit_mutex.lock().unwrap();
        verify_admin_session_active(&state, &ctx)?;
        let allowed_nodes = if req.role.is_admin() {
            Vec::new()
        } else {
            validate_allowed_nodes(&state.store, &req.allowed_nodes)?
        };
        let view = state.store.create_user(
            &username,
            &password_hash,
            req.role,
            &guardrails,
            &allowed_nodes,
        )?;
        (view, allowed_nodes)
    };

    let nodes_desc = if allowed_nodes.is_empty() {
        "*".to_string()
    } else {
        allowed_nodes.join(",")
    };
    state.store.record_audit(
        &ctx.actor_label(),
        "user.create",
        &view.username,
        &format!(
            "role={} servers={} max_apps={} max_mem={}MB",
            view.role.as_str(),
            nodes_desc,
            view.guardrails.max_apps,
            view.guardrails.max_total_memory_mb
        ),
        &ctx.remote_ip,
    );

    Ok((
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, NO_STORE)],
        Json(view),
    ))
}

pub async fn update_user(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdateUserRequest>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_admin()?;

    let existing = state
        .store
        .get_user_by_id(&id)?
        .ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "User not found.".into()))?;

    if req.disabled == Some(true) && id == ctx.user_id() {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            "You cannot disable your own account.".into(),
        ));
    }

    let next_guardrails = match req.guardrails {
        Some(g) if !existing.role.is_admin() => {
            validate_guardrails(&g)?;
            Some(g)
        }
        _ => None,
    };
    // Fast pre-checks before spending an Argon2 permit; allowed_nodes is re-validated inside
    // commit_mutex after Argon2 completes so concurrent node delete/rename cannot leave stale names.
    if let Some(ref raw) = req.allowed_nodes {
        if !existing.role.is_admin() {
            let _ = validate_allowed_nodes(&state.store, raw)?;
        }
    }
    let next_password_hash = if let Some(password) = req.password {
        validate_password(&password)?;
        let _permit = acquire_argon2_permit(&state).await?;
        let hash = tokio::task::spawn_blocking(move || hash_password(&password))
            .await
            .map_err(|e| {
                ApiErr(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Password hashing failed: {e}"),
                )
            })??;
        drop(_permit);
        Some(hash)
    } else {
        None
    };

    let updated = {
        let _commit_guard = state.commit_mutex.lock().unwrap();
        verify_admin_session_active(&state, &ctx)?;
        let fresh = state
            .store
            .get_user_by_id(&id)?
            .ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "User not found.".into()))?;
        let next_nodes = match req.allowed_nodes {
            Some(ref raw) if !fresh.role.is_admin() => {
                Some(validate_allowed_nodes(&state.store, raw)?)
            }
            _ => None,
        };
        state.store.update_user(
            &id,
            next_guardrails.as_ref(),
            next_nodes.as_deref(),
            req.disabled,
            next_password_hash.as_deref(),
        )?
    };

    state.notify_auth_changed();

    let nodes_desc = if updated.allowed_nodes.is_empty() {
        "*".to_string()
    } else {
        updated.allowed_nodes.join(",")
    };
    state.store.record_audit(
        &ctx.actor_label(),
        "user.update",
        &updated.username,
        &format!(
            "disabled={} servers={} max_apps={} max_mem={}MB password_reset={}",
            updated.disabled,
            nodes_desc,
            updated.guardrails.max_apps,
            updated.guardrails.max_total_memory_mb,
            next_password_hash.is_some()
        ),
        &ctx.remote_ip,
    );

    Ok(([(header::CACHE_CONTROL, NO_STORE)], Json(updated)))
}

pub async fn delete_user(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_admin()?;

    let deleted_username = {
        let _commit_guard = state.commit_mutex.lock().unwrap();
        state.store.delete_user(&id, ctx.user_id())?
    };
    state.notify_auth_changed();
    state.store.record_audit(
        &ctx.actor_label(),
        "user.delete",
        &deleted_username,
        "deleted",
        &ctx.remote_ip,
    );
    Ok(StatusCode::NO_CONTENT)
}
