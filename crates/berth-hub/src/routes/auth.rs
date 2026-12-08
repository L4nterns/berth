use crate::auth::{
    extract_cookies, extract_remote_ip, session_cookie_name, verify_csrf_and_origin, AuthContext,
    PeerAddr, Principal,
};
use crate::crypto::{hash_password, verify_password};
use crate::db::{now_iso, Store};
use crate::state::{ApiErr, ApiResult, AppState, AuthRateLimiter, BroadcastEvent, EventScope};
use axum::body::Body;
use axum::extract::{Extension, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, Response, StatusCode};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::IntoResponse;
use axum::Json;
use berth_common::{
    validate_hub_public_url, validate_password, validate_username, AccessLevel,
    ChangePasswordRequest, HealthResponse, IdentityView, LiveEvent, LoginRequest, SetupRequest,
};
use std::convert::Infallible;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, OwnedSemaphorePermit};
use tokio_stream::wrappers::ReceiverStream;

const MAX_PASSWORD_LEN: usize = 128;
const ARGON2_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

fn dummy_password_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| {
        hash_password("berth-dummy-timing-guard-v1")
            .expect("failed to initialize dummy Argon2 hash")
    })
}

pub async fn acquire_argon2_permit(state: &AppState) -> ApiResult<OwnedSemaphorePermit> {
    tokio::time::timeout(
        ARGON2_ACQUIRE_TIMEOUT,
        state.argon2_slots.clone().acquire_owned(),
    )
    .await
    .map_err(|_| {
        ApiErr(
            StatusCode::SERVICE_UNAVAILABLE,
            "Authentication service is busy; try again shortly.".into(),
        )
    })?
    .map_err(|_| {
        ApiErr(
            StatusCode::SERVICE_UNAVAILABLE,
            "Authentication service is shutting down.".into(),
        )
    })
}

fn build_session_cookie(token: &str, secure: bool, clear: bool) -> HeaderValue {
    let name = session_cookie_name(secure);
    let sec = if secure { "; Secure" } else { "" };
    let val = if clear {
        format!("{name}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{sec}")
    } else {
        format!("{name}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=604800{sec}")
    };
    HeaderValue::from_str(&val).unwrap()
}

pub async fn health(State(state): State<AppState>) -> ApiResult<impl IntoResponse> {
    let initialized = state.store.has_owner()?;
    Ok(Json(HealthResponse {
        status: "ok".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        initialized,
    }))
}

pub fn identity_view(state: &AppState, ctx: &AuthContext) -> ApiResult<IdentityView> {
    let (app_count, allocated_memory_mb) = match &ctx.principal {
        Principal::OwnerSession { .. } => state.store.resource_usage(None, None)?,
        Principal::AgentKey { key, .. } => state.store.resource_usage(Some(&key.id), None)?,
    };
    let gw = state.store.gateway_settings()?;
    Ok(IdentityView {
        principal_type: ctx.principal_type().to_string(),
        username: ctx.username().to_string(),
        agent_key_id: ctx.agent_key_id().map(ToString::to_string),
        agent_name: ctx.agent_name().map(ToString::to_string),
        access: ctx.access(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        allowed_nodes: ctx.allowed_nodes_for_view(),
        shared_apps: ctx.shared_apps(),
        guardrails: ctx.effective_guardrails(),
        app_count,
        allocated_memory_mb,
        gateway: gw.to_public_summary(state.gateway_timeout_secs),
    })
}

/// One-time initial owner setup directly from the Web UI when starting fresh.
pub async fn setup(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    headers: HeaderMap,
    Json(req): Json<SetupRequest>,
) -> ApiResult<Response<Body>> {
    let remote_ip = extract_remote_ip(&headers, peer, &state.trusted_proxies);
    let rate_ip = AuthRateLimiter::normalize_ip(&remote_ip);
    if !state.auth_limiter.check_and_record(
        &format!("setup:{rate_ip}"),
        12,
        Duration::from_secs(60),
    ) {
        return Err(ApiErr(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts; try again in a minute.".into(),
        ));
    }

    let username = validate_username(&req.username)?;
    validate_password(&req.password)?;
    let hub_public_url = validate_hub_public_url(&req.hub_public_url)?;
    let _permit = acquire_argon2_permit(&state).await?;
    let store = state.store.clone();
    let password = req.password;
    let uname_clone = username.clone();
    let hub_url_clone = hub_public_url.clone();
    let created = tokio::task::spawn_blocking(move || {
        store.init_admin_if_empty(&uname_clone, &password, &hub_url_clone)
    })
    .await
    .map_err(|e| {
        ApiErr(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Setup failed: {e}"),
        )
    })??;

    let Some(owner) = created else {
        return Err(ApiErr(
            StatusCode::CONFLICT,
            "Berth Hub is already initialized.".into(),
        ));
    };

    let session_token = state.store.create_session(&owner.id, 168)?;
    state.store.record_audit(
        &owner.username,
        "auth.setup",
        "console",
        &format!("initial owner account configured (hub_public_url={hub_public_url})"),
        &remote_ip,
    );

    let ctx = AuthContext {
        principal: Principal::OwnerSession {
            session_token: session_token.clone(),
            owner,
        },
        remote_ip,
    };
    let view = identity_view(&state, &ctx)?;
    let mut resp = (StatusCode::CREATED, Json(view)).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        build_session_cookie(&session_token, state.secure_cookies, false),
    );
    Ok(resp)
}

pub async fn login(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> ApiResult<Response<Body>> {
    let remote_ip = extract_remote_ip(&headers, peer, &state.trusted_proxies);
    let rate_ip = AuthRateLimiter::normalize_ip(&remote_ip);
    if !state.auth_limiter.check_and_record(
        &format!("login:{rate_ip}"),
        12,
        Duration::from_secs(60),
    ) {
        return Err(ApiErr(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many login attempts; try again in a minute.".into(),
        ));
    }
    if !state.store.has_owner()? {
        return Err(ApiErr(
            StatusCode::CONFLICT,
            "Berth Hub is not initialized yet. Complete first-time setup first.".into(),
        ));
    }
    if req.password.len() > MAX_PASSWORD_LEN {
        return Err(ApiErr(
            StatusCode::UNAUTHORIZED,
            "Invalid username or password.".into(),
        ));
    }

    let username = req.username.trim().to_ascii_lowercase();
    let owner_entry = if username.is_empty() {
        None
    } else {
        state.store.get_owner_for_login(&username)?
    };

    let _permit = acquire_argon2_permit(&state).await?;
    let password = req.password;
    let hash_to_check = owner_entry
        .as_ref()
        .map(|(_, h)| h.clone())
        .unwrap_or_else(|| dummy_password_hash().to_string());
    let verified = tokio::task::spawn_blocking(move || verify_password(&password, &hash_to_check))
        .await
        .map_err(|e| {
            ApiErr(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Password check failed: {e}"),
            )
        })?;
    drop(_permit);

    let Some((owner, verified_hash)) = owner_entry else {
        state.store.record_audit(
            if username.is_empty() {
                "unknown"
            } else {
                &username
            },
            "auth.login_failed",
            "console",
            "unknown username",
            &remote_ip,
        );
        return Err(ApiErr(
            StatusCode::UNAUTHORIZED,
            "Invalid username or password.".into(),
        ));
    };

    if !verified {
        state.store.record_audit(
            &owner.username,
            "auth.login_failed",
            "console",
            "bad password",
            &remote_ip,
        );
        return Err(ApiErr(
            StatusCode::UNAUTHORIZED,
            "Invalid username or password.".into(),
        ));
    }

    // Atomically re-verify owner identity and password hash under commit_mutex after Argon2
    // so a concurrent password change or CLI password reset cannot be raced.
    let (fresh_owner, session_token) = {
        let _commit_guard = state.commit_mutex.lock().unwrap();
        let Some((fresh_owner, fresh_hash)) = state.store.get_owner_for_login(&username)? else {
            return Err(ApiErr(
                StatusCode::UNAUTHORIZED,
                "Invalid username or password.".into(),
            ));
        };
        if fresh_owner.id != owner.id || fresh_hash != verified_hash {
            state.store.record_audit(
                &fresh_owner.username,
                "auth.login_failed",
                "console",
                "credentials changed during login",
                &remote_ip,
            );
            return Err(ApiErr(
                StatusCode::UNAUTHORIZED,
                "Invalid username or password.".into(),
            ));
        }
        let _ = state.store.touch_owner_last_login(&fresh_owner.id);
        let session_token = state.store.create_session(&fresh_owner.id, 168)?;
        (fresh_owner, session_token)
    };

    let ctx = AuthContext {
        principal: Principal::OwnerSession {
            session_token: session_token.clone(),
            owner: fresh_owner,
        },
        remote_ip: remote_ip.clone(),
    };
    state.store.record_audit(
        &ctx.actor_label(),
        "auth.login",
        "console",
        "session created",
        &remote_ip,
    );

    let view = identity_view(&state, &ctx)?;
    let mut resp = Json(view).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        build_session_cookie(&session_token, state.secure_cookies, false),
    );
    Ok(resp)
}

pub async fn change_password(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordRequest>,
) -> ApiResult<Response<Body>> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_owner()?;

    let rate_ip = AuthRateLimiter::normalize_ip(&ctx.remote_ip);
    if !state.auth_limiter.check_and_record(
        &format!("passwd:{rate_ip}"),
        10,
        Duration::from_secs(60),
    ) {
        return Err(ApiErr(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many password change attempts; try again in a minute.".into(),
        ));
    }
    if req.current_password.len() > MAX_PASSWORD_LEN {
        return Err(ApiErr(
            StatusCode::UNAUTHORIZED,
            "Current password is incorrect.".into(),
        ));
    }

    validate_password(&req.new_password)?;
    let (current_session_token, owner_id) = match &ctx.principal {
        Principal::OwnerSession {
            session_token,
            owner,
        } => (session_token.clone(), owner.id.clone()),
        Principal::AgentKey { .. } => {
            return Err(ApiErr(
                StatusCode::FORBIDDEN,
                "Owner web session required.".into(),
            ));
        }
    };
    let verified_hash = state
        .store
        .get_owner_password_hash(&owner_id)?
        .ok_or_else(|| ApiErr(StatusCode::UNAUTHORIZED, "Owner account not found.".into()))?;

    let _permit = acquire_argon2_permit(&state).await?;
    let current = req.current_password;
    let hash_for_verify = verified_hash.clone();
    let verified = tokio::task::spawn_blocking(move || verify_password(&current, &hash_for_verify))
        .await
        .map_err(|e| {
            ApiErr(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Password check failed: {e}"),
            )
        })?;
    if !verified {
        state.store.record_audit(
            &ctx.actor_label(),
            "auth.password_change_failed",
            "console",
            "bad current password",
            &ctx.remote_ip,
        );
        return Err(ApiErr(
            StatusCode::UNAUTHORIZED,
            "Current password is incorrect.".into(),
        ));
    }

    let next = req.new_password;
    let new_password_hash = tokio::task::spawn_blocking(move || hash_password(&next))
        .await
        .map_err(|e| {
            ApiErr(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Password hashing failed: {e}"),
            )
        })??;
    drop(_permit);

    // Atomically re-verify session validity and unchanged password hash before revoking
    // previous sessions, updating the password hash, and minting a fresh session.
    let session_token = {
        let _commit_guard = state.commit_mutex.lock().unwrap();
        let session_active = state
            .store
            .authenticate_session(&current_session_token)?
            .is_some_and(|o| o.id == owner_id);
        let current_hash = state.store.get_owner_password_hash(&owner_id)?;
        if !session_active || current_hash.as_deref() != Some(verified_hash.as_str()) {
            return Err(ApiErr(
                StatusCode::UNAUTHORIZED,
                "Session expired or credentials changed during password update.".into(),
            ));
        }
        state
            .store
            .set_owner_password_hash(&owner_id, &new_password_hash)?;
        state.store.create_session(&owner_id, 168)?
    };
    state.notify_auth_changed();
    state.store.record_audit(
        &ctx.actor_label(),
        "auth.password_change",
        "console",
        "password updated and previous sessions revoked",
        &ctx.remote_ip,
    );

    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        build_session_cookie(&session_token, state.secure_cookies, false),
    );
    Ok(resp)
}

pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Response<Body>> {
    verify_csrf_and_origin(&headers, state.secure_cookies)?;
    let cookie_name = session_cookie_name(state.secure_cookies);
    let cookies = extract_cookies(&headers, cookie_name);
    {
        let _commit_guard = state.commit_mutex.lock().unwrap();
        for cookie in cookies {
            let _ = state.store.delete_session(&cookie);
        }
    }
    state.notify_auth_changed();
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        build_session_cookie("", state.secure_cookies, true),
    );
    Ok(resp)
}

/// Revokes all active Owner browser sessions across every device and clears the current cookie.
pub async fn logout_all(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<Response<Body>> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_owner()?;
    let revoked = {
        let _commit_guard = state.commit_mutex.lock().unwrap();
        state.store.delete_all_sessions()?
    };
    state.notify_auth_changed();
    state.store.record_audit(
        &ctx.actor_label(),
        "auth.logout_all",
        "console",
        &format!("revoked {revoked} session(s)"),
        &ctx.remote_ip,
    );
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        build_session_cookie("", state.secure_cookies, true),
    );
    Ok(resp)
}

pub async fn me(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    Ok(Json(identity_view(&state, &ctx)?))
}

#[derive(Clone)]
enum LiveAuthHandle {
    Session(String),
    AgentKey { id: String, token_hash: String },
}

/// Reloads live authorization state for a long-lived SSE stream so logout, logout-all, password
/// change, agent revocation/rotation/expiry, or `shared_apps`/`allowed_nodes` tightening takes
/// effect immediately.
fn reload_live_auth(store: &Store, handle: &LiveAuthHandle) -> Option<AuthContext> {
    match handle {
        LiveAuthHandle::Session(token) => {
            let owner = store.authenticate_session(token).ok().flatten()?;
            Some(AuthContext {
                principal: Principal::OwnerSession {
                    session_token: token.clone(),
                    owner,
                },
                remote_ip: String::new(),
            })
        }
        LiveAuthHandle::AgentKey { id, token_hash } => {
            let (key, owner_username) = store
                .get_active_agent_key_for_token(id, token_hash)
                .ok()
                .flatten()?;
            Some(AuthContext {
                principal: Principal::AgentKey {
                    key,
                    owner_username,
                },
                remote_ip: String::new(),
            })
        }
    }
}

fn is_cached_auth_expired(ctx: &AuthContext) -> bool {
    if let Principal::AgentKey { ref key, .. } = ctx.principal {
        if let Some(ref exp) = key.expires_at {
            return exp.as_str() <= now_iso().as_str();
        }
    }
    false
}

pub async fn live_events(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<Sse<impl futures_util::Stream<Item = Result<SseEvent, Infallible>>>> {
    // Subscribe BEFORE `authenticate` so any concurrent logout/revocation/rotation that occurs
    // right after auth succeeds is guaranteed to wake `auth_epoch.changed()`.
    let mut auth_epoch = state.subscribe_auth_epoch();
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_access(AccessLevel::Read)?;

    let auth_handle = match &ctx.principal {
        Principal::OwnerSession { session_token, .. } => {
            LiveAuthHandle::Session(session_token.clone())
        }
        Principal::AgentKey { key, .. } => LiveAuthHandle::AgentKey {
            id: key.id.clone(),
            token_hash: key.token_hash.clone(),
        },
    };

    let mut rx = state.events_tx.subscribe();
    let store = state.store.clone();
    let mut shutdown_rx = state.shutdown_rx.clone();
    let (tx, out_rx) = mpsc::channel::<Result<SseEvent, Infallible>>(128);

    tokio::spawn(async move {
        let mut cached_ctx = ctx;
        let mut auth_tick = tokio::time::interval(Duration::from_secs(30));
        auth_tick.tick().await;
        loop {
            if *shutdown_rx.borrow() || tx.is_closed() {
                break;
            }
            tokio::select! {
                biased;
                _ = tx.closed() => break,
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                res = auth_epoch.changed() => {
                    if res.is_err() {
                        break;
                    }
                    let Some(fresh) = reload_live_auth(&store, &auth_handle) else {
                        break;
                    };
                    cached_ctx = fresh;
                }
                _ = auth_tick.tick() => {
                    let Some(fresh) = reload_live_auth(&store, &auth_handle) else {
                        break;
                    };
                    cached_ctx = fresh;
                }
                item = rx.recv() => {
                    match item {
                        Ok(ev) => {
                            if is_cached_auth_expired(&cached_ctx) {
                                break;
                            }
                            if event_visible_to(&cached_ctx, &ev) {
                                if let Ok(data) = serde_json::to_string(&ev.event) {
                                    if tx.send(Ok(SseEvent::default().data(data))).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            let Some(fresh) = reload_live_auth(&store, &auth_handle) else {
                                break;
                            };
                            cached_ctx = fresh;
                            if let Ok(data) = serde_json::to_string(&LiveEvent::SyncRequired) {
                                if tx.send(Ok(SseEvent::default().data(data))).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    Ok(Sse::new(ReceiverStream::new(out_rx)).keep_alive(KeepAlive::default()))
}

fn event_visible_to(ctx: &AuthContext, broadcast: &BroadcastEvent) -> bool {
    match &ctx.principal {
        Principal::OwnerSession { .. } => true,
        Principal::AgentKey { key, .. } => match &broadcast.scope {
            EventScope::OwnerOnly => false,
            EventScope::AllAuthenticated => true,
            EventScope::Node { node_name } => ctx.is_node_allowed(node_name),
            EventScope::App {
                app_name,
                node_name,
                owner_key_id,
                deleted_shared_agent_ids,
            } => {
                if !ctx.is_node_allowed(node_name) {
                    return false;
                }
                let owned = owner_key_id.as_deref() == Some(key.id.as_str());
                let shared = key.shared_apps.iter().any(|name| name == app_name);
                let was_shared = deleted_shared_agent_ids.iter().any(|id| id == &key.id);
                owned || shared || was_shared
            }
        },
    }
}
