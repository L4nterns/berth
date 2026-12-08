use crate::auth::PeerAddr;
use crate::state::{ApiErr, ApiResult, AppState};
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use berth_common::{
    parse_app_url_template, validate_hub_public_url, GatewaySettingsView, LiveEvent,
    UpdateGatewaySettingsRequest,
};

pub fn build_gateway_view(state: &AppState) -> ApiResult<GatewaySettingsView> {
    let gw = state.store.gateway_settings()?;
    let wildcard_domain = gw.wildcard_domain();
    Ok(GatewaySettingsView {
        domain_pattern: gw.domain_pattern,
        wildcard_domain,
        gateway_public_scheme: gw.public_scheme,
        gateway_public_port: gw.public_port,
        hub_public_url: gw.hub_public_url,
        hub_listen: state.hub_listen.clone(),
        gateway_listen: state.gateway_listen.clone(),
        gateway_timeout_secs: state.gateway_timeout_secs,
    })
}

pub async fn get_gateway_settings(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_owner()?;
    Ok(Json(build_gateway_view(&state)?))
}

pub async fn update_gateway_settings(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<UpdateGatewaySettingsRequest>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_owner()?;

    // `None` keeps the saved template/scheme/port together; `Some("")` clears the template and
    // restores the HTTPS defaults; any other value is parsed as `[http(s)://]template[:port]`.
    let requested_template = match req.domain_pattern.as_deref() {
        None => None,
        Some(raw) if raw.trim().is_empty() => Some(("".to_string(), "https".to_string(), 0u16)),
        Some(raw) => {
            let parsed = parse_app_url_template(raw)?;
            Some((parsed.domain_pattern, parsed.scheme, parsed.port))
        }
    };

    let requested_hub_public_url = req
        .hub_public_url
        .as_deref()
        .map(validate_hub_public_url)
        .transpose()?;

    let mut committed_domain_pattern = String::new();
    let mut committed_scheme = String::new();
    let mut committed_port = 0u16;

    // Validate against BOTH committed DB state and in-flight deploy reservations atomically.
    state
        .inflight_allocations
        .with_gateway_guard(|inflight_domain_count| {
            let current_gw = state.store.gateway_settings()?;
            let (domain_pattern, scheme, port) = match &requested_template {
                Some((pattern, scheme, port)) => (pattern.clone(), scheme.clone(), *port),
                None => (
                    current_gw.domain_pattern.clone(),
                    current_gw.public_scheme.clone(),
                    current_gw.public_port,
                ),
            };
            if domain_pattern.is_empty() && !state.store.list_routes(None)?.is_empty() {
                return Err(ApiErr(
                    StatusCode::BAD_REQUEST,
                    "Cannot clear the app domain template while apps have active domain routes."
                        .into(),
                ));
            }
            if inflight_domain_count > 0
                && (domain_pattern != current_gw.domain_pattern
                    || scheme != current_gw.public_scheme
                    || port != current_gw.public_port)
            {
                return Err(ApiErr(
                    StatusCode::CONFLICT,
                    "Wait for in-flight domain deployments to finish before changing the domain template."
                        .into(),
                ));
            }
            // Omitted `hub_public_url` preserves the saved console URL instead of clearing it.
            let hub_public_url = match requested_hub_public_url.as_deref() {
                Some(url) => url,
                None => current_gw.hub_public_url.as_str(),
            };
            state
                .store
                .update_gateway_settings(&domain_pattern, &scheme, port, hub_public_url)?;
            committed_domain_pattern = domain_pattern;
            committed_scheme = scheme;
            committed_port = port;
            Ok(())
        })?;

    let hub_public_url = state.store.gateway_settings()?.hub_public_url;

    state.refresh_domain_routes();

    state.store.record_audit(
        &ctx.actor_label(),
        "gateway.update",
        "gateway",
        &format!(
            "domain_pattern={} scheme={} port={} hub_public_url={}",
            committed_domain_pattern, committed_scheme, committed_port, hub_public_url,
        ),
        &ctx.remote_ip,
    );
    state.emit_all(LiveEvent::GatewayUpdated);
    Ok(Json(build_gateway_view(&state)?))
}

/// Read-only list of all active HTTP/WebSocket domain routes managed by Berth Hub.
pub async fn list_routes(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_owner()?;
    let routes = state.store.list_routes(None)?;
    Ok(Json(routes))
}
