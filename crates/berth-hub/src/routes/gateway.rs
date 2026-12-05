use crate::state::{ApiErr, ApiResult, AppState};
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use berth_common::{
    validate_base_domain, validate_public_host, GatewaySettingsView, LiveEvent,
    UpdateGatewaySettingsRequest,
};

pub fn build_gateway_view(state: &AppState) -> ApiResult<GatewaySettingsView> {
    let gw = state.store.gateway_settings()?;
    Ok(GatewaySettingsView {
        base_domain: gw.base_domain,
        gateway_public_host: gw.public_host,
        gateway_public_scheme: gw.public_scheme,
        gateway_public_port: gw.public_port,
        hub_listen: state.hub_listen.clone(),
        gateway_listen: state.gateway_listen.clone(),
        port_pool_start: gw.port_pool_start,
        port_pool_end: gw.port_pool_end,
    })
}

pub async fn get_gateway_settings(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_admin()?;
    Ok(Json(build_gateway_view(&state)?))
}

pub async fn update_gateway_settings(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<UpdateGatewaySettingsRequest>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_admin()?;

    let base_trimmed = req.base_domain.trim();
    let base_domain = if base_trimmed.is_empty() {
        None
    } else {
        Some(validate_base_domain(base_trimmed)?)
    };

    let scheme_raw = req.gateway_public_scheme.trim().to_ascii_lowercase();
    let scheme = match scheme_raw.as_str() {
        "http" => "http",
        "https" => "https",
        other => {
            return Err(ApiErr(
                StatusCode::BAD_REQUEST,
                format!("Invalid gateway_public_scheme '{other}': expected 'http' or 'https'."),
            ));
        }
    };

    let raw_public_host = req.gateway_public_host.trim();
    let public_host = if raw_public_host.is_empty() {
        String::new()
    } else {
        validate_public_host(raw_public_host)?
    };

    if base_domain.is_none() && public_host.is_empty() {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            "Provide at least a base domain or a public host/IP for port mode.".into(),
        ));
    }

    if req.port_pool_start < 1024 || req.port_pool_end < req.port_pool_start {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            "Port pool must be within 1024-65535 with start <= end.".into(),
        ));
    }

    // Validate against BOTH committed DB state and in-flight deploy reservations atomically.
    state
        .inflight_allocations
        .with_gateway_guard(|inflight_ports, inflight_domain_count| {
            let current_gw = state.store.gateway_settings()?;
            if base_domain.is_none() {
                let active_domain_routes =
                    state.store.domain_route_count()? as usize + inflight_domain_count;
                if active_domain_routes > 0 {
                    return Err(ApiErr(
                        StatusCode::CONFLICT,
                        format!(
                            "Cannot clear the base domain while {active_domain_routes} domain route(s) rely on it."
                        ),
                    ));
                }
            } else if inflight_domain_count > 0 {
                let next_base = base_domain.as_deref().unwrap_or("");
                if next_base != current_gw.base_domain {
                    return Err(ApiErr(
                        StatusCode::CONFLICT,
                        "Wait for in-flight domain deployments to finish before changing base domain."
                            .into(),
                    ));
                }
            }

            let mut outside_inflight: Vec<u16> = inflight_ports
                .iter()
                .map(|&(p, _)| p)
                .filter(|&p| p < req.port_pool_start || p > req.port_pool_end)
                .collect();
            outside_inflight.sort_unstable();
            outside_inflight.dedup();
            if !outside_inflight.is_empty() {
                return Err(ApiErr(
                    StatusCode::CONFLICT,
                    format!(
                        "Cannot shrink port pool to {}-{}: in-flight deployment(s) reserved port(s) {:?}.",
                        req.port_pool_start, req.port_pool_end, outside_inflight
                    ),
                ));
            }

            let stranded = state
                .store
                .ports_outside_pool(req.port_pool_start, req.port_pool_end)?;
            if !stranded.is_empty() {
                let examples: Vec<String> = stranded
                    .iter()
                    .take(5)
                    .map(|(app, port)| format!("{app}:{port}"))
                    .collect();
                return Err(ApiErr(
                    StatusCode::CONFLICT,
                    format!(
                        "Cannot shrink port pool to {}-{}: active port allocation(s) fall outside range ({}).",
                        req.port_pool_start,
                        req.port_pool_end,
                        examples.join(", ")
                    ),
                ));
            }

            state.store.update_gateway_settings(
                base_domain.as_deref(),
                &public_host,
                scheme,
                req.gateway_public_port,
                req.port_pool_start,
                req.port_pool_end,
            )?;
            Ok(())
        })?;

    state.refresh_domain_routes();

    state.store.record_audit(
        &ctx.actor_label(),
        "gateway.update",
        "gateway",
        &format!(
            "base_domain={} public_host={} scheme={} port={} pool={}-{}",
            base_domain.as_deref().unwrap_or("-"),
            if public_host.is_empty() {
                "-"
            } else {
                &public_host
            },
            scheme,
            req.gateway_public_port,
            req.port_pool_start,
            req.port_pool_end,
        ),
        &ctx.remote_ip,
    );
    state.emit_admin(LiveEvent::GatewayUpdated);
    Ok(Json(build_gateway_view(&state)?))
}

/// Read-only list of all active app route & port allocations managed by Berth Hub.
pub async fn list_routes(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers)?;
    ctx.require_admin()?;
    let routes = state.store.list_routes(None)?;
    Ok(Json(state.enrich_routes(routes)))
}
