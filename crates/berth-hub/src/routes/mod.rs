pub mod agents;
pub mod apps;
pub mod auth;
pub mod gateway;
pub mod images;
pub mod nodes;

use crate::state::AppState;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path};
use axum::http::header::HeaderName;
use axum::http::{header, HeaderMap, HeaderValue, Response, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{delete, get, patch, post, put};
use axum::Router;
use berth_common::IMAGE_UPLOAD_CHUNK_BYTES;
use rust_embed::Embed;

const INDEX_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
const SKILL_MD: &str = include_str!("../../../../skills/berth-deploy/SKILL.md");
const SKILL_REF_LIFECYCLE_MD: &str =
    include_str!("../../../../skills/berth-deploy/references/lifecycle.md");
const SKILL_REF_RUNTIME_MD: &str =
    include_str!("../../../../skills/berth-deploy/references/runtime-and-api.md");

#[derive(Embed)]
#[folder = "../../web/"]
struct WebAssets;

pub fn build_hub_router(state: AppState) -> Router {
    let default_body_limit = 2 * 1024 * 1024;

    Router::new()
        // Health, First-Run Setup, Auth & Live Events
        .route("/api/v1/health", get(auth::health))
        .route("/api/v1/setup", post(auth::setup))
        .route("/api/v1/auth/login", post(auth::login))
        .route("/api/v1/auth/logout", post(auth::logout))
        .route("/api/v1/auth/logout-all", post(auth::logout_all))
        .route("/api/v1/auth/password", post(auth::change_password))
        .route("/api/v1/me", get(auth::me))
        .route("/api/v1/events", get(auth::live_events))
        // Portable Skill Docs (progressive disclosure: entrypoint + on-demand references)
        .route("/api/v1/skill/SKILL.md", get(serve_skill_md))
        .route(
            "/api/v1/skill/references/lifecycle.md",
            get(serve_skill_ref_lifecycle),
        )
        .route(
            "/api/v1/skill/references/runtime-and-api.md",
            get(serve_skill_ref_runtime),
        )
        // Guardrailed Harness Keys & Kill Switch (Owner only; immutable after creation)
        .route(
            "/api/v1/agents",
            get(agents::list_agents).post(agents::create_agent),
        )
        .route("/api/v1/agents/{id}", delete(agents::revoke_agent))
        .route("/api/v1/agents/{id}/token", get(agents::reveal_agent_token))
        .route(
            "/api/v1/agents/{id}/rotate",
            post(agents::rotate_agent_token),
        )
        .route(
            "/api/v1/agents/{id}/stop-apps",
            post(agents::stop_agent_apps),
        )
        // Compute Server Nodes (berth-node)
        .route(
            "/api/v1/nodes",
            get(nodes::list_nodes).post(nodes::create_node),
        )
        .route(
            "/api/v1/nodes/{id}",
            put(nodes::update_node).delete(nodes::delete_node),
        )
        .route(
            "/api/v1/nodes/{id}/token",
            get(nodes::reveal_node_token).post(nodes::rotate_node_token),
        )
        .route("/api/v1/nodes/{id}/drain", put(nodes::set_node_drain))
        .route(
            "/api/v1/nodes/{id}/volumes",
            get(nodes::list_node_orphan_volumes).delete(nodes::prune_node_orphan_volumes),
        )
        .route("/api/v1/node/enroll", post(nodes::enroll_node))
        .route("/api/v1/node/connect", get(nodes::node_ws_connect))
        .route("/api/v1/node/tunnel", get(nodes::node_ws_tunnel))
        // Built-in Content-Addressed Local Image Push & Node Fetch
        .route("/api/v1/images/blobs/check", post(images::check_blobs))
        .route("/api/v1/images/uploads", post(images::start_upload))
        .merge(
            Router::new()
                .route(
                    "/api/v1/images/uploads/{upload_id}",
                    patch(images::upload_chunk)
                        .put(images::complete_upload)
                        .delete(images::abort_upload),
                )
                .route_layer(DefaultBodyLimit::max(IMAGE_UPLOAD_CHUNK_BYTES)),
        )
        .route("/api/v1/images/manifests", post(images::create_manifest))
        .route(
            "/api/v1/node/images/manifests/{digest}",
            get(images::node_get_manifest),
        )
        .route(
            "/api/v1/node/images/blobs/{digest}",
            get(images::node_get_blob),
        )
        // Network, Gateway Boundaries & Read-Only Allocations
        .route(
            "/api/v1/gateway",
            get(gateway::get_gateway_settings).put(gateway::update_gateway_settings),
        )
        .route("/api/v1/routes", get(gateway::list_routes))
        // Apps & Releases (Deploy / Ops / Secrets / Observability)
        .route("/api/v1/apps", get(apps::list_apps))
        .route(
            "/api/v1/apps/{name}",
            get(apps::get_app).delete(apps::remove_app),
        )
        .route("/api/v1/apps/{name}/deploy", post(apps::deploy_app))
        .route("/api/v1/apps/{name}/releases", get(apps::list_releases))
        .route("/api/v1/apps/{name}/rollback", post(apps::rollback_app))
        .route("/api/v1/apps/{name}/start", post(apps::start_app))
        .route("/api/v1/apps/{name}/stop", post(apps::stop_app))
        .route("/api/v1/apps/{name}/restart", post(apps::restart_app))
        .route("/api/v1/apps/{name}/logs", get(apps::app_logs))
        .route(
            "/api/v1/apps/{name}/env",
            get(apps::env_list)
                .put(apps::env_set)
                .delete(apps::env_unset),
        )
        // Activity Audit Log (Owner only)
        .route("/api/v1/activity", get(apps::activity_logs))
        // Embedded Web Console SPA
        .route("/", get(serve_index))
        .route("/assets/v/{version}/{*path}", get(serve_asset))
        .layer(DefaultBodyLimit::max(default_body_limit))
        .layer(axum::middleware::from_fn(add_security_headers))
        .layer(axum::middleware::from_fn(record_peer_address))
        .with_state(state)
}

async fn add_security_headers(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response<Body> {
    let path = req.uri().path().to_string();
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers
        .entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    headers
        .entry(header::X_FRAME_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("DENY"));
    headers
        .entry(header::REFERRER_POLICY)
        .or_insert_with(|| HeaderValue::from_static("same-origin"));
    headers
        .entry(HeaderName::from_static("cross-origin-resource-policy"))
        .or_insert_with(|| HeaderValue::from_static("same-origin"));
    if path.starts_with("/api/v1/") {
        headers
            .entry(header::CACHE_CONTROL)
            .or_insert_with(|| HeaderValue::from_static("no-store, no-cache, must-revalidate"));
    }
    let is_sse = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/event-stream"));
    if is_sse {
        headers
            .entry(HeaderName::from_static("x-accel-buffering"))
            .or_insert_with(|| HeaderValue::from_static("no"));
    }
    resp
}

async fn record_peer_address(
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response<Body> {
    let peer = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|axum::extract::ConnectInfo(addr)| *addr);
    req.extensions_mut().insert(crate::auth::PeerAddr(peer));
    next.run(req).await
}

fn bundle_hash() -> &'static str {
    use sha2::{Digest, Sha256};
    use std::sync::OnceLock;
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| {
        let mut names: Vec<String> = WebAssets::iter().map(|s| s.into_owned()).collect();
        names.sort();
        let mut hasher = Sha256::new();
        for name in names {
            hasher.update(name.as_bytes());
            hasher.update([0u8]);
            if let Some(file) = WebAssets::get(&name) {
                hasher.update(file.metadata.sha256_hash());
            }
        }
        let digest = hasher.finalize();
        hex::encode(&digest[..6])
    })
}

fn markdown_response(body: &'static str) -> Response<Body> {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/markdown; charset=utf-8")
        .body(Body::from(body))
        .unwrap()
}

async fn serve_skill_md() -> impl IntoResponse {
    markdown_response(SKILL_MD)
}

async fn serve_skill_ref_lifecycle() -> impl IntoResponse {
    markdown_response(SKILL_REF_LIFECYCLE_MD)
}

async fn serve_skill_ref_runtime() -> impl IntoResponse {
    markdown_response(SKILL_REF_RUNTIME_MD)
}

async fn serve_index() -> impl IntoResponse {
    match WebAssets::get("index.html") {
        Some(file) => {
            let ver = bundle_hash();
            let html = String::from_utf8_lossy(file.data.as_ref())
                .replace("/assets/", &format!("/assets/v/{ver}/"));
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                .header(header::CACHE_CONTROL, "no-cache")
                .header(header::CONTENT_SECURITY_POLICY, INDEX_CSP)
                .body(Body::from(html))
                .unwrap()
        }
        None => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::from("Console assets missing"))
            .unwrap(),
    }
}

async fn serve_asset(
    headers: HeaderMap,
    Path((version, asset_path)): Path<(String, String)>,
) -> impl IntoResponse {
    let cache_control = "public, max-age=31536000, immutable";
    let lower_asset = asset_path.to_ascii_lowercase();
    // Never substitute current bytes for a stale immutable URL or bypass the index CSP.
    if version != bundle_hash() || lower_asset.ends_with(".html") || lower_asset.ends_with(".htm") {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::from("Not found"))
            .unwrap();
    }

    match WebAssets::get(&asset_path) {
        Some(file) => {
            let content_type = if lower_asset.ends_with(".js") || lower_asset.ends_with(".mjs") {
                "text/javascript; charset=utf-8".to_string()
            } else if lower_asset.ends_with(".css") {
                "text/css; charset=utf-8".to_string()
            } else {
                mime_guess::from_path(asset_path)
                    .first_or_octet_stream()
                    .to_string()
            };
            let etag = format!("\"{}\"", hex::encode(&file.metadata.sha256_hash()[..8]));
            if headers
                .get(header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|inm| inm == etag)
            {
                return Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .header(header::CACHE_CONTROL, cache_control)
                    .header(header::ETAG, etag)
                    .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                    .body(Body::empty())
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, content_type)
                .header(header::CACHE_CONTROL, cache_control)
                .header(header::ETAG, etag)
                .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                .body(Body::from(file.data.into_owned()))
                .unwrap()
        }
        None => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::from("Not found"))
            .unwrap(),
    }
}

#[cfg(test)]
mod tests;
