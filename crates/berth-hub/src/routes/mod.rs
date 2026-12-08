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
        .route("/assets/{*path}", get(serve_asset))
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
            let mut html = String::from_utf8_lossy(file.data.as_ref()).into_owned();
            html = html.replace(
                "/assets/theme-init.js",
                &format!("/assets/v/{ver}/theme-init.js"),
            );
            html = html.replace("/assets/app.css", &format!("/assets/v/{ver}/app.css"));
            html = html.replace("/assets/app.js", &format!("/assets/v/{ver}/app.js"));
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

async fn serve_asset(headers: HeaderMap, Path(raw_path): Path<String>) -> impl IntoResponse {
    let (asset_path, cache_control) = if let Some(rest) = raw_path.strip_prefix("v/") {
        match rest.split_once('/') {
            Some((ver, inner)) if !inner.is_empty() => {
                let cc = if ver == bundle_hash() {
                    "public, max-age=31536000, immutable"
                } else {
                    "no-cache"
                };
                (inner, cc)
            }
            _ => {
                return Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Body::from("Not found"))
                    .unwrap();
            }
        }
    } else {
        (raw_path.as_str(), "no-cache")
    };

    // Never serve HTML entrypoints via `/assets/*` (those bypass `serve_index`'s strict CSP).
    let lower_asset = asset_path.to_ascii_lowercase();
    if lower_asset.ends_with(".html") || lower_asset.ends_with(".htm") {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::from("Not found"))
            .unwrap();
    }

    match WebAssets::get(asset_path) {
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
mod tests {
    use super::*;
    use crate::crypto::MasterKey;
    use crate::db::{now_iso, AppDbRecord, AppRouteDbRecord, Store};
    use crate::hub::NodeHub;
    use crate::state::{AuthRateLimiter, InFlightQuotas, QuotaReserveRequest};
    use axum::http::Request;
    use berth_common::{
        validate_domain_pattern, AccessLevel, AgentGuardrails, BlobKind, ControlToAgent,
        HealthMode, NodeCapabilities, NodeCommand, NodeCommandResult, ReleaseView, StreamEvent,
        TrustedProxies, DEFAULT_ALLOWED_IMAGES, DEFAULT_CONTAINER_PIDS,
        DEFAULT_GATEWAY_TIMEOUT_SECS, DEFAULT_IMAGE_CACHE_MB, MAX_AGENT_PIDS,
    };
    use http_body_util::BodyExt;
    use serde_json::json;
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;
    use tokio::sync::{mpsc, watch, Barrier};
    use tower::ServiceExt;

    fn test_shutdown_rx() -> watch::Receiver<bool> {
        static TX: OnceLock<watch::Sender<bool>> = OnceLock::new();
        TX.get_or_init(|| watch::channel(false).0).subscribe()
    }

    fn test_state_with_cache(
        store: Store,
        hub: NodeHub,
        blobs_dir: std::path::PathBuf,
        image_cache_bytes: u64,
    ) -> AppState {
        AppState::new(
            store,
            hub,
            false,
            "127.0.0.1:8081".into(),
            "127.0.0.1:8082".into(),
            DEFAULT_GATEWAY_TIMEOUT_SECS,
            TrustedProxies::default(),
            blobs_dir,
            image_cache_bytes,
            test_shutdown_rx(),
        )
        .expect("test AppState initialization should succeed")
    }

    fn test_state(store: Store, hub: NodeHub) -> AppState {
        let dir = std::env::temp_dir().join(format!(
            "berth-hub-test-blobs-{}",
            uuid::Uuid::new_v4().simple()
        ));
        test_state_with_cache(store, hub, dir, DEFAULT_IMAGE_CACHE_MB * 1024 * 1024)
    }

    fn setup_app_initialized() -> Router {
        let store = Store::open_in_memory(MasterKey::from_bytes([9u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        build_hub_router(test_state(store, NodeHub::new()))
    }

    async fn json_body(resp: Response<Body>) -> serde_json::Value {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn ndjson_done_app(resp: Response<Body>) -> serde_json::Value {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let ev: StreamEvent = serde_json::from_str(trimmed).unwrap();
            match ev {
                StreamEvent::Done { app, .. } => return serde_json::to_value(*app).unwrap(),
                StreamEvent::Error { message } => panic!("deploy stream failed: {message}"),
                StreamEvent::Log { .. } => {}
            }
        }
        panic!("deploy stream ended without Done event: {text}");
    }

    async fn login_cookie_for(app: &Router, username: &str, password: &str) -> String {
        let resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/auth/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "username": username, "password": password }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    }

    async fn login_cookie(app: &Router, password: &str) -> String {
        let resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/auth/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "password": password }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn first_run_web_setup_and_password_change_revokes_old_sessions() {
        let store = Store::open_in_memory(MasterKey::from_bytes([7u8; 32])).unwrap();
        let app = build_hub_router(test_state(store, NodeHub::new()));

        let h1 = app
            .clone()
            .oneshot(Request::get("/api/v1/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(json_body(h1).await["initialized"], false);

        let setup_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "password": "initial-strong-pass",
                            "hub_public_url": "HTTPS://Console.Example.COM:443/"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(setup_resp.status(), StatusCode::CREATED);
        assert!(setup_resp.headers().contains_key(header::SET_COOKIE));
        assert!(setup_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("no-store"));
        let first_cookie = setup_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        let setup_json = json_body(setup_resp).await;
        assert_eq!(
            setup_json["gateway"]["hub_public_url"],
            "https://console.example.com"
        );

        let dup_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "password": "another-strong-pass",
                            "hub_public_url": "https://console.example.com"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dup_resp.status(), StatusCode::CONFLICT);

        let gw_resp = app
            .clone()
            .oneshot(
                Request::get("/api/v1/gateway")
                    .header(header::COOKIE, &first_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(gw_resp.status(), StatusCode::OK);
        assert_eq!(
            json_body(gw_resp).await["hub_public_url"],
            "https://console.example.com"
        );

        // Wrong current password rejected
        let bad_pw = app
            .clone()
            .oneshot(
                Request::post("/api/v1/auth/password")
                    .header(header::COOKIE, &first_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "current_password": "wrong-password-123",
                            "new_password": "brand-new-strong-pass"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_pw.status(), StatusCode::UNAUTHORIZED);

        // Correct password change revokes old session and issues a new working session
        let ok_pw = app
            .clone()
            .oneshot(
                Request::post("/api/v1/auth/password")
                    .header(header::COOKIE, &first_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "current_password": "initial-strong-pass",
                            "new_password": "brand-new-strong-pass"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_pw.status(), StatusCode::NO_CONTENT);
        let next_cookie = ok_pw
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // Old cookie must now be rejected
        let old_me = app
            .clone()
            .oneshot(
                Request::get("/api/v1/me")
                    .header(header::COOKIE, &first_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(old_me.status(), StatusCode::UNAUTHORIZED);

        // New cookie works
        let new_me = app
            .oneshot(
                Request::get("/api/v1/me")
                    .header(header::COOKIE, &next_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(new_me.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn setup_requires_non_empty_hub_public_url_and_persists_normalized_url() {
        let store = Store::open_in_memory(MasterKey::from_bytes([42u8; 32])).unwrap();
        let app = build_hub_router(test_state(store.clone(), NodeHub::new()));

        for empty in ["", "   "] {
            let resp = app
                .clone()
                .oneshot(
                    Request::post("/api/v1/setup")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "username": "admin",
                                "password": "setup-password-123",
                                "hub_public_url": empty
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            assert!(!store.has_owner().unwrap());
            assert_eq!(store.gateway_settings().unwrap().hub_public_url, "");
        }

        let ok = app
            .oneshot(
                Request::post("/api/v1/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "username": "admin",
                            "password": "setup-password-123",
                            "hub_public_url": "http://127.0.0.1:8081/"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::CREATED);
        assert!(store.has_owner().unwrap());
        assert_eq!(
            json_body(ok).await["gateway"]["hub_public_url"],
            "http://127.0.0.1:8081"
        );
        assert_eq!(
            store.gateway_settings().unwrap().hub_public_url,
            "http://127.0.0.1:8081"
        );
    }

    #[tokio::test]
    async fn owner_agent_key_and_node_flow() {
        let app = setup_app_initialized();

        let idx = app
            .clone()
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(idx.status(), StatusCode::OK);
        assert_eq!(idx.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
        assert_eq!(
            idx.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        let csp = idx
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("script-src 'self'"));
        assert!(!csp.contains("unsafe-eval"));

        let cookie = login_cookie(&app, "owner-password-123").await;

        let gw_resp = app
            .clone()
            .oneshot(
                Request::put("/api/v1/gateway")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "domain_pattern": "apps.example.test",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(gw_resp.status(), StatusCode::OK);
        let gw_body = json_body(gw_resp).await;
        assert_eq!(gw_body["domain_pattern"], "{app}.apps.example.test");
        assert_eq!(gw_body["wildcard_domain"], "*.apps.example.test");
        assert_eq!(gw_body["hub_listen"], "127.0.0.1:8081");

        let key_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/agents")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "claude-code",
                            "access": "full",
                            "shared_apps": ["preview-app"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(key_resp.status(), StatusCode::CREATED);
        assert!(key_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("no-store"));
        let key_json = json_body(key_resp).await;
        assert_eq!(key_json["agent"]["shared_apps"], json!(["preview-app"]));
        assert_eq!(key_json["agent"]["guardrails"]["max_apps"], 5);
        let bearer = format!("Bearer {}", key_json["plaintext"].as_str().unwrap());

        let me_resp = app
            .clone()
            .oneshot(
                Request::get("/api/v1/me")
                    .header(header::AUTHORIZATION, &bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(me_resp.status(), StatusCode::OK);
        let me_json = json_body(me_resp).await;
        assert_eq!(me_json["access"], "full");
        assert_eq!(
            me_json["gateway"]["domain_pattern"],
            "{app}.apps.example.test"
        );
        assert_eq!(me_json["shared_apps"], json!(["preview-app"]));

        let node_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/nodes")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "node-sg-01",
                            "region": "ap-southeast"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(node_resp.status(), StatusCode::CREATED);
        assert!(node_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("no-store"));
        let node_json = json_body(node_resp).await;
        assert!(node_json["join_token"].as_str().unwrap().starts_with("bn_"));

        let dup_node = app
            .oneshot(
                Request::post("/api/v1/nodes")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "node-sg-01",
                            "region": "ap-southeast"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dup_node.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn owner_apps_are_strictly_isolated_and_shared_delete_cannot_escalate() {
        let store = Store::open_in_memory(MasterKey::from_bytes([31u8; 32])).unwrap();
        let _admin = store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let base = validate_domain_pattern("apps.example.test").unwrap();
        store
            .update_gateway_settings(&base, "https", 0, "")
            .unwrap();
        let (node, _) = store.create_node("node-sec", "sg").unwrap();

        let hub = NodeHub::new();
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ControlToAgent>();
        let (pending_map, _) = hub.register(node.id.clone(), ctrl_tx).await;
        let pending_bg = pending_map.clone();
        let worker = tokio::spawn(async move {
            while let Some(msg) = ctrl_rx.recv().await {
                if let ControlToAgent::Execute {
                    request_id,
                    command,
                } = msg
                {
                    let outcome = match *command {
                        NodeCommand::Deploy { spec, .. } => NodeCommandResult::Deployed {
                            image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                            container_ip: "172.18.0.20".into(),
                            health_ms: 5,
                            pruned_image_tags: Vec::new(),
                        },
                        NodeCommand::Remove { .. } => NodeCommandResult::Removed,
                        NodeCommand::Stop { .. } => NodeCommandResult::Stopped,
                        _ => NodeCommandResult::LogsComplete,
                    };
                    if let Some(req) = pending_bg.write().await.remove(&request_id) {
                        let _ = req.result_tx.send(outcome);
                    }
                }
            }
        });

        let now = now_iso();
        // Owner deploys two apps: `owner-secret` (unshared) and `owner-shared` (shared with a max_apps=0 key).
        for name in ["owner-secret", "owner-shared"] {
            store
                .upsert_app(&AppDbRecord {
                    id: format!("id-{name}"),
                    name: name.into(),
                    agent_key_id: None,
                    deployed_by: "admin".into(),
                    node_id: node.id.clone(),
                    status: "running".into(),
                    active_release: Some("rel-1".into()),
                    previous_release: None,
                    port: 8080,
                    health_mode: HealthMode::Http,
                    health_path: "/".into(),
                    health_timeout: 30,
                    memory_mb: 128,
                    cpus: 0.5,
                    pids_limit: 128,
                    readonly_rootfs: true,
                    egress_disabled: true,
                    persistent_data: false,
                    upstream_ip: Some("172.18.0.2".into()),
                    created_at: now.clone(),
                    updated_at: now.clone(),
                })
                .unwrap();
        }

        let app = build_hub_router(test_state(store.clone(), hub.clone()));
        let cookie = login_cookie(&app, "owner-password-123").await;

        // 1. Default agent key (max_apps=5, shared_apps=[]) MUST NOT access Owner's unshared app!
        let default_key = app
            .clone()
            .oneshot(
                Request::post("/api/v1/agents")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "untrusted-agent",
                            "access": "full"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let default_bearer = format!(
            "Bearer {}",
            json_body(default_key).await["plaintext"].as_str().unwrap()
        );

        assert_eq!(
            app.clone()
                .oneshot(
                    Request::get("/api/v1/apps/owner-secret")
                        .header(header::AUTHORIZATION, &default_bearer)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::post("/api/v1/apps/owner-secret/deploy")
                        .header(header::AUTHORIZATION, &default_bearer)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({"image": "nginxinc/nginx-unprivileged:alpine"}).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::delete("/api/v1/apps/owner-secret")
                        .header(header::AUTHORIZATION, &default_bearer)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        // 2. Shared-only agent key (`max_apps: 0`, `shared_apps: ["owner-shared"]`):
        //    - Can redeploy `owner-shared`, and ownership stays Owner (`agent_key_id == None`).
        //    - Cannot create a new app (`403`).
        //    - After deleting `owner-shared`, STILL cannot create any new app or access `owner-secret` (`403`).
        let shared_key = app
            .clone()
            .oneshot(
                Request::post("/api/v1/agents")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "shared-only",
                            "access": "full",
                            "shared_apps": ["owner-shared"],
                            "guardrails": {
                                "max_apps": 0,
                                "max_memory_mb": 256,
                                "max_total_memory_mb": 512,
                                "max_cpus": 1.0
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(shared_key.status(), StatusCode::CREATED);
        let shared_bearer = format!(
            "Bearer {}",
            json_body(shared_key).await["plaintext"].as_str().unwrap()
        );

        // Cannot create new app when max_apps == 0
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::post("/api/v1/apps/brand-new/deploy")
                        .header(header::AUTHORIZATION, &shared_bearer)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({"image": "nginxinc/nginx-unprivileged:alpine"}).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        // Can redeploy `owner-shared`, preserving `agent_key_id = None` (immutable Owner ownership)
        let redeploy_shared = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/owner-shared/deploy")
                    .header(header::AUTHORIZATION, &shared_bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"image": "nginxinc/nginx-unprivileged:alpine"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(redeploy_shared.status(), StatusCode::OK);
        let done = ndjson_done_app(redeploy_shared).await;
        assert!(done["agent_key_id"].is_null());

        // Delete `owner-shared` -> strips from shared_apps, zero privilege escalation!
        let del_shared = app
            .clone()
            .oneshot(
                Request::delete("/api/v1/apps/owner-shared")
                    .header(header::AUTHORIZATION, &shared_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_shared.status(), StatusCode::NO_CONTENT);

        // Still cannot create a new app OR touch `owner-secret`
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::post("/api/v1/apps/escalated-app/deploy")
                        .header(header::AUTHORIZATION, &shared_bearer)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({"image": "nginxinc/nginx-unprivileged:alpine"}).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            app.oneshot(
                Request::get("/api/v1/apps/owner-secret")
                    .header(header::AUTHORIZATION, &shared_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
            StatusCode::FORBIDDEN
        );

        hub.kick(&node.id).await;
        worker.abort();
    }

    #[tokio::test]
    async fn auth_rate_limiter_and_concurrent_guardrail_reservation() {
        let store = Store::open_in_memory(MasterKey::from_bytes([11u8; 32])).unwrap();
        let _admin = store.ensure_test_admin();
        let guardrails = AgentGuardrails {
            max_apps: 1,
            max_memory_mb: 256,
            max_total_memory_mb: 256,
            ..AgentGuardrails::default()
        };
        let (agent, _) = store
            .create_agent_key("codex", AccessLevel::Full, &[], &[], &guardrails, None)
            .unwrap();

        let inflight = InFlightQuotas::default();
        let first = inflight.reserve(
            &store,
            &QuotaReserveRequest {
                agent_key_id: Some(&agent.id),
                shared_apps: &[],
                guardrails: &guardrails,
                existing_app_id: None,
                existing_owner_key_id: None,
                existing_memory_mb: 0,
                req_mem_mb: 256,
            },
        );
        assert!(first.is_ok());
        let second = inflight.reserve(
            &store,
            &QuotaReserveRequest {
                agent_key_id: Some(&agent.id),
                shared_apps: &[],
                guardrails: &guardrails,
                existing_app_id: None,
                existing_owner_key_id: None,
                existing_memory_mb: 0,
                req_mem_mb: 128,
            },
        );
        assert!(second.is_err());
        drop(first);
        assert!(inflight
            .reserve(
                &store,
                &QuotaReserveRequest {
                    agent_key_id: Some(&agent.id),
                    shared_apps: &[],
                    guardrails: &guardrails,
                    existing_app_id: None,
                    existing_owner_key_id: None,
                    existing_memory_mb: 0,
                    req_mem_mb: 256,
                },
            )
            .is_ok());

        let limiter = AuthRateLimiter::default();
        for _ in 0..5 {
            assert!(limiter.check_and_record("login:1.2.3.4", 5, Duration::from_secs(60)));
        }
        assert!(!limiter.check_and_record("login:1.2.3.4", 5, Duration::from_secs(60)));
    }

    #[tokio::test]
    async fn agent_key_server_scoping_enforced() {
        let app = setup_app_initialized();
        let cookie = login_cookie(&app, "owner-password-123").await;

        for name in ["node-dev", "node-prod"] {
            let r = app
                .clone()
                .oneshot(
                    Request::post("/api/v1/nodes")
                        .header(header::COOKIE, &cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "name": name, "region": "test" }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::CREATED);
        }

        let key_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/agents")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "dev-agent",
                            "access": "full",
                            "allowed_nodes": ["node-dev"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(key_resp.status(), StatusCode::CREATED);
        let key_json = json_body(key_resp).await;
        let agent_id = key_json["agent"]["id"].as_str().unwrap().to_string();
        let bearer = format!("Bearer {}", key_json["plaintext"].as_str().unwrap());

        let rule_gw = app
            .clone()
            .oneshot(
                Request::put("/api/v1/gateway")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "domain_pattern": "apps.example.test",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rule_gw.status(), StatusCode::OK);

        let forbidden_deploy = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/preview-1/deploy")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "node": "node-prod",
                            "image": "nginxinc/nginx-unprivileged:alpine"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(forbidden_deploy.status(), StatusCode::FORBIDDEN);

        // Keys are immutable after creation; changing allowed servers requires issuing a new key.
        let upd = app
            .clone()
            .oneshot(
                Request::put(format!("/api/v1/agents/{agent_id}"))
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(upd.status(), StatusCode::METHOD_NOT_ALLOWED);

        let prod_key = app
            .clone()
            .oneshot(
                Request::post("/api/v1/agents")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "prod-agent",
                            "access": "full",
                            "allowed_nodes": ["node-prod"],
                            "guardrails": AgentGuardrails::default()
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(prod_key.status(), StatusCode::CREATED);
        let prod_bearer = format!(
            "Bearer {}",
            json_body(prod_key).await["plaintext"].as_str().unwrap()
        );

        let nodes_after = app
            .oneshot(
                Request::get("/api/v1/nodes")
                    .header(header::AUTHORIZATION, &prod_bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let after_json = json_body(nodes_after).await;
        let names_after: Vec<&str> = after_json
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["name"].as_str().unwrap())
            .collect();
        assert_eq!(names_after, vec!["node-prod"]);
    }

    #[tokio::test]
    async fn gateway_domain_validation_and_worker_allowed_ports_empty() {
        let store = Store::open_in_memory(MasterKey::from_bytes([18u8; 32])).unwrap();
        let _admin = store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let (node, _) = store.create_node("edge-1", "sg").unwrap();
        let now = now_iso();
        store
            .upsert_app(&AppDbRecord {
                id: "app-worker".into(),
                name: "bg-worker".into(),
                agent_key_id: None,
                deployed_by: "admin".into(),
                node_id: node.id.clone(),
                status: "running".into(),
                active_release: Some("r1".into()),
                previous_release: None,
                port: 8080,
                health_mode: HealthMode::None,
                health_path: String::new(),
                health_timeout: 30,
                memory_mb: 128,
                cpus: 0.25,
                pids_limit: 64,
                readonly_rootfs: true,
                egress_disabled: true,
                persistent_data: false,
                upstream_ip: Some("172.18.0.6".into()),
                created_at: now.clone(),
                updated_at: now.clone(),
            })
            .unwrap();
        store
            .upsert_app(&AppDbRecord {
                id: "app-web".into(),
                name: "web-svc".into(),
                agent_key_id: None,
                deployed_by: "admin".into(),
                node_id: node.id.clone(),
                status: "running".into(),
                active_release: None,
                previous_release: None,
                port: 8080,
                health_mode: HealthMode::Http,
                health_path: "/".into(),
                health_timeout: 30,
                memory_mb: 256,
                cpus: 0.5,
                pids_limit: 128,
                readonly_rootfs: false,
                egress_disabled: true,
                persistent_data: false,
                upstream_ip: Some("172.18.0.5".into()),
                created_at: now.clone(),
                updated_at: now.clone(),
            })
            .unwrap();
        store
            .replace_app_routes(
                "app-web",
                &[AppRouteDbRecord {
                    id: "r1".into(),
                    app_id: "app-web".into(),
                    domain: "web-svc.example.test".into(),
                    container_port: 8080,
                    created_at: now.clone(),
                }],
            )
            .unwrap();
        assert!(
            store
                .create_route(&AppRouteDbRecord {
                    id: "r2".into(),
                    app_id: "app-web".into(),
                    domain: "web-svc-3000.example.test".into(),
                    container_port: 3000,
                    created_at: now,
                })
                .is_err(),
            "single HTTP route per app must be enforced at the DB level"
        );

        let node_routes = store.routes_for_node(&node.id).unwrap();
        let worker_route = node_routes
            .iter()
            .find(|r| r.app_name == "bg-worker")
            .unwrap();
        assert!(worker_route.allowed_ports.is_empty());
        let web_route = node_routes
            .iter()
            .find(|r| r.app_name == "web-svc")
            .unwrap();
        assert_eq!(web_route.allowed_ports, vec![8080]);

        let app = build_hub_router(test_state(store, NodeHub::new()));
        let cookie = login_cookie(&app, "owner-password-123").await;

        // Clearing the template is rejected with 400 while apps have active domain routes.
        let gw_empty = app
            .oneshot(
                Request::put("/api/v1/gateway")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "domain_pattern": "",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(gw_empty.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn concurrent_deploys_and_failed_rollback_rejected() {
        let store = Store::open_in_memory(MasterKey::from_bytes([61u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let base = validate_domain_pattern("apps.example.test").unwrap();
        store
            .update_gateway_settings(&base, "https", 0, "")
            .unwrap();
        let (node, _) = store.create_node("node-live", "sg").unwrap();

        let hub = NodeHub::new();
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ControlToAgent>();
        let (pending_map, _conn_id) = hub.register(node.id.clone(), ctrl_tx).await;

        let barrier = Arc::new(Barrier::new(2));
        let barrier_for_node = barrier.clone();
        let pending_for_node = pending_map.clone();
        let activated_specs = Arc::new(std::sync::Mutex::new(Vec::new()));
        let activated_for_node = activated_specs.clone();

        let node_worker = tokio::spawn(async move {
            let mut concurrent_tcp_deploys = 0usize;
            while let Some(msg) = ctrl_rx.recv().await {
                if let ControlToAgent::Execute {
                    request_id,
                    command,
                } = msg
                {
                    let pending = pending_for_node.clone();
                    let b = barrier_for_node.clone();
                    let act_specs = activated_for_node.clone();
                    let wait_barrier = matches!(
                        *command,
                        NodeCommand::Deploy { ref spec, .. }
                            if spec.app_name == "conc-one" || spec.app_name == "conc-two"
                    ) && {
                        concurrent_tcp_deploys += 1;
                        concurrent_tcp_deploys <= 2
                    };
                    tokio::spawn(async move {
                        if wait_barrier {
                            b.wait().await;
                        }
                        let outcome = match *command {
                            NodeCommand::Deploy { spec, .. } => NodeCommandResult::Deployed {
                                image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                                container_ip: "172.18.0.10".into(),
                                health_ms: 12,
                                pruned_image_tags: Vec::new(),
                            },
                            NodeCommand::ActivateRelease {
                                spec, image_tag, ..
                            } => {
                                act_specs.lock().unwrap().push(spec);
                                NodeCommandResult::Deployed {
                                    image_tag,
                                    container_ip: "172.18.0.11".into(),
                                    health_ms: 8,
                                    pruned_image_tags: Vec::new(),
                                }
                            }
                            NodeCommand::Stop { .. } | NodeCommand::CleanupRelease { .. } => {
                                NodeCommandResult::Stopped
                            }
                            NodeCommand::Remove { .. } => NodeCommandResult::Removed,
                            NodeCommand::Logs { .. } => NodeCommandResult::LogsComplete,
                            NodeCommand::SetAcceptingDeploys { accepting } => {
                                NodeCommandResult::DrainUpdated {
                                    accepting_deploys: accepting,
                                }
                            }
                            NodeCommand::ListOrphanVolumes { .. } => {
                                NodeCommandResult::OrphanVolumes {
                                    volumes: Vec::new(),
                                }
                            }
                            NodeCommand::PruneOrphanVolumes { .. } => {
                                NodeCommandResult::PrunedVolumes {
                                    removed: Vec::new(),
                                    failed: Vec::new(),
                                }
                            }
                        };
                        if let Some(req) = pending.write().await.remove(&request_id) {
                            let _ = req.result_tx.send(outcome);
                        }
                    });
                }
            }
        });

        let app = build_hub_router(test_state(store.clone(), hub.clone()));
        let cookie = login_cookie(&app, "owner-password-123").await;

        let key_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/agents")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "port-tenant",
                            "access": "full",
                            "guardrails": {
                                "max_apps": 5,
                                "max_memory_mb": 512,
                                "max_total_memory_mb": 2048,
                                "max_cpus": 2.0
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let key_json = json_body(key_resp).await;
        let _agent_id = key_json["agent"]["id"].as_str().unwrap().to_string();
        let bearer = format!("Bearer {}", key_json["plaintext"].as_str().unwrap());

        // 1. Two concurrent stateful deploys with egress enabled allocate distinct domains
        let deploy_payload = json!({
            "image": "docker.io/library/redis:alpine",
            "manifest": {
                "persistent_data": true,
                "egress_disabled": false,
                "routes": [{ "container_port": 6379 }]
            }
        })
        .to_string();

        let d1 = tokio::spawn({
            let a = app.clone();
            let b = bearer.clone();
            let p = deploy_payload.clone();
            async move {
                let r = a
                    .oneshot(
                        Request::post("/api/v1/apps/conc-one/deploy")
                            .header(header::AUTHORIZATION, b)
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(Body::from(p))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(r.status(), StatusCode::OK);
                ndjson_done_app(r).await
            }
        });
        let d2 = tokio::spawn({
            let a = app.clone();
            let b = bearer.clone();
            let p = deploy_payload;
            async move {
                let r = a
                    .oneshot(
                        Request::post("/api/v1/apps/conc-two/deploy")
                            .header(header::AUTHORIZATION, b)
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(Body::from(p))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(r.status(), StatusCode::OK);
                ndjson_done_app(r).await
            }
        });
        let (done1, done2) = tokio::join!(d1, d2);
        let done1 = done1.unwrap();
        let done2 = done2.unwrap();
        let mut domains = vec![
            done1["routes"][0]["domain"].as_str().unwrap().to_string(),
            done2["routes"][0]["domain"].as_str().unwrap().to_string(),
        ];
        domains.sort();
        assert_eq!(
            domains,
            vec!["conc-one.apps.example.test", "conc-two.apps.example.test"]
        );
        assert_eq!(done1["persistent_data"], true);
        assert_eq!(done1["egress_disabled"], false);

        // 2. Exceeding MAX_ROUTES_PER_APP (more than 1 route) rejected with 400
        let too_many_routes = vec![
            json!({"container_port": 8080}),
            json!({"container_port": 3000}),
        ];
        let too_many = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/many-routes/deploy")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "image": "docker.io/library/redis:alpine",
                            "manifest": { "routes": too_many_routes }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(too_many.status(), StatusCode::BAD_REQUEST);

        // 3. Rollback to a failed release rejected with 400
        let app_rec = store.get_app_by_name("conc-one").unwrap().unwrap();
        store
            .record_release(&ReleaseView {
                id: "rel-failed-001".into(),
                app_id: app_rec.id.clone(),
                kind: "deploy".into(),
                image: "docker.io/library/redis:alpine".into(),
                image_tag: String::new(),
                image_cached: false,
                status: "failed".into(),
                duration_ms: 100,
                deploy_log: "boom".into(),
                created_at: now_iso(),
            })
            .unwrap();
        let bad_rb = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/conc-one/rollback")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "release_id": "rel-failed-001" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_rb.status(), StatusCode::BAD_REQUEST);

        hub.kick(&node.id).await;
        node_worker.abort();
    }

    #[tokio::test]
    async fn offline_server_apps_can_be_deleted_and_cookie_tossing_resisted() {
        let store = Store::open_in_memory(MasterKey::from_bytes([77u8; 32])).unwrap();
        let _admin = store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let (node, _) = store.create_node("dead-vps", "eu").unwrap();
        let now = now_iso();
        store
            .upsert_app(&AppDbRecord {
                id: "dead-app-id".into(),
                name: "stranded-app".into(),
                agent_key_id: None,
                deployed_by: "admin".into(),
                node_id: node.id.clone(),
                status: "running".into(),
                active_release: Some("rel-1".into()),
                previous_release: None,
                port: 8080,
                health_mode: HealthMode::Http,
                health_path: "/".into(),
                health_timeout: 30,
                memory_mb: 128,
                cpus: 0.25,
                pids_limit: 64,
                readonly_rootfs: true,
                egress_disabled: true,
                persistent_data: false,
                upstream_ip: Some("172.18.0.9".into()),
                created_at: now.clone(),
                updated_at: now,
            })
            .unwrap();

        let app = build_hub_router(test_state(store.clone(), NodeHub::new()));
        let valid_cookie = login_cookie(&app, "owner-password-123").await;

        let tossed = format!("berth_session=bs_tossed_by_tenant_subdomain; {valid_cookie}");
        let me_ok = app
            .clone()
            .oneshot(
                Request::get("/api/v1/me")
                    .header(header::COOKIE, &tossed)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(me_ok.status(), StatusCode::OK);

        let logout_no_csrf = app
            .clone()
            .oneshot(
                Request::post("/api/v1/auth/logout")
                    .header(header::COOKIE, &valid_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(logout_no_csrf.status(), StatusCode::FORBIDDEN);

        let del_app = app
            .clone()
            .oneshot(
                Request::delete("/api/v1/apps/stranded-app")
                    .header(header::COOKIE, &valid_cookie)
                    .header("X-Berth-Csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_app.status(), StatusCode::NO_CONTENT);

        let del_node = app
            .oneshot(
                Request::delete(format!("/api/v1/nodes/{}", node.id))
                    .header(header::COOKIE, &valid_cookie)
                    .header("X-Berth-Csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_node.status(), StatusCode::NO_CONTENT);

        let logs = store.list_audit_logs(10).unwrap();
        assert!(logs
            .iter()
            .any(|l| l.action == "app.remove" && l.detail.contains("node_offline=true")));
    }

    #[tokio::test]
    async fn owner_scales_agent_app_and_shared_escalation_and_revoked_owner_limits_enforced() {
        let store = Store::open_in_memory(MasterKey::from_bytes([83u8; 32])).unwrap();
        let _admin = store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let base = validate_domain_pattern("apps.example.test").unwrap();
        store
            .update_gateway_settings(&base, "https", 0, "")
            .unwrap();
        let (node, _) = store.create_node("node-q", "sg").unwrap();

        let hub = NodeHub::new();
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ControlToAgent>();
        let (pending_map, _) = hub.register(node.id.clone(), ctrl_tx).await;
        let pending_bg = pending_map.clone();
        let worker = tokio::spawn(async move {
            while let Some(msg) = ctrl_rx.recv().await {
                if let ControlToAgent::Execute {
                    request_id,
                    command,
                } = msg
                {
                    let outcome = match *command {
                        NodeCommand::Deploy { spec, .. } => NodeCommandResult::Deployed {
                            image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                            container_ip: "172.18.0.30".into(),
                            health_ms: 4,
                            pruned_image_tags: Vec::new(),
                        },
                        NodeCommand::Remove { .. } => NodeCommandResult::Removed,
                        _ => NodeCommandResult::Stopped,
                    };
                    if let Some(req) = pending_bg.write().await.remove(&request_id) {
                        let _ = req.result_tx.send(outcome);
                    }
                }
            }
        });

        let app = build_hub_router(test_state(store.clone(), hub.clone()));
        let cookie = login_cookie(&app, "owner-password-123").await;
        let now = now_iso();

        // 1. Agent A with 256 MB pool owns `agent-owned` (128 MB).
        let (agent_a, _) = store
            .create_agent_key(
                "agent-a",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails {
                    max_apps: 2,
                    max_memory_mb: 256,
                    max_total_memory_mb: 256,
                    ..AgentGuardrails::default()
                },
                None,
            )
            .unwrap();
        store
            .upsert_app(&AppDbRecord {
                id: "id-agent-owned".into(),
                name: "agent-owned".into(),
                agent_key_id: Some(agent_a.id.clone()),
                deployed_by: "agent-a".into(),
                node_id: node.id.clone(),
                status: "running".into(),
                active_release: Some("rel-1".into()),
                previous_release: None,
                port: 8080,
                health_mode: HealthMode::Http,
                health_path: "/".into(),
                health_timeout: 30,
                memory_mb: 128,
                cpus: 0.5,
                pids_limit: 128,
                readonly_rootfs: true,
                egress_disabled: true,
                persistent_data: false,
                upstream_ip: Some("172.18.0.2".into()),
                created_at: now.clone(),
                updated_at: now.clone(),
            })
            .unwrap();

        // Hub Owner MUST be able to scale `agent-owned` to 16384 MB / 16 CPUs (above Agent A's
        // 256 MB pool).
        let owner_scale = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/agent-owned/deploy")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "image": "nginxinc/nginx-unprivileged:alpine",
                            "manifest": { "memory_mb": 16384, "cpus": 16.0 }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(owner_scale.status(), StatusCode::OK);
        assert!(owner_scale
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("no-store"));
        let done_owner = ndjson_done_app(owner_scale).await;
        assert_eq!(done_owner["memory_mb"], 16384);
        assert_eq!(done_owner["cpus"], 16.0);

        // Harness keys are immutable once created (`PUT /api/v1/agents/{id}` is disallowed).
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::put(format!("/api/v1/agents/{}", agent_a.id))
                        .header(header::COOKIE, &cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from("{}"))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::METHOD_NOT_ALLOWED
        );

        // 2. Collaborator cannot sequentially escalate memory across Owner-owned shared apps.
        for name in ["owner-m1", "owner-m2"] {
            store
                .upsert_app(&AppDbRecord {
                    id: format!("id-{name}"),
                    name: name.into(),
                    agent_key_id: None,
                    deployed_by: "admin".into(),
                    node_id: node.id.clone(),
                    status: "running".into(),
                    active_release: Some("rel-1".into()),
                    previous_release: None,
                    port: 8080,
                    health_mode: HealthMode::Http,
                    health_path: "/".into(),
                    health_timeout: 30,
                    memory_mb: 128,
                    cpus: 0.5,
                    pids_limit: 128,
                    readonly_rootfs: true,
                    egress_disabled: true,
                    persistent_data: false,
                    upstream_ip: Some("172.18.0.2".into()),
                    created_at: now.clone(),
                    updated_at: now.clone(),
                })
                .unwrap();
        }
        let (_, mem_tok) = store
            .create_agent_key(
                "mem-collab",
                AccessLevel::Full,
                &["owner-m1".into(), "owner-m2".into()],
                &[],
                &AgentGuardrails {
                    max_apps: 0,
                    max_memory_mb: 256,
                    max_total_memory_mb: 384,
                    ..AgentGuardrails::default()
                },
                None,
            )
            .unwrap();
        let mem_bearer = format!("Bearer {mem_tok}");

        // First increase: owner-m1 128 -> 256 (total accessible = 256 + 128 = 384 <= 384) succeeds
        let r1 = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/owner-m1/deploy")
                    .header(header::AUTHORIZATION, &mem_bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "image": "nginxinc/nginx-unprivileged:alpine",
                            "manifest": { "memory_mb": 256 }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        let _ = ndjson_done_app(r1).await;

        // Second increase: owner-m2 128 -> 256 (total accessible = 256 + 256 = 512 > 384) REJECTED!
        let r2 = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/owner-m2/deploy")
                    .header(header::AUTHORIZATION, &mem_bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "image": "nginxinc/nginx-unprivileged:alpine",
                            "manifest": { "memory_mb": 256 }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::FORBIDDEN);

        // 3. Collaborator cannot sequentially escalate public ports across Owner-owned shared apps.
        // 3. Revoked owning agent key's memory pool STILL restricts collaborating agent!
        let (revoked_owner, _) = store
            .create_agent_key(
                "revoked-owner",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails {
                    max_apps: 2,
                    max_memory_mb: 256,
                    max_total_memory_mb: 256,
                    ..AgentGuardrails::default()
                },
                None,
            )
            .unwrap();
        for name in ["rev-app-1", "rev-app-2"] {
            store
                .upsert_app(&AppDbRecord {
                    id: format!("id-{name}"),
                    name: name.into(),
                    agent_key_id: Some(revoked_owner.id.clone()),
                    deployed_by: "revoked-owner".into(),
                    node_id: node.id.clone(),
                    status: "running".into(),
                    active_release: Some("rel-1".into()),
                    previous_release: None,
                    port: 8080,
                    health_mode: HealthMode::Http,
                    health_path: "/".into(),
                    health_timeout: 30,
                    memory_mb: 128,
                    cpus: 0.5,
                    pids_limit: 128,
                    readonly_rootfs: true,
                    egress_disabled: true,
                    persistent_data: false,
                    upstream_ip: Some("172.18.0.2".into()),
                    created_at: now.clone(),
                    updated_at: now.clone(),
                })
                .unwrap();
        }
        store.revoke_agent_key(&revoked_owner.id).unwrap();

        let (_, big_collab_tok) = store
            .create_agent_key(
                "big-collab",
                AccessLevel::Full,
                &["rev-app-1".into()],
                &[],
                &AgentGuardrails {
                    max_apps: 0,
                    max_memory_mb: 512,
                    max_total_memory_mb: 2048,
                    ..AgentGuardrails::default()
                },
                None,
            )
            .unwrap();
        let rev_inflate = app
            .oneshot(
                Request::post("/api/v1/apps/rev-app-1/deploy")
                    .header(header::AUTHORIZATION, format!("Bearer {big_collab_tok}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "image": "nginxinc/nginx-unprivileged:alpine",
                            "manifest": { "memory_mb": 256 }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rev_inflate.status(), StatusCode::FORBIDDEN);

        hub.kick(&node.id).await;
        worker.abort();
    }

    #[tokio::test]
    async fn token_rotation_midflight_revocation_and_logs_error_sse_enforced() {
        let store = Store::open_in_memory(MasterKey::from_bytes([91u8; 32])).unwrap();
        let _admin = store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let base = validate_domain_pattern("apps.example.test").unwrap();
        store
            .update_gateway_settings(&base, "https", 0, "")
            .unwrap();
        let (node, _) = store.create_node("node-live-2", "sg").unwrap();

        let hub = NodeHub::new();
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ControlToAgent>();
        let (pending_map, _) = hub.register(node.id.clone(), ctrl_tx).await;
        let pending_bg = pending_map.clone();

        let deploy_started = Arc::new(tokio::sync::Notify::new());
        let deploy_started_w = deploy_started.clone();
        let deploy_release = Arc::new(tokio::sync::Notify::new());
        let deploy_release_w = deploy_release.clone();
        let cleanup_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cleanup_w = cleanup_count.clone();

        let worker = tokio::spawn(async move {
            while let Some(msg) = ctrl_rx.recv().await {
                if let ControlToAgent::Execute {
                    request_id,
                    command,
                } = msg
                {
                    let pending = pending_bg.clone();
                    let started = deploy_started_w.clone();
                    let release = deploy_release_w.clone();
                    let cleanups = cleanup_w.clone();
                    tokio::spawn(async move {
                        match *command {
                            NodeCommand::Deploy { spec, .. } => {
                                started.notify_one();
                                release.notified().await;
                                if let Some(req) = pending.write().await.remove(&request_id) {
                                    let _ = req.result_tx.send(NodeCommandResult::Deployed {
                                        image_tag: format!(
                                            "berth/{}:{}",
                                            spec.app_name, spec.release_id
                                        ),
                                        container_ip: "172.18.0.40".into(),
                                        health_ms: 5,
                                        pruned_image_tags: Vec::new(),
                                    });
                                }
                            }
                            NodeCommand::Remove { .. } | NodeCommand::CleanupRelease { .. } => {
                                cleanups.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                if let Some(req) = pending.write().await.remove(&request_id) {
                                    let _ = req.result_tx.send(NodeCommandResult::Removed);
                                }
                            }
                            NodeCommand::Logs { .. } => {
                                // Drop `log_tx` BEFORE sending `NodeCommandResult::Error` to
                                // deterministically exercise the `log_rx.recv() == None` branch!
                                if let Some(req) = pending.write().await.remove(&request_id) {
                                    let crate::hub::PendingRequest { log_tx, result_tx } = req;
                                    let _ = log_tx.send("line before failure".into());
                                    drop(log_tx);
                                    tokio::time::sleep(Duration::from_millis(25)).await;
                                    let _ = result_tx.send(NodeCommandResult::Error {
                                        message: "docker daemon log stream error".into(),
                                    });
                                }
                            }
                            _ => {
                                if let Some(req) = pending.write().await.remove(&request_id) {
                                    let _ = req.result_tx.send(NodeCommandResult::Stopped);
                                }
                            }
                        }
                    });
                }
            }
        });

        let app = build_hub_router(test_state(store.clone(), hub.clone()));
        let cookie = login_cookie(&app, "owner-password-123").await;

        let (agent, tok1) = store
            .create_agent_key(
                "rot-agent",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails {
                    max_apps: 2,
                    max_memory_mb: 256,
                    max_total_memory_mb: 512,
                    ..AgentGuardrails::default()
                },
                None,
            )
            .unwrap();
        let bearer1 = format!("Bearer {tok1}");

        // 1. Open SSE /api/v1/events with tok1, then rotate token -> SSE closes immediately!
        let sse_resp = app
            .clone()
            .oneshot(
                Request::get("/api/v1/events")
                    .header(header::AUTHORIZATION, &bearer1)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sse_resp.status(), StatusCode::OK);
        let mut sse_body = sse_resp.into_body();

        let rot_resp = app
            .clone()
            .oneshot(
                Request::post(format!("/api/v1/agents/{}/rotate", agent.id))
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rot_resp.status(), StatusCode::OK);
        let tok2 = json_body(rot_resp).await["token"]
            .as_str()
            .unwrap()
            .to_string();
        let bearer2 = format!("Bearer {tok2}");

        let ended = tokio::time::timeout(Duration::from_secs(2), async {
            while sse_body.frame().await.is_some() {}
        })
        .await;
        assert!(
            ended.is_ok(),
            "SSE /api/v1/events must close immediately upon agent token rotation"
        );

        // 2. Start deploy with tok2, rotate token mid-flight -> commit aborted + container cleaned up!
        let d_rot = tokio::spawn({
            let a = app.clone();
            let b = bearer2.clone();
            async move {
                a.oneshot(
                    Request::post("/api/v1/apps/midflight-rot/deploy")
                        .header(header::AUTHORIZATION, b)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({"image": "nginxinc/nginx-unprivileged:alpine"}).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
            }
        });
        deploy_started.notified().await;
        let rot2 = app
            .clone()
            .oneshot(
                Request::post(format!("/api/v1/agents/{}/rotate", agent.id))
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rot2.status(), StatusCode::OK);
        let tok3 = json_body(rot2).await["token"].as_str().unwrap().to_string();
        let bearer3 = format!("Bearer {tok3}");
        deploy_release.notify_one();

        let rot_deploy_resp = d_rot.await.unwrap();
        let rot_text = String::from_utf8(
            rot_deploy_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(
            rot_text.contains("\"event\":\"error\"") && rot_text.contains("rotated"),
            "expected rotation abort error, got: {rot_text}"
        );
        assert!(store.get_app_by_name("midflight-rot").unwrap().is_none());
        assert_eq!(cleanup_count.load(std::sync::atomic::Ordering::SeqCst), 1);

        // 3. Start deploy with tok3, revoke key mid-flight -> commit aborted + cleaned up!
        let d_rev = tokio::spawn({
            let a = app.clone();
            let b = bearer3.clone();
            async move {
                a.oneshot(
                    Request::post("/api/v1/apps/midflight-rev/deploy")
                        .header(header::AUTHORIZATION, b)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({"image": "nginxinc/nginx-unprivileged:alpine"}).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
            }
        });
        deploy_started.notified().await;
        let revoke = app
            .clone()
            .oneshot(
                Request::delete(format!("/api/v1/agents/{}", agent.id))
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(revoke.status(), StatusCode::NO_CONTENT);
        deploy_release.notify_one();

        let rev_deploy_resp = d_rev.await.unwrap();
        let rev_text = String::from_utf8(
            rev_deploy_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(
            rev_text.contains("\"event\":\"error\""),
            "expected revocation abort error, got: {rev_text}"
        );
        assert!(store.get_app_by_name("midflight-rev").unwrap().is_none());
        assert_eq!(cleanup_count.load(std::sync::atomic::Ordering::SeqCst), 2);

        // 4. Logs SSE emits `event: error` even when `log_tx` drops before `cmd_handle` returns!
        let now = now_iso();
        store
            .upsert_app(&AppDbRecord {
                id: "id-log-err".into(),
                name: "log-err-app".into(),
                agent_key_id: None,
                deployed_by: "admin".into(),
                node_id: node.id.clone(),
                status: "running".into(),
                active_release: Some("rel-1".into()),
                previous_release: None,
                port: 8080,
                health_mode: HealthMode::Http,
                health_path: "/".into(),
                health_timeout: 30,
                memory_mb: 128,
                cpus: 0.5,
                pids_limit: 128,
                readonly_rootfs: true,
                egress_disabled: true,
                persistent_data: false,
                upstream_ip: Some("172.18.0.2".into()),
                created_at: now.clone(),
                updated_at: now,
            })
            .unwrap();
        let logs_resp = app
            .clone()
            .oneshot(
                Request::get("/api/v1/apps/log-err-app/logs?tail=10&follow=false")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(logs_resp.status(), StatusCode::OK);
        let logs_text = String::from_utf8(
            logs_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(
            logs_text.contains("data: line before failure"),
            "missing log line: {logs_text}"
        );
        assert!(
            logs_text.contains("event: error")
                && logs_text.contains("docker daemon log stream error"),
            "missing SSE error event: {logs_text}"
        );

        hub.kick(&node.id).await;
        worker.abort();
    }

    #[tokio::test]
    async fn gateway_template_mixed_health_pids_and_env_validation() {
        let store = Store::open_in_memory(MasterKey::from_bytes([101u8; 32])).unwrap();
        let _admin = store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let (node, _) = store.create_node("node-plan", "sg").unwrap();

        let hub = NodeHub::new();
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ControlToAgent>();
        let (pending_map, _) = hub.register(node.id.clone(), ctrl_tx).await;
        let pending_bg = pending_map.clone();
        let worker = tokio::spawn(async move {
            while let Some(msg) = ctrl_rx.recv().await {
                if let ControlToAgent::Execute {
                    request_id,
                    command,
                } = msg
                {
                    let outcome = match *command {
                        NodeCommand::Deploy { spec, .. } => NodeCommandResult::Deployed {
                            image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                            container_ip: "172.18.0.50".into(),
                            health_ms: 4,
                            pruned_image_tags: Vec::new(),
                        },
                        NodeCommand::ActivateRelease { image_tag, .. } => {
                            NodeCommandResult::Deployed {
                                image_tag,
                                container_ip: "172.18.0.51".into(),
                                health_ms: 3,
                                pruned_image_tags: Vec::new(),
                            }
                        }
                        _ => NodeCommandResult::Stopped,
                    };
                    if let Some(req) = pending_bg.write().await.remove(&request_id) {
                        let _ = req.result_tx.send(outcome);
                    }
                }
            }
        });

        let app = build_hub_router(test_state(store.clone(), hub.clone()));
        let cookie = login_cookie(&app, "owner-password-123").await;

        // 1. Strict app URL template validation (400) & valid domain_pattern accepted.
        let bad_template = app
            .clone()
            .oneshot(
                Request::put("/api/v1/gateway")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "domain_pattern": "ftp://apps.example.test",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_template.status(), StatusCode::BAD_REQUEST);

        let ok_gw = app
            .clone()
            .oneshot(
                Request::put("/api/v1/gateway")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "domain_pattern": "apps.example.test",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_gw.status(), StatusCode::OK);
        let gw_view = json_body(ok_gw).await;
        assert_eq!(gw_view["domain_pattern"], "{app}.apps.example.test");
        assert_eq!(gw_view["gateway_public_scheme"], "https");
        assert_eq!(gw_view["gateway_public_port"], 0);
        assert_eq!(gw_view["hub_listen"], "127.0.0.1:8081");

        // 2. Owner deploy gets DEFAULT_OWNER_PIDS_LIMIT (256), single HTTP domain route, and default shared Agent can restart it without 403.
        let owner_dep = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/mixed-svc/deploy")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "image": "ghcr.io/org/mixed:v1",
                            "manifest": {
                                "routes": [
                                    { "container_port": 8080 }
                                ]
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(owner_dep.status(), StatusCode::OK);
        let mixed_done = ndjson_done_app(owner_dep).await;
        assert_eq!(mixed_done["port"], 8080);
        assert_eq!(mixed_done["health_mode"], "http");
        assert_eq!(mixed_done["pids_limit"], DEFAULT_CONTAINER_PIDS);
        assert_eq!(mixed_done["routes"].as_array().unwrap().len(), 1);
        assert_eq!(
            mixed_done["routes"][0]["domain"],
            "mixed-svc.apps.example.test"
        );

        let shared_guardrails = AgentGuardrails {
            max_cpus: 1.0,
            ..AgentGuardrails::default()
        };
        let (_, shared_tok) = store
            .create_agent_key(
                "default-shared",
                AccessLevel::Full,
                &["mixed-svc".into()],
                &[],
                &shared_guardrails,
                None,
            )
            .unwrap();
        let restart_shared = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/mixed-svc/restart")
                    .header(header::AUTHORIZATION, format!("Bearer {shared_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(restart_shared.status(), StatusCode::OK);

        // 3. Empty env_set `{}` rejected with 400.
        let empty_env = app
            .clone()
            .oneshot(
                Request::put("/api/v1/apps/mixed-svc/env")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "set": {} }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(empty_env.status(), StatusCode::BAD_REQUEST);

        // 5. Explicit `pids_limit` is preserved across redeploys when omitted, raises cleanly within
        //    platform agent cap (`MAX_AGENT_PIDS`), and rejects values above `MAX_AGENT_PIDS`.
        let (_pids_agent, pids_tok) = store
            .create_agent_key(
                "pids-agent",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let pids_bearer = format!("Bearer {pids_tok}");
        let p1 = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/pids-app/deploy")
                    .header(header::AUTHORIZATION, &pids_bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "ghcr.io/org/p:1", "manifest": { "pids_limit": 64 } })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ndjson_done_app(p1).await["pids_limit"], 64);
        // Omitting pids_limit on redeploy preserves existing app's pids_limit (64), no surprise mutation.
        let p2_keep = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/pids-app/deploy")
                    .header(header::AUTHORIZATION, &pids_bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "ghcr.io/org/p:2" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ndjson_done_app(p2_keep).await["pids_limit"], 64);
        // Explicitly requesting pids_limit=320 raises it cleanly within MAX_AGENT_PIDS.
        let p3_raise = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/pids-app/deploy")
                    .header(header::AUTHORIZATION, &pids_bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "ghcr.io/org/p:3", "manifest": { "pids_limit": 320 } })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ndjson_done_app(p3_raise).await["pids_limit"], 320);
        // Exceeding platform MAX_AGENT_PIDS is rejected with 400.
        let p4_over = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/pids-app/deploy")
                    .header(header::AUTHORIZATION, &pids_bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "image": "ghcr.io/org/p:4",
                            "manifest": { "pids_limit": MAX_AGENT_PIDS + 1 }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(p4_over.status(), StatusCode::BAD_REQUEST);

        // 6. Fail-fast node image policy check returns 403 when image is disallowed by node capabilities.
        store
            .update_node_heartbeat(
                &node.id,
                &NodeCapabilities {
                    docker_version: "27.0".into(),
                    configured_runtime: "runsc".into(),
                    gvisor_available: true,
                    runtime_enforced_sandbox: true,
                    accepting_deploys: true,
                    host_drained: false,
                    os: "linux".into(),
                    arch: "amd64".into(),
                    total_memory_mb: 4096,
                    used_memory_mb: 512,
                    cpu_cores: 4,
                    used_cpu_percent: 0.0,
                    allowed_images: vec!["ghcr.io/allowed-org".into()],
                    max_image_size_mb: 1024,
                },
            )
            .unwrap();
        let denied_img = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/policy-app/deploy")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "docker.io/library/redis:alpine" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(denied_img.status(), StatusCode::FORBIDDEN);

        let allowed_img = app
            .oneshot(
                Request::post("/api/v1/apps/policy-app/deploy")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "ghcr.io/allowed-org/svc:v1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(allowed_img.status(), StatusCode::OK);

        hub.kick(&node.id).await;
        worker.abort();
    }

    #[tokio::test]
    async fn release_history_previous_preservation_pruning_and_image_not_found_conflict() {
        let store = Store::open_in_memory(MasterKey::from_bytes([102u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let base = validate_domain_pattern("apps.example.test").unwrap();
        store
            .update_gateway_settings(&base, "https", 0, "")
            .unwrap();
        let (node, _) = store.create_node("node-rel", "sg").unwrap();

        let hub = NodeHub::new();
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ControlToAgent>();
        let (pending_map, _) = hub.register(node.id.clone(), ctrl_tx).await;
        let pending_bg = pending_map.clone();

        let pruned_on_next = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let missing_tags = Arc::new(std::sync::Mutex::new(
            std::collections::HashSet::<String>::new(),
        ));
        let pruned_w = pruned_on_next.clone();
        let missing_w = missing_tags.clone();

        let worker = tokio::spawn(async move {
            while let Some(msg) = ctrl_rx.recv().await {
                if let ControlToAgent::Execute {
                    request_id,
                    command,
                } = msg
                {
                    let outcome = match *command {
                        NodeCommand::Deploy { spec, .. } => {
                            let pruned = std::mem::take(&mut *pruned_w.lock().unwrap());
                            NodeCommandResult::Deployed {
                                image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                                container_ip: "172.18.0.60".into(),
                                health_ms: 5,
                                pruned_image_tags: pruned,
                            }
                        }
                        NodeCommand::ActivateRelease { image_tag, .. } => {
                            if missing_w.lock().unwrap().contains(&image_tag) {
                                NodeCommandResult::ImageNotFound {
                                    message: format!(
                                        "Local image '{image_tag}' not found on node."
                                    ),
                                }
                            } else {
                                NodeCommandResult::Deployed {
                                    image_tag,
                                    container_ip: "172.18.0.61".into(),
                                    health_ms: 4,
                                    pruned_image_tags: Vec::new(),
                                }
                            }
                        }
                        _ => NodeCommandResult::Stopped,
                    };
                    if let Some(req) = pending_bg.write().await.remove(&request_id) {
                        let _ = req.result_tx.send(outcome);
                    }
                }
            }
        });

        let app = build_hub_router(test_state(store.clone(), hub.clone()));
        let cookie = login_cookie(&app, "owner-password-123").await;

        // Deploy v1 then v2
        let r1 = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/rel-app/deploy")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "ghcr.io/org/rel:v1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let rel1_id = ndjson_done_app(r1).await["active_release"]
            .as_str()
            .unwrap()
            .to_string();

        let r2 = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/rel-app/deploy")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "ghcr.io/org/rel:v2" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let done2 = ndjson_done_app(r2).await;
        let rel2_id = done2["active_release"].as_str().unwrap().to_string();
        assert_eq!(done2["previous_release"], rel1_id);

        // Restart + env set with restart MUST NOT clobber `previous_release`!
        let rest = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/rel-app/restart")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rest.status(), StatusCode::OK);
        assert_eq!(json_body(rest).await["previous_release"], rel1_id);

        let env_up = app
            .clone()
            .oneshot(
                Request::put("/api/v1/apps/rel-app/env")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "set": { "FOO": "bar" }, "restart": true }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(env_up.status(), StatusCode::OK);
        assert_eq!(
            store
                .get_app_by_name("rel-app")
                .unwrap()
                .unwrap()
                .previous_release
                .as_deref(),
            Some(rel1_id.as_str())
        );

        // Rollback with whitespace-only release_id rolls back cleanly to rel1's image!
        let rb_default = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/rel-app/rollback")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "release_id": "   " }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rb_default.status(), StatusCode::OK);
        let rb_app = json_body(rb_default).await;
        let active_after_rb = rb_app["active_release"].as_str().unwrap().to_string();
        let app_rec = store.get_app_by_name("rel-app").unwrap().unwrap();
        let rel1_tag = store
            .get_release(&app_rec.id, &rel1_id)
            .unwrap()
            .unwrap()
            .image_tag;
        let rel2_tag = store
            .get_release(&app_rec.id, &rel2_id)
            .unwrap()
            .unwrap()
            .image_tag;
        assert_eq!(
            store
                .get_release(&app_rec.id, &active_after_rb)
                .unwrap()
                .unwrap()
                .image_tag,
            rel1_tag
        );

        // Deploy v3 with `pruned_image_tags: [rel1_tag]` -> marks rel1 `image_cached = false`.
        pruned_on_next.lock().unwrap().push(rel1_tag.clone());
        let r3 = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/rel-app/deploy")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "ghcr.io/org/rel:v3" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
        let _ = ndjson_done_app(r3).await;
        assert!(
            !store
                .get_release(&app_rec.id, &rel1_id)
                .unwrap()
                .unwrap()
                .image_cached
        );

        // Explicit rollback to pruned rel1 returns 409 Conflict with Redeploy guidance.
        let rb_pruned = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/rel-app/rollback")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "release_id": rel1_id }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rb_pruned.status(), StatusCode::CONFLICT);
        let pruned_err = json_body(rb_pruned).await;
        assert!(pruned_err["error"]
            .as_str()
            .unwrap()
            .contains("Redeploy 'ghcr.io/org/rel:v1'"));

        // Node returns ImageNotFound for rel2 -> returns 409 Conflict AND persists `image_cached = false`.
        missing_tags.lock().unwrap().insert(rel2_tag);
        let rb_missing = app
            .oneshot(
                Request::post("/api/v1/apps/rel-app/rollback")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "release_id": rel2_id }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rb_missing.status(), StatusCode::CONFLICT);
        let missing_err = json_body(rb_missing).await;
        assert!(missing_err["error"]
            .as_str()
            .unwrap()
            .contains("Redeploy 'ghcr.io/org/rel:v2'"));
        assert!(
            !store
                .get_release(&app_rec.id, &rel2_id)
                .unwrap()
                .unwrap()
                .image_cached
        );

        hub.kick(&node.id).await;
        worker.abort();
    }

    #[tokio::test]
    async fn offline_purge_tombstone_sse_visibility_and_read_only_access_level() {
        let store = Store::open_in_memory(MasterKey::from_bytes([103u8; 32])).unwrap();
        let _admin = store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let base = validate_domain_pattern("apps.example.test").unwrap();
        store
            .update_gateway_settings(&base, "https", 0, "")
            .unwrap();
        let (online_node, _) = store.create_node("node-sse-on", "sg").unwrap();
        let (offline_node, _) = store.create_node("node-sse-off", "eu").unwrap();

        let hub = NodeHub::new();
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ControlToAgent>();
        let (pending_map, _) = hub.register(online_node.id.clone(), ctrl_tx).await;
        let pending_bg = pending_map.clone();
        let worker = tokio::spawn(async move {
            while let Some(msg) = ctrl_rx.recv().await {
                if let ControlToAgent::Execute {
                    request_id,
                    command,
                } = msg
                {
                    let outcome = match *command {
                        NodeCommand::Deploy { spec, .. } => NodeCommandResult::Deployed {
                            image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                            container_ip: "172.18.0.70".into(),
                            health_ms: 5,
                            pruned_image_tags: Vec::new(),
                        },
                        _ => NodeCommandResult::Removed,
                    };
                    if let Some(req) = pending_bg.write().await.remove(&request_id) {
                        let _ = req.result_tx.send(outcome);
                    }
                }
            }
        });

        let now = now_iso();
        store
            .upsert_app(&AppDbRecord {
                id: "off-shared-id".into(),
                name: "off-shared-app".into(),
                agent_key_id: None,
                deployed_by: "admin".into(),
                node_id: offline_node.id.clone(),
                status: "running".into(),
                active_release: Some("rel-1".into()),
                previous_release: None,
                port: 8080,
                health_mode: HealthMode::Http,
                health_path: "/".into(),
                health_timeout: 30,
                memory_mb: 128,
                cpus: 0.5,
                pids_limit: 256,
                readonly_rootfs: true,
                egress_disabled: true,
                persistent_data: true,
                upstream_ip: Some("172.18.0.71".into()),
                created_at: now.clone(),
                updated_at: now,
            })
            .unwrap();

        let (_, tok_owner_agent) = store
            .create_agent_key(
                "agent-deployer",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let (_, tok_shared) = store
            .create_agent_key(
                "agent-shared",
                AccessLevel::Read,
                &["off-shared-app".into()],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let (_, tok_unauth) = store
            .create_agent_key(
                "agent-unauth",
                AccessLevel::Read,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();

        let app = build_hub_router(test_state(store.clone(), hub.clone()));
        let cookie = login_cookie(&app, "owner-password-123").await;

        // Read-only access checks: GET /me returns access="read", GET /apps works, write routes return 403.
        let ro_me = app
            .clone()
            .oneshot(
                Request::get("/api/v1/me")
                    .header(header::AUTHORIZATION, format!("Bearer {tok_shared}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ro_me.status(), StatusCode::OK);
        assert_eq!(json_body(ro_me).await["access"], "read");

        let ro_write = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/off-shared-app/stop")
                    .header(header::AUTHORIZATION, format!("Bearer {tok_shared}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ro_write.status(), StatusCode::FORBIDDEN);

        // Open SSE streams for all three agents.
        let mut sse_deployer = app
            .clone()
            .oneshot(
                Request::get("/api/v1/events")
                    .header(header::AUTHORIZATION, format!("Bearer {tok_owner_agent}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .into_body();
        let mut sse_shared = app
            .clone()
            .oneshot(
                Request::get("/api/v1/events")
                    .header(header::AUTHORIZATION, format!("Bearer {tok_shared}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .into_body();
        let mut sse_unauth = app
            .clone()
            .oneshot(
                Request::get("/api/v1/events")
                    .header(header::AUTHORIZATION, format!("Bearer {tok_unauth}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .into_body();

        // 1. First deploy of brand-new app by `agent-deployer`: MUST deliver DeployProgress to deployer!
        let dep = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/fresh-sse-app/deploy")
                    .header(header::AUTHORIZATION, format!("Bearer {tok_owner_agent}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "ghcr.io/org/fresh:v1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dep.status(), StatusCode::OK);
        let _ = ndjson_done_app(dep).await;

        let mut deployer_events = String::new();
        for _ in 0..2 {
            let frame = tokio::time::timeout(Duration::from_secs(2), sse_deployer.frame())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if let Some(bytes) = frame.data_ref() {
                deployer_events.push_str(std::str::from_utf8(bytes).unwrap());
            }
        }
        assert!(
            deployer_events.contains("deploy_progress")
                && deployer_events.contains("fresh-sse-app"),
            "owning agent must see first-deploy progress event, got: {deployer_events}"
        );

        // 2. Delete `off-shared-app` while its node is offline with `purge_data: true`:
        //    - Enqueues `pending_volume_purges` tombstone.
        //    - Delivers `AppUpdated { status: "removed" }` to `agent-shared`!
        let del = app
            .clone()
            .oneshot(
                Request::delete("/api/v1/apps/off-shared-app")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "purge_data": true }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del.status(), StatusCode::NO_CONTENT);

        assert_eq!(
            store.list_pending_volume_purges(&offline_node.id).unwrap(),
            vec!["off-shared-id".to_string()]
        );
        store
            .clear_pending_volume_purges(&offline_node.id, &["off-shared-id".into()])
            .unwrap();
        assert!(store
            .list_pending_volume_purges(&offline_node.id)
            .unwrap()
            .is_empty());

        let shared_frame = tokio::time::timeout(Duration::from_secs(2), sse_shared.frame())
            .await
            .expect("shared agent must receive removed SSE event")
            .unwrap()
            .unwrap();
        let shared_text = std::str::from_utf8(shared_frame.data_ref().unwrap()).unwrap();
        assert!(
            shared_text.contains("off-shared-app")
                && shared_text.contains("\"status\":\"removed\""),
            "expected removed SSE event for shared agent, got: {shared_text}"
        );

        // Unauthorized agent must NOT receive either event.
        assert!(
            tokio::time::timeout(Duration::from_millis(120), sse_unauth.frame())
                .await
                .is_err(),
            "unauthorized agent must not receive private deploy or delete events"
        );

        hub.kick(&online_node.id).await;
        worker.abort();
    }

    #[tokio::test]
    async fn skill_md_serves_embedded_portable_doc() {
        let store = Store::open_in_memory(MasterKey::from_bytes([104u8; 32])).unwrap();
        let _admin = store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();

        let app = build_hub_router(test_state(store, NodeHub::new()));

        for (uri, needle) in [
            ("/api/v1/skill/SKILL.md", "references/lifecycle.md"),
            ("/api/v1/skill/references/lifecycle.md", "SHA256SUMS.txt"),
            ("/api/v1/skill/references/runtime-and-api.md", "berth.json"),
        ] {
            let resp = app
                .clone()
                .oneshot(Request::get(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "GET {uri} should return 200");
            assert_eq!(
                resp.headers().get(header::CONTENT_TYPE).unwrap(),
                "text/markdown; charset=utf-8"
            );
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let text = std::str::from_utf8(&bytes).unwrap();
            assert!(
                text.contains(needle) && text.len() > 200,
                "unexpected body for {uri}"
            );
        }
    }

    #[test]
    fn auth_rate_limiter_cap_and_ipv6_prefix_normalization() {
        let limiter = AuthRateLimiter::default();
        for i in 0..4_500 {
            let key = format!("login:198.51.100.{}", i);
            assert!(limiter.check_and_record(&key, 5, Duration::from_secs(60)));
        }
        assert!(
            limiter.len() <= 4_096,
            "rate limiter must enforce hard entry cap, got {}",
            limiter.len()
        );

        let k1 = AuthRateLimiter::normalize_ip("2001:db8:abcd:1234::1");
        let k2 = AuthRateLimiter::normalize_ip("2001:db8:abcd:1234:ffff:eeee:dddd:99");
        let k3 = AuthRateLimiter::normalize_ip("2001:db8:abcd:1235::1");
        assert_eq!(k1, "2001:db8:abcd:1234::/64");
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        assert_eq!(
            AuthRateLimiter::normalize_ip("::ffff:203.0.113.5"),
            "203.0.113.5"
        );

        let ipv6_limiter = AuthRateLimiter::default();
        for i in 0..3 {
            let ip = format!("2001:db8:abcd:1234::{i:x}");
            let bucket = format!("login:{}", AuthRateLimiter::normalize_ip(&ip));
            assert!(ipv6_limiter.check_and_record(&bucket, 3, Duration::from_secs(60)));
        }
        let fourth = format!(
            "login:{}",
            AuthRateLimiter::normalize_ip("2001:db8:abcd:1234:dead:beef::1")
        );
        assert!(!ipv6_limiter.check_and_record(&fourth, 3, Duration::from_secs(60)));
    }

    fn sha256_prefixed(data: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        format!("sha256:{}", hex::encode(Sha256::digest(data)))
    }

    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    }

    fn make_oci_config(os: &str, arch: &str, diff_ids: &[&str]) -> Vec<u8> {
        json!({
            "os": os,
            "architecture": arch,
            "rootfs": {
                "type": "layers",
                "diff_ids": diff_ids
            }
        })
        .to_string()
        .into_bytes()
    }

    async fn upload_blob_via_api(
        app: &Router,
        bearer: &str,
        kind: BlobKind,
        data: &[u8],
        chunk_size: usize,
    ) -> (StatusCode, serde_json::Value) {
        let digest = sha256_prefixed(data);
        let start = app
            .clone()
            .oneshot(
                Request::post("/api/v1/images/uploads")
                    .header(header::AUTHORIZATION, bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "digest": digest,
                            "kind": kind.as_str(),
                            "total_size": data.len()
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        if start.status() != StatusCode::CREATED {
            let st = start.status();
            return (st, json_body(start).await);
        }
        let upload_id = json_body(start).await["upload_id"]
            .as_str()
            .unwrap()
            .to_string();

        let mut offset = 0usize;
        while offset < data.len() {
            let end = (offset + chunk_size).min(data.len());
            let patch = app
                .clone()
                .oneshot(
                    Request::patch(format!("/api/v1/images/uploads/{upload_id}"))
                        .header(header::AUTHORIZATION, bearer)
                        .header("X-Berth-Offset", offset.to_string())
                        .body(Body::from(data[offset..end].to_vec()))
                        .unwrap(),
                )
                .await
                .unwrap();
            if patch.status() != StatusCode::OK {
                let st = patch.status();
                return (st, json_body(patch).await);
            }
            offset = end;
        }

        let complete = app
            .clone()
            .oneshot(
                Request::put(format!("/api/v1/images/uploads/{upload_id}"))
                    .header(header::AUTHORIZATION, bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let st = complete.status();
        (st, json_body(complete).await)
    }

    #[tokio::test]
    async fn local_image_chunked_upload_pop_isolation_node_fetch_and_local_only_deploy() {
        let store = Store::open_in_memory(MasterKey::from_bytes([111u8; 32])).unwrap();
        let _admin = store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let base = validate_domain_pattern("apps.example.test").unwrap();
        store
            .update_gateway_settings(&base, "https", 0, "")
            .unwrap();
        let (node_a, join_tok_a) = store.create_node("node-push-a", "sg").unwrap();
        let (node_b, join_tok_b) = store.create_node("node-push-b", "eu").unwrap();
        let (_, tok_node_a) = store
            .enroll_node_with_join_token(&join_tok_a)
            .unwrap()
            .expect("node_a enroll");
        let (_, tok_node_b) = store
            .enroll_node_with_join_token(&join_tok_b)
            .unwrap()
            .expect("node_b enroll");
        // Configure node_a as local-push-only (`allowed_images: []`) linux/amd64.
        store
            .update_node_heartbeat(
                &node_a.id,
                &NodeCapabilities {
                    docker_version: "27.0".into(),
                    configured_runtime: "runsc".into(),
                    gvisor_available: true,
                    runtime_enforced_sandbox: true,
                    accepting_deploys: true,
                    host_drained: false,
                    os: "linux".into(),
                    arch: "amd64".into(),
                    total_memory_mb: 4096,
                    used_memory_mb: 512,
                    cpu_cores: 4,
                    used_cpu_percent: 0.0,
                    allowed_images: vec![],
                    max_image_size_mb: 2048,
                },
            )
            .unwrap();
        store
            .update_node_heartbeat(
                &node_b.id,
                &NodeCapabilities {
                    docker_version: "27.0".into(),
                    configured_runtime: "runsc".into(),
                    gvisor_available: true,
                    runtime_enforced_sandbox: true,
                    accepting_deploys: true,
                    host_drained: false,
                    os: "linux".into(),
                    arch: "amd64".into(),
                    total_memory_mb: 4096,
                    used_memory_mb: 512,
                    cpu_cores: 4,
                    used_cpu_percent: 0.0,
                    allowed_images: vec![],
                    max_image_size_mb: 2048,
                },
            )
            .unwrap();

        let hub = NodeHub::new();
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ControlToAgent>();
        let (pending_map, _) = hub.register(node_a.id.clone(), ctrl_tx).await;
        let pending_bg = pending_map.clone();
        let deploy_started = Arc::new(tokio::sync::Notify::new());
        let deploy_started_w = deploy_started.clone();
        let deploy_release = Arc::new(tokio::sync::Notify::new());
        let deploy_release_w = deploy_release.clone();
        let worker = tokio::spawn(async move {
            while let Some(msg) = ctrl_rx.recv().await {
                if let ControlToAgent::Execute {
                    request_id,
                    command,
                } = msg
                {
                    if let NodeCommand::Deploy { spec, .. } = *command {
                        deploy_started_w.notify_one();
                        deploy_release_w.notified().await;
                        if let Some(req) = pending_bg.write().await.remove(&request_id) {
                            let _ = req.result_tx.send(NodeCommandResult::Deployed {
                                image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                                container_ip: "172.18.0.90".into(),
                                health_ms: 5,
                                pruned_image_tags: Vec::new(),
                            });
                        }
                    }
                }
            }
        });

        let blobs_dir = std::env::temp_dir().join(format!(
            "berth-hub-y1-pop-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let state = test_state_with_cache(
            store.clone(),
            hub.clone(),
            blobs_dir.clone(),
            64 * 1024 * 1024,
        );
        let app = build_hub_router(state);

        let (_, tok_a) = store
            .create_agent_key(
                "agent-a",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let (_, tok_b) = store
            .create_agent_key(
                "agent-b",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let (_, tok_ro) = store
            .create_agent_key(
                "agent-ro",
                AccessLevel::Read,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let bearer_a = format!("Bearer {tok_a}");
        let bearer_b = format!("Bearer {tok_b}");
        let bearer_ro = format!("Bearer {tok_ro}");

        // Generate a >2.1 MiB pseudo-random (incompressible) layer to prove per-route >2 MiB chunk
        // body limit overrides the global 2 MiB DefaultBodyLimit cleanly!
        let mut raw_layer = vec![0u8; 2_300_000];
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for b in &mut raw_layer {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (x >> 56) as u8;
        }
        let diff_id = sha256_prefixed(&raw_layer);
        let gz_layer = gzip_bytes(&raw_layer);
        assert!(gz_layer.len() > 2 * 1024 * 1024);
        let layer_digest = sha256_prefixed(&gz_layer);
        let config_bytes = make_oci_config("linux", "amd64", &[&diff_id]);
        let config_digest = sha256_prefixed(&config_bytes);

        // 1. Read-only agent is rejected (403) even on blobs/check (no existence oracle!).
        let ro_check = app
            .clone()
            .oneshot(
                Request::post("/api/v1/images/blobs/check")
                    .header(header::AUTHORIZATION, &bearer_ro)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "digests": [layer_digest] }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ro_check.status(), StatusCode::FORBIDDEN);

        // 2. Agent A uploads config + >2.1 MiB single chunk + second chunk (testing offset mismatch 409 first).
        let (cfg_st, _) =
            upload_blob_via_api(&app, &bearer_a, BlobKind::Config, &config_bytes, 64 * 1024).await;
        assert_eq!(cfg_st, StatusCode::OK);

        let start_l = app
            .clone()
            .oneshot(
                Request::post("/api/v1/images/uploads")
                    .header(header::AUTHORIZATION, &bearer_a)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "digest": layer_digest,
                            "kind": "layer",
                            "total_size": gz_layer.len()
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(start_l.status(), StatusCode::CREATED);
        let uid = json_body(start_l).await["upload_id"]
            .as_str()
            .unwrap()
            .to_string();

        // Wrong offset -> 409 Conflict
        let bad_off = app
            .clone()
            .oneshot(
                Request::patch(format!("/api/v1/images/uploads/{uid}"))
                    .header(header::AUTHORIZATION, &bearer_a)
                    .header("X-Berth-Offset", "123")
                    .body(Body::from(vec![1u8; 16]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_off.status(), StatusCode::CONFLICT);

        // Chunk 1: 2.15 MiB (> global 2 MiB limit!) -> 200 OK
        let split_at = 2_250_000usize;
        let p1 = app
            .clone()
            .oneshot(
                Request::patch(format!("/api/v1/images/uploads/{uid}"))
                    .header(header::AUTHORIZATION, &bearer_a)
                    .header("X-Berth-Offset", "0")
                    .body(Body::from(gz_layer[..split_at].to_vec()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(p1.status(), StatusCode::OK);
        assert_eq!(json_body(p1).await["offset"], split_at as u64);

        // Chunk 2: remainder -> 200 OK
        let p2 = app
            .clone()
            .oneshot(
                Request::patch(format!("/api/v1/images/uploads/{uid}"))
                    .header(header::AUTHORIZATION, &bearer_a)
                    .header("X-Berth-Offset", split_at.to_string())
                    .body(Body::from(gz_layer[split_at..].to_vec()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(p2.status(), StatusCode::OK);

        // Complete upload -> returns verified diff_id and uncompressed_size!
        let done_l = app
            .clone()
            .oneshot(
                Request::put(format!("/api/v1/images/uploads/{uid}"))
                    .header(header::AUTHORIZATION, &bearer_a)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(done_l.status(), StatusCode::OK);
        let done_l_json = json_body(done_l).await;
        assert_eq!(done_l_json["diff_id"], diff_id);
        assert_eq!(done_l_json["uncompressed_size"], raw_layer.len() as u64);

        // 3. Agent A creates manifest -> receives berth://my-api@sha256:...
        let m_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/images/manifests")
                    .header(header::AUTHORIZATION, &bearer_a)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "my-api",
                            "config_digest": config_digest,
                            "layers": [layer_digest]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(m_resp.status(), StatusCode::CREATED);
        let m_json = json_body(m_resp).await;
        let image_ref = m_json["image_ref"].as_str().unwrap().to_string();
        let manifest_digest = m_json["digest"].as_str().unwrap().to_string();
        assert!(image_ref.starts_with("berth://my-api@sha256:"));

        // Agent A check_blobs hits `existing_manifest`!
        let check_a = app
            .clone()
            .oneshot(
                Request::post("/api/v1/images/blobs/check")
                    .header(header::AUTHORIZATION, &bearer_a)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "digests": [config_digest, layer_digest],
                            "config_digest": config_digest
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let check_a_json = json_body(check_a).await;
        assert_eq!(check_a_json["present"].as_array().unwrap().len(), 2);
        assert!(check_a_json["missing"].as_array().unwrap().is_empty());
        assert_eq!(check_a_json["existing_manifest"]["image_ref"], image_ref);

        // 4. Cross-tenant Proof-of-Possession: Agent B sees ALL of Agent A's blobs as missing,
        //    cannot create a manifest referencing them (403), and cannot deploy Agent A's image_ref (403)!
        let check_b = app
            .clone()
            .oneshot(
                Request::post("/api/v1/images/blobs/check")
                    .header(header::AUTHORIZATION, &bearer_b)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "digests": [config_digest, layer_digest],
                            "config_digest": config_digest
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let check_b_json = json_body(check_b).await;
        assert!(check_b_json["present"].as_array().unwrap().is_empty());
        assert_eq!(check_b_json["missing"].as_array().unwrap().len(), 2);
        assert!(check_b_json.get("existing_manifest").is_none());

        let steal_manifest = app
            .clone()
            .oneshot(
                Request::post("/api/v1/images/manifests")
                    .header(header::AUTHORIZATION, &bearer_b)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "stolen",
                            "config_digest": config_digest,
                            "layers": [layer_digest]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(steal_manifest.status(), StatusCode::FORBIDDEN);

        let steal_deploy = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/stolen-app/deploy")
                    .header(header::AUTHORIZATION, &bearer_b)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "image": image_ref }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(steal_deploy.status(), StatusCode::FORBIDDEN);

        // 5. Local-push-only node rejects remote pulls (403), and unpinned nodes get 404 on fetch!
        let remote_denied = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/remote-blocked/deploy")
                    .header(header::AUTHORIZATION, &bearer_a)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "image": "alpine:3.20" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(remote_denied.status(), StatusCode::FORBIDDEN);

        let pre_pin_a = app
            .clone()
            .oneshot(
                Request::get(format!("/api/v1/node/images/manifests/{manifest_digest}"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok_node_a}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pre_pin_a.status(), StatusCode::NOT_FOUND);

        // 6. Agent A deploys `berth://` image to local-push-only `node_a`:
        //    - While deploy is in flight (pinned), `node_a` fetches manifest + blob (200 OK),
        //      while `node_b` STILL gets 404 Not Found!
        let dep_task = tokio::spawn({
            let a = app.clone();
            let b = bearer_a.clone();
            let img = image_ref.clone();
            async move {
                a.oneshot(
                    Request::post("/api/v1/apps/local-push-app/deploy")
                        .header(header::AUTHORIZATION, b)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(json!({ "image": img }).to_string()))
                        .unwrap(),
                )
                .await
                .unwrap()
            }
        });
        deploy_started.notified().await;

        let node_a_manifest = app
            .clone()
            .oneshot(
                Request::get(format!("/api/v1/node/images/manifests/{manifest_digest}"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok_node_a}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(node_a_manifest.status(), StatusCode::OK);
        let nm_json = json_body(node_a_manifest).await;
        assert_eq!(nm_json["config_digest"], config_digest);
        assert_eq!(nm_json["layers"][0]["diff_id"], diff_id);

        let node_a_blob = app
            .clone()
            .oneshot(
                Request::get(format!("/api/v1/node/images/blobs/{layer_digest}"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok_node_a}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(node_a_blob.status(), StatusCode::OK);
        let downloaded = node_a_blob.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(downloaded.as_ref(), gz_layer.as_slice());

        // Compromised Node B MUST NOT see Node A's pinned manifest or blob!
        let node_b_manifest = app
            .clone()
            .oneshot(
                Request::get(format!("/api/v1/node/images/manifests/{manifest_digest}"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok_node_b}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(node_b_manifest.status(), StatusCode::NOT_FOUND);

        let node_b_blob = app
            .clone()
            .oneshot(
                Request::get(format!("/api/v1/node/images/blobs/{layer_digest}"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok_node_b}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(node_b_blob.status(), StatusCode::NOT_FOUND);

        deploy_release.notify_one();
        let dep_resp = dep_task.await.unwrap();
        assert_eq!(dep_resp.status(), StatusCode::OK);
        let done_app = ndjson_done_app(dep_resp).await;
        assert_eq!(done_app["name"], "local-push-app");

        hub.kick(&node_a.id).await;
        worker.abort();
        let _ = std::fs::remove_dir_all(&blobs_dir);
    }

    #[tokio::test]
    async fn local_image_gzip_bomb_413_and_arch_mismatch_400() {
        let store = Store::open_in_memory(MasterKey::from_bytes([112u8; 32])).unwrap();
        let _admin = store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let base = validate_domain_pattern("apps.example.test").unwrap();
        store
            .update_gateway_settings(&base, "https", 0, "")
            .unwrap();
        let (node_amd, _) = store.create_node("node-amd64", "sg").unwrap();
        let (node_arm, _) = store.create_node("node-arm64", "eu").unwrap();
        store
            .update_node_heartbeat(
                &node_amd.id,
                &NodeCapabilities {
                    docker_version: "27.0".into(),
                    configured_runtime: "runsc".into(),
                    gvisor_available: true,
                    runtime_enforced_sandbox: true,
                    accepting_deploys: true,
                    host_drained: false,
                    os: "linux".into(),
                    arch: "amd64".into(),
                    total_memory_mb: 4096,
                    used_memory_mb: 512,
                    cpu_cores: 4,
                    used_cpu_percent: 0.0,
                    allowed_images: vec![],
                    max_image_size_mb: 1,
                },
            )
            .unwrap();
        store
            .update_node_heartbeat(
                &node_arm.id,
                &NodeCapabilities {
                    docker_version: "27.0".into(),
                    configured_runtime: "runsc".into(),
                    gvisor_available: true,
                    runtime_enforced_sandbox: true,
                    accepting_deploys: true,
                    host_drained: false,
                    os: "linux".into(),
                    arch: "arm64".into(),
                    total_memory_mb: 4096,
                    used_memory_mb: 512,
                    cpu_cores: 4,
                    used_cpu_percent: 0.0,
                    allowed_images: vec![],
                    max_image_size_mb: 2048,
                },
            )
            .unwrap();

        let hub = NodeHub::new();
        let (tx1, _rx1) = mpsc::unbounded_channel::<ControlToAgent>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<ControlToAgent>();
        let _ = hub.register(node_amd.id.clone(), tx1).await;
        let (pending_arm, _) = hub.register(node_arm.id.clone(), tx2).await;
        let pending_arm_bg = pending_arm.clone();
        let worker = tokio::spawn(async move {
            while let Some(msg) = rx2.recv().await {
                if let ControlToAgent::Execute {
                    request_id,
                    command,
                } = msg
                {
                    if let NodeCommand::Deploy { spec, .. } = *command {
                        if let Some(req) = pending_arm_bg.write().await.remove(&request_id) {
                            let _ = req.result_tx.send(NodeCommandResult::Deployed {
                                image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                                container_ip: "172.18.0.95".into(),
                                health_ms: 4,
                                pruned_image_tags: Vec::new(),
                            });
                        }
                    }
                }
            }
        });

        let blobs_dir = std::env::temp_dir().join(format!(
            "berth-hub-y1-bomb-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let mut state = test_state_with_cache(
            store.clone(),
            hub.clone(),
            blobs_dir.clone(),
            16 * 1024 * 1024,
        );
        // Set uncompressed single-image limit to 512 KiB to exercise the exact gzip-bomb 413 path quickly!
        state.max_uploaded_image_bytes = 512 * 1024;
        let app = build_hub_router(state);

        let (_, tok) = store
            .create_agent_key(
                "dev-agent",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let bearer = format!("Bearer {tok}");

        // 1. Gzip bomb (~2 KiB compressed -> 1 MiB decompressed > 512 KiB cap) rejected mid-chunk with 413!
        let bomb_raw = vec![0u8; 1024 * 1024];
        let bomb_gz = gzip_bytes(&bomb_raw);
        assert!(bomb_gz.len() < 16 * 1024);
        let (bomb_st, bomb_body) =
            upload_blob_via_api(&app, &bearer, BlobKind::Layer, &bomb_gz, 64 * 1024).await;
        assert_eq!(bomb_st, StatusCode::PAYLOAD_TOO_LARGE, "got: {bomb_body}");
        // Verify `.part` temp file was cleaned up!
        assert_eq!(std::fs::read_dir(blobs_dir.join("tmp")).unwrap().count(), 0);

        // 2. Upload valid linux/arm64 image (64 KiB uncompressed) -> explicit deploy to amd64 fails with 400!
        let ok_raw = vec![b'x'; 64 * 1024];
        let ok_diff = sha256_prefixed(&ok_raw);
        let ok_gz = gzip_bytes(&ok_raw);
        let ok_layer_digest = sha256_prefixed(&ok_gz);
        let arm_cfg = make_oci_config("linux", "arm64", &[&ok_diff]);
        let arm_cfg_digest = sha256_prefixed(&arm_cfg);

        assert_eq!(
            upload_blob_via_api(&app, &bearer, BlobKind::Config, &arm_cfg, 64 * 1024)
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            upload_blob_via_api(&app, &bearer, BlobKind::Layer, &ok_gz, 64 * 1024)
                .await
                .0,
            StatusCode::OK
        );
        let m_arm = app
            .clone()
            .oneshot(
                Request::post("/api/v1/images/manifests")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "arm-svc",
                            "config_digest": arm_cfg_digest,
                            "layers": [ok_layer_digest]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(m_arm.status(), StatusCode::CREATED);
        let arm_ref = json_body(m_arm).await["image_ref"]
            .as_str()
            .unwrap()
            .to_string();

        // Targeted deploy to amd64 fails fast with 400 + exact docker build --platform linux/amd64 hint!
        let arch_err = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/arch-bad/deploy")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "node": "node-amd64", "image": arm_ref }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(arch_err.status(), StatusCode::BAD_REQUEST);
        let arch_msg = json_body(arch_err).await["error"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            arch_msg.contains("docker build --platform linux/amd64"),
            "expected platform rebuild hint, got: {arch_msg}"
        );

        // Auto-select deploy (no `node`) automatically picks matching `node-arm64`!
        let auto_arm = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/auto-arm-app/deploy")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "image": arm_ref }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auto_arm.status(), StatusCode::OK);
        assert_eq!(ndjson_done_app(auto_arm).await["node_name"], "node-arm64");

        // 3. `--image-cache-mb=0` returns 503 Service Unavailable on image endpoints.
        let disabled_dir = std::env::temp_dir().join(format!(
            "berth-hub-y1-off-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let disabled_app = build_hub_router(test_state_with_cache(
            store,
            NodeHub::new(),
            disabled_dir.clone(),
            0,
        ));
        let off_resp = disabled_app
            .oneshot(
                Request::post("/api/v1/images/blobs/check")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "digests": [] }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(off_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        hub.kick(&node_amd.id).await;
        hub.kick(&node_arm.id).await;
        worker.abort();
        let _ = std::fs::remove_dir_all(&blobs_dir);
        let _ = std::fs::remove_dir_all(&disabled_dir);
    }

    #[tokio::test]
    async fn local_image_lru_eviction_active_pin_protection_and_revoke_cleanup() {
        let store = Store::open_in_memory(MasterKey::from_bytes([113u8; 32])).unwrap();
        let _admin = store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let base = validate_domain_pattern("apps.example.test").unwrap();
        store
            .update_gateway_settings(&base, "https", 0, "")
            .unwrap();
        let (node, _) = store.create_node("node-lru", "sg").unwrap();

        let blobs_dir = std::env::temp_dir().join(format!(
            "berth-hub-y1-lru-{}",
            uuid::Uuid::new_v4().simple()
        ));
        // Tight cache budget: 2,500 bytes (fits 1 image ~1,200B, NOT 2 images ~2,800B!).
        let state = test_state_with_cache(store.clone(), NodeHub::new(), blobs_dir.clone(), 2_500);
        let app = build_hub_router(state.clone());

        let (agent, tok) = store
            .create_agent_key(
                "lru-agent",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let bearer = format!("Bearer {tok}");

        // Build Image 1 (incompressible ~1,000B layer + ~150B config)
        let mut raw1 = vec![0u8; 1_000];
        let mut s: u64 = 1;
        for b in &mut raw1 {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (s >> 56) as u8;
        }
        let diff1 = sha256_prefixed(&raw1);
        let gz1 = gzip_bytes(&raw1);
        let d_gz1 = sha256_prefixed(&gz1);
        let cfg1 = make_oci_config("linux", "amd64", &[&diff1]);
        let d_cfg1 = sha256_prefixed(&cfg1);

        assert_eq!(
            upload_blob_via_api(&app, &bearer, BlobKind::Config, &cfg1, 64 * 1024)
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            upload_blob_via_api(&app, &bearer, BlobKind::Layer, &gz1, 64 * 1024)
                .await
                .0,
            StatusCode::OK
        );
        let m1 = app
            .clone()
            .oneshot(
                Request::post("/api/v1/images/manifests")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "img-one",
                            "config_digest": d_cfg1,
                            "layers": [d_gz1]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(m1.status(), StatusCode::CREATED);
        let m1_json = json_body(m1).await;
        let m1_ref = m1_json["image_ref"].as_str().unwrap().to_string();
        let m1_digest = m1_json["digest"].as_str().unwrap().to_string();

        // Build Image 2 (incompressible ~1,500B layer -> Image1 + Image2 > 2,500B cache!)
        let mut raw2 = vec![0u8; 1_500];
        for b in &mut raw2 {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(3);
            *b = (s >> 56) as u8;
        }
        let diff2 = sha256_prefixed(&raw2);
        let gz2 = gzip_bytes(&raw2);
        let d_gz2 = sha256_prefixed(&gz2);
        let cfg2 = make_oci_config("linux", "amd64", &[&diff2]);
        let d_cfg2 = sha256_prefixed(&cfg2);

        // 1. Pin Image 1 (simulating active deploy): uploading Image 2's layer MUST fail with 507
        //    and MUST NOT evict Image 1!
        let pin = state.in_flight_image_pins.pin(
            node.id.clone(),
            m1_digest.clone(),
            vec![d_cfg1.clone(), d_gz1.clone()],
        );
        let (st_pinned, _) =
            upload_blob_via_api(&app, &bearer, BlobKind::Layer, &gz2, 64 * 1024).await;
        assert_eq!(st_pinned, StatusCode::INSUFFICIENT_STORAGE);
        assert!(crate::state::blob_file_path(&blobs_dir, &d_gz1)
            .unwrap()
            .is_file());
        assert!(store.get_image_manifest(&m1_digest).unwrap().is_some());

        // 2. Release pin -> uploading Image 2 now SUCCEEDS and evicts Image 1 from DB & disk!
        drop(pin);
        assert_eq!(
            upload_blob_via_api(&app, &bearer, BlobKind::Config, &cfg2, 64 * 1024)
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            upload_blob_via_api(&app, &bearer, BlobKind::Layer, &gz2, 64 * 1024)
                .await
                .0,
            StatusCode::OK
        );
        assert!(!crate::state::blob_file_path(&blobs_dir, &d_gz1)
            .unwrap()
            .is_file());
        assert!(store.get_image_manifest(&m1_digest).unwrap().is_none());

        // Trying to deploy evicted Image 1 as a non-admin AgentKey fails fast with 403 Forbidden
        // using the uniform non-oracle error message (indistinguishable from another tenant's digest).
        let evicted_deploy = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/evicted-app/deploy")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "image": m1_ref }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(evicted_deploy.status(), StatusCode::FORBIDDEN);
        let evicted_msg = json_body(evicted_deploy).await["error"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(evicted_msg
            .contains("is not available to this credential or is no longer cached on Hub"));

        // 3. Revoking agent key removes its blob ownership rows so its uncommitted blobs become
        //    immediately evictable by LRU GC (ignoring the 10-minute uncommitted grace window)!
        let key_scope = format!("key:{}", agent.id);
        assert!(store.owner_has_blob(&d_gz2, &key_scope).unwrap());
        assert!(store.revoke_agent_key(&agent.id).unwrap());
        assert!(!store.owner_has_blob(&d_gz2, &key_scope).unwrap());
        let (evicted, remaining) = store
            .evict_lru_image_blobs(0, &std::collections::HashSet::new(), 600)
            .unwrap();
        assert!(evicted.contains(&d_gz2));
        assert!(evicted.contains(&d_cfg2));
        assert_eq!(remaining, 0);

        let _ = std::fs::remove_dir_all(&blobs_dir);
    }

    #[tokio::test]
    async fn node_drain_skips_auto_select_and_rejects_explicit_and_redeploy_with_409() {
        let store = Store::open_in_memory(MasterKey::from_bytes([122u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let base = validate_domain_pattern("apps.example.test").unwrap();
        store
            .update_gateway_settings(&base, "https", 0, "")
            .unwrap();
        let (node_drain, _) = store.create_node("node-drain", "sg").unwrap();
        let (node_active, _) = store.create_node("node-active", "eu").unwrap();

        let make_caps = |accepting_deploys: bool| NodeCapabilities {
            docker_version: "27.0".into(),
            configured_runtime: "runsc".into(),
            gvisor_available: true,
            runtime_enforced_sandbox: true,
            accepting_deploys,
            host_drained: !accepting_deploys,
            os: "linux".into(),
            arch: "amd64".into(),
            total_memory_mb: 4096,
            used_memory_mb: 512,
            cpu_cores: 4,
            used_cpu_percent: 0.0,
            allowed_images: DEFAULT_ALLOWED_IMAGES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            max_image_size_mb: 2048,
        };
        store
            .update_node_heartbeat(&node_drain.id, &make_caps(false))
            .unwrap();
        store
            .update_node_heartbeat(&node_active.id, &make_caps(true))
            .unwrap();

        let hub = NodeHub::new();
        let mut workers = Vec::new();
        for n in [&node_drain, &node_active] {
            let (tx, mut rx) = mpsc::unbounded_channel::<ControlToAgent>();
            let (pending, _) = hub.register(n.id.clone(), tx).await;
            let pending_bg = pending.clone();
            workers.push(tokio::spawn(async move {
                while let Some(msg) = rx.recv().await {
                    if let ControlToAgent::Execute {
                        request_id,
                        command,
                    } = msg
                    {
                        let outcome = match *command {
                            NodeCommand::Deploy { spec, .. } => NodeCommandResult::Deployed {
                                image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                                container_ip: "172.18.0.102".into(),
                                health_ms: 4,
                                pruned_image_tags: Vec::new(),
                            },
                            NodeCommand::ActivateRelease { image_tag, .. } => {
                                NodeCommandResult::Deployed {
                                    image_tag,
                                    container_ip: "172.18.0.103".into(),
                                    health_ms: 3,
                                    pruned_image_tags: Vec::new(),
                                }
                            }
                            NodeCommand::Remove { .. } => NodeCommandResult::Removed,
                            _ => NodeCommandResult::Stopped,
                        };
                        if let Some(req) = pending_bg.write().await.remove(&request_id) {
                            let _ = req.result_tx.send(outcome);
                        }
                    }
                }
            }));
        }

        let app = build_hub_router(test_state(store.clone(), hub.clone()));
        let cookie = login_cookie(&app, "owner-password-123").await;

        // 1. GET /api/v1/nodes reflects `accepting_deploys`.
        let nodes = json_body(
            app.clone()
                .oneshot(
                    Request::get("/api/v1/nodes")
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        let drain_view = nodes
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["name"] == "node-drain")
            .unwrap();
        let active_view = nodes
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["name"] == "node-active")
            .unwrap();
        assert_eq!(drain_view["accepting_deploys"], false);
        assert_eq!(active_view["accepting_deploys"], true);

        // 2. Explicit deploy to draining node -> 409 Conflict!
        let explicit_drain = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/drain-explicit/deploy")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "node": "node-drain", "image": "ghcr.io/org/svc:v1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(explicit_drain.status(), StatusCode::CONFLICT);
        assert!(json_body(explicit_drain).await["error"]
            .as_str()
            .unwrap()
            .contains("drain mode"));

        // 3. Auto-select deploy skips `node-drain` and schedules on `node-active`!
        let auto_dep = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/drain-auto/deploy")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "ghcr.io/org/svc:v1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auto_dep.status(), StatusCode::OK);
        assert_eq!(ndjson_done_app(auto_dep).await["node_name"], "node-active");

        // 4. Now `node-active` ALSO enters drain mode -> heartbeat flips changed=true.
        let (changed, _) = store
            .update_node_heartbeat(&node_active.id, &make_caps(false))
            .unwrap();
        assert!(changed);

        // Auto-select for a new app -> 409 Conflict (all matching servers draining).
        let all_draining = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/drain-all/deploy")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "ghcr.io/org/svc:v1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(all_draining.status(), StatusCode::CONFLICT);

        // Redeploy of existing app pinned to draining node -> 409 Conflict!
        let redeploy_draining = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/drain-auto/deploy")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "ghcr.io/org/svc:v2" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(redeploy_draining.status(), StatusCode::CONFLICT);

        // Existing app lifecycle ops (stop / restart / delete) remain operational during drain!
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::post("/api/v1/apps/drain-auto/stop")
                        .header(header::COOKIE, &cookie)
                        .header("X-Berth-Csrf", "1")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::post("/api/v1/apps/drain-auto/restart")
                        .header(header::COOKIE, &cookie)
                        .header("X-Berth-Csrf", "1")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            app.oneshot(
                Request::delete("/api/v1/apps/drain-auto")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
            StatusCode::NO_CONTENT
        );

        hub.kick(&node_drain.id).await;
        hub.kick(&node_active.id).await;
        for w in workers {
            w.abort();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn image_gc_toctou_manifest_commit_and_deploy_pin_return_409() {
        let store = Store::open_in_memory(MasterKey::from_bytes([123u8; 32])).unwrap();
        let _admin = store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let base = validate_domain_pattern("apps.example.test").unwrap();
        store
            .update_gateway_settings(&base, "https", 0, "")
            .unwrap();
        let (node, _) = store.create_node("node-gc-race", "sg").unwrap();
        store
            .update_node_heartbeat(
                &node.id,
                &NodeCapabilities {
                    docker_version: "27.0".into(),
                    configured_runtime: "runsc".into(),
                    gvisor_available: true,
                    runtime_enforced_sandbox: true,
                    accepting_deploys: true,
                    host_drained: false,
                    os: "linux".into(),
                    arch: "amd64".into(),
                    total_memory_mb: 4096,
                    used_memory_mb: 512,
                    cpu_cores: 4,
                    used_cpu_percent: 0.0,
                    allowed_images: vec![],
                    max_image_size_mb: 2048,
                },
            )
            .unwrap();
        let hub = NodeHub::new();
        let (tx, mut rx) = mpsc::unbounded_channel::<ControlToAgent>();
        let (pending, _) = hub.register(node.id.clone(), tx).await;
        let pending_bg = pending.clone();
        let worker = tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if let ControlToAgent::Execute {
                    request_id,
                    command,
                } = msg
                {
                    if let NodeCommand::Deploy { spec, .. } = *command {
                        if let Some(req) = pending_bg.write().await.remove(&request_id) {
                            let _ = req.result_tx.send(NodeCommandResult::Deployed {
                                image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                                container_ip: "172.18.0.111".into(),
                                health_ms: 3,
                                pruned_image_tags: Vec::new(),
                            });
                        }
                    }
                }
            }
        });

        let (_, tok) = store
            .create_agent_key(
                "gc-agent",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::owner_defaults(),
                None,
            )
            .unwrap();
        let bearer = format!("Bearer {tok}");

        let blobs_dir =
            std::env::temp_dir().join(format!("berth-hub-m1-{}", uuid::Uuid::new_v4().simple()));
        let state = test_state_with_cache(
            store.clone(),
            hub.clone(),
            blobs_dir.clone(),
            64 * 1024 * 1024,
        );
        let app = build_hub_router(state.clone());

        let raw_layer = b"gc-race-layer-payload-0123456789";
        let diff_id = sha256_prefixed(raw_layer);
        let gz_layer = gzip_bytes(raw_layer);
        let layer_digest = sha256_prefixed(&gz_layer);
        let cfg_bytes = make_oci_config("linux", "amd64", &[&diff_id]);
        let cfg_digest = sha256_prefixed(&cfg_bytes);

        let (st1, _) = upload_blob_via_api(&app, &bearer, BlobKind::Layer, &gz_layer, 65536).await;
        assert_eq!(st1, StatusCode::OK);
        let (st2, _) =
            upload_blob_via_api(&app, &bearer, BlobKind::Config, &cfg_bytes, 65536).await;
        assert_eq!(st2, StatusCode::OK);

        // 1. Simulate concurrent GC evicting the layer blob right while create_manifest waits on gc_mutex:
        //    holding gc_mutex on a dedicated OS thread lets create_manifest pass its pre-lock validation,
        //    then we evict the blob before releasing gc_mutex — inside gc_mutex, create_manifest MUST
        //    return 409 (never 500 FK error!).
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let state_gc = state.clone();
        let store_gc = store.clone();
        let blobs_gc = blobs_dir.clone();
        let lay_gc = layer_digest.clone();
        let holder = std::thread::spawn(move || {
            let _gc_guard = state_gc.gc_mutex.lock().unwrap();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            store_gc.remove_image_blob_by_digest(&lay_gc).unwrap();
            let _ = std::fs::remove_file(crate::state::blob_file_path(&blobs_gc, &lay_gc).unwrap());
        });
        locked_rx.recv().unwrap();
        let app_clone = app.clone();
        let bearer_clone = bearer.clone();
        let cfg_d = cfg_digest.clone();
        let lay_d = layer_digest.clone();
        let commit_task = tokio::spawn(async move {
            app_clone
                .oneshot(
                    Request::post("/api/v1/images/manifests")
                        .header(header::AUTHORIZATION, bearer_clone)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "name": "gc-race-img",
                                "config_digest": cfg_d,
                                "layers": [lay_d]
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        release_tx.send(()).unwrap();
        holder.join().unwrap();

        let commit_resp = commit_task.await.unwrap();
        assert_eq!(
            commit_resp.status(),
            StatusCode::CONFLICT,
            "evicted blob during manifest commit must return 409 Conflict instead of SQLite FK 500"
        );

        // 2. Re-upload layer + commit manifest cleanly, then simulate concurrent GC evicting the
        //    manifest right before start_deploy_stream pins it inside gc_mutex -> MUST return 409!
        let (st3, _) = upload_blob_via_api(&app, &bearer, BlobKind::Layer, &gz_layer, 65536).await;
        assert_eq!(st3, StatusCode::OK);
        let mk_ok = app
            .clone()
            .oneshot(
                Request::post("/api/v1/images/manifests")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "gc-race-img",
                            "config_digest": cfg_digest,
                            "layers": [layer_digest]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mk_ok.status(), StatusCode::CREATED);
        let image_ref = json_body(mk_ok).await["image_ref"]
            .as_str()
            .unwrap()
            .to_string();

        let (locked_tx2, locked_rx2) = std::sync::mpsc::channel();
        let (release_tx2, release_rx2) = std::sync::mpsc::channel();
        let state_gc2 = state.clone();
        let store_gc2 = store.clone();
        let blobs_gc2 = blobs_dir.clone();
        let lay_gc2 = layer_digest.clone();
        let holder2 = std::thread::spawn(move || {
            let _gc_guard = state_gc2.gc_mutex.lock().unwrap();
            locked_tx2.send(()).unwrap();
            release_rx2.recv().unwrap();
            // Evict the layer blob (cascading manifest deletion) before start_deploy_stream acquires gc_mutex.
            store_gc2.remove_image_blob_by_digest(&lay_gc2).unwrap();
            let _ =
                std::fs::remove_file(crate::state::blob_file_path(&blobs_gc2, &lay_gc2).unwrap());
        });
        locked_rx2.recv().unwrap();
        let app_clone2 = app.clone();
        let bearer_clone2 = bearer.clone();
        let image_ref_clone = image_ref.clone();
        let deploy_task = tokio::spawn(async move {
            app_clone2
                .oneshot(
                    Request::post("/api/v1/apps/gc-race-app/deploy")
                        .header(header::AUTHORIZATION, bearer_clone2)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(json!({ "image": image_ref_clone }).to_string()))
                        .unwrap(),
                )
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        release_tx2.send(()).unwrap();
        holder2.join().unwrap();

        let dep_resp = deploy_task.await.unwrap();
        assert_eq!(
            dep_resp.status(),
            StatusCode::CONFLICT,
            "deploy must re-verify manifest/blobs inside gc_mutex and return 409 if evicted"
        );
        assert!(
            state
                .in_flight_image_pins
                .all_pinned_blob_digests()
                .is_empty(),
            "failed deploy must not leak image pins"
        );

        hub.kick(&node.id).await;
        worker.abort();
        let _ = std::fs::remove_dir_all(&blobs_dir);
    }

    #[tokio::test]
    async fn upload_chunk_rejects_unauth_before_body_read_and_oversize_413() {
        let store = Store::open_in_memory(MasterKey::from_bytes([125u8; 32])).unwrap();
        let _admin = store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let (_, tok) = store
            .create_agent_key(
                "chunk-agent",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::owner_defaults(),
                None,
            )
            .unwrap();
        let bearer = format!("Bearer {tok}");

        let blobs_dir =
            std::env::temp_dir().join(format!("berth-hub-m3-{}", uuid::Uuid::new_v4().simple()));
        let state =
            test_state_with_cache(store, NodeHub::new(), blobs_dir.clone(), 64 * 1024 * 1024);
        let app = build_hub_router(state);

        // 1. Unauthenticated PATCH with a NEVER-ENDING body stream MUST return 401 immediately
        //    (if Axum buffered `body: Bytes` before auth, this would hang until timeout!).
        let hanging_body = Body::from_stream(futures_util::stream::pending::<
            Result<bytes::Bytes, std::io::Error>,
        >());
        let unauth = tokio::time::timeout(
            Duration::from_secs(2),
            app.clone().oneshot(
                Request::patch("/api/v1/images/uploads/nonexistent-id")
                    .header("X-Berth-Offset", "0")
                    .body(hanging_body)
                    .unwrap(),
            ),
        )
        .await
        .expect("unauthenticated upload_chunk must reject BEFORE reading request body")
        .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // 2. Start a valid session; verify wrong offset ALSO rejects immediately without reading body.
        let start = app
            .clone()
            .oneshot(
                Request::post("/api/v1/images/uploads")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "digest": sha256_prefixed(b"oversize-test"),
                            "kind": "layer",
                            "total_size": (berth_common::IMAGE_UPLOAD_CHUNK_BYTES as u64) + 1024
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(start.status(), StatusCode::CREATED);
        let upload_id = json_body(start).await["upload_id"]
            .as_str()
            .unwrap()
            .to_string();

        let hanging_body2 = Body::from_stream(futures_util::stream::pending::<
            Result<bytes::Bytes, std::io::Error>,
        >());
        let wrong_off = tokio::time::timeout(
            Duration::from_secs(2),
            app.clone().oneshot(
                Request::patch(format!("/api/v1/images/uploads/{upload_id}"))
                    .header(header::AUTHORIZATION, &bearer)
                    .header("X-Berth-Offset", "123")
                    .body(hanging_body2)
                    .unwrap(),
            ),
        )
        .await
        .expect("offset mismatch must reject BEFORE reading request body")
        .unwrap();
        assert_eq!(wrong_off.status(), StatusCode::CONFLICT);

        // 3. Authenticated streaming chunk exceeding IMAGE_UPLOAD_CHUNK_BYTES (without Content-Length)
        //    must return 413 Payload Too Large cleanly.
        let chunk_1mb = bytes::Bytes::from(vec![b'x'; 1024 * 1024]);
        let chunks: Vec<Result<bytes::Bytes, std::io::Error>> =
            (0..17).map(|_| Ok(chunk_1mb.clone())).collect();
        let oversize = app
            .clone()
            .oneshot(
                Request::patch(format!("/api/v1/images/uploads/{upload_id}"))
                    .header(header::AUTHORIZATION, &bearer)
                    .header("X-Berth-Offset", "0")
                    .body(Body::from_stream(futures_util::stream::iter(chunks)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(oversize.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let _ = std::fs::remove_dir_all(&blobs_dir);
    }

    #[tokio::test]
    async fn node_ws_upgrade_serialized_against_enrollment_and_delete() {
        let store = Store::open_in_memory(MasterKey::from_bytes([134u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let (srv, orig_join_token) = store.create_node("srv-race", "local").unwrap();
        let join_hash = crate::crypto::sha256_hex(&orig_join_token);

        let hub = NodeHub::new();
        let state = test_state(store.clone(), hub.clone());
        let app = build_hub_router(state.clone());
        let admin_cookie = login_cookie_for(&app, "admin", "owner-password-123").await;

        // 1. An unconsumed join token hash cannot authenticate control or tunnel WS directly.
        let (pre_ctrl_tx, _pre_ctrl_rx) = mpsc::unbounded_channel::<ControlToAgent>();
        assert!(
            nodes::register_verified_node_control(&state, &srv, &join_hash, pre_ctrl_tx)
                .await
                .is_none(),
            "unenrolled join token hash must be rejected on control WS upgrade"
        );
        let (pre_mux, _pre_out_rx) = berth_common::TunnelMux::new(true);
        assert!(
            nodes::register_verified_node_tunnel(&state, &srv, &join_hash, pre_mux)
                .await
                .is_none(),
            "unenrolled join token hash must be rejected on tunnel WS upgrade"
        );

        // 2. Enroll once via /api/v1/node/enroll to obtain persistent machine-bound credential.
        let enroll_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/node/enroll")
                    .header(header::AUTHORIZATION, format!("Bearer {orig_join_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(enroll_resp.status(), StatusCode::OK);
        let enrolled_json = json_body(enroll_resp).await;
        let node_token = enrolled_json["node_token"].as_str().unwrap().to_string();
        assert!(node_token.starts_with("bns_"));
        let auth_hash = crate::crypto::sha256_hex(&node_token);

        // Second enrollment attempt with the same join token must fail immediately.
        let replay_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/node/enroll")
                    .header(header::AUTHORIZATION, format!("Bearer {orig_join_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);

        // 3. Valid persistent credential registers both control (Welcome at index 0) and tunnel.
        let (ctrl_tx1, mut ctrl_rx1) = mpsc::unbounded_channel::<ControlToAgent>();
        assert!(
            nodes::register_verified_node_control(&state, &srv, &auth_hash, ctrl_tx1)
                .await
                .is_some()
        );
        assert!(
            matches!(
                ctrl_rx1.try_recv(),
                Ok(ControlToAgent::Welcome {
                    accepting_deploys: true,
                    ..
                })
            ),
            "Welcome must be queued at index 0 before hub.register exposes ctrl_tx"
        );
        let (mux1, _out_rx1) = berth_common::TunnelMux::new(true);
        assert!(
            nodes::register_verified_node_tunnel(&state, &srv, &auth_hash, mux1)
                .await
                .is_some()
        );
        assert!(hub.is_online(&srv.id).await);
        assert!(hub.is_tunnel_connected(&srv.id).await);

        // 4. Enrolled node rejects join token rotation with 409 Conflict without kicking live session.
        let rotate_resp = app
            .clone()
            .oneshot(
                Request::post(format!("/api/v1/nodes/{}/token", srv.id))
                    .header(header::COOKIE, &admin_cookie)
                    .header("X-Berth-Csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rotate_resp.status(), StatusCode::CONFLICT);
        assert!(hub.is_online(&srv.id).await);
        assert!(hub.is_tunnel_connected(&srv.id).await);

        // 5. Deleting the node immediately kicks active sessions and blocks subsequent WS upgrades.
        let del_resp = app
            .oneshot(
                Request::delete(format!("/api/v1/nodes/{}", srv.id))
                    .header(header::COOKIE, &admin_cookie)
                    .header("X-Berth-Csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);
        assert!(!hub.is_online(&srv.id).await);
        assert!(!hub.is_tunnel_connected(&srv.id).await);

        let (post_del_ctrl_tx, _post_del_ctrl_rx) = mpsc::unbounded_channel::<ControlToAgent>();
        assert!(
            nodes::register_verified_node_control(&state, &srv, &auth_hash, post_del_ctrl_tx)
                .await
                .is_none(),
            "deleted node credential hash must be rejected on control WS upgrade"
        );
        let (post_del_mux, _post_del_out_rx) = berth_common::TunnelMux::new(true);
        assert!(
            nodes::register_verified_node_tunnel(&state, &srv, &auth_hash, post_del_mux)
                .await
                .is_none(),
            "deleted node credential hash must be rejected on tunnel WS upgrade"
        );
        assert!(!hub.is_online(&srv.id).await);
        assert!(!hub.is_tunnel_connected(&srv.id).await);
    }

    #[tokio::test]
    async fn check_blobs_accepts_config_plus_max_manifest_layers_digests() {
        let store = Store::open_in_memory(MasterKey::from_bytes([67u8; 32])).unwrap();
        let _admin = store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let app = build_hub_router(test_state(store, NodeHub::new()));
        let admin_cookie = login_cookie_for(&app, "admin", "owner-password-123").await;

        let make_digests = |count: usize| -> Vec<String> {
            (0..count).map(|i| format!("sha256:{i:064x}")).collect()
        };

        // 1 config + 128 unique layers = 129 digests must be accepted in one request.
        let ok_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/images/blobs/check")
                    .header(header::COOKIE, &admin_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "digests": make_digests(129) }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let ok_body = json_body(ok_resp).await;
        assert_eq!(ok_body["missing"].as_array().unwrap().len(), 129);

        // 130 digests exceeds 1 + MAX_IMAGE_LAYERS and must be rejected with 400.
        let too_many_resp = app
            .oneshot(
                Request::post("/api/v1/images/blobs/check")
                    .header(header::COOKIE, &admin_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "digests": make_digests(130) }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(too_many_resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn atomic_upload_admission_pop_isolation_and_fallback_lru() {
        let store = Store::open_in_memory(MasterKey::from_bytes([124u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let (_, k1_tok) = store
            .create_agent_key(
                "k1",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let (_, k2_tok) = store
            .create_agent_key(
                "k2",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let b_k1 = format!("Bearer {k1_tok}");
        let b_k2 = format!("Bearer {k2_tok}");

        let blobs_dir =
            std::env::temp_dir().join(format!("berth-hub-m2-{}", uuid::Uuid::new_v4().simple()));
        let state =
            test_state_with_cache(store.clone(), NodeHub::new(), blobs_dir.clone(), 4 * 1024);
        let app = build_hub_router(state.clone());

        // 1. Per-key upload session cap (MAX_OWNER_UPLOAD_SESSIONS = 4): 5th session returns 429.
        let mut opened_ids = Vec::new();
        for i in 0..4 {
            let fake_d = sha256_prefixed(format!("pending-session-{i}").as_bytes());
            let r = app
                .clone()
                .oneshot(
                    Request::post("/api/v1/images/uploads")
                        .header(header::AUTHORIZATION, &b_k1)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "digest": fake_d,
                                "kind": "layer",
                                "total_size": 512
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::CREATED);
            opened_ids.push(
                json_body(r).await["upload_id"]
                    .as_str()
                    .unwrap()
                    .to_string(),
            );
        }
        let fifth = app
            .clone()
            .oneshot(
                Request::post("/api/v1/images/uploads")
                    .header(header::AUTHORIZATION, &b_k1)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "digest": sha256_prefixed(b"fifth-session"),
                            "kind": "layer",
                            "total_size": 512
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fifth.status(), StatusCode::TOO_MANY_REQUESTS);

        for uid in opened_ids {
            assert_eq!(
                app.clone()
                    .oneshot(
                        Request::delete(format!("/api/v1/images/uploads/{uid}"))
                            .header(header::AUTHORIZATION, &b_k1)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .status(),
                StatusCode::NO_CONTENT
            );
        }

        // Verify RAII rollback on ReservedUploadSlot when dropped without activate().
        {
            let reserved = state
                .upload_sessions
                .try_reserve_slot(
                    crate::state::UploadReserveRequest {
                        upload_id: "rollback-slot".into(),
                        owner_key_id: "key:temp",
                        total_size: 128,
                        max_global_sessions: 8,
                        max_owner_sessions: 4,
                        max_dangling_bytes: 1024 * 1024,
                    },
                    || Ok(0),
                )
                .ok()
                .unwrap();
            assert!(state.upload_sessions.get("rollback-slot").is_some());
            drop(reserved);
            assert!(state.upload_sessions.get("rollback-slot").is_none());
        }

        // 2. Fallback LRU eviction prevents 507 cache lockout while keeping PoP isolation.
        let make_incompressible_layer = |seed: u8| {
            let mut raw = vec![0u8; 2500];
            let mut x: u32 = 0x1234_5678 ^ ((seed as u32) << 16);
            for b in &mut raw {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *b = (x >> 24) as u8;
            }
            gzip_bytes(&raw)
        };
        let blob1 = make_incompressible_layer(1);
        let blob2 = make_incompressible_layer(2);
        let blob3 = make_incompressible_layer(3);
        let d1 = sha256_prefixed(&blob1);
        let d3 = sha256_prefixed(&blob3);

        assert_eq!(
            upload_blob_via_api(&app, &b_k1, BlobKind::Layer, &blob1, 65536)
                .await
                .0,
            StatusCode::OK
        );
        let check_k2 = json_body(
            app.clone()
                .oneshot(
                    Request::post("/api/v1/images/blobs/check")
                        .header(header::AUTHORIZATION, &b_k2)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(json!({ "digests": [d1] }).to_string()))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert!(check_k2["present"].as_array().unwrap().is_empty());

        assert_eq!(
            upload_blob_via_api(&app, &b_k1, BlobKind::Layer, &blob2, 65536)
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            upload_blob_via_api(&app, &b_k2, BlobKind::Layer, &blob3, 65536)
                .await
                .0,
            StatusCode::OK
        );
        assert!(store.get_image_blob(&d1).unwrap().is_none());
        assert!(store.get_image_blob(&d3).unwrap().is_some());

        let _ = std::fs::remove_dir_all(&blobs_dir);
    }

    #[tokio::test]
    async fn live_node_id_reverify_handles_rename_and_blocks_rename_swap() {
        let store = Store::open_in_memory(MasterKey::from_bytes([127u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let pattern = validate_domain_pattern("apps.example.test").unwrap();
        store
            .update_gateway_settings(&pattern, "https", 0, "")
            .unwrap();
        let (node1, _) = store.create_node("srv-a", "sg").unwrap();
        let (node2, _) = store.create_node("srv-b", "eu").unwrap();
        let caps = NodeCapabilities {
            docker_version: "27.0".into(),
            configured_runtime: "runsc".into(),
            gvisor_available: true,
            runtime_enforced_sandbox: true,
            accepting_deploys: true,
            host_drained: false,
            os: "linux".into(),
            arch: "amd64".into(),
            total_memory_mb: 4096,
            used_memory_mb: 512,
            cpu_cores: 4,
            used_cpu_percent: 0.0,
            allowed_images: DEFAULT_ALLOWED_IMAGES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            max_image_size_mb: 2048,
        };
        store.update_node_heartbeat(&node1.id, &caps).unwrap();
        store.update_node_heartbeat(&node2.id, &caps).unwrap();

        let hub = NodeHub::new();
        let deploy_entered = Arc::new(tokio::sync::Notify::new());
        let deploy_entered_w = deploy_entered.clone();
        let deploy_release = Arc::new(tokio::sync::Notify::new());
        let deploy_release_w = deploy_release.clone();

        let (tx1, mut rx1) = mpsc::unbounded_channel::<ControlToAgent>();
        let (pending1, _) = hub.register(node1.id.clone(), tx1).await;
        let pending1_bg = pending1.clone();
        let w1 = tokio::spawn(async move {
            while let Some(msg) = rx1.recv().await {
                if let ControlToAgent::Execute {
                    request_id,
                    command,
                } = msg
                {
                    let outcome = match *command {
                        NodeCommand::Deploy { spec, .. } => {
                            deploy_entered_w.notify_one();
                            deploy_release_w.notified().await;
                            NodeCommandResult::Deployed {
                                image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                                container_ip: "172.18.0.130".into(),
                                health_ms: 4,
                                pruned_image_tags: Vec::new(),
                            }
                        }
                        NodeCommand::ActivateRelease { image_tag, .. } => {
                            deploy_entered_w.notify_one();
                            deploy_release_w.notified().await;
                            NodeCommandResult::Deployed {
                                image_tag,
                                container_ip: "172.18.0.131".into(),
                                health_ms: 4,
                                pruned_image_tags: Vec::new(),
                            }
                        }
                        NodeCommand::Remove { .. } => NodeCommandResult::Removed,
                        _ => NodeCommandResult::Stopped,
                    };
                    if let Some(req) = pending1_bg.write().await.remove(&request_id) {
                        let _ = req.result_tx.send(outcome);
                    }
                }
            }
        });
        let (tx2, mut rx2) = mpsc::unbounded_channel::<ControlToAgent>();
        let _ = hub.register(node2.id.clone(), tx2).await;
        let w2 = tokio::spawn(async move { while rx2.recv().await.is_some() {} });

        let app = build_hub_router(test_state(store.clone(), hub.clone()));
        let owner_cookie = login_cookie(&app, "owner-password-123").await;
        let (key, tok) = store
            .create_agent_key(
                "rename-k",
                AccessLevel::Full,
                &[],
                &["srv-a".to_string()],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let bearer = format!("Bearer {tok}");

        // 1. Mid-deploy rename (`srv-a` -> `srv-prod`) propagates cleanly and succeeds.
        let app_c = app.clone();
        let bearer_c = bearer.clone();
        let dep1 = tokio::spawn(async move {
            let r = app_c
                .oneshot(
                    Request::post("/api/v1/apps/rename-ok/deploy")
                        .header(header::AUTHORIZATION, bearer_c)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "node": "srv-a", "image": "ghcr.io/org/svc:v1" }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            ndjson_done_app(r).await
        });
        deploy_entered.notified().await;
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::put(format!("/api/v1/nodes/{}", node1.id))
                        .header(header::COOKIE, &owner_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "name": "srv-prod", "region": "sg" }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );
        deploy_release.notify_one();
        let done_app = dep1.await.unwrap();
        assert_eq!(done_app["node_name"], "srv-prod");

        // 2. Rename-swap keeps key scoped to node1 (`srv-old`), never granting access to node2 (`srv-prod`).
        let app_c2 = app.clone();
        let bearer_c2 = bearer.clone();
        let dep2 = tokio::spawn(async move {
            let r = app_c2
                .oneshot(
                    Request::post("/api/v1/apps/rename-swap/deploy")
                        .header(header::AUTHORIZATION, bearer_c2)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "node": "srv-prod", "image": "ghcr.io/org/svc:v1" })
                                .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            ndjson_done_app(r).await
        });
        deploy_entered.notified().await;
        for (nid, new_name, region) in [(&node1.id, "srv-old", "sg"), (&node2.id, "srv-prod", "eu")]
        {
            assert_eq!(
                app.clone()
                    .oneshot(
                        Request::put(format!("/api/v1/nodes/{nid}"))
                            .header(header::COOKIE, &owner_cookie)
                            .header("X-Berth-Csrf", "1")
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(Body::from(
                                json!({ "name": new_name, "region": region }).to_string(),
                            ))
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .status(),
                StatusCode::NO_CONTENT
            );
        }
        deploy_release.notify_one();
        let done_swap = dep2.await.unwrap();
        assert_eq!(done_swap["node_name"], "srv-old");

        let cross_node = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/wrong-node/deploy")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "node": "srv-prod", "image": "ghcr.io/org/svc:v1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_node.status(), StatusCode::FORBIDDEN);
        let _ = key.id;

        hub.kick(&node1.id).await;
        hub.kick(&node2.id).await;
        w1.abort();
        w2.abort();
    }

    #[tokio::test]
    async fn immutable_keys_and_live_app_egress_lifecycle() {
        let store = Store::open_in_memory(MasterKey::from_bytes([128u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let pattern = validate_domain_pattern("apps.example.test").unwrap();
        store
            .update_gateway_settings(&pattern, "https", 0, "")
            .unwrap();
        let (node, _) = store.create_node("srv-egress", "sg").unwrap();
        store
            .update_node_heartbeat(
                &node.id,
                &NodeCapabilities {
                    docker_version: "27.0".into(),
                    configured_runtime: "runsc".into(),
                    gvisor_available: true,
                    runtime_enforced_sandbox: true,
                    accepting_deploys: true,
                    host_drained: false,
                    os: "linux".into(),
                    arch: "amd64".into(),
                    total_memory_mb: 4096,
                    used_memory_mb: 512,
                    cpu_cores: 4,
                    used_cpu_percent: 0.0,
                    allowed_images: DEFAULT_ALLOWED_IMAGES
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                    max_image_size_mb: 2048,
                },
            )
            .unwrap();

        let hub = NodeHub::new();
        let last_egress = Arc::new(std::sync::Mutex::new(Vec::<bool>::new()));
        let last_egress_w = last_egress.clone();
        let (tx, mut rx) = mpsc::unbounded_channel::<ControlToAgent>();
        let (pending, _) = hub.register(node.id.clone(), tx).await;
        let pending_bg = pending.clone();
        let worker = tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if let ControlToAgent::Execute {
                    request_id,
                    command,
                } = msg
                {
                    let outcome = match *command {
                        NodeCommand::Deploy { spec, .. } => {
                            last_egress_w.lock().unwrap().push(spec.egress_disabled);
                            NodeCommandResult::Deployed {
                                image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                                container_ip: "172.18.0.140".into(),
                                health_ms: 3,
                                pruned_image_tags: Vec::new(),
                            }
                        }
                        NodeCommand::ActivateRelease {
                            spec, image_tag, ..
                        } => {
                            last_egress_w.lock().unwrap().push(spec.egress_disabled);
                            NodeCommandResult::Deployed {
                                image_tag,
                                container_ip: "172.18.0.141".into(),
                                health_ms: 3,
                                pruned_image_tags: Vec::new(),
                            }
                        }
                        _ => NodeCommandResult::Stopped,
                    };
                    if let Some(req) = pending_bg.write().await.remove(&request_id) {
                        let _ = req.result_tx.send(outcome);
                    }
                }
            }
        });

        let app = build_hub_router(test_state(store.clone(), hub.clone()));
        let owner_cookie = login_cookie(&app, "owner-password-123").await;
        let (key, tok) = store
            .create_agent_key(
                "harness-k",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let bearer = format!("Bearer {tok}");

        // 1. Immutable key: PUT /api/v1/agents/{id} is rejected (405)
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::put(format!("/api/v1/agents/{}", key.id))
                        .header(header::COOKIE, &owner_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from("{}"))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::METHOD_NOT_ALLOWED
        );

        // 2. Harness key deploys default air-gapped app without any key-level allow_egress flag
        let dep = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/egress-app/deploy")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "ghcr.io/org/svc:v1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dep.status(), StatusCode::OK);
        let done = ndjson_done_app(dep).await;
        assert_eq!(done["egress_disabled"], true);

        // 3. Harness redeploys with explicit egress_disabled=false (declarative per-app egress)
        let dep2 = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/egress-app/deploy")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "image": "ghcr.io/org/svc:v2",
                            "manifest": { "egress_disabled": false }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dep2.status(), StatusCode::OK);
        let done2 = ndjson_done_app(dep2).await;
        assert_eq!(done2["egress_disabled"], false);

        // 4. Subsequent redeploy omitting egress_disabled preserves existing app setting (false)
        let dep3 = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/egress-app/deploy")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "ghcr.io/org/svc:v3" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dep3.status(), StatusCode::OK);
        let done3 = ndjson_done_app(dep3).await;
        assert_eq!(done3["egress_disabled"], false);
        assert_eq!(*last_egress.lock().unwrap(), vec![true, false, false]);

        // 5. Egress policy is declared in deploy manifests; standalone /egress route returns 404
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::put("/api/v1/apps/egress-app/egress")
                        .header(header::COOKIE, &owner_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(json!({ "egress_disabled": true }).to_string()))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );

        // 6. Revoked key cannot reveal or rotate token (409)
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::delete(format!("/api/v1/agents/{}", key.id))
                        .header(header::COOKIE, &owner_cookie)
                        .header("X-Berth-Csrf", "1")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::get(format!("/api/v1/agents/{}/token", key.id))
                        .header(header::COOKIE, &owner_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            app.oneshot(
                Request::post(format!("/api/v1/agents/{}/rotate", key.id))
                    .header(header::COOKIE, &owner_cookie)
                    .header("X-Berth-Csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
            StatusCode::CONFLICT
        );

        hub.kick(&node.id).await;
        worker.abort();
    }

    #[tokio::test]
    async fn delete_node_prunes_agent_allowlists_and_prevents_name_resurrection() {
        let store = Store::open_in_memory(MasterKey::from_bytes([129u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let pattern = validate_domain_pattern("apps.example.test").unwrap();
        store
            .update_gateway_settings(&pattern, "https", 0, "")
            .unwrap();

        let (_srv1, _) = store.create_node("srv-1", "sg").unwrap();
        let (srv2, _) = store.create_node("srv-2", "eu").unwrap();
        let (k_multi, _) = store
            .create_agent_key(
                "k-multi",
                AccessLevel::Full,
                &[],
                &["srv-1".into(), "srv-2".into()],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let (k_only, k_only_tok) = store
            .create_agent_key(
                "k-only",
                AccessLevel::Full,
                &[],
                &["srv-2".into()],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let (k_wild, _) = store
            .create_agent_key(
                "k-wild",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();

        let app = build_hub_router(test_state(store.clone(), NodeHub::new()));
        let owner_cookie = login_cookie(&app, "owner-password-123").await;

        // Reserved `(none)` server name rejected.
        for bad in ["(none)", "(NONE)"] {
            assert_eq!(
                app.clone()
                    .oneshot(
                        Request::post("/api/v1/nodes")
                            .header(header::COOKIE, &owner_cookie)
                            .header("X-Berth-Csrf", "1")
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(Body::from(
                                json!({ "name": bad, "region": "sg" }).to_string(),
                            ))
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .status(),
                StatusCode::BAD_REQUEST
            );
        }

        // Delete srv-2 -> prunes k-multi to ["srv-1"], collapses k-only to ["(none)"], leaves k-wild [].
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::delete(format!("/api/v1/nodes/{}", srv2.id))
                        .header(header::COOKIE, &owner_cookie)
                        .header("X-Berth-Csrf", "1")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            store
                .get_agent_key_by_id(&k_multi.id)
                .unwrap()
                .unwrap()
                .allowed_nodes,
            vec!["srv-1".to_string()]
        );
        assert_eq!(
            store
                .get_agent_key_by_id(&k_only.id)
                .unwrap()
                .unwrap()
                .allowed_nodes,
            vec!["(none)".to_string()]
        );
        assert!(store
            .get_agent_key_by_id(&k_wild.id)
            .unwrap()
            .unwrap()
            .allowed_nodes
            .is_empty());

        // Recreate srv-2 -> k-only MUST NOT resurrect access!
        let _ = store.create_node("srv-2", "ap").unwrap();
        let bearer = format!("Bearer {k_only_tok}");
        let nodes_visible = json_body(
            app.clone()
                .oneshot(
                    Request::get("/api/v1/nodes")
                        .header(header::AUTHORIZATION, &bearer)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert!(nodes_visible.as_array().unwrap().is_empty());

        let dep_attempt = app
            .oneshot(
                Request::post("/api/v1/apps/resurrect/deploy")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "node": "srv-2", "image": "ghcr.io/org/svc:v1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dep_attempt.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn owner_login_and_change_password_reverify_under_commit_mutex() {
        let store = Store::open_in_memory(MasterKey::from_bytes([133u8; 32])).unwrap();
        let orig_pw = "owner-original-123";
        let owner = store
            .init_admin_if_empty("admin", orig_pw, "https://berth.example.test")
            .unwrap()
            .unwrap();
        let state = test_state(store.clone(), NodeHub::new());
        let app = build_hub_router(state.clone());

        // 1. Login post-Argon2 TOCTOU: concurrent password reset invalidates in-flight login.
        let reset_pw = "owner-reset-override-456";
        let reset_hash = crate::crypto::hash_password(reset_pw).unwrap();
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let state_bg = state.clone();
        let store_bg = store.clone();
        let owner_id = owner.id.clone();
        let reset_hash_c = reset_hash.clone();
        let holder = std::thread::spawn(move || {
            let _guard = state_bg.commit_mutex.lock().unwrap();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            store_bg
                .set_owner_password_hash(&owner_id, &reset_hash_c)
                .unwrap();
        });
        locked_rx.recv().unwrap();

        let app_c = app.clone();
        let login_task = tokio::spawn(async move {
            app_c
                .oneshot(
                    Request::post("/api/v1/auth/login")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "username": "admin", "password": orig_pw }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        release_tx.send(()).unwrap();
        holder.join().unwrap();

        let login_resp = login_task.await.unwrap();
        assert_eq!(login_resp.status(), StatusCode::UNAUTHORIZED);
        assert!(login_resp.headers().get(header::SET_COOKIE).is_none());

        // 2. change_password post-Argon2 TOCTOU: concurrent reset revokes session and survives.
        let owner_cookie = login_cookie(&app, reset_pw).await;
        let second_reset_pw = "owner-second-reset-789";
        let second_reset_hash = crate::crypto::hash_password(second_reset_pw).unwrap();
        let (locked_tx2, locked_rx2) = std::sync::mpsc::channel();
        let (release_tx2, release_rx2) = std::sync::mpsc::channel();
        let state_bg2 = state.clone();
        let store_bg2 = store.clone();
        let owner_id2 = owner.id.clone();
        let holder2 = std::thread::spawn(move || {
            let _guard = state_bg2.commit_mutex.lock().unwrap();
            locked_tx2.send(()).unwrap();
            release_rx2.recv().unwrap();
            store_bg2
                .set_owner_password_hash(&owner_id2, &second_reset_hash)
                .unwrap();
        });
        locked_rx2.recv().unwrap();

        let app_c2 = app.clone();
        let cookie_c2 = owner_cookie.clone();
        let chpw_task = tokio::spawn(async move {
            app_c2
                .oneshot(
                    Request::post("/api/v1/auth/password")
                        .header(header::COOKIE, cookie_c2)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "current_password": reset_pw,
                                "new_password": "attacker-hijack-password-999"
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(250)).await;
        release_tx2.send(()).unwrap();
        holder2.join().unwrap();

        let chpw_resp = chpw_task.await.unwrap();
        assert_eq!(chpw_resp.status(), StatusCode::UNAUTHORIZED);
        let _verified = login_cookie(&app, second_reset_pw).await;
    }

    #[tokio::test]
    async fn berth_manifest_has_no_existence_oracle_across_agent_keys() {
        let store = Store::open_in_memory(MasterKey::from_bytes([135u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let (k1, k1_tok) = store
            .create_agent_key(
                "k1",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let (_, k2_tok) = store
            .create_agent_key(
                "k2",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let b1 = format!("Bearer {k1_tok}");
        let b2 = format!("Bearer {k2_tok}");

        let (srv, _) = store.create_node("srv-oracle", "local").unwrap();
        let hub = NodeHub::new();
        let (tx, _rx) = mpsc::unbounded_channel();
        hub.register(srv.id.clone(), tx).await;
        let app = build_hub_router(test_state(store.clone(), hub));
        let owner_cookie = login_cookie(&app, "owner-password-123").await;

        let now = now_iso();
        store
            .upsert_app(&AppDbRecord {
                id: "id-k1-priv".into(),
                name: "k1-priv".into(),
                agent_key_id: Some(k1.id.clone()),
                deployed_by: "k1".into(),
                node_id: srv.id.clone(),
                status: "running".into(),
                active_release: Some("rel-1".into()),
                previous_release: None,
                port: 80,
                health_mode: HealthMode::Http,
                health_path: "/".into(),
                health_timeout: 30,
                memory_mb: 128,
                cpus: 0.5,
                pids_limit: 128,
                readonly_rootfs: false,
                egress_disabled: true,
                persistent_data: false,
                upstream_ip: Some("172.18.0.2".into()),
                created_at: now.clone(),
                updated_at: now,
            })
            .unwrap();

        let raw_layer = vec![b's'; 4096];
        let diff_id = sha256_prefixed(&raw_layer);
        let gz_layer = gzip_bytes(&raw_layer);
        let layer_digest = sha256_prefixed(&gz_layer);
        let cfg_bytes = make_oci_config("linux", "amd64", &[&diff_id]);
        let cfg_digest = sha256_prefixed(&cfg_bytes);
        assert_eq!(
            upload_blob_via_api(&app, &b1, BlobKind::Config, &cfg_bytes, 64 * 1024)
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            upload_blob_via_api(&app, &b1, BlobKind::Layer, &gz_layer, 64 * 1024)
                .await
                .0,
            StatusCode::OK
        );
        let m_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/images/manifests")
                    .header(header::AUTHORIZATION, &b1)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "probe-img",
                            "config_digest": cfg_digest,
                            "layers": [layer_digest]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(m_resp.status(), StatusCode::CREATED);
        let k1_ref = json_body(m_resp).await["image_ref"]
            .as_str()
            .unwrap()
            .to_string();
        let k1_digest = k1_ref.split('@').nth(1).unwrap().to_string();
        let missing_digest = format!("sha256:{}", "f".repeat(64));
        let missing_ref = format!("berth://probe-img@{missing_digest}");

        // 1. Unauthorized app check runs before berth:// manifest lookup.
        let unauth_app = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/k1-priv/deploy")
                    .header(header::AUTHORIZATION, &b2)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "image": missing_ref }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_app.status(), StatusCode::FORBIDDEN);
        assert!(!json_body(unauth_app).await["error"]
            .as_str()
            .unwrap()
            .contains("Local image"));

        // 2. k2 gets identical 403 shape for k1's cached manifest and nonexistent manifest.
        let other_msg = json_body(
            app.clone()
                .oneshot(
                    Request::post("/api/v1/apps/k2-probe/deploy")
                        .header(header::AUTHORIZATION, &b2)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(json!({ "image": k1_ref }).to_string()))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await["error"]
            .as_str()
            .unwrap()
            .to_string();
        let missing_msg = json_body(
            app.clone()
                .oneshot(
                    Request::post("/api/v1/apps/k2-probe/deploy")
                        .header(header::AUTHORIZATION, &b2)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(json!({ "image": missing_ref }).to_string()))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await["error"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            other_msg.replace(&k1_digest, "<D>"),
            missing_msg.replace(&missing_digest, "<D>")
        );

        // 3. Owner receives 409 Conflict for missing manifest.
        let owner_missing = app
            .oneshot(
                Request::post("/api/v1/apps/owner-probe/deploy")
                    .header(header::COOKIE, &owner_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "image": missing_ref }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(owner_missing.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn flexible_domain_pattern_and_pids_limit() {
        let store = Store::open_in_memory(MasterKey::from_bytes([140u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let (node, _) = store.create_node("srv-flex", "sg").unwrap();
        store
            .update_node_heartbeat(
                &node.id,
                &NodeCapabilities {
                    docker_version: "27.0".into(),
                    configured_runtime: "runsc".into(),
                    gvisor_available: true,
                    runtime_enforced_sandbox: true,
                    accepting_deploys: true,
                    host_drained: false,
                    os: "linux".into(),
                    arch: "amd64".into(),
                    total_memory_mb: 4096,
                    used_memory_mb: 512,
                    cpu_cores: 4,
                    used_cpu_percent: 0.0,
                    allowed_images: DEFAULT_ALLOWED_IMAGES
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                    max_image_size_mb: 2048,
                },
            )
            .unwrap();

        let hub = NodeHub::new();
        let last_pids = Arc::new(std::sync::Mutex::new(0u32));
        let last_pids_w = last_pids.clone();
        let (tx, mut rx) = mpsc::unbounded_channel::<ControlToAgent>();
        let (pending, _) = hub.register(node.id.clone(), tx).await;
        let pending_bg = pending.clone();
        let worker = tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if let ControlToAgent::Execute {
                    request_id,
                    command,
                } = msg
                {
                    let outcome = match *command {
                        NodeCommand::Deploy { spec, .. } => {
                            *last_pids_w.lock().unwrap() = spec.pids_limit;
                            NodeCommandResult::Deployed {
                                image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                                container_ip: "172.18.0.201".into(),
                                health_ms: 5,
                                pruned_image_tags: Vec::new(),
                            }
                        }
                        _ => NodeCommandResult::Stopped,
                    };
                    if let Some(req) = pending_bg.write().await.remove(&request_id) {
                        let _ = req.result_tx.send(outcome);
                    }
                }
            }
        });

        let app = build_hub_router(test_state(store.clone(), hub.clone()));
        let owner_cookie = login_cookie(&app, "owner-password-123").await;

        // 1. Configure single-level prefix domain template: `app-{app}.example.test`
        let gw_resp = app
            .clone()
            .oneshot(
                Request::put("/api/v1/gateway")
                    .header(header::COOKIE, &owner_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "domain_pattern": "app-{app}.example.test",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(gw_resp.status(), StatusCode::OK);
        let gw_json = json_body(gw_resp).await;
        assert_eq!(gw_json["domain_pattern"], "app-{app}.example.test");
        assert_eq!(gw_json["wildcard_domain"], "*.example.test");
        assert_eq!(
            gw_json["gateway_timeout_secs"],
            DEFAULT_GATEWAY_TIMEOUT_SECS
        );

        // 2. Deploy HTTP-routed app with explicit pids_limit -> domain follows template.
        let dep = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/demo/deploy")
                    .header(header::COOKIE, &owner_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "image": "ghcr.io/org/demo:v1",
                            "manifest": {
                                "pids_limit": 192,
                                "routes": [
                                    { "container_port": 8080 }
                                ]
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dep.status(), StatusCode::OK);
        let app_json = ndjson_done_app(dep).await;
        assert_eq!(*last_pids.lock().unwrap(), 192);
        assert_eq!(app_json["routes"].as_array().unwrap().len(), 1);
        assert_eq!(app_json["routes"][0]["domain"], "app-demo.example.test");

        // 3. Switch template to suffix style `{app}-app.example.test` -> existing route rewritten!
        let gw_resp2 = app
            .clone()
            .oneshot(
                Request::put("/api/v1/gateway")
                    .header(header::COOKIE, &owner_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "domain_pattern": "{app}-app.example.test",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(gw_resp2.status(), StatusCode::OK);
        let demo_view = store.get_app_view("demo").unwrap().unwrap();
        assert_eq!(demo_view.routes.len(), 1);
        assert_eq!(demo_view.routes[0].domain, "demo-app.example.test");

        // 4. Harness key cannot exceed platform `MAX_AGENT_PIDS` via `manifest.pids_limit`.
        let (_, k_tok) = store
            .create_agent_key(
                "pids-k",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let bad_pids = app
            .oneshot(
                Request::post("/api/v1/apps/over-pids/deploy")
                    .header(header::AUTHORIZATION, format!("Bearer {k_tok}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "image": "ghcr.io/org/demo:v1",
                            "manifest": { "pids_limit": MAX_AGENT_PIDS + 1 }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_pids.status(), StatusCode::BAD_REQUEST);

        hub.kick(&node.id).await;
        worker.abort();
    }

    #[tokio::test]
    async fn logout_all_hub_drain_orphan_volumes_and_audit_pagination() {
        let store = Store::open_in_memory(MasterKey::from_bytes([141u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let (node, _) = store.create_node("srv-ops", "sg").unwrap();
        let hub = NodeHub::new();
        let seen_known_ids = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_known_ids_w = seen_known_ids.clone();
        let (tx, mut rx) = mpsc::unbounded_channel::<ControlToAgent>();
        let (pending, _) = hub.register(node.id.clone(), tx).await;
        let pending_bg = pending.clone();
        let worker = tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if let ControlToAgent::Execute {
                    request_id,
                    command,
                } = msg
                {
                    let outcome = match *command {
                        NodeCommand::SetAcceptingDeploys { accepting } => {
                            NodeCommandResult::DrainUpdated {
                                accepting_deploys: accepting,
                            }
                        }
                        NodeCommand::ListOrphanVolumes { known_app_ids } => {
                            *seen_known_ids_w.lock().unwrap() = known_app_ids;
                            NodeCommandResult::OrphanVolumes {
                                volumes: vec![berth_common::OrphanVolumeView {
                                    name: "berth-vol-deadbeef".into(),
                                    app_id: "deadbeef".into(),
                                    app_name: "old-app".into(),
                                    size_bytes: Some(4096),
                                    created_at: "2026-01-01T00:00:00Z".into(),
                                }],
                            }
                        }
                        NodeCommand::PruneOrphanVolumes {
                            volume_names, all, ..
                        } => {
                            let removed = if all {
                                vec!["berth-vol-deadbeef".into()]
                            } else {
                                volume_names
                            };
                            NodeCommandResult::PrunedVolumes {
                                removed,
                                failed: Vec::new(),
                            }
                        }
                        _ => NodeCommandResult::Stopped,
                    };
                    if let Some(req) = pending_bg.write().await.remove(&request_id) {
                        let _ = req.result_tx.send(outcome);
                    }
                }
            }
        });

        let app = build_hub_router(test_state(store.clone(), hub.clone()));
        let cookie1 = login_cookie(&app, "owner-password-123").await;
        let cookie2 = login_cookie(&app, "owner-password-123").await;

        // 1. Hub-driven drain pause & resume.
        let drain_off = app
            .clone()
            .oneshot(
                Request::put(format!("/api/v1/nodes/{}/drain", node.id))
                    .header(header::COOKIE, &cookie1)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "accepting_deploys": false }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(drain_off.status(), StatusCode::OK);
        assert_eq!(json_body(drain_off).await["accepting_deploys"], false);
        assert!(
            !store
                .get_node_by_id(&node.id)
                .unwrap()
                .unwrap()
                .accepting_deploys
        );
        // Stale in-flight heartbeat advertising accepting_deploys=true must NOT clear Hub drain.
        let (hb_changed, _) = store
            .update_node_heartbeat(
                &node.id,
                &NodeCapabilities {
                    docker_version: "27.0".into(),
                    configured_runtime: "runsc".into(),
                    gvisor_available: true,
                    runtime_enforced_sandbox: true,
                    accepting_deploys: true,
                    host_drained: false,
                    os: "linux".into(),
                    arch: "amd64".into(),
                    total_memory_mb: 4096,
                    used_memory_mb: 256,
                    cpu_cores: 4,
                    used_cpu_percent: 0.0,
                    allowed_images: DEFAULT_ALLOWED_IMAGES
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                    max_image_size_mb: 2048,
                },
            )
            .unwrap();
        assert!(
            !store
                .get_node_by_id(&node.id)
                .unwrap()
                .unwrap()
                .accepting_deploys,
            "stale heartbeat must never overwrite Hub-persisted drain (changed={hb_changed})"
        );

        let drain_on = app
            .clone()
            .oneshot(
                Request::put(format!("/api/v1/nodes/{}/drain", node.id))
                    .header(header::COOKIE, &cookie1)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "accepting_deploys": true }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(drain_on.status(), StatusCode::OK);
        assert_eq!(json_body(drain_on).await["accepting_deploys"], true);

        // Stale in-flight heartbeat captured before Hub Resume (accepting_deploys=false, host_drained=false)
        // must NEVER revert Hub Resume back to drained!
        let _ = store
            .update_node_heartbeat(
                &node.id,
                &NodeCapabilities {
                    docker_version: "27.0".into(),
                    configured_runtime: "runsc".into(),
                    gvisor_available: true,
                    runtime_enforced_sandbox: true,
                    accepting_deploys: false,
                    host_drained: false,
                    os: "linux".into(),
                    arch: "amd64".into(),
                    total_memory_mb: 4096,
                    used_memory_mb: 256,
                    cpu_cores: 4,
                    used_cpu_percent: 0.0,
                    allowed_images: DEFAULT_ALLOWED_IMAGES
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                    max_image_size_mb: 2048,
                },
            )
            .unwrap();
        let after_stale_hb = store.get_node_by_id(&node.id).unwrap().unwrap();
        assert!(
            after_stale_hb.accepting_deploys && !after_stale_hb.hub_drained,
            "stale heartbeat must never revert Hub Resume"
        );

        // Host `--drain` sets host_drained=true without poisoning hub_drained, so restarting without
        // `--drain` (host_drained=false) immediately recovers accepting_deploys=true.
        let (host_drain_changed, _) = store
            .update_node_heartbeat(
                &node.id,
                &NodeCapabilities {
                    docker_version: "27.0".into(),
                    configured_runtime: "runsc".into(),
                    gvisor_available: true,
                    runtime_enforced_sandbox: true,
                    accepting_deploys: false,
                    host_drained: true,
                    os: "linux".into(),
                    arch: "amd64".into(),
                    total_memory_mb: 4096,
                    used_memory_mb: 256,
                    cpu_cores: 4,
                    used_cpu_percent: 0.0,
                    allowed_images: DEFAULT_ALLOWED_IMAGES
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                    max_image_size_mb: 2048,
                },
            )
            .unwrap();
        assert!(host_drain_changed);
        let while_host_drained = store.get_node_by_id(&node.id).unwrap().unwrap();
        assert!(
            !while_host_drained.accepting_deploys
                && !while_host_drained.hub_drained
                && while_host_drained.host_drained
        );

        // Offline server started with `--drain` (`host_drained=true`) must also reject Hub Resume
        // with 409 Conflict instead of returning 200 and logging a false `server.resume`.
        let (off_node, _) = store.create_node("srv-host-drained-offline", "sg").unwrap();
        store
            .update_node_heartbeat(
                &off_node.id,
                &NodeCapabilities {
                    docker_version: "27.0".into(),
                    configured_runtime: "runsc".into(),
                    gvisor_available: true,
                    runtime_enforced_sandbox: true,
                    accepting_deploys: false,
                    host_drained: true,
                    os: "linux".into(),
                    arch: "amd64".into(),
                    total_memory_mb: 4096,
                    used_memory_mb: 0,
                    cpu_cores: 4,
                    used_cpu_percent: 0.0,
                    allowed_images: DEFAULT_ALLOWED_IMAGES
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                    max_image_size_mb: 2048,
                },
            )
            .unwrap();
        let off_resume = app
            .clone()
            .oneshot(
                Request::put(format!("/api/v1/nodes/{}/drain", off_node.id))
                    .header(header::COOKIE, &cookie1)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "accepting_deploys": true }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(off_resume.status(), StatusCode::CONFLICT);
        assert!(
            store
                .list_audit_logs_page(20, None, Some("servers"), Some("srv-host-drained-offline"))
                .unwrap()
                .items
                .is_empty(),
            "rejected offline resume must not emit a false server.resume audit entry"
        );
        let (host_resume_changed, _) = store
            .update_node_heartbeat(
                &node.id,
                &NodeCapabilities {
                    docker_version: "27.0".into(),
                    configured_runtime: "runsc".into(),
                    gvisor_available: true,
                    runtime_enforced_sandbox: true,
                    accepting_deploys: true,
                    host_drained: false,
                    os: "linux".into(),
                    arch: "amd64".into(),
                    total_memory_mb: 4096,
                    used_memory_mb: 256,
                    cpu_cores: 4,
                    used_cpu_percent: 0.0,
                    allowed_images: DEFAULT_ALLOWED_IMAGES
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                    max_image_size_mb: 2048,
                },
            )
            .unwrap();
        assert!(host_resume_changed);
        assert!(
            store
                .get_node_by_id(&node.id)
                .unwrap()
                .unwrap()
                .accepting_deploys,
            "restarting without --drain must cleanly recover accepting_deploys"
        );

        // Verify GET /api/v1/me exposes gateway.gateway_timeout_secs matching SKILL.md.
        let me_json = json_body(
            app.clone()
                .oneshot(
                    Request::get("/api/v1/me")
                        .header(header::COOKIE, &cookie1)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(me_json["gateway"]["gateway_timeout_secs"], 120);

        // 2. Orphan volume listing & pruning (plus 400 when neither volume_names nor all=true).
        let vols = app
            .clone()
            .oneshot(
                Request::get(format!("/api/v1/nodes/{}/volumes", node.id))
                    .header(header::COOKIE, &cookie1)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(vols.status(), StatusCode::OK);
        let vols_json = json_body(vols).await;
        assert_eq!(vols_json.as_array().unwrap().len(), 1);
        assert_eq!(vols_json[0]["name"], "berth-vol-deadbeef");

        let bad_prune = app
            .clone()
            .oneshot(
                Request::delete(format!("/api/v1/nodes/{}/volumes", node.id))
                    .header(header::COOKIE, &cookie1)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "volume_names": [], "all": false }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_prune.status(), StatusCode::BAD_REQUEST);

        let pruned = app
            .clone()
            .oneshot(
                Request::delete(format!("/api/v1/nodes/{}/volumes", node.id))
                    .header(header::COOKIE, &cookie1)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "volume_names": ["berth-vol-deadbeef"], "all": false }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pruned.status(), StatusCode::OK);
        assert_eq!(
            json_body(pruned).await["removed"],
            json!(["berth-vol-deadbeef"])
        );

        // 3. Server-side cursor pagination & filtering on GET /api/v1/activity.
        let p1 = json_body(
            app.clone()
                .oneshot(
                    Request::get("/api/v1/activity?limit=2&category=servers")
                        .header(header::COOKIE, &cookie1)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(p1["items"].as_array().unwrap().len(), 2);
        for item in p1["items"].as_array().unwrap() {
            assert!(item["action"].as_str().unwrap().starts_with("server."));
        }
        assert_eq!(p1["has_more"], true);
        let cursor = p1["next_before_id"].as_i64().unwrap();
        let p2 = json_body(
            app.clone()
                .oneshot(
                    Request::get(format!(
                        "/api/v1/activity?limit=2&category=servers&before_id={cursor}"
                    ))
                    .header(header::COOKIE, &cookie1)
                    .body(Body::empty())
                    .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert!(!p2["items"].as_array().unwrap().is_empty());
        assert!(p2["items"][0]["id"].as_i64().unwrap() < cursor);
        for item in p2["items"].as_array().unwrap() {
            assert!(item["action"].as_str().unwrap().starts_with("server."));
        }

        // Search filter `q=volumes_prune` finds exact entry.
        let searched = json_body(
            app.clone()
                .oneshot(
                    Request::get("/api/v1/activity?q=volumes_prune")
                        .header(header::COOKIE, &cookie1)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(searched["total"], 1);
        assert_eq!(searched["items"][0]["action"], "server.volumes_prune");

        // Agent key rejected from /api/v1/activity with 403.
        let (_, key_tok) = store
            .create_agent_key(
                "audit-blocked",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::get("/api/v1/activity")
                        .header(header::AUTHORIZATION, format!("Bearer {key_tok}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        // 4. POST /api/v1/auth/logout-all revokes BOTH cookie1 and cookie2.
        let lo_all = app
            .clone()
            .oneshot(
                Request::post("/api/v1/auth/logout-all")
                    .header(header::COOKIE, &cookie1)
                    .header("X-Berth-Csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(lo_all.status(), StatusCode::NO_CONTENT);
        for c in [&cookie1, &cookie2] {
            assert_eq!(
                app.clone()
                    .oneshot(
                        Request::get("/api/v1/me")
                            .header(header::COOKIE, c)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .status(),
                StatusCode::UNAUTHORIZED
            );
        }

        hub.kick(&node.id).await;
        worker.abort();
    }

    #[tokio::test]
    async fn assets_html_blocked_and_revoked_waiter_on_app_lock_rejected() {
        let store = Store::open_in_memory(MasterKey::from_bytes([144u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let pattern = validate_domain_pattern("{app}.apps.example.test").unwrap();
        store
            .update_gateway_settings(&pattern, "https", 0, "")
            .unwrap();
        let (node, _) = store.create_node("srv-r4", "sg").unwrap();
        let hub = NodeHub::new();
        let (tx, mut rx) = mpsc::unbounded_channel::<ControlToAgent>();
        let (pending, _) = hub.register(node.id.clone(), tx).await;
        let pending_bg = pending.clone();
        let worker = tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if let ControlToAgent::Execute {
                    request_id,
                    command,
                } = msg
                {
                    let outcome = match *command {
                        NodeCommand::Deploy { spec, .. } => NodeCommandResult::Deployed {
                            image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                            container_ip: "172.18.0.44".into(),
                            health_ms: 4,
                            pruned_image_tags: Vec::new(),
                        },
                        NodeCommand::Stop { .. } => NodeCommandResult::Stopped,
                        NodeCommand::Remove { .. } => NodeCommandResult::Removed,
                        _ => NodeCommandResult::Stopped,
                    };
                    if let Some(req) = pending_bg.write().await.remove(&request_id) {
                        let _ = req.result_tx.send(outcome);
                    }
                }
            }
        });

        let state = test_state(store.clone(), hub.clone());
        let app = build_hub_router(state.clone());

        // 1. `/assets/index.html` and versioned `/assets/v/<hash>/index.html` must return 404
        //    so the Web Console HTML can only be loaded via `/` with strict CSP.
        let idx_resp = app
            .clone()
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(idx_resp.status(), StatusCode::OK);
        assert!(idx_resp
            .headers()
            .contains_key(header::CONTENT_SECURITY_POLICY));

        for blocked in [
            "/assets/index.html".to_string(),
            format!("/assets/v/{}/index.html", bundle_hash()),
        ] {
            let r = app
                .clone()
                .oneshot(Request::get(&blocked).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "{blocked} must be 404");
        }

        // 2. Agent Key queued on `app_lock` that gets revoked before lock release must be
        //    rejected with 401 and must NOT delete, stop, or mutate env vars on the app.
        let (agent, tok) = store
            .create_agent_key(
                "waiter-key",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let bearer = format!("Bearer {tok}");
        let dep = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/locked-app/deploy")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "ghcr.io/org/app:v1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dep.status(), StatusCode::OK);
        let _ = ndjson_done_app(dep).await;

        // Hold `app_lock`, spawn DELETE + PUT /env requests with the active key, revoke key, then release lock.
        let lock = state.lock_app("locked-app").await;
        let held = lock.lock().await;

        let app_del = app.clone();
        let bearer_del = bearer.clone();
        let del_task = tokio::spawn(async move {
            app_del
                .oneshot(
                    Request::delete("/api/v1/apps/locked-app")
                        .header(header::AUTHORIZATION, &bearer_del)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(json!({ "purge_data": true }).to_string()))
                        .unwrap(),
                )
                .await
                .unwrap()
        });
        let app_env = app.clone();
        let bearer_env = bearer.clone();
        let env_task = tokio::spawn(async move {
            app_env
                .oneshot(
                    Request::put("/api/v1/apps/locked-app/env")
                        .header(header::AUTHORIZATION, &bearer_env)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "set": { "STOLEN": "1" }, "restart": false }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
        });

        // Yield so both requests authenticate and queue behind `held`.
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        store.revoke_agent_key(&agent.id).unwrap();
        drop(held);

        let del_res = del_task.await.unwrap();
        let env_res = env_task.await.unwrap();
        assert_eq!(del_res.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(env_res.status(), StatusCode::UNAUTHORIZED);

        // App must still exist, remain running, and have zero env vars written.
        let surviving = store.get_app_by_name("locked-app").unwrap().unwrap();
        assert_eq!(surviving.status, "running");
        assert!(store.list_env_entries(&surviving.id).unwrap().is_empty());

        hub.kick(&node.id).await;
        worker.abort();
    }

    #[tokio::test]
    async fn shared_berth_manifest_cannot_clone_across_apps_or_bypass_allowed_nodes() {
        let store = Store::open_in_memory(MasterKey::from_bytes([155u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let pattern = validate_domain_pattern("{app}.apps.example.test").unwrap();
        store
            .update_gateway_settings(&pattern, "https", 0, "")
            .unwrap();
        let (node_a, _) = store.create_node("srv-a", "sg").unwrap();
        let (node_b, _) = store.create_node("srv-b", "eu").unwrap();

        let caps = NodeCapabilities {
            docker_version: "27.0".into(),
            configured_runtime: "runsc".into(),
            gvisor_available: true,
            runtime_enforced_sandbox: true,
            accepting_deploys: true,
            host_drained: false,
            os: "linux".into(),
            arch: "amd64".into(),
            total_memory_mb: 4096,
            used_memory_mb: 0,
            cpu_cores: 4,
            used_cpu_percent: 0.0,
            allowed_images: vec![],
            max_image_size_mb: 2048,
        };
        store.update_node_heartbeat(&node_a.id, &caps).unwrap();
        store.update_node_heartbeat(&node_b.id, &caps).unwrap();

        // Owner stores a private local `berth://` manifest and deploys it onto `shared-app` on `srv-a`.
        let cfg_digest = format!("sha256:{}", "a".repeat(64));
        let layer_digest = format!("sha256:{}", "b".repeat(64));
        let manifest_digest = format!("sha256:{}", "c".repeat(64));
        let image_ref = format!("berth://secret-img@{manifest_digest}");
        let now = crate::db::now_iso();
        let diff_id = format!("sha256:{}", "d".repeat(64));
        store
            .upsert_image_blob_and_owner(
                &crate::db::ImageBlobRecord {
                    digest: cfg_digest.clone(),
                    kind: BlobKind::Config,
                    size_bytes: 128,
                    diff_id: None,
                    uncompressed_size: 128,
                    created_at: now.clone(),
                },
                "owner",
            )
            .unwrap();
        store
            .upsert_image_blob_and_owner(
                &crate::db::ImageBlobRecord {
                    digest: layer_digest.clone(),
                    kind: BlobKind::Layer,
                    size_bytes: 256,
                    diff_id: Some(diff_id.clone()),
                    uncompressed_size: 512,
                    created_at: now.clone(),
                },
                "owner",
            )
            .unwrap();
        store
            .upsert_image_manifest_and_owner(
                &crate::db::ImageManifestRecord {
                    digest: manifest_digest.clone(),
                    name: "secret-img".into(),
                    config_digest: cfg_digest,
                    config_size: 128,
                    os: "linux".into(),
                    arch: "amd64".into(),
                    compressed_size_bytes: 384,
                    uncompressed_size_bytes: 640,
                    layers: vec![berth_common::NodeImageLayer {
                        digest: layer_digest,
                        size_bytes: 256,
                        diff_id,
                        uncompressed_size: 512,
                        media_type: "application/vnd.docker.image.rootfs.diff.tar.gzip".into(),
                    }],
                    created_at: now.clone(),
                },
                "owner",
            )
            .unwrap();

        let shared_app_rec = crate::db::AppDbRecord {
            id: "app-shared-r5".into(),
            name: "shared-app".into(),
            agent_key_id: None,
            deployed_by: "admin".into(),
            node_id: node_a.id.clone(),
            status: "running".into(),
            active_release: Some("rel-1".into()),
            previous_release: None,
            upstream_ip: Some("172.18.0.55".into()),
            port: 8080,
            health_mode: HealthMode::Http,
            health_path: "/".into(),
            health_timeout: 30,
            memory_mb: 128,
            cpus: 0.5,
            pids_limit: 128,
            readonly_rootfs: false,
            egress_disabled: true,
            persistent_data: false,
            created_at: now.clone(),
            updated_at: now.clone(),
        };
        store.upsert_app(&shared_app_rec).unwrap();
        store
            .record_release(&berth_common::ReleaseView {
                id: "rel-1".into(),
                app_id: shared_app_rec.id.clone(),
                kind: "image".into(),
                image: image_ref.clone(),
                image_tag: "berth/shared-app:rel-1".into(),
                image_cached: true,
                status: "active".into(),
                deploy_log: String::new(),
                duration_ms: 10,
                created_at: now,
            })
            .unwrap();

        let (key, _) = store
            .create_agent_key(
                "limited-key",
                AccessLevel::Full,
                &["shared-app".into()],
                &["srv-a".into()],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();

        // 1. Key CAN reuse the manifest to redeploy `shared-app` itself when `srv-a` is allowed.
        assert!(store
            .principal_can_use_manifest(
                &manifest_digest,
                false,
                Some(&key.id),
                "shared-app",
                &["shared-app".into()],
                |n| n == "srv-a",
            )
            .unwrap());

        // 2. Key MUST NOT clone `shared-app`'s private manifest into an unrelated app `cloned-app`.
        assert!(!store
            .principal_can_use_manifest(
                &manifest_digest,
                false,
                Some(&key.id),
                "cloned-app",
                &["shared-app".into()],
                |n| n == "srv-a",
            )
            .unwrap());

        // 3. If `allowed_nodes` excludes `srv-a` (only allows `srv-b`), key MUST NOT authorize
        //    the manifest via `shared-app` on `srv-a`.
        assert!(!store
            .principal_can_use_manifest(
                &manifest_digest,
                false,
                Some(&key.id),
                "shared-app",
                &["shared-app".into()],
                |n| n == "srv-b",
            )
            .unwrap());
    }

    #[tokio::test]
    async fn start_app_records_app_start_audit_and_release_kind_and_static_assets_use_utf8() {
        let store = Store::open_in_memory(MasterKey::from_bytes([145u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let pattern = validate_domain_pattern("{app}.apps.example.test").unwrap();
        store
            .update_gateway_settings(&pattern, "https", 0, "")
            .unwrap();
        let (node, _) = store.create_node("srv-start", "sg").unwrap();

        let hub = NodeHub::new();
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ControlToAgent>();
        let (pending_map, _) = hub.register(node.id.clone(), ctrl_tx).await;
        let pending_bg = pending_map.clone();
        let worker = tokio::spawn(async move {
            while let Some(msg) = ctrl_rx.recv().await {
                if let ControlToAgent::Execute {
                    request_id,
                    command,
                } = msg
                {
                    let outcome = match *command {
                        NodeCommand::Deploy { spec, .. } => NodeCommandResult::Deployed {
                            image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                            container_ip: "172.18.0.70".into(),
                            health_ms: 4,
                            pruned_image_tags: Vec::new(),
                        },
                        NodeCommand::ActivateRelease { image_tag, .. } => {
                            NodeCommandResult::Deployed {
                                image_tag,
                                container_ip: "172.18.0.71".into(),
                                health_ms: 3,
                                pruned_image_tags: Vec::new(),
                            }
                        }
                        NodeCommand::Stop { .. } => NodeCommandResult::Stopped,
                        _ => NodeCommandResult::Stopped,
                    };
                    if let Some(req) = pending_bg.write().await.remove(&request_id) {
                        let _ = req.result_tx.send(outcome);
                    }
                }
            }
        });

        let app = build_hub_router(test_state(store.clone(), hub.clone()));
        let cookie = login_cookie(&app, "owner-password-123").await;
        let (_, agent_tok) = store
            .create_agent_key(
                "ops-agent",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let bearer = format!("Bearer {agent_tok}");

        // 1. Static JS/CSS assets include explicit UTF-8 charset.
        for (path, expected_ct) in [
            ("/assets/app.js", "text/javascript; charset=utf-8"),
            ("/assets/app.css", "text/css; charset=utf-8"),
        ] {
            let resp = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
                Some(expected_ct)
            );
        }

        // 2. Deploy, stop, start via REST, and restart via REST.
        let dep = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/web-start/deploy")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "ghcr.io/org/web:v1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dep.status(), StatusCode::OK);
        let _ = ndjson_done_app(dep).await;

        let stop_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/web-start/stop")
                    .header(header::AUTHORIZATION, &bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stop_resp.status(), StatusCode::OK);

        // Attach a ConnectInfo from an untrusted IP + spoofed `x-berth-peer` + spoofed XFF;
        // `record_peer_address` must record the real TCP peer IP via typed `PeerAddr` extension.
        let mut start_req = Request::post("/api/v1/apps/web-start/start")
            .header(header::AUTHORIZATION, &bearer)
            .header("x-berth-peer", "127.0.0.1")
            .header("x-forwarded-for", "198.51.100.77")
            .body(Body::empty())
            .unwrap();
        start_req
            .extensions_mut()
            .insert(axum::extract::ConnectInfo::<std::net::SocketAddr>(
                "203.0.113.55:44321".parse().unwrap(),
            ));
        let start_resp = app.clone().oneshot(start_req).await.unwrap();
        assert_eq!(start_resp.status(), StatusCode::OK);

        let restart_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/web-start/restart")
                    .header(header::AUTHORIZATION, &bearer)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(restart_resp.status(), StatusCode::OK);

        // Verify release kinds distinguish `app.start` vs `app.restart`.
        let rel_resp = app
            .clone()
            .oneshot(
                Request::get("/api/v1/apps/web-start/releases")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rel_resp.status(), StatusCode::OK);
        let rels = json_body(rel_resp).await;
        let kinds: Vec<&str> = rels
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["kind"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, vec!["app.restart", "app.start", "deploy"]);

        // Verify audit log records `app.start` (matching category=apps) with unspoofed peer IP.
        let audit_resp = app
            .clone()
            .oneshot(
                Request::get("/api/v1/activity?category=apps")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(audit_resp.status(), StatusCode::OK);
        let audit = json_body(audit_resp).await;
        let items = audit["items"].as_array().unwrap();
        let actions: Vec<&str> = items
            .iter()
            .map(|row| row["action"].as_str().unwrap())
            .collect();
        assert_eq!(actions, vec!["app.restart", "app.start", "app.stop"]);
        assert_eq!(items[1]["remote_ip"], "203.0.113.55");

        hub.kick(&node.id).await;
        worker.abort();
    }

    #[tokio::test]
    async fn server_one_time_join_token_enroll_and_pre_enroll_rotation() {
        let store = Store::open_in_memory(MasterKey::from_bytes([146u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let app = build_hub_router(test_state(store.clone(), NodeHub::new()));
        let cookie = login_cookie(&app, "owner-password-123").await;
        let (_, harness_tok) = store
            .create_agent_key(
                "harness-readonly",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();

        let create_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/nodes")
                    .header(header::COOKIE, &cookie)
                    .header("x-berth-csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "name": "srv-reveal", "region": "Tokyo" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_resp.status(), StatusCode::CREATED);
        let created = json_body(create_resp).await;
        let node_id = created["node"]["id"].as_str().unwrap().to_string();
        assert_eq!(created["node"]["enrolled"], false);
        let initial_token = created["join_token"].as_str().unwrap().to_string();
        assert!(initial_token.starts_with("bn_"));

        // Owner can re-view the unused join token before enrollment.
        let reveal_resp = app
            .clone()
            .oneshot(
                Request::get(format!("/api/v1/nodes/{node_id}/token"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reveal_resp.status(), StatusCode::OK);
        let revealed = json_body(reveal_resp).await;
        assert_eq!(revealed["join_token"], initial_token);

        // Harness key cannot reveal a server join token.
        let forbidden = app
            .clone()
            .oneshot(
                Request::get(format!("/api/v1/nodes/{node_id}/token"))
                    .header(header::AUTHORIZATION, format!("Bearer {harness_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

        // Rotating an unused join token invalidates the previous token before enrollment.
        let rotate_resp = app
            .clone()
            .oneshot(
                Request::post(format!("/api/v1/nodes/{node_id}/token"))
                    .header(header::COOKIE, &cookie)
                    .header("x-berth-csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rotate_resp.status(), StatusCode::OK);
        let rotated = json_body(rotate_resp).await;
        let next_token = rotated["join_token"].as_str().unwrap().to_string();
        assert_ne!(next_token, initial_token);

        let old_enroll = app
            .clone()
            .oneshot(
                Request::post("/api/v1/node/enroll")
                    .header(header::AUTHORIZATION, format!("Bearer {initial_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(old_enroll.status(), StatusCode::UNAUTHORIZED);

        let reveal_after = app
            .clone()
            .oneshot(
                Request::get(format!("/api/v1/nodes/{node_id}/token"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reveal_after.status(), StatusCode::OK);
        let revealed2 = json_body(reveal_after).await;
        assert_eq!(revealed2["join_token"], next_token);

        // Enrolling consumes the one-time join token and returns a persistent bns_ credential.
        let enroll_ok = app
            .clone()
            .oneshot(
                Request::post("/api/v1/node/enroll")
                    .header(header::AUTHORIZATION, format!("Bearer {next_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(enroll_ok.status(), StatusCode::OK);
        let enrolled_body = json_body(enroll_ok).await;
        assert_eq!(enrolled_body["node_id"], node_id);
        let node_token = enrolled_body["node_token"].as_str().unwrap().to_string();
        assert!(node_token.starts_with("bns_"));

        // Reusing the same join token on another machine is rejected with 401.
        let enroll_again = app
            .clone()
            .oneshot(
                Request::post("/api/v1/node/enroll")
                    .header(header::AUTHORIZATION, format!("Bearer {next_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(enroll_again.status(), StatusCode::UNAUTHORIZED);

        // Once enrolled, reveal and rotate both return 409 Conflict, and list_nodes reports enrolled=true.
        let reveal_post = app
            .clone()
            .oneshot(
                Request::get(format!("/api/v1/nodes/{node_id}/token"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reveal_post.status(), StatusCode::CONFLICT);

        let rotate_post = app
            .clone()
            .oneshot(
                Request::post(format!("/api/v1/nodes/{node_id}/token"))
                    .header(header::COOKIE, &cookie)
                    .header("x-berth-csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rotate_post.status(), StatusCode::CONFLICT);

        let list_resp = app
            .clone()
            .oneshot(
                Request::get("/api/v1/nodes")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_json = json_body(list_resp).await;
        assert_eq!(list_json[0]["enrolled"], true);

        // Runtime authentication accepts ONLY the persistent node credential, never the join token.
        assert!(store
            .authenticate_node_token(&next_token)
            .unwrap()
            .is_none());
        assert_eq!(
            store
                .authenticate_node_token(&node_token)
                .unwrap()
                .unwrap()
                .id,
            node_id
        );
    }

    #[tokio::test]
    async fn create_node_persists_custom_image_policy_and_rejects_invalid_rules() {
        let store = Store::open_in_memory(MasterKey::from_bytes([147u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        let app = build_hub_router(test_state(store.clone(), NodeHub::new()));
        let cookie = login_cookie(&app, "owner-password-123").await;

        let custom = app
            .clone()
            .oneshot(
                Request::post("/api/v1/nodes")
                    .header(header::COOKIE, &cookie)
                    .header("x-berth-csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "srv-custom",
                            "region": "东京家庭机房",
                            "allowed_images": ["docker.io", "registry.internal.local:5000/org"],
                            "max_image_size_mb": 4096,
                            "colocated": true,
                            "require_gvisor": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(custom.status(), StatusCode::CREATED);
        let custom_json = json_body(custom).await;
        assert_eq!(
            custom_json["node"]["allowed_images"],
            json!(["docker.io", "registry.internal.local:5000/org"])
        );
        assert_eq!(custom_json["node"]["max_image_size_mb"], 4096);
        assert_eq!(custom_json["node"]["colocated"], true);
        assert_eq!(custom_json["node"]["require_gvisor"], true);

        let local_only = app
            .clone()
            .oneshot(
                Request::post("/api/v1/nodes")
                    .header(header::COOKIE, &cookie)
                    .header("x-berth-csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "srv-local",
                            "region": "Lab",
                            "allowed_images": [],
                            "max_image_size_mb": 0
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(local_only.status(), StatusCode::CREATED);
        let local_json = json_body(local_only).await;
        assert_eq!(local_json["node"]["allowed_images"], json!([]));
        assert_eq!(local_json["node"]["max_image_size_mb"], 0);

        let bad_rule = app
            .clone()
            .oneshot(
                Request::post("/api/v1/nodes")
                    .header(header::COOKIE, &cookie)
                    .header("x-berth-csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "srv-bad",
                            "region": "Lab",
                            "allowed_images": ["docker.io;rm -rf /"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_rule.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn node_view_reports_live_cpu_and_zeroes_stale_telemetry_when_offline() {
        let store = Store::open_in_memory(MasterKey::from_bytes([9u8; 32])).unwrap();
        let (node, _tok) = store
            .create_node("srv-telemetry", "Tokyo")
            .expect("create node");
        store
            .update_node_heartbeat(
                &node.id,
                &NodeCapabilities {
                    docker_version: "27.0.0".into(),
                    configured_runtime: "runsc".into(),
                    gvisor_available: true,
                    runtime_enforced_sandbox: true,
                    accepting_deploys: true,
                    host_drained: false,
                    os: "linux".into(),
                    arch: "amd64".into(),
                    total_memory_mb: 8192,
                    used_memory_mb: 1024,
                    cpu_cores: 4,
                    used_cpu_percent: 42.5,
                    allowed_images: DEFAULT_ALLOWED_IMAGES
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                    max_image_size_mb: 2048,
                },
            )
            .expect("heartbeat");
        let rec = store
            .get_node_by_id(&node.id)
            .expect("get node")
            .expect("exists");
        let online_view = store.node_to_view(&rec, 2, true, true);
        assert_eq!(online_view.used_memory_mb, 1024);
        assert!((online_view.used_cpu_percent - 42.5).abs() < 1e-6);

        let offline_view = store.node_to_view(&rec, 2, false, false);
        assert_eq!(offline_view.total_memory_mb, 8192);
        assert_eq!(offline_view.cpu_cores, 4);
        assert_eq!(offline_view.used_memory_mb, 0);
        assert_eq!(offline_view.used_cpu_percent, 0.0);
    }

    #[tokio::test]
    async fn agent_key_expiry_and_independent_hub_public_url_work() {
        let app = setup_app_initialized();
        let cookie = login_cookie(&app, "owner-password-123").await;

        // Omitted or null expires_in_days creates an unlimited key (expires_at = null).
        let unlim_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/agents")
                    .header(header::COOKIE, &cookie)
                    .header("x-berth-csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "中文测试密钥",
                            "access": "read",
                            "expires_in_days": null
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unlim_resp.status(), StatusCode::CREATED);
        let unlim_json = json_body(unlim_resp).await;
        assert!(unlim_json["agent"]["expires_at"].is_null());

        for ok_days in [7u64, 30u64, 90u64] {
            let resp = app
                .clone()
                .oneshot(
                    Request::post("/api/v1/agents")
                        .header(header::COOKIE, &cookie)
                        .header("x-berth-csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "name": format!("ok-exp-{ok_days}"),
                                "access": "read",
                                "expires_in_days": ok_days
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
            let body = json_body(resp).await;
            assert!(body["agent"]["expires_at"].is_string());
        }

        for bad_days in [0u64, 3_651u64] {
            let resp = app
                .clone()
                .oneshot(
                    Request::post("/api/v1/agents")
                        .header(header::COOKIE, &cookie)
                        .header("x-berth-csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "name": format!("bad-exp-{bad_days}"),
                                "access": "read",
                                "expires_in_days": bad_days
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        }

        // Console card saves only `hub_public_url` and keeps the empty app template at defaults.
        let hub_only_gw = app
            .clone()
            .oneshot(
                Request::put("/api/v1/gateway")
                    .header(header::COOKIE, &cookie)
                    .header("x-berth-csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "hub_public_url": "HTTPS://Panel.Ops-A.Net/"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hub_only_gw.status(), StatusCode::OK);
        let hub_only_json = json_body(hub_only_gw).await;
        assert_eq!(hub_only_json["hub_public_url"], "https://panel.ops-a.net");
        assert_eq!(hub_only_json["domain_pattern"], "");
        assert_eq!(hub_only_json["gateway_public_scheme"], "https");
        assert_eq!(hub_only_json["gateway_public_port"], 0);

        // Apps card saves one URL template; omitting hub_public_url keeps the saved console URL.
        let app_template = app
            .clone()
            .oneshot(
                Request::put("/api/v1/gateway")
                    .header(header::COOKIE, &cookie)
                    .header("x-berth-csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "domain_pattern": "http://app-{app}.example.com:8080"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(app_template.status(), StatusCode::OK);
        let app_template_json = json_body(app_template).await;
        assert_eq!(app_template_json["domain_pattern"], "app-{app}.example.com");
        assert_eq!(app_template_json["gateway_public_scheme"], "http");
        assert_eq!(app_template_json["gateway_public_port"], 8080);
        assert_eq!(
            app_template_json["hub_public_url"],
            "https://panel.ops-a.net"
        );

        // Saving only the console URL again preserves the template, scheme, and port.
        let hub_resave = app
            .clone()
            .oneshot(
                Request::put("/api/v1/gateway")
                    .header(header::COOKIE, &cookie)
                    .header("x-berth-csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "hub_public_url": "https://panel-2.ops-a.net"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hub_resave.status(), StatusCode::OK);
        let hub_resave_json = json_body(hub_resave).await;
        assert_eq!(
            hub_resave_json["hub_public_url"],
            "https://panel-2.ops-a.net"
        );
        assert_eq!(hub_resave_json["domain_pattern"], "app-{app}.example.com");
        assert_eq!(hub_resave_json["gateway_public_scheme"], "http");
        assert_eq!(hub_resave_json["gateway_public_port"], 8080);

        // Omitting the scheme defaults to https with the default port, keeping the saved URL.
        let implicit_scheme = app
            .clone()
            .oneshot(
                Request::put("/api/v1/gateway")
                    .header(header::COOKIE, &cookie)
                    .header("x-berth-csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "domain_pattern": "{app}.apps.example.test"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(implicit_scheme.status(), StatusCode::OK);
        let implicit_scheme_json = json_body(implicit_scheme).await;
        assert_eq!(
            implicit_scheme_json["domain_pattern"],
            "{app}.apps.example.test"
        );
        assert_eq!(implicit_scheme_json["gateway_public_scheme"], "https");
        assert_eq!(implicit_scheme_json["gateway_public_port"], 0);
        assert_eq!(
            implicit_scheme_json["hub_public_url"],
            "https://panel-2.ops-a.net"
        );

        // Explicitly sending an empty hub_public_url is rejected with 400 and changes nothing.
        let empty_hub = app
            .clone()
            .oneshot(
                Request::put("/api/v1/gateway")
                    .header(header::COOKIE, &cookie)
                    .header("x-berth-csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "hub_public_url": ""
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(empty_hub.status(), StatusCode::BAD_REQUEST);
        let after_empty = app
            .clone()
            .oneshot(
                Request::get("/api/v1/gateway")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let after_empty_json = json_body(after_empty).await;
        assert_eq!(
            after_empty_json["hub_public_url"],
            "https://panel-2.ops-a.net"
        );
        assert_eq!(
            after_empty_json["domain_pattern"],
            "{app}.apps.example.test"
        );
        assert_eq!(after_empty_json["gateway_public_scheme"], "https");
        assert_eq!(after_empty_json["gateway_public_port"], 0);

        // Gateway hub_public_url rejects paths/queries.
        let bad_gw = app
            .clone()
            .oneshot(
                Request::put("/api/v1/gateway")
                    .header(header::COOKIE, &cookie)
                    .header("x-berth-csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "domain_pattern": "app-{app}.example.com",
                            "hub_public_url": "https://berth.example.com/bad-path"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_gw.status(), StatusCode::BAD_REQUEST);

        // Hub and App domains can live under completely separate root domains.
        let ok_gw = app
            .clone()
            .oneshot(
                Request::put("/api/v1/gateway")
                    .header(header::COOKIE, &cookie)
                    .header("x-berth-csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "domain_pattern": "app-{app}.apps-b.io",
                            "hub_public_url": "HTTPS://Berth.Ops-A.Net/"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_gw.status(), StatusCode::OK);
        let ok_gw_json = json_body(ok_gw).await;
        assert_eq!(ok_gw_json["hub_public_url"], "https://berth.ops-a.net");
        assert_eq!(ok_gw_json["domain_pattern"], "app-{app}.apps-b.io");
    }
}
