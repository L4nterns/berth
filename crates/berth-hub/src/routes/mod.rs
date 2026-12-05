pub mod agents;
pub mod apps;
pub mod auth;
pub mod gateway;
pub mod images;
pub mod nodes;
pub mod users;

use crate::mcp::{mcp_http_handler, mcp_method_not_allowed};
use crate::state::AppState;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path};
use axum::http::header::HeaderName;
use axum::http::{header, HeaderMap, HeaderValue, Response, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, patch, post, put};
use axum::Router;
use berth_common::IMAGE_UPLOAD_CHUNK_BYTES;
use rust_embed::Embed;

const INDEX_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
const SKILL_MD: &str = include_str!("../../../../skills/berth-deploy/SKILL.md");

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
        .route("/api/v1/auth/password", post(auth::change_password))
        .route("/api/v1/me", get(auth::me))
        .route("/api/v1/events", get(auth::live_events))
        // Built-in Zero-Process Remote HTTP MCP Endpoint & Portable Skill Doc
        .route(
            "/mcp",
            post(mcp_http_handler)
                .get(mcp_method_not_allowed)
                .delete(mcp_method_not_allowed),
        )
        .route("/skill.md", get(serve_skill_md))
        // Users (Admin only)
        .route(
            "/api/v1/users",
            get(users::list_users).post(users::create_user),
        )
        .route(
            "/api/v1/users/{id}",
            patch(users::update_user).delete(users::delete_user),
        )
        // Guardrailed Agent Keys & Kill Switch (Admin sees all; User manages own keys within ceiling)
        .route(
            "/api/v1/agents",
            get(agents::list_agents).post(agents::create_agent),
        )
        .route(
            "/api/v1/agents/{id}",
            put(agents::update_agent_key).delete(agents::revoke_agent),
        )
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
        .route("/api/v1/nodes/{id}/token", post(nodes::rotate_node_token))
        .route("/api/v1/node/connect", get(nodes::node_ws_connect))
        .route("/api/v1/node/tunnel", get(nodes::node_ws_tunnel))
        // Built-in Content-Addressed Local Image Push & Node Fetch (Option Y1)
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
    if path.starts_with("/api/") || path == "/mcp" {
        headers
            .entry(header::CACHE_CONTROL)
            .or_insert_with(|| HeaderValue::from_static("no-store, no-cache, must-revalidate"));
    }
    resp
}

async fn record_peer_address(
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response<Body> {
    req.headers_mut().remove("x-berth-peer");
    if let Some(axum::extract::ConnectInfo(addr)) = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
    {
        if let Ok(value) = HeaderValue::from_str(&addr.ip().to_string()) {
            req.headers_mut().insert("x-berth-peer", value);
        }
    }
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

async fn serve_skill_md() -> impl IntoResponse {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/markdown; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::from(SKILL_MD))
        .unwrap()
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

    match WebAssets::get(asset_path) {
        Some(file) => {
            let mime = mime_guess::from_path(asset_path).first_or_octet_stream();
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
                .header(header::CONTENT_TYPE, mime.as_ref())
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
    use crate::db::{now_iso, AgentKeyUpdate, AppDbRecord, AppRouteDbRecord, ExpiryUpdate, Store};
    use crate::hub::NodeHub;
    use crate::state::{AuthRateLimiter, InFlightQuotas, QuotaReserveRequest};
    use axum::http::Request;
    use berth_common::{
        validate_base_domain, AccessLevel, AgentGuardrails, AllowedPort, AppProtocol, BlobKind,
        ControlToAgent, HealthMode, NodeCapabilities, NodeCommand, NodeCommandResult, ReleaseView,
        RouteKind, StreamEvent, TrustedProxies, TunnelProto, DEFAULT_ALLOWED_IMAGES,
        DEFAULT_IMAGE_CACHE_MB, DEFAULT_OWNER_PIDS_LIMIT,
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
        reserved_ports: Vec<u16>,
        blobs_dir: std::path::PathBuf,
        image_cache_bytes: u64,
    ) -> AppState {
        AppState::new(
            store,
            hub,
            false,
            "127.0.0.1:8081".into(),
            "127.0.0.1:8082".into(),
            reserved_ports,
            TrustedProxies::default(),
            blobs_dir,
            image_cache_bytes,
            test_shutdown_rx(),
        )
    }

    fn test_state(store: Store, hub: NodeHub, reserved_ports: Vec<u16>) -> AppState {
        let dir = std::env::temp_dir().join(format!(
            "berth-hub-test-blobs-{}",
            uuid::Uuid::new_v4().simple()
        ));
        test_state_with_cache(
            store,
            hub,
            reserved_ports,
            dir,
            DEFAULT_IMAGE_CACHE_MB * 1024 * 1024,
        )
    }

    fn setup_app_initialized() -> Router {
        let store = Store::open_in_memory(MasterKey::from_bytes([9u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        build_hub_router(test_state(store, NodeHub::new(), Vec::new()))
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
        let app = build_hub_router(test_state(store, NodeHub::new(), Vec::new()));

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
                        json!({"password": "initial-strong-pass"}).to_string(),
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

        let dup_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"password": "another-strong-pass"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dup_resp.status(), StatusCode::CONFLICT);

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
    async fn owner_agent_key_builtin_http_mcp_and_node_flow() {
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
                            "base_domain": "",
                            "gateway_public_host": "203.0.113.10",
                            "gateway_public_scheme": "https",
                            "gateway_public_port": 0
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(gw_resp.status(), StatusCode::OK);
        let gw_body = json_body(gw_resp).await;
        assert_eq!(gw_body["gateway_public_host"], "203.0.113.10");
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
        assert_eq!(
            key_json["agent"]["guardrails"]["require_readonly_rootfs"],
            true
        );
        assert_eq!(
            key_json["agent"]["guardrails"]["allow_persistent_data"],
            false
        );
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
        assert_eq!(me_json["gateway"]["gateway_public_host"], "203.0.113.10");
        assert_eq!(me_json["shared_apps"], json!(["preview-app"]));

        // Verify pure-OCI MCP tool schema & annotations (unified `node` / `egress_disabled` names)
        let mcp_tools = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let tools_json = json_body(mcp_tools).await;
        let tools = tools_json["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 6);
        for t in tools {
            assert!(t["annotations"].is_object(), "missing annotations on {t}");
        }
        let deploy_tool = tools.iter().find(|t| t["name"] == "berth_deploy").unwrap();
        let props = &deploy_tool["inputSchema"]["properties"];
        assert!(props.get("image").is_some());
        assert!(props.get("node").is_some());
        assert!(props.get("egress_disabled").is_some());
        assert!(props.get("server").is_none());
        assert!(props.get("no_egress").is_none());
        assert!(props.get("persistent_data").is_some());
        assert!(props.get("routes").is_some());
        assert!(props.get("readonly_rootfs").is_some());
        assert!(props.get("files").is_none());
        assert!(props.get("git_url").is_none());
        assert!(props.get("archive_b64").is_none());
        assert!(props.get("dockerfile").is_none());

        // Non-string entry in berth_env unset keys rejected strictly
        let bad_env_unset = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {
                                "name": "berth_env",
                                "arguments": {
                                    "app": "preview-app",
                                    "action": "unset",
                                    "keys": ["GOOD_KEY", 123]
                                }
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(json_body(bad_env_unset).await["result"]["isError"], true);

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
        let admin = store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let base = validate_base_domain("apps.example.test").unwrap();
        store
            .update_gateway_settings(Some(&base), "203.0.113.10", "https", 0, 25000, 25010)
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
                    owner_user_id: admin.id.clone(),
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

        let app = build_hub_router(test_state(store.clone(), hub.clone(), Vec::new()));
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
                                "max_cpus": 1.0,
                                "max_pids": 128,
                                "allow_public_ports": false,
                                "allow_egress": false,
                                "allow_persistent_data": false,
                                "require_readonly_rootfs": true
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
        let admin = store.ensure_test_admin();
        let guardrails = AgentGuardrails {
            max_apps: 1,
            max_memory_mb: 256,
            max_total_memory_mb: 256,
            ..AgentGuardrails::default()
        };
        let (agent, _) = store
            .create_agent_key(
                &admin.id,
                &admin.username,
                "codex",
                AccessLevel::Full,
                &[],
                &[],
                &guardrails,
                None,
            )
            .unwrap();

        let inflight = InFlightQuotas::default();
        let first = inflight.reserve(
            &store,
            &QuotaReserveRequest {
                is_admin: false,
                agent_key_id: Some(&agent.id),
                owner_user_id: &admin.id,
                user_ceiling: None,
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
                is_admin: false,
                agent_key_id: Some(&agent.id),
                owner_user_id: &admin.id,
                user_ceiling: None,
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
                    is_admin: false,
                    agent_key_id: Some(&agent.id),
                    owner_user_id: &admin.id,
                    user_ceiling: None,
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
                            "base_domain": "apps.example.test",
                            "gateway_public_host": "example.test",
                            "gateway_public_scheme": "https",
                            "gateway_public_port": 0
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

        let upd = app
            .clone()
            .oneshot(
                Request::put(format!("/api/v1/agents/{agent_id}"))
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "dev-agent",
                            "access": "full",
                            "shared_apps": [],
                            "allowed_nodes": ["node-prod"],
                            "guardrails": AgentGuardrails::default()
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(upd.status(), StatusCode::NO_CONTENT);

        let nodes_after = app
            .oneshot(
                Request::get("/api/v1/nodes")
                    .header(header::AUTHORIZATION, &bearer)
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
    async fn gateway_port_pool_validation_and_worker_allowed_ports_empty() {
        let store = Store::open_in_memory(MasterKey::from_bytes([18u8; 32])).unwrap();
        let admin = store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let (node, _) = store.create_node("edge-1", "sg").unwrap();
        let now = now_iso();
        store
            .upsert_app(&AppDbRecord {
                id: "app-worker".into(),
                name: "bg-worker".into(),
                owner_user_id: admin.id.clone(),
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
                id: "app-multi".into(),
                name: "game".into(),
                owner_user_id: admin.id.clone(),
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
                "app-multi",
                &[
                    AppRouteDbRecord {
                        id: "r1".into(),
                        app_id: "app-multi".into(),
                        kind: RouteKind::Domain,
                        protocol: AppProtocol::Http,
                        domain: Some("app-game.example.test".into()),
                        public_port: 0,
                        container_port: 8080,
                        created_at: now.clone(),
                    },
                    AppRouteDbRecord {
                        id: "r2".into(),
                        app_id: "app-multi".into(),
                        kind: RouteKind::Port,
                        protocol: AppProtocol::Tcp,
                        domain: None,
                        public_port: 25000,
                        container_port: 25565,
                        created_at: now.clone(),
                    },
                    AppRouteDbRecord {
                        id: "r3".into(),
                        app_id: "app-multi".into(),
                        kind: RouteKind::Port,
                        protocol: AppProtocol::Udp,
                        domain: None,
                        public_port: 25000,
                        container_port: 19132,
                        created_at: now,
                    },
                ],
            )
            .unwrap();

        let node_routes = store.routes_for_node(&node.id).unwrap();
        let worker_route = node_routes
            .iter()
            .find(|r| r.app_name == "bg-worker")
            .unwrap();
        assert!(worker_route.allowed_ports.is_empty());
        let game_route = node_routes.iter().find(|r| r.app_name == "game").unwrap();
        assert_eq!(
            game_route.allowed_ports,
            vec![
                AllowedPort {
                    protocol: TunnelProto::Tcp,
                    port: 8080,
                },
                AllowedPort {
                    protocol: TunnelProto::Tcp,
                    port: 25565,
                },
                AllowedPort {
                    protocol: TunnelProto::Udp,
                    port: 19132,
                },
            ]
        );

        let app = build_hub_router(test_state(store, NodeHub::new(), vec![8081, 8082]));
        let cookie = login_cookie(&app, "owner-password-123").await;

        let gw_shrink = app
            .oneshot(
                Request::put("/api/v1/gateway")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "base_domain": "apps.example.test",
                            "gateway_public_host": "203.0.113.10",
                            "port_pool_start": 25001,
                            "port_pool_end": 26000
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(gw_shrink.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn concurrent_deploys_tightened_guardrails_and_failed_rollback_rejected() {
        let store = Store::open_in_memory(MasterKey::from_bytes([61u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let base = validate_base_domain("apps.example.test").unwrap();
        store
            .update_gateway_settings(Some(&base), "203.0.113.10", "https", 0, 25000, 25010)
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
                        };
                        if let Some(req) = pending.write().await.remove(&request_id) {
                            let _ = req.result_tx.send(outcome);
                        }
                    });
                }
            }
        });

        let app = build_hub_router(test_state(store.clone(), hub.clone(), vec![8081, 8082]));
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
                                "max_cpus": 2.0,
                                "max_pids": 256,
                                "allow_public_ports": true,
                                "allow_egress": true,
                                "allow_persistent_data": true,
                                "require_readonly_rootfs": false
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let key_json = json_body(key_resp).await;
        let agent_id = key_json["agent"]["id"].as_str().unwrap().to_string();
        let bearer = format!("Bearer {}", key_json["plaintext"].as_str().unwrap());

        // 1. Two concurrent auto-port deploys allocate distinct TCP ports
        let deploy_payload = json!({
            "image": "docker.io/library/redis:alpine",
            "manifest": {
                "persistent_data": true,
                "routes": [{ "protocol": "tcp", "container_port": 6379 }]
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
        let mut ports = vec![
            done1["routes"][0]["public_port"].as_u64().unwrap(),
            done2["routes"][0]["public_port"].as_u64().unwrap(),
        ];
        ports.sort();
        assert_eq!(ports, vec![25000, 25001]);
        assert_eq!(done1["persistent_data"], true);

        // 2. Exceeding MAX_ROUTES_PER_APP (17 routes) rejected with 400
        let too_many_routes: Vec<_> = (8000u16..8017)
            .map(|p| json!({"protocol": "tcp", "container_port": p}))
            .collect();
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

        // 4. Tighten guardrails -> blocks BOTH redeploy AND restart/start!
        let lock_down = app
            .clone()
            .oneshot(
                Request::put(format!("/api/v1/agents/{agent_id}"))
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "port-tenant",
                            "access": "full",
                            "shared_apps": [],
                            "allowed_nodes": [],
                            "guardrails": AgentGuardrails::default()
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(lock_down.status(), StatusCode::NO_CONTENT);

        assert_eq!(
            app.clone()
                .oneshot(
                    Request::post("/api/v1/apps/conc-one/restart")
                        .header(header::AUTHORIZATION, &bearer)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            app.oneshot(
                Request::post("/api/v1/apps/conc-one/deploy")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "docker.io/library/redis:alpine" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
            StatusCode::FORBIDDEN
        );

        hub.kick(&node.id).await;
        node_worker.abort();
    }

    #[tokio::test]
    async fn offline_server_apps_can_be_deleted_and_cookie_tossing_resisted() {
        let store = Store::open_in_memory(MasterKey::from_bytes([77u8; 32])).unwrap();
        let admin = store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let (node, _) = store.create_node("dead-vps", "eu").unwrap();
        let now = now_iso();
        store
            .upsert_app(&AppDbRecord {
                id: "dead-app-id".into(),
                name: "stranded-app".into(),
                owner_user_id: admin.id.clone(),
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

        let app = build_hub_router(test_state(store.clone(), NodeHub::new(), Vec::new()));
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
        let admin = store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let base = validate_base_domain("apps.example.test").unwrap();
        store
            .update_gateway_settings(Some(&base), "203.0.113.10", "https", 0, 26000, 26100)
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

        let app = build_hub_router(test_state(store.clone(), hub.clone(), Vec::new()));
        let cookie = login_cookie(&app, "owner-password-123").await;
        let now = now_iso();

        // 1. Agent A with 256 MB pool owns `agent-owned` (128 MB).
        let (agent_a, _) = store
            .create_agent_key(
                &admin.id,
                &admin.username,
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
                owner_user_id: admin.id.clone(),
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

        // Hub Owner MUST be able to scale `agent-owned` to 16384 MB / 16 CPUs (above both
        // Agent A's 256 MB pool and the old v0.x 8192 MB / 8 CPU owner ceiling).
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

        // Downgrading Agent A to read-only MUST succeed even though allocated_memory_mb (512) > 256!
        let ro_downgrade = app
            .clone()
            .oneshot(
                Request::put(format!("/api/v1/agents/{}", agent_a.id))
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "agent-a",
                            "access": "read",
                            "shared_apps": [],
                            "allowed_nodes": [],
                            "guardrails": {
                                "max_apps": 0,
                                "max_memory_mb": 256,
                                "max_total_memory_mb": 256,
                                "max_cpus": 1.0,
                                "max_pids": 128,
                                "allow_public_ports": false,
                                "allow_egress": false,
                                "allow_persistent_data": false,
                                "require_readonly_rootfs": true
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ro_downgrade.status(), StatusCode::NO_CONTENT);

        // 2. Collaborator cannot sequentially escalate memory across Owner-owned shared apps.
        for name in ["owner-m1", "owner-m2"] {
            store
                .upsert_app(&AppDbRecord {
                    id: format!("id-{name}"),
                    name: name.into(),
                    owner_user_id: admin.id.clone(),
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
                &admin.id,
                &admin.username,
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
        for name in ["owner-p1", "owner-p2", "owner-p3"] {
            store
                .upsert_app(&AppDbRecord {
                    id: format!("id-{name}"),
                    name: name.into(),
                    owner_user_id: admin.id.clone(),
                    agent_key_id: None,
                    deployed_by: "admin".into(),
                    node_id: node.id.clone(),
                    status: "running".into(),
                    active_release: Some("rel-1".into()),
                    previous_release: None,
                    port: 8080,
                    health_mode: HealthMode::None,
                    health_path: String::new(),
                    health_timeout: 30,
                    memory_mb: 64,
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
        let (_, port_tok) = store
            .create_agent_key(
                &admin.id,
                &admin.username,
                "port-collab",
                AccessLevel::Full,
                &["owner-p1".into(), "owner-p2".into(), "owner-p3".into()],
                &[],
                &AgentGuardrails {
                    max_apps: 0,
                    max_memory_mb: 256,
                    max_total_memory_mb: 1024,
                    allow_public_ports: true,
                    ..AgentGuardrails::default()
                },
                None,
            )
            .unwrap();
        let port_bearer = format!("Bearer {port_tok}");

        let sixteen_routes: Vec<_> = (7000u16..7016)
            .map(|p| json!({"protocol": "tcp", "container_port": p}))
            .collect();
        for name in ["owner-p1", "owner-p2"] {
            let resp = app
                .clone()
                .oneshot(
                    Request::post(format!("/api/v1/apps/{name}/deploy"))
                        .header(header::AUTHORIZATION, &port_bearer)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "image": "docker.io/library/redis:alpine",
                                "manifest": { "routes": sixteen_routes }
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let _ = ndjson_done_app(resp).await;
        }
        // 33rd port on owner-p3 MUST be rejected (403)!
        let p3 = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/owner-p3/deploy")
                    .header(header::AUTHORIZATION, &port_bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "image": "docker.io/library/redis:alpine",
                            "manifest": { "routes": [{"protocol": "tcp", "container_port": 7000}] }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(p3.status(), StatusCode::FORBIDDEN);

        // 4. Revoked owning agent key's memory pool STILL restricts collaborating agent!
        let (revoked_owner, _) = store
            .create_agent_key(
                &admin.id,
                &admin.username,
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
                    owner_user_id: admin.id.clone(),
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
                &admin.id,
                &admin.username,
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
    async fn token_rotation_midflight_quota_tightening_and_logs_error_sse_enforced() {
        let store = Store::open_in_memory(MasterKey::from_bytes([91u8; 32])).unwrap();
        let admin = store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let base = validate_base_domain("apps.example.test").unwrap();
        store
            .update_gateway_settings(Some(&base), "203.0.113.10", "https", 0, 27000, 27020)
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

        let app = build_hub_router(test_state(store.clone(), hub.clone(), Vec::new()));
        let cookie = login_cookie(&app, "owner-password-123").await;

        let (agent, tok1) = store
            .create_agent_key(
                &admin.id,
                &admin.username,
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

        // 3. Start deploy with tok3, lower max_apps -> 0 mid-flight -> commit aborted + cleaned up!
        let d_cap = tokio::spawn({
            let a = app.clone();
            let b = bearer3.clone();
            async move {
                a.oneshot(
                    Request::post("/api/v1/apps/midflight-cap/deploy")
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
        let tighten = app
            .clone()
            .oneshot(
                Request::put(format!("/api/v1/agents/{}", agent.id))
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "rot-agent",
                            "access": "full",
                            "shared_apps": [],
                            "allowed_nodes": [],
                            "guardrails": {
                                "max_apps": 0,
                                "max_memory_mb": 256,
                                "max_total_memory_mb": 512,
                                "max_cpus": 1.0,
                                "max_pids": 128,
                                "allow_public_ports": false,
                                "allow_egress": false,
                                "allow_persistent_data": false,
                                "require_readonly_rootfs": true
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tighten.status(), StatusCode::NO_CONTENT);
        deploy_release.notify_one();

        let cap_deploy_resp = d_cap.await.unwrap();
        let cap_text = String::from_utf8(
            cap_deploy_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(
            cap_text.contains("\"event\":\"error\""),
            "expected quota tightening abort error, got: {cap_text}"
        );
        assert!(store.get_app_by_name("midflight-cap").unwrap().is_none());
        assert_eq!(cleanup_count.load(std::sync::atomic::Ordering::SeqCst), 2);

        // 4. Logs SSE emits `event: error` even when `log_tx` drops before `cmd_handle` returns!
        let now = now_iso();
        store
            .upsert_app(&AppDbRecord {
                id: "id-log-err".into(),
                name: "log-err-app".into(),
                owner_user_id: admin.id.clone(),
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
    async fn three_phase_port_planner_and_mixed_health_and_pids_and_env_validation() {
        let store = Store::open_in_memory(MasterKey::from_bytes([101u8; 32])).unwrap();
        let admin = store
            .init_admin_if_empty("admin", "owner-password-123")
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

        let app = build_hub_router(test_state(store.clone(), hub.clone(), vec![8081, 8082]));
        let cookie = login_cookie(&app, "owner-password-123").await;

        // 1. Strict gateway scheme validation (400) & empty gateway_public_host preserved (no copy from base_domain).
        let bad_scheme = app
            .clone()
            .oneshot(
                Request::put("/api/v1/gateway")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "base_domain": "apps.example.test",
                            "gateway_public_host": "",
                            "gateway_public_scheme": "ftp",
                            "gateway_public_port": 0,
                            "port_pool_start": 28000,
                            "port_pool_end": 28010
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_scheme.status(), StatusCode::BAD_REQUEST);

        let ok_gw = app
            .clone()
            .oneshot(
                Request::put("/api/v1/gateway")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "base_domain": "apps.example.test",
                            "gateway_public_host": "",
                            "gateway_public_scheme": "https",
                            "gateway_public_port": 0,
                            "port_pool_start": 28000,
                            "port_pool_end": 28010
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_gw.status(), StatusCode::OK);
        let gw_view = json_body(ok_gw).await;
        assert_eq!(gw_view["base_domain"], "apps.example.test");
        assert_eq!(gw_view["gateway_public_host"], "");
        assert_eq!(gw_view["hub_listen"], "127.0.0.1:8081");

        // 2. Owner deploy gets DEFAULT_OWNER_PIDS_LIMIT (256), and a default shared Agent can restart it without 403.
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
                                    { "protocol": "udp", "container_port": 5353 },
                                    { "protocol": "http", "container_port": 8080 }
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
        // Mixed [udp:5353, http:8080] infers HTTP healthcheck & port=8080!
        assert_eq!(mixed_done["port"], 8080);
        assert_eq!(mixed_done["health_mode"], "http");
        assert_eq!(mixed_done["pids_limit"], DEFAULT_OWNER_PIDS_LIMIT);
        assert_eq!(
            mixed_done["routes"][1]["domain"],
            "mixed-svc.apps.example.test"
        );

        let shared_guardrails = AgentGuardrails {
            max_cpus: 1.0,
            allow_public_ports: true,
            require_readonly_rootfs: false,
            allow_egress: true,
            ..AgentGuardrails::default()
        };
        let (_, shared_tok) = store
            .create_agent_key(
                &admin.id,
                &admin.username,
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

        // 3. 3-phase port planner over HTTP deploy:
        //    - First deploy [tcp:6379] -> 28000 (UDP 28000 on mixed-svc is a separate transport namespace).
        let tcp1 = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/multi-tcp/deploy")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "image": "ghcr.io/org/db:v1",
                            "manifest": { "routes": [{ "protocol": "tcp", "container_port": 6379 }] }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tcp1.status(), StatusCode::OK);
        let tcp1_done = ndjson_done_app(tcp1).await;
        assert_eq!(tcp1_done["routes"][0]["public_port"], 28000);

        //    - Prepending new route [tcp:5432, tcp:6379] preserves 6379 -> 28000 and gives 5432 -> 28001!
        let tcp2 = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/multi-tcp/deploy")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "image": "ghcr.io/org/db:v2",
                            "manifest": {
                                "routes": [
                                    { "protocol": "tcp", "container_port": 5432 },
                                    { "protocol": "tcp", "container_port": 6379 }
                                ]
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tcp2.status(), StatusCode::OK);
        let tcp2_done = ndjson_done_app(tcp2).await;
        assert_eq!(tcp2_done["routes"][0]["container_port"], 5432);
        assert_eq!(tcp2_done["routes"][0]["public_port"], 28001);
        assert_eq!(tcp2_done["routes"][1]["container_port"], 6379);
        assert_eq!(tcp2_done["routes"][1]["public_port"], 28000);

        //    - Auto route BEFORE explicit public_port=28002 does NOT steal 28002!
        let tcp3 = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/multi-tcp/deploy")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "image": "ghcr.io/org/db:v3",
                            "manifest": {
                                "routes": [
                                    { "protocol": "tcp", "container_port": 9000 },
                                    { "protocol": "tcp", "container_port": 9001, "public_port": 28002 }
                                ]
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tcp3.status(), StatusCode::OK);
        let tcp3_done = ndjson_done_app(tcp3).await;
        assert_eq!(tcp3_done["routes"][0]["container_port"], 9000);
        assert_eq!(tcp3_done["routes"][0]["public_port"], 28000);
        assert_eq!(tcp3_done["routes"][1]["container_port"], 9001);
        assert_eq!(tcp3_done["routes"][1]["public_port"], 28002);

        // 4. Empty env_set `{}` rejected with 400.
        let empty_env = app
            .clone()
            .oneshot(
                Request::put("/api/v1/apps/multi-tcp/env")
                    .header(header::COOKIE, &cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "set": {} }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(empty_env.status(), StatusCode::BAD_REQUEST);

        // 5. Agent raising `max_pids` raises app `pids_limit` on redeploy (no downward ratchet).
        let (pids_agent, pids_tok) = store
            .create_agent_key(
                &admin.id,
                &admin.username,
                "pids-agent",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails {
                    max_pids: 128,
                    ..AgentGuardrails::default()
                },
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
                        json!({ "image": "ghcr.io/org/p:1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ndjson_done_app(p1).await["pids_limit"], 128);
        store
            .update_agent_key_metadata(
                &pids_agent.id,
                &AgentKeyUpdate {
                    name: "pids-agent",
                    access: AccessLevel::Full,
                    shared_apps: &[],
                    allowed_nodes: &[],
                    guardrails: &AgentGuardrails {
                        max_pids: 320,
                        ..AgentGuardrails::default()
                    },
                    expiry: ExpiryUpdate::Keep,
                },
            )
            .unwrap();
        let p2 = app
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
        assert_eq!(ndjson_done_app(p2).await["pids_limit"], 320);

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
                    os: "linux".into(),
                    arch: "amd64".into(),
                    total_memory_mb: 4096,
                    used_memory_mb: 512,
                    cpu_cores: 4,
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
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let base = validate_base_domain("apps.example.test").unwrap();
        store
            .update_gateway_settings(Some(&base), "203.0.113.10", "https", 0, 28100, 28110)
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

        let app = build_hub_router(test_state(store.clone(), hub.clone(), Vec::new()));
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
        let admin = store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let base = validate_base_domain("apps.example.test").unwrap();
        store
            .update_gateway_settings(Some(&base), "203.0.113.10", "https", 0, 28200, 28210)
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
                owner_user_id: admin.id.clone(),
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
                &admin.id,
                &admin.username,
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
                &admin.id,
                &admin.username,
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
                &admin.id,
                &admin.username,
                "agent-unauth",
                AccessLevel::Read,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();

        let app = build_hub_router(test_state(store.clone(), hub.clone(), Vec::new()));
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
    async fn mcp_v1_strict_types_negotiation_annotations_releases_logs_and_skill_md() {
        let store = Store::open_in_memory(MasterKey::from_bytes([104u8; 32])).unwrap();
        let admin = store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let base = validate_base_domain("apps.example.test").unwrap();
        store
            .update_gateway_settings(Some(&base), "203.0.113.10", "https", 0, 28300, 28310)
            .unwrap();
        let (node, _) = store.create_node("node-mcp", "sg").unwrap();
        let (_, tok) = store
            .create_agent_key(
                &admin.id,
                &admin.username,
                "mcp-agent",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let bearer = format!("Bearer {tok}");
        let now = now_iso();
        let (agent_rec, _) = store.authenticate_agent_key(&tok).unwrap().unwrap();
        store
            .upsert_app(&AppDbRecord {
                id: "mcp-app-id".into(),
                name: "mcp-app".into(),
                owner_user_id: admin.id.clone(),
                agent_key_id: Some(agent_rec.id),
                deployed_by: "mcp-agent".into(),
                node_id: node.id.clone(),
                status: "running".into(),
                active_release: Some("rel-mcp-1".into()),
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
                persistent_data: false,
                upstream_ip: Some("172.18.0.80".into()),
                created_at: now.clone(),
                updated_at: now.clone(),
            })
            .unwrap();
        store
            .record_release(&ReleaseView {
                id: "rel-mcp-1".into(),
                app_id: "mcp-app-id".into(),
                kind: "deploy".into(),
                image: "ghcr.io/org/mcp:v1".into(),
                image_tag: "berth/mcp-app:rel-mcp-1".into(),
                status: "active".into(),
                image_cached: true,
                duration_ms: 42,
                deploy_log: "VERBOSE PULL AND HEALTH LOG".into(),
                created_at: now,
            })
            .unwrap();

        let app = build_hub_router(test_state(store, NodeHub::new(), Vec::new()));

        // 1. GET /skill.md returns 200 text/markdown with embedded SKILL.md content.
        let skill = app
            .clone()
            .oneshot(Request::get("/skill.md").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(skill.status(), StatusCode::OK);
        assert_eq!(
            skill.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/markdown; charset=utf-8"
        );
        let skill_bytes = skill.into_body().collect().await.unwrap().to_bytes();
        let skill_text = std::str::from_utf8(&skill_bytes).unwrap();
        assert!(skill_text.contains("Berth") && skill_text.len() > 200);

        // 2. GET /mcp and DELETE /mcp return 405 Method Not Allowed with Allow: POST.
        for req in [
            Request::get("/mcp").body(Body::empty()).unwrap(),
            Request::delete("/mcp").body(Body::empty()).unwrap(),
        ] {
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(resp.headers().get(header::ALLOW).unwrap(), "POST");
        }

        // 3. Protocol version negotiation (default 2025-06-18, plus 2025-03-26 and 2024-11-05).
        for (req_ver, expected) in [
            (None, "2025-06-18"),
            (Some("2025-03-26"), "2025-03-26"),
            (Some("2024-11-05"), "2024-11-05"),
        ] {
            let params = match req_ver {
                Some(v) => json!({ "protocolVersion": v }),
                None => json!({}),
            };
            let init = app
                .clone()
                .oneshot(
                    Request::post("/mcp")
                        .header(header::AUTHORIZATION, &bearer)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params })
                                .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(init.status(), StatusCode::OK);
            assert_eq!(json_body(init).await["result"]["protocolVersion"], expected);
        }

        // 4. notifications/* with explicit `"id": null` returns 202 Accepted.
        let notif = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "jsonrpc": "2.0", "id": null, "method": "notifications/initialized" })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(notif.status(), StatusCode::ACCEPTED);

        // 5. tools/list carries annotations on all 6 tools and unified parameter names.
        let list = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let list_json = json_body(list).await;
        let tools = list_json["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 6);
        for t in tools {
            assert!(t["annotations"]["readOnlyHint"].is_boolean());
            assert!(t["annotations"]["destructiveHint"].is_boolean());
            assert!(t["annotations"]["idempotentHint"].is_boolean());
            assert!(t["annotations"]["openWorldHint"].is_boolean());
        }
        let deploy_tool = tools.iter().find(|t| t["name"] == "berth_deploy").unwrap();
        assert!(deploy_tool["inputSchema"]["properties"]["node"].is_object());
        assert!(deploy_tool["inputSchema"]["properties"]["egress_disabled"].is_object());
        assert!(deploy_tool["inputSchema"]["properties"]
            .get("server")
            .is_none());
        assert!(deploy_tool["inputSchema"]["properties"]
            .get("no_egress")
            .is_none());

        // 6. berth_status returns { identity, nodes, apps } without duplicate top-level `gateway`.
        let status_resp = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": { "name": "berth_status", "arguments": {} }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status_body = json_body(status_resp).await;
        assert_eq!(status_body["result"]["isError"], false);
        let status_val: serde_json::Value = serde_json::from_str(
            status_body["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert!(status_val.get("gateway").is_none());
        assert_eq!(status_val["identity"]["access"], "full");
        assert_eq!(
            status_val["nodes"][0]["allowed_images"],
            json!(DEFAULT_ALLOWED_IMAGES)
        );
        assert_eq!(status_val["nodes"][0]["max_image_size_mb"], 2048);
        assert_eq!(status_val["nodes"][0]["tunnel_connected"], false);

        // 7. Strict optional type rejection (never coerce mistyped strings/ints).
        for (name, args) in [
            (
                "berth_env",
                json!({ "app": "mcp-app", "action": "set", "vars": { "A": "1" }, "restart": "false" }),
            ),
            (
                "berth_app_action",
                json!({ "app": "mcp-app", "action": "delete", "purge_data": "true" }),
            ),
            (
                "berth_deploy",
                json!({ "app": "mcp-app", "image": "ghcr.io/org/mcp:v2", "node": 123 }),
            ),
            (
                "berth_releases",
                json!({ "app": "mcp-app", "include_logs": "yes" }),
            ),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::post("/mcp")
                        .header(header::AUTHORIZATION, &bearer)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "jsonrpc": "2.0",
                                "id": 4,
                                "method": "tools/call",
                                "params": { "name": name, "arguments": args }
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            let body = json_body(resp).await;
            assert_eq!(
                body["result"]["isError"], true,
                "expected strict type error for {name}, got: {body}"
            );
        }

        // 8. berth_releases omits deploy_log by default, includes it on include_logs=true or release_id.
        let rel_default = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 5,
                            "method": "tools/call",
                            "params": { "name": "berth_releases", "arguments": { "app": "mcp-app" } }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let rel_default_val: serde_json::Value = serde_json::from_str(
            json_body(rel_default).await["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert!(rel_default_val["releases"][0].get("deploy_log").is_none());
        assert_eq!(rel_default_val["releases"][0]["image_cached"], true);

        let rel_with_logs = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 6,
                            "method": "tools/call",
                            "params": { "name": "berth_releases", "arguments": { "app": "mcp-app", "include_logs": true } }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let rel_with_logs_val: serde_json::Value = serde_json::from_str(
            json_body(rel_with_logs).await["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            rel_with_logs_val["releases"][0]["deploy_log"],
            "VERBOSE PULL AND HEALTH LOG"
        );

        let rel_single = app
            .oneshot(
                Request::post("/mcp")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 7,
                            "method": "tools/call",
                            "params": { "name": "berth_releases", "arguments": { "app": "mcp-app", "release_id": "rel-mcp-1" } }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let rel_single_val: serde_json::Value = serde_json::from_str(
            json_body(rel_single).await["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            rel_single_val["release"]["deploy_log"],
            "VERBOSE PULL AND HEALTH LOG"
        );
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
    async fn option_y1_chunked_upload_pop_isolation_node_fetch_and_local_only_deploy() {
        let store = Store::open_in_memory(MasterKey::from_bytes([111u8; 32])).unwrap();
        let admin = store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let base = validate_base_domain("apps.example.test").unwrap();
        store
            .update_gateway_settings(Some(&base), "203.0.113.10", "https", 0, 28400, 28410)
            .unwrap();
        let (node_a, tok_node_a) = store.create_node("node-push-a", "sg").unwrap();
        let (node_b, tok_node_b) = store.create_node("node-push-b", "eu").unwrap();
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
                    os: "linux".into(),
                    arch: "amd64".into(),
                    total_memory_mb: 4096,
                    used_memory_mb: 512,
                    cpu_cores: 4,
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
                    os: "linux".into(),
                    arch: "amd64".into(),
                    total_memory_mb: 4096,
                    used_memory_mb: 512,
                    cpu_cores: 4,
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
            Vec::new(),
            blobs_dir.clone(),
            64 * 1024 * 1024,
        );
        let app = build_hub_router(state);

        let (_, tok_a) = store
            .create_agent_key(
                &admin.id,
                &admin.username,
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
                &admin.id,
                &admin.username,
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
                &admin.id,
                &admin.username,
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
    async fn option_y1_gzip_bomb_413_arch_mismatch_400_and_remote_mcp_local_error() {
        let store = Store::open_in_memory(MasterKey::from_bytes([112u8; 32])).unwrap();
        let admin = store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let base = validate_base_domain("apps.example.test").unwrap();
        store
            .update_gateway_settings(Some(&base), "203.0.113.10", "https", 0, 28500, 28510)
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
                    os: "linux".into(),
                    arch: "amd64".into(),
                    total_memory_mb: 4096,
                    used_memory_mb: 512,
                    cpu_cores: 4,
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
                    os: "linux".into(),
                    arch: "arm64".into(),
                    total_memory_mb: 4096,
                    used_memory_mb: 512,
                    cpu_cores: 4,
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
            Vec::new(),
            blobs_dir.clone(),
            16 * 1024 * 1024,
        );
        // Set uncompressed single-image limit to 512 KiB to exercise the exact gzip-bomb 413 path quickly!
        state.max_uploaded_image_bytes = 512 * 1024;
        let app = build_hub_router(state);

        let (_, tok) = store
            .create_agent_key(
                &admin.id,
                &admin.username,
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

        // 3. Remote MCP `berth_deploy(local: true)` returns actionable `isError: true`.
        let mcp_local = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header(header::AUTHORIZATION, &bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 99,
                            "method": "tools/call",
                            "params": {
                                "name": "berth_deploy",
                                "arguments": { "app": "demo", "image": "my-app:dev", "local": true }
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mcp_local.status(), StatusCode::OK);
        let mcp_body = json_body(mcp_local).await;
        assert_eq!(mcp_body["result"]["isError"], true);
        let err_text = mcp_body["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            err_text.contains("berth mcp") && err_text.contains("berth push"),
            "unexpected remote MCP local error: {err_text}"
        );

        // 4. `--image-cache-mb=0` returns 503 Service Unavailable on image endpoints.
        let disabled_dir = std::env::temp_dir().join(format!(
            "berth-hub-y1-off-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let disabled_app = build_hub_router(test_state_with_cache(
            store,
            NodeHub::new(),
            Vec::new(),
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
    async fn option_y1_lru_eviction_active_pin_protection_and_revoke_cleanup() {
        let store = Store::open_in_memory(MasterKey::from_bytes([113u8; 32])).unwrap();
        let admin = store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let base = validate_base_domain("apps.example.test").unwrap();
        store
            .update_gateway_settings(Some(&base), "203.0.113.10", "https", 0, 28600, 28610)
            .unwrap();
        let (node, _) = store.create_node("node-lru", "sg").unwrap();

        let blobs_dir = std::env::temp_dir().join(format!(
            "berth-hub-y1-lru-{}",
            uuid::Uuid::new_v4().simple()
        ));
        // Tight cache budget: 2,500 bytes (fits 1 image ~1,200B, NOT 2 images ~2,800B!).
        let state = test_state_with_cache(
            store.clone(),
            NodeHub::new(),
            Vec::new(),
            blobs_dir.clone(),
            2_500,
        );
        let app = build_hub_router(state.clone());

        let (agent, tok) = store
            .create_agent_key(
                &admin.id,
                &admin.username,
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

    async fn login_user_cookie(app: &Router, username: &str, password: &str) -> String {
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

    #[tokio::test]
    async fn wave2c_multi_user_isolation_ceiling_cumulative_quota_and_disable_delete() {
        let store = Store::open_in_memory(MasterKey::from_bytes([121u8; 32])).unwrap();
        let hub = NodeHub::new();
        let blobs_dir = std::env::temp_dir().join(format!(
            "berth-hub-w2c-users-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let state = test_state_with_cache(
            store.clone(),
            hub.clone(),
            Vec::new(),
            blobs_dir.clone(),
            16 * 1024 * 1024,
        );
        let app = build_hub_router(state);

        // 1. First-run setup creates Admin ("admin" default) with unrestricted guardrails (null).
        let setup_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "password": "admin-strong-pass-1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(setup_resp.status(), StatusCode::CREATED);
        let admin_cookie = setup_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let admin_me = json_body(setup_resp).await;
        assert_eq!(admin_me["principal_type"], "admin");
        assert_eq!(admin_me["role"], "admin");
        assert_eq!(admin_me["username"], "admin");
        assert!(admin_me["guardrails"].is_null());
        let admin_id = admin_me["user_id"].as_str().unwrap().to_string();

        // Configure gateway and two online nodes (node-a, node-b).
        let base = validate_base_domain("apps.example.test").unwrap();
        store
            .update_gateway_settings(Some(&base), "203.0.113.10", "https", 0, 29000, 29050)
            .unwrap();
        let (node_a, _) = store.create_node("node-a", "sg").unwrap();
        let (node_b, _) = store.create_node("node-b", "eu").unwrap();
        let mut workers = Vec::new();
        for n in [&node_a, &node_b] {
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
                                container_ip: "172.18.0.101".into(),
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
            }));
        }

        // 2. Admin creates User `alice` (node-a, max_apps=2, max_total_memory_mb=384) & `bob` (node-b).
        let alice_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/users")
                    .header(header::COOKIE, &admin_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "username": "alice",
                            "password": "alice-password-123",
                            "role": "user",
                            "allowed_nodes": ["node-a"],
                            "guardrails": {
                                "max_apps": 2,
                                "max_memory_mb": 256,
                                "max_total_memory_mb": 384,
                                "max_cpus": 1.0,
                                "max_pids": 128,
                                "allow_public_ports": false,
                                "allow_egress": false,
                                "allow_persistent_data": false,
                                "require_readonly_rootfs": true
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(alice_resp.status(), StatusCode::CREATED);
        let alice_id = json_body(alice_resp).await["id"]
            .as_str()
            .unwrap()
            .to_string();

        let bob_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/users")
                    .header(header::COOKIE, &admin_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "username": "bob",
                            "password": "bob-password-123",
                            "role": "user",
                            "allowed_nodes": ["node-b"],
                            "guardrails": {
                                "max_apps": 2,
                                "max_memory_mb": 256,
                                "max_total_memory_mb": 512,
                                "max_cpus": 1.0,
                                "max_pids": 128,
                                "allow_public_ports": false,
                                "allow_egress": false,
                                "allow_persistent_data": false,
                                "require_readonly_rootfs": true
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bob_resp.status(), StatusCode::CREATED);

        // 3. Alice logs in & is rejected (403) on Admin-only endpoints, sees only `node-a`.
        let alice_cookie = login_user_cookie(&app, "alice", "alice-password-123").await;
        let bob_cookie = login_user_cookie(&app, "bob", "bob-password-123").await;

        let alice_me = json_body(
            app.clone()
                .oneshot(
                    Request::get("/api/v1/me")
                        .header(header::COOKIE, &alice_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(alice_me["principal_type"], "user");
        assert_eq!(alice_me["role"], "user");
        assert_eq!(alice_me["username"], "alice");
        assert_eq!(alice_me["guardrails"]["max_total_memory_mb"], 384);
        assert_eq!(alice_me["gateway"]["base_domain"], "apps.example.test");

        for admin_req in [
            Request::get("/api/v1/users")
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .unwrap(),
            Request::get("/api/v1/gateway")
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .unwrap(),
            Request::get("/api/v1/routes")
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .unwrap(),
            Request::get("/api/v1/activity")
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .unwrap(),
            Request::post("/api/v1/nodes")
                .header(header::COOKIE, &alice_cookie)
                .header("X-Berth-Csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "rogue-node", "region": "us" }).to_string(),
                ))
                .unwrap(),
        ] {
            let r = app.clone().oneshot(admin_req).await.unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN);
        }

        let alice_nodes = json_body(
            app.clone()
                .oneshot(
                    Request::get("/api/v1/nodes")
                        .header(header::COOKIE, &alice_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(alice_nodes.as_array().unwrap().len(), 1);
        assert_eq!(alice_nodes[0]["name"], "node-a");

        // Bob deploys `bob-app` on `node-b` first so we can verify Alice cannot share/access it.
        let bob_dep = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/bob-app/deploy")
                    .header(header::COOKIE, &bob_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "ghcr.io/org/bob:v1", "manifest": { "memory_mb": 128 } })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bob_dep.status(), StatusCode::OK);
        let bob_app_view = ndjson_done_app(bob_dep).await;
        assert_eq!(bob_app_view["owner_username"], "bob");
        assert_eq!(bob_app_view["node_name"], "node-b");

        // 4. Alice CANNOT escalate guardrails, nodes, or shared_apps when minting Harness Keys.
        for (bad_payload, expected_status) in [
            (
                json!({
                    "name": "too-big-mem",
                    "access": "full",
                    "allowed_nodes": ["node-a"],
                    "guardrails": {
                        "max_apps": 2, "max_memory_mb": 512, "max_total_memory_mb": 512,
                        "max_cpus": 1.0, "max_pids": 128,
                        "allow_public_ports": false, "allow_egress": false,
                        "allow_persistent_data": false, "require_readonly_rootfs": true
                    }
                }),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({
                    "name": "egress-escalate",
                    "access": "full",
                    "allowed_nodes": ["node-a"],
                    "guardrails": {
                        "max_apps": 1, "max_memory_mb": 256, "max_total_memory_mb": 256,
                        "max_cpus": 0.5, "max_pids": 128,
                        "allow_public_ports": false, "allow_egress": true,
                        "allow_persistent_data": false, "require_readonly_rootfs": true
                    }
                }),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({
                    "name": "writable-rootfs-escalate",
                    "access": "full",
                    "allowed_nodes": ["node-a"],
                    "guardrails": {
                        "max_apps": 1, "max_memory_mb": 256, "max_total_memory_mb": 256,
                        "max_cpus": 0.5, "max_pids": 128,
                        "allow_public_ports": false, "allow_egress": false,
                        "allow_persistent_data": false, "require_readonly_rootfs": false
                    }
                }),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({
                    "name": "widen-all-nodes",
                    "access": "full",
                    "allowed_nodes": [],
                    "guardrails": {
                        "max_apps": 1, "max_memory_mb": 256, "max_total_memory_mb": 256,
                        "max_cpus": 0.5, "max_pids": 128,
                        "allow_public_ports": false, "allow_egress": false,
                        "allow_persistent_data": false, "require_readonly_rootfs": true
                    }
                }),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({
                    "name": "wrong-node",
                    "access": "full",
                    "allowed_nodes": ["node-b"],
                    "guardrails": {
                        "max_apps": 1, "max_memory_mb": 256, "max_total_memory_mb": 256,
                        "max_cpus": 0.5, "max_pids": 128,
                        "allow_public_ports": false, "allow_egress": false,
                        "allow_persistent_data": false, "require_readonly_rootfs": true
                    }
                }),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({
                    "name": "steal-bob-app",
                    "access": "full",
                    "allowed_nodes": ["node-a"],
                    "shared_apps": ["bob-app"],
                    "guardrails": {
                        "max_apps": 1, "max_memory_mb": 256, "max_total_memory_mb": 256,
                        "max_cpus": 0.5, "max_pids": 128,
                        "allow_public_ports": false, "allow_egress": false,
                        "allow_persistent_data": false, "require_readonly_rootfs": true
                    }
                }),
                StatusCode::FORBIDDEN,
            ),
        ] {
            let r = app
                .clone()
                .oneshot(
                    Request::post("/api/v1/agents")
                        .header(header::COOKIE, &alice_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(bad_payload.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), expected_status, "payload={bad_payload}");
        }

        // 5. Alice mints TWO Harness Keys (k1, k2) within her ceiling; cumulative User quota is enforced across BOTH!
        let mut alice_keys = Vec::new();
        for key_name in ["alice-k1", "alice-k2"] {
            let kr = app
                .clone()
                .oneshot(
                    Request::post("/api/v1/agents")
                        .header(header::COOKIE, &alice_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "name": key_name,
                                "access": "full",
                                "allowed_nodes": ["node-a"],
                                "guardrails": {
                                    "max_apps": 2,
                                    "max_memory_mb": 256,
                                    "max_total_memory_mb": 384,
                                    "max_cpus": 1.0,
                                    "max_pids": 128,
                                    "allow_public_ports": false,
                                    "allow_egress": false,
                                    "allow_persistent_data": false,
                                    "require_readonly_rootfs": true
                                }
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(kr.status(), StatusCode::CREATED);
            let kj = json_body(kr).await;
            assert_eq!(kj["agent"]["owner_username"], "alice");
            alice_keys.push((
                kj["agent"]["id"].as_str().unwrap().to_string(),
                format!("Bearer {}", kj["plaintext"].as_str().unwrap()),
            ));
        }
        let (k1_id, k1_bearer) = &alice_keys[0];
        let (k2_id, k2_bearer) = &alice_keys[1];

        // k1 deploys alice-app-1 (256 MB) -> succeeds.
        let d1 = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/alice-app-1/deploy")
                    .header(header::AUTHORIZATION, k1_bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "ghcr.io/org/a:1", "manifest": { "memory_mb": 256 } })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(d1.status(), StatusCode::OK);
        assert_eq!(ndjson_done_app(d1).await["owner_username"], "alice");

        // k2 tries to deploy alice-app-2 (256 MB): 256 + 256 = 512 > 384 User ceiling -> 403!
        let d2_over = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/alice-app-2/deploy")
                    .header(header::AUTHORIZATION, k2_bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "ghcr.io/org/a:2", "manifest": { "memory_mb": 256 } })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(d2_over.status(), StatusCode::FORBIDDEN);

        // k2 deploys alice-app-2 (128 MB): 256 + 128 = 384 <= 384 -> succeeds!
        let d2_ok = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/alice-app-2/deploy")
                    .header(header::AUTHORIZATION, k2_bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "ghcr.io/org/a:2", "manifest": { "memory_mb": 128 } })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(d2_ok.status(), StatusCode::OK);
        let _ = ndjson_done_app(d2_ok).await;

        // Alice via Web Session tries to deploy 3rd app -> 403 (max_apps=2 reached cumulatively)!
        let d3_over = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/alice-app-3/deploy")
                    .header(header::COOKIE, &alice_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "image": "ghcr.io/org/a:3", "manifest": { "memory_mb": 32 } })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(d3_over.status(), StatusCode::FORBIDDEN);

        // Alice can share her OWN app (`alice-app-1`) with k2.
        let share_own = app
            .clone()
            .oneshot(
                Request::put(format!("/api/v1/agents/{k2_id}"))
                    .header(header::COOKIE, &alice_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "alice-k2",
                            "access": "full",
                            "allowed_nodes": ["node-a"],
                            "shared_apps": ["alice-app-1"],
                            "guardrails": {
                                "max_apps": 2, "max_memory_mb": 256, "max_total_memory_mb": 384,
                                "max_cpus": 1.0, "max_pids": 128,
                                "allow_public_ports": false, "allow_egress": false,
                                "allow_persistent_data": false, "require_readonly_rootfs": true
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(share_own.status(), StatusCode::NO_CONTENT);

        // 6. Strict cross-user isolation for Apps, Keys, and Local Images; Admin sees everything.
        let alice_apps = json_body(
            app.clone()
                .oneshot(
                    Request::get("/api/v1/apps")
                        .header(header::COOKIE, &alice_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(alice_apps.as_array().unwrap().len(), 2);
        assert!(alice_apps
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["owner_username"] == "alice"));

        assert_eq!(
            app.clone()
                .oneshot(
                    Request::get("/api/v1/apps/bob-app")
                        .header(header::COOKIE, &alice_cookie)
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
                    Request::delete("/api/v1/apps/bob-app")
                        .header(header::COOKIE, &alice_cookie)
                        .header("X-Berth-Csrf", "1")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        let bob_keys = json_body(
            app.clone()
                .oneshot(
                    Request::get("/api/v1/agents")
                        .header(header::COOKIE, &bob_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert!(bob_keys.as_array().unwrap().is_empty());
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::get(format!("/api/v1/agents/{k1_id}/token"))
                        .header(header::COOKIE, &bob_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        let admin_apps = json_body(
            app.clone()
                .oneshot(
                    Request::get("/api/v1/apps")
                        .header(header::COOKIE, &admin_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(admin_apps.as_array().unwrap().len(), 3);
        let admin_agents = json_body(
            app.clone()
                .oneshot(
                    Request::get("/api/v1/agents")
                        .header(header::COOKIE, &admin_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(admin_agents.as_array().unwrap().len(), 2);

        // Local image PoP isolation between Alice (k1) and Bob (UserSession).
        let raw_layer = vec![b'a'; 4096];
        let diff_id = sha256_prefixed(&raw_layer);
        let gz_layer = gzip_bytes(&raw_layer);
        let layer_digest = sha256_prefixed(&gz_layer);
        let cfg = make_oci_config("linux", "amd64", &[&diff_id]);
        let cfg_digest = sha256_prefixed(&cfg);
        assert_eq!(
            upload_blob_via_api(&app, k1_bearer, BlobKind::Config, &cfg, 64 * 1024)
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            upload_blob_via_api(&app, k1_bearer, BlobKind::Layer, &gz_layer, 64 * 1024)
                .await
                .0,
            StatusCode::OK
        );
        let alice_manifest = app
            .clone()
            .oneshot(
                Request::post("/api/v1/images/manifests")
                    .header(header::AUTHORIZATION, k1_bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "alice-img",
                            "config_digest": cfg_digest,
                            "layers": [layer_digest]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(alice_manifest.status(), StatusCode::CREATED);
        let alice_img_ref = json_body(alice_manifest).await["image_ref"]
            .as_str()
            .unwrap()
            .to_string();

        // Bob sees Alice's blob as missing and gets 403 deploying Alice's berth:// ref!
        let bob_check = json_body(
            app.clone()
                .oneshot(
                    Request::post("/api/v1/images/blobs/check")
                        .header(header::COOKIE, &bob_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(json!({ "digests": [layer_digest] }).to_string()))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert!(bob_check["present"].as_array().unwrap().is_empty());
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::post("/api/v1/apps/bob-steal/deploy")
                        .header(header::COOKIE, &bob_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(json!({ "image": alice_img_ref }).to_string()))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        // 7. Live Admin ceiling tightening: disjoint allowed_nodes never collapses to wildcard []!
        let tighten = app
            .clone()
            .oneshot(
                Request::patch(format!("/api/v1/users/{alice_id}"))
                    .header(header::COOKIE, &admin_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "allowed_nodes": ["node-b"] }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tighten.status(), StatusCode::OK);
        let k1_me_disjoint = json_body(
            app.clone()
                .oneshot(
                    Request::get("/api/v1/me")
                        .header(header::AUTHORIZATION, k1_bearer)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(k1_me_disjoint["allowed_nodes"], json!(["(none)"]));
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::get("/api/v1/apps/alice-app-1")
                        .header(header::AUTHORIZATION, k1_bearer)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        // 8. Disabling Alice immediately revokes her Web Session, blocks her Harness Keys, and blocks login!
        let disable_alice = app
            .clone()
            .oneshot(
                Request::patch(format!("/api/v1/users/{alice_id}"))
                    .header(header::COOKIE, &admin_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "disabled": true }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disable_alice.status(), StatusCode::OK);
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::get("/api/v1/me")
                        .header(header::COOKIE, &alice_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::get("/api/v1/me")
                        .header(header::AUTHORIZATION, k1_bearer)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::post("/api/v1/auth/login")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "username": "alice", "password": "alice-password-123" })
                                .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );

        // 9. Deleting Alice blocked while apps exist (409); succeeds (204) after Admin removes her apps;
        //    Admin cannot disable/delete self (400).
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::delete(format!("/api/v1/users/{alice_id}"))
                        .header(header::COOKIE, &admin_cookie)
                        .header("X-Berth-Csrf", "1")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::CONFLICT
        );
        for name in ["alice-app-1", "alice-app-2"] {
            assert_eq!(
                app.clone()
                    .oneshot(
                        Request::delete(format!("/api/v1/apps/{name}"))
                            .header(header::COOKIE, &admin_cookie)
                            .header("X-Berth-Csrf", "1")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .status(),
                StatusCode::NO_CONTENT
            );
        }
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::delete(format!("/api/v1/users/{alice_id}"))
                        .header(header::COOKIE, &admin_cookie)
                        .header("X-Berth-Csrf", "1")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );
        assert!(!store
            .owner_has_blob(&layer_digest, &format!("key:{k1_id}"))
            .unwrap());

        assert_eq!(
            app.clone()
                .oneshot(
                    Request::patch(format!("/api/v1/users/{admin_id}"))
                        .header(header::COOKIE, &admin_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(json!({ "disabled": true }).to_string()))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            app.oneshot(
                Request::delete(format!("/api/v1/users/{admin_id}"))
                    .header(header::COOKIE, &admin_cookie)
                    .header("X-Berth-Csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
            StatusCode::BAD_REQUEST
        );

        hub.kick(&node_a.id).await;
        hub.kick(&node_b.id).await;
        for w in workers {
            w.abort();
        }
        let _ = std::fs::remove_dir_all(&blobs_dir);
    }

    #[tokio::test]
    async fn wave2c_node_drain_skips_auto_select_and_rejects_explicit_and_redeploy_with_409() {
        let store = Store::open_in_memory(MasterKey::from_bytes([122u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let base = validate_base_domain("apps.example.test").unwrap();
        store
            .update_gateway_settings(Some(&base), "203.0.113.10", "https", 0, 29100, 29110)
            .unwrap();
        let (node_drain, _) = store.create_node("node-drain", "sg").unwrap();
        let (node_active, _) = store.create_node("node-active", "eu").unwrap();

        let make_caps = |accepting_deploys: bool| NodeCapabilities {
            docker_version: "27.0".into(),
            configured_runtime: "runsc".into(),
            gvisor_available: true,
            runtime_enforced_sandbox: true,
            accepting_deploys,
            os: "linux".into(),
            arch: "amd64".into(),
            total_memory_mb: 4096,
            used_memory_mb: 512,
            cpu_cores: 4,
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

        let app = build_hub_router(test_state(store.clone(), hub.clone(), Vec::new()));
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
    async fn cold_review_medium1_gc_toctou_manifest_commit_and_deploy_pin_return_409() {
        let store = Store::open_in_memory(MasterKey::from_bytes([123u8; 32])).unwrap();
        let admin = store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let base = validate_base_domain("apps.example.test").unwrap();
        store
            .update_gateway_settings(Some(&base), "203.0.113.10", "https", 0, 29120, 29130)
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
                    os: "linux".into(),
                    arch: "amd64".into(),
                    total_memory_mb: 4096,
                    used_memory_mb: 512,
                    cpu_cores: 4,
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
                &admin.id,
                &admin.username,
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
            Vec::new(),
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
    async fn cold_review_medium2_atomic_upload_admission_user_cumulative_caps_and_fallback_lru() {
        let store = Store::open_in_memory(MasterKey::from_bytes([124u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let user_pw = crate::crypto::hash_password("alice-password-123").unwrap();
        let alice = store
            .create_user(
                "alice",
                &user_pw,
                berth_common::UserRole::User,
                &AgentGuardrails::default(),
                &[],
            )
            .unwrap();
        let (_, k1_tok) = store
            .create_agent_key(
                &alice.id,
                &alice.username,
                "alice-k1",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let (_, k2_tok) = store
            .create_agent_key(
                &alice.id,
                &alice.username,
                "alice-k2",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let b_k1 = format!("Bearer {k1_tok}");
        let b_k2 = format!("Bearer {k2_tok}");

        // Tiny 4 KiB cache budget to exercise fallback eviction of uncommitted blobs.
        let blobs_dir =
            std::env::temp_dir().join(format!("berth-hub-m2-{}", uuid::Uuid::new_v4().simple()));
        let state = test_state_with_cache(
            store.clone(),
            NodeHub::new(),
            Vec::new(),
            blobs_dir.clone(),
            4 * 1024,
        );
        let app = build_hub_router(state.clone());

        // 1. Cumulative per-User upload session cap (MAX_OWNER_UPLOAD_SESSIONS = 4):
        //    k1 opens 3 concurrent sessions, k2 opens 1 (=4 total for alice), then k2's 5th is rejected 429!
        let mut opened_ids: Vec<(String, String)> = Vec::new();
        for i in 0..4 {
            let auth = if i < 3 { &b_k1 } else { &b_k2 };
            let fake_d = sha256_prefixed(format!("pending-session-{i}").as_bytes());
            let r = app
                .clone()
                .oneshot(
                    Request::post("/api/v1/images/uploads")
                        .header(header::AUTHORIZATION, auth)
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
            let uid = json_body(r).await["upload_id"]
                .as_str()
                .unwrap()
                .to_string();
            opened_ids.push((auth.clone(), uid));
        }

        let fifth = app
            .clone()
            .oneshot(
                Request::post("/api/v1/images/uploads")
                    .header(header::AUTHORIZATION, &b_k2)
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
        assert_eq!(
            fifth.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "second key of same non-admin user must share cumulative MAX_OWNER_UPLOAD_SESSIONS=4"
        );

        // Verify RAII rollback on ReservedUploadSlot when dropped without activate().
        for (auth, uid) in opened_ids {
            let del = app
                .clone()
                .oneshot(
                    Request::delete(format!("/api/v1/images/uploads/{uid}"))
                        .header(header::AUTHORIZATION, auth)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(del.status(), StatusCode::NO_CONTENT);
        }
        {
            let reserved = state
                .upload_sessions
                .try_reserve_slot(
                    crate::state::UploadReserveRequest {
                        upload_id: "rollback-slot".into(),
                        owner_key_id: "key:temp",
                        owner_user_id: &alice.id,
                        cumulative_by_user: true,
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
            assert!(
                state.upload_sessions.get("rollback-slot").is_none(),
                "dropping ReservedUploadSlot before activate() must roll back slot"
            );
        }

        // 2. Fallback eviction over uncommitted blobs within 600s grace window:
        //    Upload two ~2.2 KiB uncommitted blobs via k1 (filling the 4 KiB cache), then upload
        //    a third ~2.2 KiB blob via k2 — fallback LRU MUST evict k1's oldest uncommitted blob
        //    instead of locking out k2 with 507 Insufficient Storage!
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
        assert!(blob1.len() > 2000 && blob1.len() < 3500);
        let d1 = sha256_prefixed(&blob1);
        let d3 = sha256_prefixed(&blob3);

        let (st1, _) = upload_blob_via_api(&app, &b_k1, BlobKind::Layer, &blob1, 65536).await;
        assert_eq!(st1, StatusCode::OK);
        // Cumulative user dangling bytes reflects k1's uncommitted blob.
        assert_eq!(
            store.dangling_blob_bytes_for_user(&alice.id).unwrap(),
            blob1.len() as u64
        );
        // PoP isolation still holds: k2 cannot see k1's blob in check_blobs.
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

        // Upload blob2 via k1 (>4 KiB combined -> fallback LRU evicts blob1) and blob3 via k2
        // (must succeed with 200 OK instead of 507!).
        let (st2, _) = upload_blob_via_api(&app, &b_k1, BlobKind::Layer, &blob2, 65536).await;
        assert_eq!(st2, StatusCode::OK);
        let (st3, _) = upload_blob_via_api(&app, &b_k2, BlobKind::Layer, &blob3, 65536).await;
        assert_eq!(
            st3,
            StatusCode::OK,
            "fallback eviction over oldest uncommitted blobs must prevent 507 cache lockout"
        );
        assert!(store.get_image_blob(&d1).unwrap().is_none());
        assert!(store.get_image_blob(&d3).unwrap().is_some());

        let _ = std::fs::remove_dir_all(&blobs_dir);
    }

    #[tokio::test]
    async fn cold_review_medium3_upload_chunk_rejects_unauth_before_body_read_and_oversize_413() {
        let store = Store::open_in_memory(MasterKey::from_bytes([125u8; 32])).unwrap();
        let admin = store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let (_, tok) = store
            .create_agent_key(
                &admin.id,
                &admin.username,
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
        let state = test_state_with_cache(
            store,
            NodeHub::new(),
            Vec::new(),
            blobs_dir.clone(),
            64 * 1024 * 1024,
        );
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
    async fn cold_review_medium4_and_low4_cumulative_user_public_port_cap_and_wording() {
        let store = Store::open_in_memory(MasterKey::from_bytes([126u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let base = validate_base_domain("apps.example.test").unwrap();
        store
            .update_gateway_settings(Some(&base), "203.0.113.10", "https", 0, 29200, 29399)
            .unwrap();
        let (node, _) = store.create_node("node-ports", "sg").unwrap();
        store
            .update_node_heartbeat(
                &node.id,
                &NodeCapabilities {
                    docker_version: "27.0".into(),
                    configured_runtime: "runsc".into(),
                    gvisor_available: true,
                    runtime_enforced_sandbox: true,
                    accepting_deploys: true,
                    os: "linux".into(),
                    arch: "amd64".into(),
                    total_memory_mb: 8192,
                    used_memory_mb: 512,
                    cpu_cores: 4,
                    allowed_images: DEFAULT_ALLOWED_IMAGES
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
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
                    let outcome = match *command {
                        NodeCommand::Deploy { spec, .. } => NodeCommandResult::Deployed {
                            image_tag: format!("berth/{}:{}", spec.app_name, spec.release_id),
                            container_ip: "172.18.0.120".into(),
                            health_ms: 2,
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

        let app = build_hub_router(test_state(store.clone(), hub.clone(), Vec::new()));

        // 1. Low #4 wording test: restricted non-admin UserSession must see "Your account",
        //    never "This agent key", across all guardrail errors.
        let strict_pw = crate::crypto::hash_password("strict-user-pass-123").unwrap();
        store
            .create_user(
                "strictuser",
                &strict_pw,
                berth_common::UserRole::User,
                &AgentGuardrails {
                    max_apps: 5,
                    max_memory_mb: 256,
                    max_total_memory_mb: 1024,
                    max_cpus: 1.0,
                    max_pids: 256,
                    allow_public_ports: false,
                    allow_egress: false,
                    allow_persistent_data: false,
                    require_readonly_rootfs: true,
                },
                &[],
            )
            .unwrap();
        let strict_cookie = login_cookie_for(&app, "strictuser", "strict-user-pass-123").await;
        for manifest_body in [
            json!({ "image": "ghcr.io/org/svc:v1", "manifest": { "readonly_rootfs": false } }),
            json!({ "image": "ghcr.io/org/svc:v1", "manifest": { "egress_disabled": false } }),
            json!({ "image": "ghcr.io/org/svc:v1", "manifest": { "persistent_data": true } }),
            json!({ "image": "ghcr.io/org/svc:v1", "manifest": { "routes": [{ "protocol": "tcp", "container_port": 9000 }] } }),
        ] {
            let r = app
                .clone()
                .oneshot(
                    Request::post("/api/v1/apps/strict-app/deploy")
                        .header(header::COOKIE, &strict_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(manifest_body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN);
            let msg = json_body(r).await["error"].as_str().unwrap().to_string();
            assert!(
                !msg.to_ascii_lowercase().contains("agent key"),
                "UserSession guardrail error must not say 'agent key', got: {msg}"
            );
            assert!(
                msg.to_ascii_lowercase().contains("your account"),
                "UserSession guardrail error should say 'your account', got: {msg}"
            );
        }

        // 2. Medium #4: non-admin User with allow_public_ports=true cannot exceed 32 cumulative
        //    public ports via direct UserSession OR across multiple Harness Keys.
        let ports_pw = crate::crypto::hash_password("port-user-pass-123").unwrap();
        let port_guardrails = AgentGuardrails {
            max_apps: 10,
            max_memory_mb: 256,
            max_total_memory_mb: 2048,
            max_cpus: 1.0,
            max_pids: 256,
            allow_public_ports: true,
            allow_egress: false,
            allow_persistent_data: false,
            require_readonly_rootfs: true,
        };
        let port_user = store
            .create_user(
                "portuser",
                &ports_pw,
                berth_common::UserRole::User,
                &port_guardrails,
                &[],
            )
            .unwrap();
        let port_cookie = login_cookie_for(&app, "portuser", "port-user-pass-123").await;
        let tcp_routes = |count: u16| -> Vec<serde_json::Value> {
            (0..count)
                .map(|i| json!({ "protocol": "tcp", "container_port": 7000 + i }))
                .collect()
        };

        // Direct UserSession deploys uapp-1 (16 ports) + uapp-2 (16 ports) = 32 (ALLOWED).
        for name in ["uapp-1", "uapp-2"] {
            let r = app
                .clone()
                .oneshot(
                    Request::post(format!("/api/v1/apps/{name}/deploy"))
                        .header(header::COOKIE, &port_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "image": "ghcr.io/org/svc:v1",
                                "manifest": { "routes": tcp_routes(16) }
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            let _ = ndjson_done_app(r).await;
        }
        // 3rd app via UserSession requesting 1 more port (=33 > 32) -> 403 Forbidden!
        let uapp3 = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/uapp-3/deploy")
                    .header(header::COOKIE, &port_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "image": "ghcr.io/org/svc:v1",
                            "manifest": { "routes": tcp_routes(1) }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(uapp3.status(), StatusCode::FORBIDDEN);
        assert!(json_body(uapp3).await["error"]
            .as_str()
            .unwrap()
            .contains("User public port limit exceeded"));

        // Delete uapp-2 (back to 16 ports), mint two Harness Keys k1 & k2:
        // k1 deploys 16 ports (=32 total across user's session + key), then k2 requesting 1 port
        // (=33 > 32) MUST be rejected with 403 even though k2 itself has 0 ports!
        let del = app
            .clone()
            .oneshot(
                Request::delete("/api/v1/apps/uapp-2")
                    .header(header::COOKIE, &port_cookie)
                    .header("X-Berth-Csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del.status(), StatusCode::NO_CONTENT);

        let (_, k1_tok) = store
            .create_agent_key(
                &port_user.id,
                &port_user.username,
                "port-k1",
                AccessLevel::Full,
                &[],
                &[],
                &port_guardrails,
                None,
            )
            .unwrap();
        let (_, k2_tok) = store
            .create_agent_key(
                &port_user.id,
                &port_user.username,
                "port-k2",
                AccessLevel::Full,
                &[],
                &[],
                &port_guardrails,
                None,
            )
            .unwrap();

        let k1_dep = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/kapp-1/deploy")
                    .header(header::AUTHORIZATION, format!("Bearer {k1_tok}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "image": "ghcr.io/org/svc:v1",
                            "manifest": { "routes": tcp_routes(16) }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(k1_dep.status(), StatusCode::OK);
        let _ = ndjson_done_app(k1_dep).await;

        let k2_dep = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/kapp-2/deploy")
                    .header(header::AUTHORIZATION, format!("Bearer {k2_tok}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "image": "ghcr.io/org/svc:v1",
                            "manifest": { "routes": tcp_routes(1) }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(k2_dep.status(), StatusCode::FORBIDDEN);
        assert!(json_body(k2_dep).await["error"]
            .as_str()
            .unwrap()
            .contains("User public port limit exceeded"));

        // 3. Hub Admin session remains exempt from the 32-port ceiling (33 ports allowed).
        let admin_cookie = login_cookie(&app, "owner-password-123").await;
        for (idx, count) in [(1, 16u16), (2, 16u16), (3, 1u16)] {
            let r = app
                .clone()
                .oneshot(
                    Request::post(format!("/api/v1/apps/adm-p-{idx}/deploy"))
                        .header(header::COOKIE, &admin_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "image": "ghcr.io/org/svc:v1",
                                "manifest": { "routes": tcp_routes(count) }
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            let _ = ndjson_done_app(r).await;
        }

        hub.kick(&node.id).await;
        worker.abort();
    }

    #[tokio::test]
    async fn cold_review2_medium5_live_node_id_reverify_handles_rename_and_blocks_rename_swap() {
        let store = Store::open_in_memory(MasterKey::from_bytes([127u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let base = validate_base_domain("apps.example.test").unwrap();
        store
            .update_gateway_settings(Some(&base), "203.0.113.10", "https", 0, 29400, 29450)
            .unwrap();
        let (node1, _) = store.create_node("srv-a", "sg").unwrap();
        let (node2, _) = store.create_node("srv-b", "eu").unwrap();
        let caps = NodeCapabilities {
            docker_version: "27.0".into(),
            configured_runtime: "runsc".into(),
            gvisor_available: true,
            runtime_enforced_sandbox: true,
            accepting_deploys: true,
            os: "linux".into(),
            arch: "amd64".into(),
            total_memory_mb: 4096,
            used_memory_mb: 512,
            cpu_cores: 4,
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

        let app = build_hub_router(test_state(store.clone(), hub.clone(), Vec::new()));
        let admin_cookie = login_cookie(&app, "owner-password-123").await;

        let alice_pw = crate::crypto::hash_password("alice-rename-pass-123").unwrap();
        let alice = store
            .create_user(
                "alice",
                &alice_pw,
                berth_common::UserRole::User,
                &AgentGuardrails::default(),
                &["srv-a".to_string()],
            )
            .unwrap();
        let (alice_key, alice_tok) = store
            .create_agent_key(
                &alice.id,
                &alice.username,
                "alice-k",
                AccessLevel::Full,
                &[],
                &["srv-a".to_string()],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let alice_bearer = format!("Bearer {alice_tok}");

        // 1. Legitimate mid-deploy rename (`srv-a` -> `srv-prod`):
        //    Deploy begins targeting node1 (`srv-a`), Admin renames node1 to `srv-prod` while
        //    in-flight -> commit re-verifies against LIVE node name (`srv-prod`) and SUCCEEDS!
        let app_c = app.clone();
        let bearer_c = alice_bearer.clone();
        let dep1_task = tokio::spawn(async move {
            let resp = app_c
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
            assert_eq!(resp.status(), StatusCode::OK);
            ndjson_done_app(resp).await
        });
        deploy_entered.notified().await;
        let rename_res = app
            .clone()
            .oneshot(
                Request::put(format!("/api/v1/nodes/{}", node1.id))
                    .header(header::COOKIE, &admin_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "name": "srv-prod", "region": "sg" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rename_res.status(), StatusCode::NO_CONTENT);
        deploy_release.notify_one();

        let done_app = dep1_task.await.unwrap();
        assert_eq!(done_app["node_name"], "srv-prod");
        let audit = store.list_audit_logs(10).unwrap();
        assert!(
            audit
                .iter()
                .any(|e| e.action == "app.deploy" && e.detail.contains("server=srv-prod")),
            "post-commit audit log must record live renamed node name 'srv-prod'"
        );

        // 2. Rename-swap authorization bypass test (on both deploy and restart):
        //    Deploy begins targeting node1 (`srv-prod`), Admin swaps node1 -> `srv-old` and
        //    node2 -> `srv-prod`, then restricts alice + alice-k to ONLY `srv-prod` (node2).
        //    Commit re-verification resolves node1 by ID -> `srv-old` -> MUST REJECT!
        let app_c2 = app.clone();
        let bearer_c2 = alice_bearer.clone();
        let dep2_task = tokio::spawn(async move {
            let resp = app_c2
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
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            String::from_utf8(bytes.to_vec()).unwrap()
        });
        deploy_entered.notified().await;

        // Swap names: node1 -> srv-old, node2 -> srv-prod.
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::put(format!("/api/v1/nodes/{}", node1.id))
                        .header(header::COOKIE, &admin_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "name": "srv-old", "region": "sg" }).to_string(),
                        ))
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
                    Request::put(format!("/api/v1/nodes/{}", node2.id))
                        .header(header::COOKIE, &admin_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "name": "srv-prod", "region": "eu" }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );
        // Restrict alice and alice-k exclusively to `srv-prod` (now node2, revoking node1/`srv-old`).
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::patch(format!("/api/v1/users/{}", alice.id))
                        .header(header::COOKIE, &admin_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "allowed_nodes": ["srv-prod"] }).to_string(),
                        ))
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
                    Request::put(format!("/api/v1/agents/{}", alice_key.id))
                        .header(header::COOKIE, &admin_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "name": "alice-k",
                                "access": "full",
                                "allowed_nodes": ["srv-prod"],
                                "shared_apps": [],
                                "guardrails": AgentGuardrails::default()
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );
        deploy_release.notify_one();

        let stream_text = dep2_task.await.unwrap();
        assert!(
            stream_text.contains("\"event\":\"error\"") && stream_text.contains("srv-old"),
            "rename-swap deploy must fail closed against live node name 'srv-old', got: {stream_text}"
        );
        assert!(
            store.get_app_by_name("rename-swap").unwrap().is_none(),
            "aborted rename-swap deploy must NOT be committed to DB"
        );

        // 3. Same rename-swap check on `activate_existing_release_locked` (restart):
        //    Re-allow alice on `srv-old` temporarily to start restart on `rename-ok` (pinned to node1),
        //    then revoke `srv-old` while ActivateRelease is in flight -> MUST return 403 Forbidden!
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::patch(format!("/api/v1/users/{}", alice.id))
                        .header(header::COOKIE, &admin_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "allowed_nodes": ["srv-old", "srv-prod"] }).to_string(),
                        ))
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
                    Request::put(format!("/api/v1/agents/{}", alice_key.id))
                        .header(header::COOKIE, &admin_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "name": "alice-k",
                                "access": "full",
                                "allowed_nodes": ["srv-old", "srv-prod"],
                                "shared_apps": [],
                                "guardrails": AgentGuardrails::default()
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );

        let app_c3 = app.clone();
        let bearer_c3 = alice_bearer.clone();
        let restart_task = tokio::spawn(async move {
            app_c3
                .oneshot(
                    Request::post("/api/v1/apps/rename-ok/restart")
                        .header(header::AUTHORIZATION, bearer_c3)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
        });
        deploy_entered.notified().await;
        // Rename node1 `srv-old` -> `srv-revoked` and revoke access mid-restart.
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::put(format!("/api/v1/nodes/{}", node1.id))
                        .header(header::COOKIE, &admin_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "name": "srv-revoked", "region": "sg" }).to_string(),
                        ))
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
                    Request::patch(format!("/api/v1/users/{}", alice.id))
                        .header(header::COOKIE, &admin_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "allowed_nodes": ["srv-prod"] }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        deploy_release.notify_one();

        let restart_resp = restart_task.await.unwrap();
        assert_eq!(restart_resp.status(), StatusCode::FORBIDDEN);
        assert!(json_body(restart_resp).await["error"]
            .as_str()
            .unwrap()
            .contains("srv-revoked"));

        hub.kick(&node1.id).await;
        hub.kick(&node2.id).await;
        w1.abort();
        w2.abort();
    }

    #[tokio::test]
    async fn cold_review3_medium1_tightened_total_memory_rejects_restart_and_env_without_takedown()
    {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let store = Store::open_in_memory(MasterKey::from_bytes([128u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let base = validate_base_domain("apps.example.test").unwrap();
        store
            .update_gateway_settings(Some(&base), "203.0.113.10", "https", 0, 29460, 29470)
            .unwrap();
        let (node, _) = store.create_node("srv-mem", "sg").unwrap();
        store
            .update_node_heartbeat(
                &node.id,
                &NodeCapabilities {
                    docker_version: "27.0".into(),
                    configured_runtime: "runsc".into(),
                    gvisor_available: true,
                    runtime_enforced_sandbox: true,
                    accepting_deploys: true,
                    os: "linux".into(),
                    arch: "amd64".into(),
                    total_memory_mb: 4096,
                    used_memory_mb: 512,
                    cpu_cores: 4,
                    allowed_images: DEFAULT_ALLOWED_IMAGES
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                    max_image_size_mb: 2048,
                },
            )
            .unwrap();

        let hub = NodeHub::new();
        let activate_calls = Arc::new(AtomicUsize::new(0));
        let activate_calls_w = activate_calls.clone();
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
                            container_ip: "172.18.0.140".into(),
                            health_ms: 3,
                            pruned_image_tags: Vec::new(),
                        },
                        NodeCommand::ActivateRelease { image_tag, .. } => {
                            activate_calls_w.fetch_add(1, Ordering::SeqCst);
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

        let app = build_hub_router(test_state(store.clone(), hub.clone(), Vec::new()));
        let admin_cookie = login_cookie(&app, "owner-password-123").await;
        let alice_pw = crate::crypto::hash_password("alice-mem-pass-123").unwrap();
        let initial_g = AgentGuardrails {
            max_apps: 5,
            max_memory_mb: 256,
            max_total_memory_mb: 512,
            max_cpus: 1.0,
            max_pids: 256,
            allow_public_ports: false,
            allow_egress: false,
            allow_persistent_data: false,
            require_readonly_rootfs: true,
        };
        let alice = store
            .create_user(
                "alice",
                &alice_pw,
                berth_common::UserRole::User,
                &initial_g,
                &[],
            )
            .unwrap();
        let alice_cookie = login_cookie_for(&app, "alice", "alice-mem-pass-123").await;
        let (_, alice_tok) = store
            .create_agent_key(
                &alice.id,
                &alice.username,
                "alice-mem-k",
                AccessLevel::Full,
                &[],
                &[],
                &initial_g,
                None,
            )
            .unwrap();
        let alice_bearer = format!("Bearer {alice_tok}");

        // Deploy two healthy 256 MB apps (total = 512 MB).
        for name in ["mem-app-1", "mem-app-2"] {
            let r = app
                .clone()
                .oneshot(
                    Request::post(format!("/api/v1/apps/{name}/deploy"))
                        .header(header::AUTHORIZATION, &alice_bearer)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "image": "ghcr.io/org/svc:v1",
                                "manifest": { "memory_mb": 256 }
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            let _ = ndjson_done_app(r).await;
        }
        // Seed an env var while within quota.
        let seed_env = app
            .clone()
            .oneshot(
                Request::put("/api/v1/apps/mem-app-1/env")
                    .header(header::AUTHORIZATION, &alice_bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "set": { "EXISTING": "keep" }, "restart": false }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(seed_env.status(), StatusCode::OK);

        // Admin lowers Alice's total memory pool from 512 MB to 384 MB (below running 512 MB!).
        let mut tightened_g = initial_g.clone();
        tightened_g.max_total_memory_mb = 384;
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::patch(format!("/api/v1/users/{}", alice.id))
                        .header(header::COOKIE, &admin_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(json!({ "guardrails": tightened_g }).to_string()))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // 1. Restart via both AgentKey and UserSession MUST reject with 403 BEFORE touching node.
        for use_cookie in [false, true] {
            let mut req_builder = Request::post("/api/v1/apps/mem-app-1/restart");
            if use_cookie {
                req_builder = req_builder
                    .header(header::COOKIE, &alice_cookie)
                    .header("X-Berth-Csrf", "1");
            } else {
                req_builder = req_builder.header(header::AUTHORIZATION, &alice_bearer);
            }
            let r = app
                .clone()
                .oneshot(req_builder.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN);
            assert!(json_body(r).await["error"]
                .as_str()
                .unwrap()
                .to_ascii_lowercase()
                .contains("total memory limit"));
        }

        // 2. Env set (restart: true) and env unset (restart: true) MUST reject with 403 BEFORE
        //    mutating `app_env` or sending ActivateRelease.
        let env_set_res = app
            .clone()
            .oneshot(
                Request::put("/api/v1/apps/mem-app-1/env")
                    .header(header::COOKIE, &alice_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "set": { "SHOULD_NOT_SAVE": "1" }, "restart": true }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(env_set_res.status(), StatusCode::FORBIDDEN);

        let env_unset_res = app
            .clone()
            .oneshot(
                Request::delete("/api/v1/apps/mem-app-1/env")
                    .header(header::AUTHORIZATION, &alice_bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "keys": ["EXISTING"], "restart": true }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(env_unset_res.status(), StatusCode::FORBIDDEN);

        // Verify live app remained running, ZERO ActivateRelease calls were sent, and app_env is untouched!
        assert_eq!(
            activate_calls.load(Ordering::SeqCst),
            0,
            "node must NOT receive ActivateRelease when aggregate memory guardrail fails"
        );
        let app1 = store.get_app_by_name("mem-app-1").unwrap().unwrap();
        assert_eq!(app1.status, "running");
        let env_keys: Vec<String> = store
            .list_env_entries(&app1.id)
            .unwrap()
            .into_iter()
            .map(|e| e.key)
            .collect();
        assert_eq!(env_keys, vec!["EXISTING".to_string()]);

        hub.kick(&node.id).await;
        worker.abort();
    }

    #[tokio::test]
    async fn cold_review3_medium2_delete_node_prunes_allowlists_and_prevents_name_resurrection() {
        let store = Store::open_in_memory(MasterKey::from_bytes([129u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let base = validate_base_domain("apps.example.test").unwrap();
        store
            .update_gateway_settings(Some(&base), "203.0.113.10", "https", 0, 29480, 29490)
            .unwrap();

        let (srv1, _) = store.create_node("srv-1", "sg").unwrap();
        let (srv2, _) = store.create_node("srv-2", "eu").unwrap();
        let (_srv3, _) = store.create_node("srv-3", "us").unwrap();

        let hub = NodeHub::new();
        let app = build_hub_router(test_state(store.clone(), hub.clone(), Vec::new()));
        let admin_cookie = login_cookie(&app, "owner-password-123").await;

        let alice_pw = crate::crypto::hash_password("alice-prune-pass-123").unwrap();
        let alice = store
            .create_user(
                "alice",
                &alice_pw,
                berth_common::UserRole::User,
                &AgentGuardrails::default(),
                &["srv-1".to_string(), "srv-2".to_string()],
            )
            .unwrap();
        let (alice_k, _) = store
            .create_agent_key(
                &alice.id,
                &alice.username,
                "alice-k",
                AccessLevel::Full,
                &[],
                &["srv-1".to_string(), "srv-2".to_string()],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();

        let bob_pw = crate::crypto::hash_password("bob-prune-pass-123").unwrap();
        let bob = store
            .create_user(
                "bob",
                &bob_pw,
                berth_common::UserRole::User,
                &AgentGuardrails::default(),
                &["srv-2".to_string()],
            )
            .unwrap();
        let (bob_k, bob_tok) = store
            .create_agent_key(
                &bob.id,
                &bob.username,
                "bob-k",
                AccessLevel::Full,
                &[],
                &["srv-2".to_string()],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();

        let carol_pw = crate::crypto::hash_password("carol-prune-pass-123").unwrap();
        let carol = store
            .create_user(
                "carol",
                &carol_pw,
                berth_common::UserRole::User,
                &AgentGuardrails::default(),
                &[],
            )
            .unwrap();

        let alice_cookie = login_cookie_for(&app, "alice", "alice-prune-pass-123").await;
        let bob_cookie = login_cookie_for(&app, "bob", "bob-prune-pass-123").await;
        let bob_bearer = format!("Bearer {bob_tok}");

        // Delete `srv-2`: must prune alice/alice-k -> ["srv-1"], collapse bob/bob-k -> ["(none)"],
        // and leave carol -> [] (unrestricted).
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::delete(format!("/api/v1/nodes/{}", srv2.id))
                        .header(header::COOKIE, &admin_cookie)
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
                .get_user_by_id(&alice.id)
                .unwrap()
                .unwrap()
                .allowed_nodes,
            vec!["srv-1".to_string()]
        );
        assert_eq!(
            store
                .get_agent_key_by_id(&alice_k.id)
                .unwrap()
                .unwrap()
                .allowed_nodes,
            vec!["srv-1".to_string()]
        );
        assert_eq!(
            store
                .get_user_by_id(&bob.id)
                .unwrap()
                .unwrap()
                .allowed_nodes,
            vec!["(none)".to_string()]
        );
        assert_eq!(
            store
                .get_agent_key_by_id(&bob_k.id)
                .unwrap()
                .unwrap()
                .allowed_nodes,
            vec!["(none)".to_string()]
        );
        assert!(store
            .get_user_by_id(&carol.id)
            .unwrap()
            .unwrap()
            .allowed_nodes
            .is_empty());

        // Alice can immediately mint a new Harness Key on her pruned allowlist `["srv-1"]`!
        let alice_new_k = app
            .clone()
            .oneshot(
                Request::post("/api/v1/agents")
                    .header(header::COOKIE, &alice_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "alice-k2",
                            "access": "full",
                            "allowed_nodes": ["srv-1"],
                            "shared_apps": [],
                            "guardrails": AgentGuardrails::default()
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(alice_new_k.status(), StatusCode::CREATED);

        // Bob (whose allowlist collapsed to `["(none)"]`) gets a clear 403 error trying to mint a key.
        let bob_new_k = app
            .clone()
            .oneshot(
                Request::post("/api/v1/agents")
                    .header(header::COOKIE, &bob_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "bob-k2",
                            "access": "full",
                            "allowed_nodes": ["(none)"],
                            "shared_apps": [],
                            "guardrails": AgentGuardrails::default()
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bob_new_k.status(), StatusCode::FORBIDDEN);
        assert!(json_body(bob_new_k).await["error"]
            .as_str()
            .unwrap()
            .contains("no allowed servers assigned"));

        // Recreate a brand-new server named `srv-2`: Bob and Bob's old key MUST NOT resurrect access!
        let (srv2_new, _) = store.create_node("srv-2", "ap").unwrap();
        assert_ne!(srv2_new.id, srv2.id);

        let bob_nodes = json_body(
            app.clone()
                .oneshot(
                    Request::get("/api/v1/nodes")
                        .header(header::AUTHORIZATION, &bob_bearer)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert!(
            bob_nodes.as_array().unwrap().is_empty(),
            "recreating srv-2 must NOT grant Bob resurrected access"
        );

        let bob_dep = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/bob-resurrect/deploy")
                    .header(header::AUTHORIZATION, &bob_bearer)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "node": "srv-2", "image": "ghcr.io/org/svc:v1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bob_dep.status(), StatusCode::FORBIDDEN);

        let alice_dep_srv2 = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/alice-resurrect/deploy")
                    .header(header::COOKIE, &alice_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "node": "srv-2", "image": "ghcr.io/org/svc:v1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(alice_dep_srv2.status(), StatusCode::FORBIDDEN);

        // Admin can cleanly reassign Bob from `["(none)"]` to `["srv-1"]`.
        let reassign = app
            .clone()
            .oneshot(
                Request::patch(format!("/api/v1/users/{}", bob.id))
                    .header(header::COOKIE, &admin_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "allowed_nodes": [srv1.name] }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reassign.status(), StatusCode::OK);
        assert_eq!(
            store
                .get_user_by_id(&bob.id)
                .unwrap()
                .unwrap()
                .allowed_nodes,
            vec!["srv-1".to_string()]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cold_review4_reserved_none_node_name_and_commit_mutex_serialized_mutations() {
        let store = Store::open_in_memory(MasterKey::from_bytes([131u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let (srv_a, _) = store.create_node("srv-a", "sg").unwrap();
        let (srv_b, _) = store.create_node("srv-b", "eu").unwrap();

        let state = test_state(store.clone(), NodeHub::new(), Vec::new());
        let app = build_hub_router(state.clone());
        let admin_cookie = login_cookie(&app, "owner-password-123").await;

        // 1. Creating or renaming a server to `(none)` / `(NONE)` is rejected with 400 Bad Request.
        for bad_name in ["(none)", "(NONE)", " (None) "] {
            let create_bad = app
                .clone()
                .oneshot(
                    Request::post("/api/v1/nodes")
                        .header(header::COOKIE, &admin_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "name": bad_name, "region": "sg" }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(create_bad.status(), StatusCode::BAD_REQUEST);

            let rename_bad = app
                .clone()
                .oneshot(
                    Request::put(format!("/api/v1/nodes/{}", srv_a.id))
                        .header(header::COOKIE, &admin_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "name": bad_name, "region": "sg" }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(rename_bad.status(), StatusCode::BAD_REQUEST);
        }

        // 2. Concurrent `delete_node` during `create_user`'s Argon2 phase is caught inside
        //    `commit_mutex` (re-validating `allowed_nodes` after Argon2 -> 400 instead of stale node).
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let state_bg = state.clone();
        let store_bg = store.clone();
        let srv_b_id = srv_b.id.clone();
        let holder = std::thread::spawn(move || {
            let _guard = state_bg.commit_mutex.lock().unwrap();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            store_bg.delete_node(&srv_b_id).unwrap();
        });
        locked_rx.recv().unwrap();

        let app_c = app.clone();
        let cookie_c = admin_cookie.clone();
        let create_user_task = tokio::spawn(async move {
            app_c
                .oneshot(
                    Request::post("/api/v1/users")
                        .header(header::COOKIE, cookie_c)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "username": "raced-user",
                                "password": "raced-password-123",
                                "role": "user",
                                "allowed_nodes": ["srv-b"],
                                "guardrails": AgentGuardrails::default()
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        release_tx.send(()).unwrap();
        holder.join().unwrap();

        let raced_resp = create_user_task.await.unwrap();
        assert_eq!(
            raced_resp.status(),
            StatusCode::BAD_REQUEST,
            "create_user must re-validate allowed_nodes inside commit_mutex after Argon2"
        );
        assert!(store.get_user_for_login("raced-user").unwrap().is_none());

        // 3. Exercise all commit_mutex-guarded routes cleanly (zero deadlock).
        let created_u = app
            .clone()
            .oneshot(
                Request::post("/api/v1/users")
                    .header(header::COOKIE, &admin_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "username": "alice",
                            "password": "alice-password-123",
                            "role": "user",
                            "allowed_nodes": ["srv-a"],
                            "guardrails": AgentGuardrails::default()
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(created_u.status(), StatusCode::CREATED);
        let alice_id = json_body(created_u).await["id"]
            .as_str()
            .unwrap()
            .to_string();

        let upd_u = app
            .clone()
            .oneshot(
                Request::patch(format!("/api/v1/users/{alice_id}"))
                    .header(header::COOKIE, &admin_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "allowed_nodes": ["srv-a"],
                            "password": "alice-password-456"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(upd_u.status(), StatusCode::OK);

        let alice_cookie = login_cookie_for(&app, "alice", "alice-password-456").await;
        let created_k = app
            .clone()
            .oneshot(
                Request::post("/api/v1/agents")
                    .header(header::COOKIE, &alice_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "k1",
                            "access": "full",
                            "allowed_nodes": ["srv-a"],
                            "shared_apps": [],
                            "guardrails": AgentGuardrails::default()
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(created_k.status(), StatusCode::CREATED);
        let key_id = json_body(created_k).await["agent"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        assert_eq!(
            app.clone()
                .oneshot(
                    Request::put(format!("/api/v1/agents/{key_id}"))
                        .header(header::COOKIE, &alice_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "name": "k1-upd",
                                "access": "full",
                                "allowed_nodes": ["srv-a"],
                                "shared_apps": [],
                                "guardrails": AgentGuardrails::default()
                            })
                            .to_string(),
                        ))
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
                    Request::post(format!("/api/v1/agents/{key_id}/rotate"))
                        .header(header::COOKIE, &alice_cookie)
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
                    Request::delete(format!("/api/v1/agents/{key_id}"))
                        .header(header::COOKIE, &alice_cookie)
                        .header("X-Berth-Csrf", "1")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );

        let pw_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/auth/password")
                    .header(header::COOKIE, &alice_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "current_password": "alice-password-456",
                            "new_password": "alice-password-789"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pw_resp.status(), StatusCode::NO_CONTENT);
        let fresh_alice_cookie = pw_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        assert_eq!(
            app.clone()
                .oneshot(
                    Request::post("/api/v1/auth/logout")
                        .header(header::COOKIE, &fresh_alice_cookie)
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
            app.oneshot(
                Request::delete(format!("/api/v1/users/{alice_id}"))
                    .header(header::COOKIE, &admin_cookie)
                    .header("X-Berth-Csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
            StatusCode::NO_CONTENT
        );
    }

    #[tokio::test]
    async fn cold_review5_medium1_stop_agent_apps_skips_disallowed_nodes() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let store = Store::open_in_memory(MasterKey::from_bytes([132u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let base = validate_base_domain("apps.example.test").unwrap();
        store
            .update_gateway_settings(Some(&base), "203.0.113.10", "https", 0, 29500, 29520)
            .unwrap();
        let (srv1, _) = store.create_node("srv-stop-1", "sg").unwrap();
        let (srv2, _) = store.create_node("srv-stop-2", "eu").unwrap();
        let caps = NodeCapabilities {
            docker_version: "27.0".into(),
            configured_runtime: "runsc".into(),
            gvisor_available: true,
            runtime_enforced_sandbox: true,
            accepting_deploys: true,
            os: "linux".into(),
            arch: "amd64".into(),
            total_memory_mb: 4096,
            used_memory_mb: 512,
            cpu_cores: 4,
            allowed_images: DEFAULT_ALLOWED_IMAGES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            max_image_size_mb: 2048,
        };
        store.update_node_heartbeat(&srv1.id, &caps).unwrap();
        store.update_node_heartbeat(&srv2.id, &caps).unwrap();

        let hub = NodeHub::new();
        let srv1_stops = Arc::new(AtomicUsize::new(0));
        let srv2_stops = Arc::new(AtomicUsize::new(0));
        let mut workers = Vec::new();
        for (n, stop_cnt) in [(&srv1, srv1_stops.clone()), (&srv2, srv2_stops.clone())] {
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
                                container_ip: "172.18.0.150".into(),
                                health_ms: 3,
                                pruned_image_tags: Vec::new(),
                            },
                            NodeCommand::Stop { .. } => {
                                stop_cnt.fetch_add(1, Ordering::SeqCst);
                                NodeCommandResult::Stopped
                            }
                            _ => NodeCommandResult::Stopped,
                        };
                        if let Some(req) = pending_bg.write().await.remove(&request_id) {
                            let _ = req.result_tx.send(outcome);
                        }
                    }
                }
            }));
        }

        let app = build_hub_router(test_state(store.clone(), hub.clone(), Vec::new()));
        let admin_cookie = login_cookie(&app, "owner-password-123").await;
        let alice_pw = crate::crypto::hash_password("alice-stop-pass-123").unwrap();
        let alice = store
            .create_user(
                "alice",
                &alice_pw,
                berth_common::UserRole::User,
                &AgentGuardrails::default(),
                &["srv-stop-1".to_string(), "srv-stop-2".to_string()],
            )
            .unwrap();
        let (alice_k, alice_tok) = store
            .create_agent_key(
                &alice.id,
                &alice.username,
                "alice-k",
                AccessLevel::Full,
                &[],
                &["srv-stop-1".to_string(), "srv-stop-2".to_string()],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let alice_cookie = login_cookie_for(&app, "alice", "alice-stop-pass-123").await;
        let alice_bearer = format!("Bearer {alice_tok}");

        // Deploy one app on srv-stop-1 and one app on srv-stop-2 via alice-k.
        for (name, target_srv) in [("app-on-1", "srv-stop-1"), ("app-on-2", "srv-stop-2")] {
            let r = app
                .clone()
                .oneshot(
                    Request::post(format!("/api/v1/apps/{name}/deploy"))
                        .header(header::AUTHORIZATION, &alice_bearer)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "node": target_srv, "image": "ghcr.io/org/svc:v1" })
                                .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            let _ = ndjson_done_app(r).await;
        }

        // Admin removes `srv-stop-2` from Alice's `allowed_nodes`.
        assert_eq!(
            app.clone()
                .oneshot(
                    Request::patch(format!("/api/v1/users/{}", alice.id))
                        .header(header::COOKIE, &admin_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "allowed_nodes": ["srv-stop-1"] }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // Alice triggers `POST /api/v1/agents/{id}/stop-apps`: MUST stop ONLY `app-on-1`
        // and MUST NOT stop or disclose `app-on-2` on disallowed `srv-stop-2`!
        let stop_res = app
            .clone()
            .oneshot(
                Request::post(format!("/api/v1/agents/{}/stop-apps", alice_k.id))
                    .header(header::COOKIE, &alice_cookie)
                    .header("X-Berth-Csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stop_res.status(), StatusCode::OK);
        let body = json_body(stop_res).await;
        assert_eq!(body["stopped"], json!(["app-on-1"]));
        assert_eq!(body["failed"], json!([]));
        assert_eq!(srv1_stops.load(Ordering::SeqCst), 1);
        assert_eq!(
            srv2_stops.load(Ordering::SeqCst),
            0,
            "disallowed server must NOT receive NodeCommand::Stop from stop_agent_apps"
        );
        assert_eq!(
            store.get_app_by_name("app-on-1").unwrap().unwrap().status,
            "stopped"
        );
        assert_eq!(
            store.get_app_by_name("app-on-2").unwrap().unwrap().status,
            "running"
        );

        // Admin remains able to stop `app-on-2` via the same endpoint.
        let admin_stop = app
            .oneshot(
                Request::post(format!("/api/v1/agents/{}/stop-apps", alice_k.id))
                    .header(header::COOKIE, &admin_cookie)
                    .header("X-Berth-Csrf", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(admin_stop.status(), StatusCode::OK);
        assert_eq!(json_body(admin_stop).await["stopped"], json!(["app-on-2"]));
        assert_eq!(srv2_stops.load(Ordering::SeqCst), 1);

        hub.kick(&srv1.id).await;
        hub.kick(&srv2.id).await;
        for w in workers {
            w.abort();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cold_review5_medium2_login_and_change_password_reverify_under_commit_mutex() {
        let store = Store::open_in_memory(MasterKey::from_bytes([133u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let orig_pw = "alice-original-123";
        let orig_hash = crate::crypto::hash_password(orig_pw).unwrap();
        let alice = store
            .create_user(
                "alice",
                &orig_hash,
                berth_common::UserRole::User,
                &AgentGuardrails::default(),
                &[],
            )
            .unwrap();

        let state = test_state(store.clone(), NodeHub::new(), Vec::new());
        let app = build_hub_router(state.clone());

        // 1. Login post-Argon2 TOCTOU: Admin disables Alice while login's Argon2 verification runs
        //    -> login acquires commit_mutex, sees disabled account, and rejects with 401 (no cookie!).
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let state_bg = state.clone();
        let store_bg = store.clone();
        let alice_id = alice.id.clone();
        let holder = std::thread::spawn(move || {
            let _guard = state_bg.commit_mutex.lock().unwrap();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            store_bg
                .update_user(&alice_id, None, None, Some(true), None)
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
                            json!({ "username": "alice", "password": orig_pw }).to_string(),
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
        assert_eq!(
            login_resp.status(),
            StatusCode::UNAUTHORIZED,
            "login must reject with 401 if user was disabled during Argon2 verification"
        );
        assert!(login_resp.headers().get(header::SET_COOKIE).is_none());

        // 2. change_password post-Argon2 TOCTOU: Admin resets Alice's password (revoking sessions)
        //    while Alice's change_password Argon2 ops run -> change_password acquires commit_mutex,
        //    sees revoked session + changed hash, returns 401, and Admin's reset password survives!
        store
            .update_user(&alice.id, None, None, Some(false), None)
            .unwrap();
        let alice_cookie = login_cookie_for(&app, "alice", orig_pw).await;
        let admin_reset_pw = "admin-reset-override-999";
        let admin_reset_hash = crate::crypto::hash_password(admin_reset_pw).unwrap();

        let (locked_tx2, locked_rx2) = std::sync::mpsc::channel();
        let (release_tx2, release_rx2) = std::sync::mpsc::channel();
        let state_bg2 = state.clone();
        let store_bg2 = store.clone();
        let alice_id2 = alice.id.clone();
        let holder2 = std::thread::spawn(move || {
            let _guard = state_bg2.commit_mutex.lock().unwrap();
            locked_tx2.send(()).unwrap();
            release_rx2.recv().unwrap();
            store_bg2
                .set_user_password_hash(&alice_id2, &admin_reset_hash)
                .unwrap();
        });
        locked_rx2.recv().unwrap();

        let app_c2 = app.clone();
        let cookie_c2 = alice_cookie.clone();
        let chpw_task = tokio::spawn(async move {
            app_c2
                .oneshot(
                    Request::post("/api/v1/auth/password")
                        .header(header::COOKIE, cookie_c2)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "current_password": orig_pw,
                                "new_password": "attacker-hijack-password-777"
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
        assert_eq!(
            chpw_resp.status(),
            StatusCode::UNAUTHORIZED,
            "change_password must fail closed if session/password changed during Argon2"
        );
        assert!(chpw_resp.headers().get(header::SET_COOKIE).is_none());

        // Prove Admin's reset password survived (NOT overwritten by attacker's in-flight change_password).
        let _verified_cookie = login_cookie_for(&app, "alice", admin_reset_pw).await;
    }

    #[tokio::test]
    async fn cold_review6_medium1_node_ws_upgrade_serialized_against_rotate_and_delete() {
        let store = Store::open_in_memory(MasterKey::from_bytes([134u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let (srv, orig_token) = store.create_node("srv-race", "local").unwrap();
        let orig_hash = crate::crypto::sha256_hex(&orig_token);

        let hub = NodeHub::new();
        let state = test_state(store.clone(), hub.clone(), Vec::new());
        let app = build_hub_router(state.clone());
        let admin_cookie = login_cookie_for(&app, "admin", "owner-password-123").await;

        // 1. Valid token hash registers both control and reverse tunnel under node_lifecycle_mutex.
        let (ctrl_tx1, _ctrl_rx1) = mpsc::unbounded_channel::<ControlToAgent>();
        assert!(
            nodes::register_verified_node_control(&state, &srv, &orig_hash, ctrl_tx1)
                .await
                .is_some()
        );
        let (mux1, _out_rx1) = berth_common::TunnelMux::new(true);
        assert!(
            nodes::register_verified_node_tunnel(&state, &srv, &orig_hash, mux1)
                .await
                .is_some()
        );
        assert!(hub.is_online(&srv.id).await);
        assert!(hub.is_tunnel_connected(&srv.id).await);

        // 2. Rotate node join token: kicks existing sessions and invalidates orig_hash.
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
        assert_eq!(rotate_resp.status(), StatusCode::OK);
        let rotated_token = json_body(rotate_resp).await["join_token"]
            .as_str()
            .unwrap()
            .to_string();
        let rotated_hash = crate::crypto::sha256_hex(&rotated_token);
        assert!(!hub.is_online(&srv.id).await);
        assert!(!hub.is_tunnel_connected(&srv.id).await);

        // 3. In-flight WS upgrades carrying pre-rotation orig_hash must NOT register.
        let (stale_ctrl_tx, _stale_ctrl_rx) = mpsc::unbounded_channel::<ControlToAgent>();
        assert!(
            nodes::register_verified_node_control(&state, &srv, &orig_hash, stale_ctrl_tx)
                .await
                .is_none(),
            "stale pre-rotation token hash must be rejected on control WS upgrade"
        );
        let (stale_mux, _stale_out_rx) = berth_common::TunnelMux::new(true);
        assert!(
            nodes::register_verified_node_tunnel(&state, &srv, &orig_hash, stale_mux)
                .await
                .is_none(),
            "stale pre-rotation token hash must be rejected on tunnel WS upgrade"
        );
        assert!(!hub.is_online(&srv.id).await);
        assert!(!hub.is_tunnel_connected(&srv.id).await);

        // 4. New rotated token registers cleanly, then delete_node kicks and blocks subsequent upgrades.
        let (ctrl_tx2, _ctrl_rx2) = mpsc::unbounded_channel::<ControlToAgent>();
        assert!(
            nodes::register_verified_node_control(&state, &srv, &rotated_hash, ctrl_tx2)
                .await
                .is_some()
        );
        let (mux2, _out_rx2) = berth_common::TunnelMux::new(true);
        assert!(
            nodes::register_verified_node_tunnel(&state, &srv, &rotated_hash, mux2)
                .await
                .is_some()
        );
        assert!(hub.is_online(&srv.id).await);
        assert!(hub.is_tunnel_connected(&srv.id).await);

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
            nodes::register_verified_node_control(&state, &srv, &rotated_hash, post_del_ctrl_tx)
                .await
                .is_none(),
            "deleted node token hash must be rejected on control WS upgrade"
        );
        let (post_del_mux, _post_del_out_rx) = berth_common::TunnelMux::new(true);
        assert!(
            nodes::register_verified_node_tunnel(&state, &srv, &rotated_hash, post_del_mux)
                .await
                .is_none(),
            "deleted node token hash must be rejected on tunnel WS upgrade"
        );
        assert!(!hub.is_online(&srv.id).await);
        assert!(!hub.is_tunnel_connected(&srv.id).await);
    }

    #[tokio::test]
    async fn cold_review6_low2_berth_manifest_no_existence_oracle_for_non_admin() {
        let store = Store::open_in_memory(MasterKey::from_bytes([135u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let alice_pw = crate::crypto::hash_password("alice-pass-123").unwrap();
        let bob_pw = crate::crypto::hash_password("bob-pass-123").unwrap();
        let alice = store
            .create_user(
                "alice",
                &alice_pw,
                berth_common::UserRole::User,
                &AgentGuardrails::default(),
                &[],
            )
            .unwrap();
        let _bob = store
            .create_user(
                "bob",
                &bob_pw,
                berth_common::UserRole::User,
                &AgentGuardrails::default(),
                &[],
            )
            .unwrap();
        let (_, alice_tok) = store
            .create_agent_key(
                &alice.id,
                &alice.username,
                "alice-uploader",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let alice_bearer = format!("Bearer {alice_tok}");
        let (srv, _) = store.create_node("srv-oracle", "local").unwrap();
        let hub = NodeHub::new();
        let (tx, _rx) = mpsc::unbounded_channel();
        hub.register(srv.id.clone(), tx).await;

        let state = test_state(store.clone(), hub.clone(), Vec::new());
        let app = build_hub_router(state.clone());
        let admin_cookie = login_cookie_for(&app, "admin", "owner-password-123").await;
        let bob_cookie = login_cookie_for(&app, "bob", "bob-pass-123").await;

        // Seed an existing app owned by Alice so we can verify app-access runs before cache lookup.
        let now = crate::db::now_iso();
        store
            .upsert_app(&AppDbRecord {
                id: "id-alice-private".into(),
                name: "alice-private".into(),
                owner_user_id: alice.id.clone(),
                agent_key_id: None,
                deployed_by: "alice".into(),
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
                egress_disabled: false,
                persistent_data: false,
                upstream_ip: Some("172.18.0.2".into()),
                created_at: now.clone(),
                updated_at: now,
            })
            .unwrap();

        // Alice uploads a cached berth:// image.
        let raw_layer = vec![b's'; 4096];
        let diff_id = sha256_prefixed(&raw_layer);
        let gz_layer = gzip_bytes(&raw_layer);
        let layer_digest = sha256_prefixed(&gz_layer);
        let cfg_bytes = make_oci_config("linux", "amd64", &[&diff_id]);
        let cfg_digest = sha256_prefixed(&cfg_bytes);
        assert_eq!(
            upload_blob_via_api(&app, &alice_bearer, BlobKind::Config, &cfg_bytes, 64 * 1024)
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            upload_blob_via_api(&app, &alice_bearer, BlobKind::Layer, &gz_layer, 64 * 1024)
                .await
                .0,
            StatusCode::OK
        );

        let manifest_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/images/manifests")
                    .header(header::AUTHORIZATION, &alice_bearer)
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
        assert_eq!(manifest_resp.status(), StatusCode::CREATED);
        let alice_ref = json_body(manifest_resp).await["image_ref"]
            .as_str()
            .unwrap()
            .to_string();
        let alice_digest = alice_ref.split('@').nth(1).unwrap().to_string();
        let missing_digest = format!("sha256:{}", "f".repeat(64));
        let missing_ref = format!("berth://probe-img@{missing_digest}");

        // 1. Unauthorized app caller (Bob targeting Alice's app) fails on app access BEFORE
        //    probing the berth:// cache at all.
        let unauth_app_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/alice-private/deploy")
                    .header(header::COOKIE, &bob_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "image": missing_ref }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_app_resp.status(), StatusCode::FORBIDDEN);
        let unauth_msg = json_body(unauth_app_resp).await["error"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            !unauth_msg.contains("Local image"),
            "app-access check must run before berth:// manifest lookup; got: {unauth_msg}"
        );

        // 2. Non-admin Bob receives IDENTICAL 403 error shape for Alice's cached manifest AND
        //    a completely nonexistent manifest (no cross-tenant existence oracle).
        let other_tenant_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/bob-probe/deploy")
                    .header(header::COOKIE, &bob_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "image": alice_ref }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(other_tenant_resp.status(), StatusCode::FORBIDDEN);
        let other_tenant_msg = json_body(other_tenant_resp).await["error"]
            .as_str()
            .unwrap()
            .to_string();

        let missing_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/apps/bob-probe/deploy")
                    .header(header::COOKIE, &bob_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "image": missing_ref }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_resp.status(), StatusCode::FORBIDDEN);
        let missing_msg = json_body(missing_resp).await["error"]
            .as_str()
            .unwrap()
            .to_string();

        assert_eq!(
            other_tenant_msg.replace(&alice_digest, "<DIGEST>"),
            missing_msg.replace(&missing_digest, "<DIGEST>"),
            "non-admin must receive identical 403 responses for other-tenant and nonexistent berth:// digests"
        );
        assert!(other_tenant_msg
            .contains("is not available to this credential or is no longer cached on Hub"));

        // 3. Admin still receives 409 Conflict when deploying a missing/evicted manifest.
        let admin_missing = app
            .oneshot(
                Request::post("/api/v1/apps/admin-probe/deploy")
                    .header(header::COOKIE, &admin_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "image": missing_ref }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(admin_missing.status(), StatusCode::CONFLICT);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cold_review6_low3_admin_user_mutations_reverify_session_after_argon2() {
        let store = Store::open_in_memory(MasterKey::from_bytes([136u8; 32])).unwrap();
        store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let alice_orig_pw = "alice-original-pw-123";
        let alice_hash = crate::crypto::hash_password(alice_orig_pw).unwrap();
        let alice = store
            .create_user(
                "alice",
                &alice_hash,
                berth_common::UserRole::User,
                &AgentGuardrails::default(),
                &[],
            )
            .unwrap();

        let state = test_state(store.clone(), NodeHub::new(), Vec::new());
        let app = build_hub_router(state.clone());

        let extract_session_token = |cookie: &str| -> String {
            cookie
                .split_once('=')
                .map(|(_, v)| v.to_string())
                .expect("session cookie must contain '='")
        };

        // 1. create_user post-Argon2 TOCTOU: Admin session is revoked while Argon2 runs
        //    -> returns 401 Unauthorized and does NOT create the user.
        let admin_cookie1 = login_cookie_for(&app, "admin", "owner-password-123").await;
        let admin_token1 = extract_session_token(&admin_cookie1);

        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let state_bg = state.clone();
        let store_bg = store.clone();
        let holder = std::thread::spawn(move || {
            let _guard = state_bg.commit_mutex.lock().unwrap();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            store_bg.delete_session(&admin_token1).unwrap();
        });
        locked_rx.recv().unwrap();

        let app_c = app.clone();
        let cookie_c = admin_cookie1.clone();
        let create_task = tokio::spawn(async move {
            app_c
                .oneshot(
                    Request::post("/api/v1/users")
                        .header(header::COOKIE, cookie_c)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "username": "ghost-user",
                                "password": "ghost-password-123",
                                "role": "user"
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        release_tx.send(()).unwrap();
        holder.join().unwrap();

        let create_resp = create_task.await.unwrap();
        assert_eq!(
            create_resp.status(),
            StatusCode::UNAUTHORIZED,
            "create_user must reject with 401 if Admin session was revoked during Argon2"
        );
        assert!(
            store
                .list_users()
                .unwrap()
                .iter()
                .all(|u| u.username != "ghost-user"),
            "revoked Admin create_user must NOT create the user"
        );

        // 2. update_user (with password) post-Argon2 TOCTOU: Admin session is revoked while Argon2 runs
        //    -> returns 401 Unauthorized and leaves target user untouched.
        let admin_cookie2 = login_cookie_for(&app, "admin", "owner-password-123").await;
        let admin_token2 = extract_session_token(&admin_cookie2);

        let (locked_tx2, locked_rx2) = std::sync::mpsc::channel();
        let (release_tx2, release_rx2) = std::sync::mpsc::channel();
        let state_bg2 = state.clone();
        let store_bg2 = store.clone();
        let holder2 = std::thread::spawn(move || {
            let _guard = state_bg2.commit_mutex.lock().unwrap();
            locked_tx2.send(()).unwrap();
            release_rx2.recv().unwrap();
            store_bg2.delete_session(&admin_token2).unwrap();
        });
        locked_rx2.recv().unwrap();

        let app_c2 = app.clone();
        let cookie_c2 = admin_cookie2.clone();
        let alice_id = alice.id.clone();
        let update_task = tokio::spawn(async move {
            app_c2
                .oneshot(
                    Request::patch(format!("/api/v1/users/{alice_id}"))
                        .header(header::COOKIE, cookie_c2)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "disabled": true,
                                "password": "hijack-reset-password-999"
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        release_tx2.send(()).unwrap();
        holder2.join().unwrap();

        let update_resp = update_task.await.unwrap();
        assert_eq!(
            update_resp.status(),
            StatusCode::UNAUTHORIZED,
            "update_user must reject with 401 if Admin session was revoked during Argon2"
        );
        let alice_after = store.get_user_by_id(&alice.id).unwrap().unwrap();
        assert!(
            !alice_after.disabled,
            "revoked Admin update_user must NOT disable target user"
        );
        // Prove Alice's original password still works.
        let _alice_ok = login_cookie_for(&app, "alice", alice_orig_pw).await;
    }

    #[tokio::test]
    async fn cold_review7_low1_admin_editing_user_key_enforces_owner_ceiling() {
        let store = Store::open_in_memory(MasterKey::from_bytes([137u8; 32])).unwrap();
        let admin = store
            .init_admin_if_empty("admin", "owner-password-123")
            .unwrap()
            .unwrap();
        let (srv_a, _) = store.create_node("srv-a", "local").unwrap();
        let (srv_b, _) = store.create_node("srv-b", "local").unwrap();

        let alice_ceiling = AgentGuardrails {
            max_apps: 2,
            max_memory_mb: 256,
            max_total_memory_mb: 512,
            max_cpus: 1.0,
            max_pids: 128,
            require_readonly_rootfs: true,
            allow_egress: false,
            allow_persistent_data: false,
            allow_public_ports: false,
        };
        let alice_pw = crate::crypto::hash_password("alice-pass-123").unwrap();
        let alice = store
            .create_user(
                "alice",
                &alice_pw,
                berth_common::UserRole::User,
                &alice_ceiling,
                &["srv-a".into()],
            )
            .unwrap();

        let now = crate::db::now_iso();
        store
            .upsert_app(&AppDbRecord {
                id: "id-admin-app".into(),
                name: "admin-app".into(),
                owner_user_id: admin.id.clone(),
                agent_key_id: None,
                deployed_by: "admin".into(),
                node_id: srv_b.id.clone(),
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
                upstream_ip: Some("172.18.0.10".into()),
                created_at: now.clone(),
                updated_at: now.clone(),
            })
            .unwrap();
        store
            .upsert_app(&AppDbRecord {
                id: "id-alice-app".into(),
                name: "alice-app".into(),
                owner_user_id: alice.id.clone(),
                agent_key_id: None,
                deployed_by: "alice".into(),
                node_id: srv_a.id.clone(),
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
                upstream_ip: Some("172.18.0.11".into()),
                created_at: now.clone(),
                updated_at: now,
            })
            .unwrap();

        let (alice_key, _) = store
            .create_agent_key(
                &alice.id,
                &alice.username,
                "alice-key",
                AccessLevel::Full,
                &[],
                &["srv-a".into()],
                &alice_ceiling,
                None,
            )
            .unwrap();

        let state = test_state(store.clone(), NodeHub::new(), Vec::new());
        let app = build_hub_router(state);
        let admin_cookie = login_cookie_for(&app, "admin", "owner-password-123").await;
        let edit_url = format!("/api/v1/agents/{}", alice_key.id);

        // 1. Admin CANNOT attach an admin-owned app to Alice's key (403 Forbidden).
        let foreign_app_resp = app
            .clone()
            .oneshot(
                Request::put(&edit_url)
                    .header(header::COOKIE, &admin_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "alice-key",
                            "access": "full",
                            "shared_apps": ["admin-app"],
                            "allowed_nodes": ["srv-a"],
                            "guardrails": alice_ceiling
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(foreign_app_resp.status(), StatusCode::FORBIDDEN);
        let foreign_msg = json_body(foreign_app_resp).await["error"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            foreign_msg.contains("'alice' does not own"),
            "unexpected error: {foreign_msg}"
        );

        // 2. Admin CANNOT widen guardrails above Alice's ceiling (400 Bad Request).
        let over_ceiling = AgentGuardrails {
            max_apps: 5,
            allow_public_ports: true,
            ..alice_ceiling.clone()
        };
        let over_guardrails_resp = app
            .clone()
            .oneshot(
                Request::put(&edit_url)
                    .header(header::COOKIE, &admin_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "alice-key",
                            "access": "full",
                            "shared_apps": [],
                            "allowed_nodes": ["srv-a"],
                            "guardrails": over_ceiling
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(over_guardrails_resp.status(), StatusCode::BAD_REQUEST);

        // 3. Admin CANNOT assign srv-b or wildcard [] outside Alice's allowed_nodes (400 Bad Request).
        for bad_nodes in [json!(["srv-b"]), json!([])] {
            let bad_nodes_resp = app
                .clone()
                .oneshot(
                    Request::put(&edit_url)
                        .header(header::COOKIE, &admin_cookie)
                        .header("X-Berth-Csrf", "1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "name": "alice-key",
                                "access": "full",
                                "shared_apps": [],
                                "allowed_nodes": bad_nodes,
                                "guardrails": alice_ceiling
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(bad_nodes_resp.status(), StatusCode::BAD_REQUEST);
        }

        // 4. Valid Admin edit strictly within Alice's ceiling & owned apps succeeds (204).
        let tighter = AgentGuardrails {
            max_apps: 1,
            max_memory_mb: 128,
            max_total_memory_mb: 256,
            ..alice_ceiling.clone()
        };
        let ok_resp = app
            .clone()
            .oneshot(
                Request::put(&edit_url)
                    .header(header::COOKIE, &admin_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "alice-key-updated",
                            "access": "full",
                            "shared_apps": ["alice-app"],
                            "allowed_nodes": ["srv-a"],
                            "guardrails": tighter
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::NO_CONTENT);
        let updated_key = store.get_agent_key_by_id(&alice_key.id).unwrap().unwrap();
        assert_eq!(updated_key.name, "alice-key-updated");
        assert_eq!(updated_key.shared_apps, vec!["alice-app".to_string()]);
        assert_eq!(updated_key.allowed_nodes, vec!["srv-a".to_string()]);
        assert_eq!(updated_key.guardrails.max_apps, 1);

        // 5. If Alice's only allowed server is deleted (reducing her allowlist to ["(none)"]),
        //    Admin editing Alice's key is also rejected with 403 until a server is assigned.
        store.delete_app("id-alice-app", false).unwrap();
        store.delete_node(&srv_a.id).unwrap();
        let sentinel_resp = app
            .oneshot(
                Request::put(&edit_url)
                    .header(header::COOKIE, &admin_cookie)
                    .header("X-Berth-Csrf", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "alice-key-sentinel",
                            "access": "full",
                            "shared_apps": [],
                            "allowed_nodes": ["srv-b"],
                            "guardrails": tighter
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sentinel_resp.status(), StatusCode::FORBIDDEN);
        let sentinel_msg = json_body(sentinel_resp).await["error"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            sentinel_msg.contains("has no allowed servers assigned"),
            "unexpected error: {sentinel_msg}"
        );
    }
}
