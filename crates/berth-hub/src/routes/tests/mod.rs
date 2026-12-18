mod access;
mod console;
mod deployments;
mod images;
mod servers;

use super::*;
use crate::crypto::MasterKey;
use crate::db::{now_iso, AppDbRecord, AppRouteDbRecord, Store};
use crate::hub::NodeHub;
use crate::state::{AuthRateLimiter, InFlightQuotas, QuotaReserveRequest};
use axum::http::Request;
use berth_common::{
    validate_domain_pattern, AccessLevel, AgentGuardrails, BlobKind, ControlToAgent, HealthMode,
    NodeCapabilities, NodeCommand, NodeCommandResult, ReleaseView, StreamEvent, TrustedProxies,
    DEFAULT_ALLOWED_IMAGES, DEFAULT_CONTAINER_PIDS, DEFAULT_GATEWAY_TIMEOUT_SECS,
    DEFAULT_IMAGE_CACHE_MB, MAX_AGENT_PIDS,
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
    image_cache_bytes: u64,
) -> (AppState, tempfile::TempDir) {
    let cache = tempfile::tempdir().unwrap();
    let state = AppState::new(
        store,
        hub,
        false,
        "127.0.0.1:8081".into(),
        "127.0.0.1:8082".into(),
        DEFAULT_GATEWAY_TIMEOUT_SECS,
        TrustedProxies::default(),
        cache.path().to_path_buf(),
        image_cache_bytes,
        test_shutdown_rx(),
    )
    .expect("test AppState initialization should succeed");
    (state, cache)
}

fn test_state(store: Store, hub: NodeHub) -> (AppState, tempfile::TempDir) {
    test_state_with_cache(store, hub, DEFAULT_IMAGE_CACHE_MB * 1024 * 1024)
}

fn test_router(store: Store, hub: NodeHub) -> (Router, tempfile::TempDir) {
    let (state, cache) = test_state(store, hub);
    (build_hub_router(state), cache)
}

fn setup_app_initialized() -> (Router, tempfile::TempDir) {
    let store = Store::open_in_memory(MasterKey::from_bytes([9u8; 32])).unwrap();
    store
        .init_admin_if_empty("admin", "owner-password-123", "https://berth.example.test")
        .unwrap()
        .unwrap();
    test_router(store, NodeHub::new())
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
    login_cookie_for(app, "admin", password).await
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
