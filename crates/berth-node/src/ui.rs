use anyhow::{anyhow, Context, Result};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::header::HeaderName;
use axum::http::{header, HeaderValue, Method, Response, StatusCode};
use axum::middleware::{self, Next};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use berth_common::{classify_image_policy, ImagePolicyTrust};
use berth_runtime::{EmergencyStopError, LocalManagedContainer, LocalNode};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock as StdRwLock};
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify};
use tracing::info;

const MAX_UI_BODY_BYTES: usize = 64 * 1024;
const CSRF_HEADER: &str = "x-berth-node-csrf";

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub struct NodeDaemonState {
    pub hostname: String,
    pub node_id: StdRwLock<Option<String>>,
    pub hub_origin: String,
    pub control_connected: AtomicBool,
    pub tunnel_connected: AtomicBool,
    pub heartbeat_notify: Notify,
}

impl NodeDaemonState {
    pub fn new(hub_url: &str) -> Self {
        Self {
            hostname: local_hostname(),
            node_id: StdRwLock::new(None),
            hub_origin: sanitize_hub_origin(hub_url),
            control_connected: AtomicBool::new(false),
            tunnel_connected: AtomicBool::new(false),
            heartbeat_notify: Notify::new(),
        }
    }

    pub fn set_node_id(&self, id: String) {
        if let Ok(mut guard) = self.node_id.write() {
            *guard = Some(id);
        }
    }

    pub fn node_id(&self) -> Option<String> {
        self.node_id.read().ok().and_then(|g| g.clone())
    }
}

#[derive(Debug, Clone)]
pub struct NodeRuntimeSnapshot {
    pub docker_version: String,
    pub os: String,
    pub arch: String,
    pub configured_runtime: String,
    pub gvisor_available: bool,
    pub runtime_enforced_sandbox: bool,
    pub total_memory_mb: u64,
    pub cpu_cores: u32,
    pub allowed_images: Vec<String>,
    pub max_image_size_mb: u64,
    pub containers: Vec<LocalManagedContainer>,
}

pub trait NodeUiBackend: Send + Sync {
    fn is_accepting_deploys(&self) -> bool;
    fn set_accepting_deploys(&self, accepting: bool);
    fn snapshot(&self) -> BoxFuture<'_, Result<NodeRuntimeSnapshot>>;
    fn emergency_stop(
        &self,
        container_id: &str,
    ) -> BoxFuture<'_, std::result::Result<(), EmergencyStopError>>;
}

pub struct LiveNodeBackend {
    local_node: Arc<LocalNode>,
}

impl LiveNodeBackend {
    pub fn new(local_node: Arc<LocalNode>) -> Self {
        Self { local_node }
    }
}

impl NodeUiBackend for LiveNodeBackend {
    fn is_accepting_deploys(&self) -> bool {
        self.local_node.is_accepting_deploys()
    }

    fn set_accepting_deploys(&self, accepting: bool) {
        self.local_node.set_accepting_deploys(accepting);
    }

    fn snapshot(&self) -> BoxFuture<'_, Result<NodeRuntimeSnapshot>> {
        Box::pin(async move {
            let (caps, _) = self.local_node.probe_capabilities().await?;
            let containers = self.local_node.inspect_local_containers().await?;
            Ok(NodeRuntimeSnapshot {
                docker_version: caps.docker_version,
                os: caps.os,
                arch: caps.arch,
                configured_runtime: caps.configured_runtime,
                gvisor_available: caps.gvisor_available,
                runtime_enforced_sandbox: caps.runtime_enforced_sandbox,
                total_memory_mb: caps.total_memory_mb,
                cpu_cores: caps.cpu_cores,
                allowed_images: caps.allowed_images,
                max_image_size_mb: caps.max_image_size_mb,
                containers,
            })
        })
    }

    fn emergency_stop(
        &self,
        container_id: &str,
    ) -> BoxFuture<'_, std::result::Result<(), EmergencyStopError>> {
        let id = container_id.to_string();
        Box::pin(async move { self.local_node.emergency_stop_managed_container(&id).await })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeLocalStatus {
    pub hostname: String,
    pub node_id: Option<String>,
    pub hub_url: String,
    pub control_connected: bool,
    pub tunnel_connected: bool,
    pub accepting_deploys: bool,
    pub docker_version: String,
    pub os: String,
    pub arch: String,
    pub configured_runtime: String,
    pub gvisor_available: bool,
    pub runtime_enforced_sandbox: bool,
    pub total_memory_mb: u64,
    pub cpu_cores: u32,
    pub policy_trust: ImagePolicyTrust,
    pub allowed_images: Vec<String>,
    pub max_image_size_mb: u64,
    pub containers: Vec<LocalManagedContainer>,
}

#[derive(Debug, Deserialize)]
struct DrainRequest {
    draining: bool,
}

#[derive(Clone)]
struct UiState {
    backend: Arc<dyn NodeUiBackend>,
    daemon: Arc<NodeDaemonState>,
    csrf_token: String,
    script_nonce: String,
}

pub fn local_hostname() -> String {
    #[cfg(unix)]
    if let Ok(raw) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    for key in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "berth-node".to_string()
}

pub fn sanitize_hub_origin(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return String::new();
    };
    let clean_scheme = match scheme.to_ascii_lowercase().as_str() {
        "https" | "wss" => "https",
        "http" | "ws" => "http",
        _ => return String::new(),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.is_empty() {
        return String::new();
    }
    format!("{clean_scheme}://{host_port}")
}

/// Strictly validates `--ui-listen` so the embedded Node GUI can NEVER bind a non-loopback address.
pub fn parse_ui_listen_addr(raw: &str) -> Result<Option<SocketAddr>> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("off")
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("false")
    {
        return Ok(None);
    }
    let addr: SocketAddr = trimmed.parse().with_context(|| {
        format!(
            "Invalid --ui-listen address '{raw}' (expected e.g. 127.0.0.1:8083, [::1]:8083, or off)"
        )
    })?;
    if !addr.ip().is_loopback() {
        let port = addr.port();
        return Err(anyhow!(
            "--ui-listen must bind a loopback address (127.0.0.1 or ::1) to keep zero public attack surface. Access remotely via SSH port forwarding (ssh -L {port}:127.0.0.1:{port} user@node) or Tailscale."
        ));
    }
    Ok(Some(addr))
}

pub fn is_loopback_http_url(url: &str) -> bool {
    let trimmed = url.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return false;
    }
    is_loopback_host_port(authority)
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn is_loopback_host_port(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(after_bracket) = trimmed.strip_prefix('[') {
        let Some((v6_part, rem)) = after_bracket.split_once(']') else {
            return false;
        };
        if !rem.is_empty() {
            let Some(port_str) = rem.strip_prefix(':') else {
                return false;
            };
            if port_str.parse::<u16>().is_err() {
                return false;
            }
        }
        return v6_part
            .parse::<Ipv6Addr>()
            .is_ok_and(|v6| is_loopback_ip(IpAddr::V6(v6)));
    }
    let (host, port_opt) = match trimmed.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (trimmed, None),
    };
    if let Some(p) = port_opt {
        if p.parse::<u16>().is_err() {
            return false;
        }
    }
    let clean = host.trim_end_matches('.').to_ascii_lowercase();
    if clean == "localhost" {
        return true;
    }
    clean.parse::<IpAddr>().is_ok_and(is_loopback_ip)
}

fn origin_matches_loopback_host(origin: &str, validated_host: &str) -> bool {
    let host = validated_host.trim();
    if !is_loopback_host_port(host) {
        return false;
    }
    let Some((scheme, authority)) = origin.trim().split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
        || authority.bytes().any(|b| b.is_ascii_whitespace())
    {
        return false;
    }
    authority.eq_ignore_ascii_case(host)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn random_hex(num_bytes: usize) -> String {
    let mut bytes = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn build_ui_router(
    backend: Arc<dyn NodeUiBackend>,
    daemon: Arc<NodeDaemonState>,
) -> (Router, String) {
    let csrf_token = random_hex(32);
    let script_nonce = random_hex(16);
    let state = UiState {
        backend,
        daemon,
        csrf_token: csrf_token.clone(),
        script_nonce,
    };

    let router = Router::new()
        .route("/", get(serve_dashboard))
        .route("/api/status", get(api_status))
        .route("/api/drain", post(api_drain))
        .route("/api/containers/{id}/stop", post(api_stop_container))
        .layer(DefaultBodyLimit::max(MAX_UI_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_loopback_and_csrf,
        ))
        .with_state(state);

    (router, csrf_token)
}

pub async fn bind_and_spawn_ui(
    addr: SocketAddr,
    local_node: Arc<LocalNode>,
    daemon: Arc<NodeDaemonState>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<()>> {
    if !addr.ip().is_loopback() {
        return Err(anyhow!(
            "--ui-listen must bind a loopback address (127.0.0.1 or ::1)."
        ));
    }
    let listener = TcpListener::bind(addr).await.with_context(|| {
        format!(
            "Failed to bind local Node GUI on {addr} (set --ui-listen 127.0.0.1:<port> or --ui-listen off)"
        )
    })?;
    let bound_addr = listener.local_addr().unwrap_or(addr);
    let backend: Arc<dyn NodeUiBackend> = Arc::new(LiveNodeBackend::new(local_node));
    let (router, _csrf) = build_ui_router(backend, daemon);

    info!(
        url = %format!("http://{bound_addr}"),
        "berth-node loopback operator GUI listening (127.0.0.1 only; access remotely via ssh -L {port}:127.0.0.1:{port} user@node)",
        port = bound_addr.port()
    );

    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                if !*shutdown.borrow_and_update() {
                    let _ = shutdown.changed().await;
                }
            })
            .await;
    });
    Ok(handle)
}

async fn enforce_loopback_and_csrf(
    State(state): State<UiState>,
    req: Request,
    next: Next,
) -> Response<Body> {
    let host_headers: Vec<&HeaderValue> = req.headers().get_all(header::HOST).iter().collect();
    if host_headers.len() != 1 {
        return forbidden_json("Host header must be a loopback address.");
    }
    let Some(validated_host) = host_headers[0]
        .to_str()
        .ok()
        .map(str::trim)
        .filter(|h| is_loopback_host_port(h))
    else {
        return forbidden_json("Host header must be a loopback address.");
    };

    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        let csrf_ok = req
            .headers()
            .get(CSRF_HEADER)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|tok| constant_time_eq(tok.as_bytes(), state.csrf_token.as_bytes()));
        if !csrf_ok {
            return forbidden_json("Missing or invalid X-Berth-Node-CSRF header.");
        }
        let origins: Vec<&HeaderValue> = req.headers().get_all(header::ORIGIN).iter().collect();
        if origins.len() > 1 {
            return forbidden_json("Cross-origin request rejected.");
        }
        if let Some(origin) = origins.first() {
            let origin_ok = origin
                .to_str()
                .ok()
                .is_some_and(|o| origin_matches_loopback_host(o, validated_host));
            if !origin_ok {
                return forbidden_json("Cross-origin request rejected.");
            }
        }
    }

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
        .or_insert_with(|| HeaderValue::from_static("no-referrer"));
    headers
        .entry(HeaderName::from_static("cross-origin-resource-policy"))
        .or_insert_with(|| HeaderValue::from_static("same-origin"));
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert_with(|| HeaderValue::from_static("no-store, no-cache, must-revalidate"));
    resp
}

fn forbidden_json(msg: &str) -> Response<Body> {
    let mut resp = (StatusCode::FORBIDDEN, Json(json!({ "error": msg }))).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    resp
}

async fn serve_dashboard(State(state): State<UiState>) -> Response<Body> {
    let html = NODE_DASHBOARD_HTML
        .replace("__BERTH_NODE_CSRF__", &state.csrf_token)
        .replace("__BERTH_SCRIPT_NONCE__", &state.script_nonce);
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{}'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        state.script_nonce
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CONTENT_SECURITY_POLICY, csp)
        .body(Body::from(html))
        .unwrap()
}

async fn api_status(State(state): State<UiState>) -> Response<Body> {
    match state.backend.snapshot().await {
        Ok(snap) => {
            let policy_trust = classify_image_policy(&snap.allowed_images);
            let payload = NodeLocalStatus {
                hostname: state.daemon.hostname.clone(),
                node_id: state.daemon.node_id(),
                hub_url: state.daemon.hub_origin.clone(),
                control_connected: state.daemon.control_connected.load(Ordering::Relaxed),
                tunnel_connected: state.daemon.tunnel_connected.load(Ordering::Relaxed),
                accepting_deploys: state.backend.is_accepting_deploys(),
                docker_version: snap.docker_version,
                os: snap.os,
                arch: snap.arch,
                configured_runtime: snap.configured_runtime,
                gvisor_available: snap.gvisor_available,
                runtime_enforced_sandbox: snap.runtime_enforced_sandbox,
                total_memory_mb: snap.total_memory_mb,
                cpu_cores: snap.cpu_cores,
                policy_trust,
                allowed_images: snap.allowed_images,
                max_image_size_mb: snap.max_image_size_mb,
                containers: snap.containers,
            };
            (StatusCode::OK, Json(payload)).into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("{err:#}") })),
        )
            .into_response(),
    }
}

async fn api_drain(State(state): State<UiState>, Json(req): Json<DrainRequest>) -> Response<Body> {
    let accepting = !req.draining;
    state.backend.set_accepting_deploys(accepting);
    state.daemon.heartbeat_notify.notify_one();
    info!(
        accepting_deploys = accepting,
        "updated local drain state via loopback Node GUI"
    );
    (
        StatusCode::OK,
        Json(json!({
            "accepting_deploys": accepting,
            "draining": req.draining,
        })),
    )
        .into_response()
}

async fn api_stop_container(
    State(state): State<UiState>,
    Path(id): Path<String>,
) -> Response<Body> {
    match state.backend.emergency_stop(&id).await {
        Ok(()) => {
            state.daemon.heartbeat_notify.notify_one();
            (StatusCode::OK, Json(json!({ "stopped": true }))).into_response()
        }
        Err(EmergencyStopError::InvalidId(msg)) => {
            (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
        }
        Err(EmergencyStopError::NotFound(msg)) => {
            (StatusCode::NOT_FOUND, Json(json!({ "error": msg }))).into_response()
        }
        Err(EmergencyStopError::NotManaged(msg)) => {
            (StatusCode::FORBIDDEN, Json(json!({ "error": msg }))).into_response()
        }
        Err(EmergencyStopError::Docker(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("{err:#}") })),
        )
            .into_response(),
    }
}

const NODE_DASHBOARD_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="berth-node-csrf" content="__BERTH_NODE_CSRF__" />
<title>Berth Node — Local Operator Console</title>
<style>
  :root {
    --bg: #0b0e14;
    --surface: #121722;
    --surface-2: #182030;
    --border: #253047;
    --text: #e6ecf5;
    --text-2: #9aa7bd;
    --text-3: #6c7a93;
    --ok: #2dd4bf;
    --ok-bg: rgba(45, 212, 191, 0.12);
    --warn: #f59e0b;
    --warn-bg: rgba(245, 158, 11, 0.14);
    --danger: #f43f5e;
    --danger-bg: rgba(244, 63, 94, 0.14);
    --accent: #38bdf8;
    --accent-bg: rgba(56, 189, 248, 0.12);
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 14px;
    line-height: 1.5;
  }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 24px 20px 48px; }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    padding-bottom: 18px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 20px;
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .logo {
    width: 34px; height: 34px; border-radius: 9px;
    background: linear-gradient(135deg, #38bdf8, #2dd4bf);
    color: #071018; font-weight: 800; display: grid; place-items: center; font-size: 17px;
  }
  h1 { margin: 0; font-size: 18px; font-weight: 650; letter-spacing: -0.01em; }
  .sub { color: var(--text-2); font-size: 12px; font-family: var(--mono); }
  .actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
  button {
    appearance: none; border: 1px solid var(--border); background: var(--surface-2);
    color: var(--text); padding: 7px 13px; border-radius: 8px; cursor: pointer;
    font: inherit; font-size: 13px; font-weight: 550; transition: border-color .15s, background .15s;
  }
  button:hover:not(:disabled) { border-color: var(--accent); }
  button:disabled { opacity: 0.55; cursor: not-allowed; }
  .btn-warn { border-color: rgba(245,158,11,.45); background: var(--warn-bg); color: #fcd34d; }
  .btn-ok { border-color: rgba(45,212,191,.45); background: var(--ok-bg); color: #5eead4; }
  .btn-danger { border-color: rgba(244,63,94,.45); background: var(--danger-bg); color: #fda4af; padding: 4px 10px; font-size: 12px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(310px, 1fr)); gap: 16px; margin-bottom: 20px; }
  .card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px;
  }
  .card-title {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    font-size: 12px; text-transform: uppercase; letter-spacing: .06em; color: var(--text-2);
    margin: 0 0 12px;
  }
  .kv { display: grid; grid-template-columns: 140px 1fr; gap: 6px 12px; font-size: 13px; }
  .kv dt { color: var(--text-3); }
  .kv dd { margin: 0; word-break: break-word; }
  .mono { font-family: var(--mono); }
  .pill {
    display: inline-flex; align-items: center; gap: 6px; padding: 2px 9px; border-radius: 999px;
    font-size: 12px; font-weight: 600; border: 1px solid transparent;
  }
  .pill-ok { background: var(--ok-bg); color: var(--ok); border-color: rgba(45,212,191,.3); }
  .pill-warn { background: var(--warn-bg); color: var(--warn); border-color: rgba(245,158,11,.35); }
  .pill-danger { background: var(--danger-bg); color: var(--danger); border-color: rgba(244,63,94,.35); }
  .pill-info { background: var(--accent-bg); color: var(--accent); border-color: rgba(56,189,248,.3); }
  .pill-muted { background: var(--surface-2); color: var(--text-2); border-color: var(--border); }
  .dot { width: 7px; height: 7px; border-radius: 50%; background: currentColor; }
  .banner {
    padding: 10px 14px; border-radius: 10px; margin-bottom: 16px; font-size: 13px;
    border: 1px solid var(--border); background: var(--surface-2);
  }
  .banner-warn { border-color: rgba(245,158,11,.45); background: var(--warn-bg); color: #fde68a; }
  .banner-err { border-color: rgba(244,63,94,.45); background: var(--danger-bg); color: #fecdd3; }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 2px; }
  .chip {
    font-family: var(--mono); font-size: 11px; padding: 2px 7px; border-radius: 6px;
    background: var(--surface-2); border: 1px solid var(--border); color: var(--text-2);
  }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 10px 10px; border-bottom: 1px solid var(--border); vertical-align: middle; }
  th { font-size: 11px; text-transform: uppercase; letter-spacing: .06em; color: var(--text-3); font-weight: 600; }
  tr:last-child td { border-bottom: none; }
  .table-wrap { overflow-x: auto; }
  .empty { text-align: center; padding: 28px 12px; color: var(--text-3); }
  footer { margin-top: 20px; font-size: 12px; color: var(--text-3); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div class="logo">B</div>
      <div>
        <h1 id="title-host">Berth Node</h1>
        <div class="sub" id="subtitle">127.0.0.1 loopback operator console</div>
      </div>
    </div>
    <div class="actions">
      <span id="drain-pill" class="pill pill-muted">...</span>
      <button id="btn-drain" type="button" disabled>...</button>
      <button id="btn-refresh" type="button">Refresh</button>
      <button id="btn-lang" type="button">中文</button>
    </div>
  </header>

  <div id="err-banner" class="banner banner-err" hidden></div>
  <div id="warn-banner" class="banner banner-warn" hidden></div>

  <div class="grid">
    <section class="card">
      <h2 class="card-title"><span data-i18n="connTitle">Hub Connection & Host</span><span id="node-id-badge" class="mono"></span></h2>
      <dl class="kv" id="conn-kv"></dl>
    </section>
    <section class="card">
      <h2 class="card-title"><span data-i18n="policyTitle">Local Security Policy (Source of Truth)</span><span id="trust-pill"></span></h2>
      <dl class="kv" id="policy-kv"></dl>
    </section>
  </div>

  <section class="card">
    <h2 class="card-title">
      <span data-i18n="containersTitle">Managed Containers (Direct Docker Inspection)</span>
      <span id="container-count" class="mono">0</span>
    </h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th data-i18n="colApp">App</th>
            <th data-i18n="colRelease">Release</th>
            <th data-i18n="colId">Container</th>
            <th data-i18n="colState">State</th>
            <th data-i18n="colCpu">CPU</th>
            <th data-i18n="colMem">Memory</th>
            <th data-i18n="colEgress">Egress</th>
            <th data-i18n="colImage">Image</th>
            <th data-i18n="colAction">Action</th>
          </tr>
        </thead>
        <tbody id="containers-body"></tbody>
      </table>
    </div>
  </section>

  <footer>
    <span data-i18n="footerNote">Bound strictly to loopback (127.0.0.1). Direct local Docker authority — zero dependency on berth-hub.</span>
    <span id="last-updated" class="mono"></span>
  </footer>
</div>

<script nonce="__BERTH_SCRIPT_NONCE__">
(() => {
  const CSRF = document.querySelector('meta[name="berth-node-csrf"]').content;
  const I18N = {
    en: {
      connTitle: 'Hub Connection & Host',
      policyTitle: 'Local Security Policy (Source of Truth)',
      containersTitle: 'Managed Containers (Direct Docker Inspection)',
      colApp: 'App', colRelease: 'Release', colId: 'Container', colState: 'State',
      colCpu: 'CPU', colMem: 'Memory', colEgress: 'Egress', colImage: 'Image', colAction: 'Action',
      refresh: 'Refresh', langBtn: '中文',
      accepting: 'Accepting Deploys', draining: 'Draining (Paused)',
      pauseBtn: 'Pause Deploys (Drain)', resumeBtn: 'Resume Deploys',
      hubUrl: 'Hub Origin', controlWs: 'Control WS', tunnelWs: 'Reverse Tunnel',
      platform: 'Platform', docker: 'Docker Engine', resources: 'Host Capacity',
      connected: 'Connected', disconnected: 'Disconnected',
      runtime: 'OCI Runtime', sandboxOk: 'runsc (gVisor Sandbox)', runcWarn: 'runc (Dev Fallback)',
      localPush: 'Local Push', localPushVal: 'Enabled (berth:// loopback proxy)',
      remotePolicy: 'Remote Pull Policy', maxImage: 'Max Image Size', unlimited: 'Unlimited',
      trustLocal: 'Local Push Only', trustCurated: 'Trusted Registries', trustCustom: 'Custom / Wildcard',
      noRemote: 'Disabled (berth:// push only)',
      isolated: 'Isolated', allowed: 'Allowed',
      stopBtn: 'Emergency Stop', confirmStop: 'Emergency-stop Berth-managed container for "{app}" ({id}) directly via local Docker?',
      emptyContainers: 'No Berth-managed containers on this host.',
      runcBanner: 'Warning: gVisor (runsc) is not active — this node is running in development runc fallback mode.',
      customBanner: 'Notice: Custom or wildcard remote OCI registries are configured, opting out of Berth\'s default curated registry guarantee.',
      drainBanner: 'Drain mode active: new deployments are paused by local operator; existing containers remain running.',
      footerNote: 'Bound strictly to loopback (127.0.0.1). Direct local Docker authority — zero dependency on berth-hub.',
      updated: 'Updated ',
    },
    zh: {
      connTitle: 'Hub 连接与宿主机',
      policyTitle: '本地安全策略（权威配置）',
      containersTitle: '托管容器（直连本地 Docker 实时探测）',
      colApp: '应用', colRelease: '版本', colId: '容器 ID', colState: '状态',
      colCpu: 'CPU', colMem: '内存', colEgress: '出网', colImage: '镜像', colAction: '操作',
      refresh: '刷新', langBtn: 'EN',
      accepting: '正常接单', draining: '已暂停（维护模式）',
      pauseBtn: '暂停接单（维护）', resumeBtn: '恢复接单',
      hubUrl: 'Hub 地址', controlWs: '控制通道', tunnelWs: '反向隧道',
      platform: '平台架构', docker: 'Docker 引擎', resources: '宿主机容量',
      connected: '已连接', disconnected: '未连接',
      runtime: '容器运行时', sandboxOk: 'runsc（gVisor 强沙箱）', runcWarn: 'runc（开发回退）',
      localPush: '本地直推', localPushVal: '已启用（berth:// 环回代理）',
      remotePolicy: '远程拉取策略', maxImage: '镜像体积上限', unlimited: '不限制',
      trustLocal: '仅本地推送', trustCurated: '受信任官方仓库', trustCustom: '自定义 / 通配符',
      noRemote: '已禁用（仅允许 berth:// 推送）',
      isolated: '隔离禁网', allowed: '允许出网',
      stopBtn: '紧急停止', confirmStop: '确认通过本地 Docker 紧急停止应用「{app}」的托管容器（{id}）？',
      emptyContainers: '本机当前无 Berth 托管容器。',
      runcBanner: '警告：当前未启用 gVisor (runsc) 沙箱，节点处于开发模式 runc 回退状态。',
      customBanner: '提示：节点配置了自定义或通配符远程镜像源，已显式退出默认受信任仓库防 SSRF 保障。',
      drainBanner: '维护模式已开启：节点已拒绝新部署，现有运行中容器不受影响。',
      footerNote: '仅监听 127.0.0.1 环回地址；直接读取本地 Docker 状态，零依赖 berth-hub。',
      updated: '更新于 ',
    }
  };

  let lang = localStorage.getItem('berth_node_lang') || ((navigator.language || '').toLowerCase().startsWith('zh') ? 'zh' : 'en');
  let latest = null;
  let busy = false;

  const t = (k, vars) => {
    let s = (I18N[lang] && I18N[lang][k]) || I18N.en[k] || k;
    if (vars) for (const [vk, vv] of Object.entries(vars)) s = s.replaceAll(`{${vk}}`, String(vv));
    return s;
  };
  const esc = (s) => String(s ?? '')
    .replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;').replaceAll("'", '&#39;');

  const pill = (cls, text, dot = false) =>
    `<span class="pill ${cls}">${dot ? '<span class="dot"></span>' : ''}${esc(text)}</span>`;

  function applyStaticI18n() {
    document.querySelectorAll('[data-i18n]').forEach((el) => {
      el.textContent = t(el.getAttribute('data-i18n'));
    });
    document.getElementById('btn-refresh').textContent = t('refresh');
    document.getElementById('btn-lang').textContent = t('langBtn');
  }

  function render(data) {
    latest = data;
    applyStaticI18n();
    document.getElementById('title-host').textContent = `Berth Node · ${data.hostname}`;
    document.getElementById('subtitle').textContent = `${data.os}/${data.arch} · Docker ${data.docker_version} · 127.0.0.1`;
    document.getElementById('node-id-badge').textContent = data.node_id ? data.node_id.slice(0, 8) : '';

    const drainPill = document.getElementById('drain-pill');
    const drainBtn = document.getElementById('btn-drain');
    if (data.accepting_deploys) {
      drainPill.className = 'pill pill-ok';
      drainPill.innerHTML = `<span class="dot"></span>${esc(t('accepting'))}`;
      drainBtn.className = 'btn-warn';
      drainBtn.textContent = t('pauseBtn');
    } else {
      drainPill.className = 'pill pill-warn';
      drainPill.innerHTML = `<span class="dot"></span>${esc(t('draining'))}`;
      drainBtn.className = 'btn-ok';
      drainBtn.textContent = t('resumeBtn');
    }
    drainBtn.disabled = busy;

    const warns = [];
    if (!data.accepting_deploys) warns.push(t('drainBanner'));
    if (!data.runtime_enforced_sandbox) warns.push(t('runcBanner'));
    if (data.policy_trust === 'custom_or_wildcard') warns.push(t('customBanner'));
    const warnEl = document.getElementById('warn-banner');
    if (warns.length) {
      warnEl.hidden = false;
      warnEl.textContent = warns.join(' ');
    } else {
      warnEl.hidden = true;
    }

    document.getElementById('conn-kv').innerHTML = `
      <dt>${esc(t('hubUrl'))}</dt><dd class="mono">${esc(data.hub_url || '—')}</dd>
      <dt>${esc(t('controlWs'))}</dt><dd>${data.control_connected ? pill('pill-ok', t('connected'), true) : pill('pill-danger', t('disconnected'), true)}</dd>
      <dt>${esc(t('tunnelWs'))}</dt><dd>${data.tunnel_connected ? pill('pill-ok', t('connected'), true) : pill('pill-danger', t('disconnected'), true)}</dd>
      <dt>${esc(t('platform'))}</dt><dd class="mono">${esc(data.os)}/${esc(data.arch)}</dd>
      <dt>${esc(t('docker'))}</dt><dd class="mono">${esc(data.docker_version)}</dd>
      <dt>${esc(t('resources'))}</dt><dd class="mono">${esc(data.cpu_cores)} vCPU · ${esc(data.total_memory_mb)} MiB</dd>
    `;

    const trustEl = document.getElementById('trust-pill');
    if (data.policy_trust === 'local_only') trustEl.innerHTML = pill('pill-ok', t('trustLocal'));
    else if (data.policy_trust === 'curated_trusted') trustEl.innerHTML = pill('pill-ok', t('trustCurated'));
    else trustEl.innerHTML = pill('pill-warn', t('trustCustom'));

    const rulesHtml = (data.allowed_images && data.allowed_images.length)
      ? `<div class="chips">${data.allowed_images.map((r) => `<span class="chip">${esc(r)}</span>`).join('')}</div>`
      : `<span class="mono" style="color:var(--text-2)">${esc(t('noRemote'))}</span>`;

    document.getElementById('policy-kv').innerHTML = `
      <dt>${esc(t('runtime'))}</dt><dd>${data.runtime_enforced_sandbox ? pill('pill-ok', t('sandboxOk')) : pill('pill-warn', t('runcWarn'))}</dd>
      <dt>${esc(t('localPush'))}</dt><dd>${pill('pill-info', t('localPushVal'))}</dd>
      <dt>${esc(t('maxImage'))}</dt><dd class="mono">${data.max_image_size_mb > 0 ? `${esc(data.max_image_size_mb)} MiB` : esc(t('unlimited'))}</dd>
      <dt>${esc(t('remotePolicy'))}</dt><dd>${rulesHtml}</dd>
    `;

    const list = data.containers || [];
    document.getElementById('container-count').textContent = String(list.length);
    const tbody = document.getElementById('containers-body');
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="9" class="empty">${esc(t('emptyContainers'))}</td></tr>`;
    } else {
      tbody.innerHTML = list.map((c) => {
        const stCls = c.state === 'running' ? 'pill-ok' : (c.state === 'oom_killed' || c.state === 'dead' ? 'pill-danger' : 'pill-muted');
        const memText = c.memory_limit_mb > 0 ? `${c.memory_usage_mb.toFixed(1)} / ${c.memory_limit_mb} MiB` : `${c.memory_usage_mb.toFixed(1)} MiB`;
        const canStop = c.state === 'running' || c.state === 'restarting';
        return `<tr>
          <td class="mono"><strong>${esc(c.app_name)}</strong></td>
          <td class="mono">${esc(c.release_id || '—')}</td>
          <td class="mono" title="${esc(c.container_id)}">${esc(c.short_id)}</td>
          <td>${pill(stCls, c.state, c.state === 'running')}</td>
          <td class="mono">${c.cpu_percent.toFixed(1)}%</td>
          <td class="mono">${esc(memText)}</td>
          <td>${c.egress_disabled ? pill('pill-ok', t('isolated')) : pill('pill-warn', t('allowed'))}</td>
          <td class="mono" style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(c.image)}">${esc(c.image)}</td>
          <td>${canStop ? `<button type="button" class="btn-danger" data-stop-id="${esc(c.container_id)}" data-stop-app="${esc(c.app_name)}" data-stop-short="${esc(c.short_id)}">${esc(t('stopBtn'))}</button>` : '—'}</td>
        </tr>`;
      }).join('');
    }
    document.getElementById('last-updated').textContent = t('updated') + new Date().toLocaleTimeString();
  }

  function showErr(msg) {
    const el = document.getElementById('err-banner');
    if (msg) { el.hidden = false; el.textContent = msg; }
    else { el.hidden = true; el.textContent = ''; }
  }

  async function loadStatus() {
    try {
      const res = await fetch('/api/status', { cache: 'no-store' });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      showErr('');
      render(data);
    } catch (e) {
      showErr(String(e.message || e));
    }
  }

  async function toggleDrain() {
    if (!latest || busy) return;
    busy = true;
    document.getElementById('btn-drain').disabled = true;
    try {
      const res = await fetch('/api/drain', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Berth-Node-CSRF': CSRF },
        body: JSON.stringify({ draining: latest.accepting_deploys }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      showErr('');
      await loadStatus();
    } catch (e) {
      showErr(String(e.message || e));
    } finally {
      busy = false;
      document.getElementById('btn-drain').disabled = false;
    }
  }

  document.getElementById('btn-drain').addEventListener('click', toggleDrain);
  document.getElementById('btn-refresh').addEventListener('click', loadStatus);
  document.getElementById('btn-lang').addEventListener('click', () => {
    lang = lang === 'zh' ? 'en' : 'zh';
    localStorage.setItem('berth_node_lang', lang);
    if (latest) render(latest);
    else applyStaticI18n();
  });
  document.getElementById('containers-body').addEventListener('click', async (ev) => {
    const btn = ev.target.closest('[data-stop-id]');
    if (!btn || busy) return;
    const id = btn.getAttribute('data-stop-id');
    const app = btn.getAttribute('data-stop-app');
    const shortId = btn.getAttribute('data-stop-short');
    if (!confirm(t('confirmStop', { app, id: shortId }))) return;
    busy = true;
    btn.disabled = true;
    try {
      const res = await fetch(`/api/containers/${encodeURIComponent(id)}/stop`, {
        method: 'POST',
        headers: { 'X-Berth-Node-CSRF': CSRF },
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      showErr('');
      await loadStatus();
    } catch (e) {
      showErr(String(e.message || e));
    } finally {
      busy = false;
      btn.disabled = false;
    }
  });

  applyStaticI18n();
  loadStatus();
  setInterval(loadStatus, 5000);
})();
</script>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use berth_common::DEFAULT_ALLOWED_IMAGES;
    use std::time::Duration;

    struct MockNodeBackend {
        accepting: AtomicBool,
        stopped_ids: StdRwLock<Vec<String>>,
    }

    impl MockNodeBackend {
        fn new(accepting: bool) -> Self {
            Self {
                accepting: AtomicBool::new(accepting),
                stopped_ids: StdRwLock::new(Vec::new()),
            }
        }
    }

    impl NodeUiBackend for MockNodeBackend {
        fn is_accepting_deploys(&self) -> bool {
            self.accepting.load(Ordering::Relaxed)
        }

        fn set_accepting_deploys(&self, accepting: bool) {
            self.accepting.store(accepting, Ordering::Relaxed);
        }

        fn snapshot(&self) -> BoxFuture<'_, Result<NodeRuntimeSnapshot>> {
            Box::pin(async {
                Ok(NodeRuntimeSnapshot {
                    docker_version: "29.10.0".into(),
                    os: "linux".into(),
                    arch: "amd64".into(),
                    configured_runtime: "runsc".into(),
                    gvisor_available: true,
                    runtime_enforced_sandbox: true,
                    total_memory_mb: 2048,
                    cpu_cores: 2,
                    allowed_images: DEFAULT_ALLOWED_IMAGES
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                    max_image_size_mb: 2048,
                    containers: vec![LocalManagedContainer {
                        container_id: "abcdef0123456789".into(),
                        short_id: "abcdef012345".into(),
                        container_name: "berth-app-demo-r1".into(),
                        app_id: "app-1".into(),
                        app_name: "demo".into(),
                        release_id: "r1".into(),
                        image: "berth/demo:r1".into(),
                        state: "running".into(),
                        status_text: "Up 2 minutes".into(),
                        created: 1_700_000_000,
                        cpu_percent: 1.5,
                        memory_usage_mb: 42.0,
                        memory_limit_mb: 256,
                        egress_disabled: true,
                    }],
                })
            })
        }

        fn emergency_stop(
            &self,
            container_id: &str,
        ) -> BoxFuture<'_, std::result::Result<(), EmergencyStopError>> {
            let id = container_id.to_string();
            Box::pin(async move {
                if id == "unmanaged-cid" {
                    return Err(EmergencyStopError::NotManaged(
                        "not managed by Berth".into(),
                    ));
                }
                if id == "missing-cid" {
                    return Err(EmergencyStopError::NotFound("not found".into()));
                }
                self.stopped_ids.write().unwrap().push(id);
                Ok(())
            })
        }
    }

    #[test]
    fn ui_listen_enforces_strict_loopback_and_off_variants() {
        assert_eq!(
            parse_ui_listen_addr("127.0.0.1:8083").unwrap(),
            Some("127.0.0.1:8083".parse().unwrap())
        );
        assert_eq!(
            parse_ui_listen_addr("127.0.0.1:0").unwrap(),
            Some("127.0.0.1:0".parse().unwrap())
        );
        assert_eq!(
            parse_ui_listen_addr("[::1]:8083").unwrap(),
            Some("[::1]:8083".parse().unwrap())
        );
        assert_eq!(parse_ui_listen_addr("off").unwrap(), None);
        assert_eq!(parse_ui_listen_addr("NONE").unwrap(), None);
        assert_eq!(parse_ui_listen_addr("").unwrap(), None);

        // Non-loopback binds MUST be rejected with clear SSH forwarding guidance!
        let err = parse_ui_listen_addr("0.0.0.0:8083")
            .unwrap_err()
            .to_string();
        assert!(err.contains("loopback"), "got: {err}");
        assert!(err.contains("ssh -L 8083:127.0.0.1:8083"), "got: {err}");
        assert!(parse_ui_listen_addr("[::]:8083").is_err());
        assert!(parse_ui_listen_addr("192.168.1.50:8083").is_err());
        assert!(parse_ui_listen_addr("100.64.0.1:8083").is_err());
    }

    #[test]
    fn host_origin_and_hub_sanitization_helpers() {
        assert!(is_loopback_host_port("127.0.0.1:8083"));
        assert!(is_loopback_host_port("localhost:8083"));
        assert!(is_loopback_host_port("LOCALHOST"));
        assert!(is_loopback_host_port("[::1]:8083"));
        assert!(!is_loopback_host_port("evil.attacker.com:8083"));
        assert!(!is_loopback_host_port("192.168.1.5:8083"));
        assert!(!is_loopback_host_port(""));

        assert!(origin_matches_loopback_host(
            "http://127.0.0.1:8083",
            "127.0.0.1:8083"
        ));
        assert!(origin_matches_loopback_host(
            "https://127.0.0.1:8083",
            "127.0.0.1:8083"
        ));
        assert!(origin_matches_loopback_host(
            "http://LOCALHOST:8083",
            "localhost:8083"
        ));
        assert!(origin_matches_loopback_host(
            "http://[::1]:8083",
            "[::1]:8083"
        ));
        // Different loopback port, different loopback host, missing port, bad scheme, or path -> rejected
        assert!(!origin_matches_loopback_host(
            "http://127.0.0.1:9999",
            "127.0.0.1:8083"
        ));
        assert!(!origin_matches_loopback_host(
            "http://localhost:8083",
            "127.0.0.1:8083"
        ));
        assert!(!origin_matches_loopback_host(
            "http://127.0.0.1",
            "127.0.0.1:8083"
        ));
        assert!(!origin_matches_loopback_host(
            "http://[::1]:8083",
            "127.0.0.1:8083"
        ));
        assert!(!origin_matches_loopback_host(
            "ws://127.0.0.1:8083",
            "127.0.0.1:8083"
        ));
        assert!(!origin_matches_loopback_host(
            "http://127.0.0.1:8083/path",
            "127.0.0.1:8083"
        ));
        assert!(!origin_matches_loopback_host(
            "https://evil.example.com",
            "127.0.0.1:8083"
        ));
        assert!(!origin_matches_loopback_host("null", "127.0.0.1:8083"));

        assert!(is_loopback_http_url("http://127.0.0.1:8083"));
        assert!(is_loopback_http_url("http://localhost:8083/api/status"));
        assert!(!is_loopback_http_url("http://10.0.0.1:8083"));
        assert!(!is_loopback_http_url("https://hub.example.com"));

        assert_eq!(
            sanitize_hub_origin("https://user:secret@console.example.com:8443/api/v1?x=1"),
            "https://console.example.com:8443"
        );
        assert_eq!(
            sanitize_hub_origin("ws://127.0.0.1:8081/ws"),
            "http://127.0.0.1:8081"
        );
    }

    #[tokio::test]
    async fn loopback_gui_enforces_host_dns_rebinding_csrf_origin_drain_and_stop() {
        let backend = Arc::new(MockNodeBackend::new(true));
        let daemon = Arc::new(NodeDaemonState::new("https://hub.example.com"));
        daemon.control_connected.store(true, Ordering::Relaxed);
        daemon.tunnel_connected.store(true, Ordering::Relaxed);

        let (router, csrf_token) = build_ui_router(backend.clone(), daemon.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = format!("http://{addr}");

        // 1. DNS rebinding Host header -> 403 Forbidden
        let rebind = client
            .get(format!("{base}/api/status"))
            .header(header::HOST, "evil.rebind.attacker:8083")
            .send()
            .await
            .unwrap();
        assert_eq!(rebind.status(), StatusCode::FORBIDDEN);

        // 2. Valid GET / embeds CSRF token & security headers
        let html_resp = client.get(format!("{base}/")).send().await.unwrap();
        assert_eq!(html_resp.status(), StatusCode::OK);
        assert_eq!(
            html_resp.headers().get(header::X_FRAME_OPTIONS).unwrap(),
            "DENY"
        );
        assert!(html_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'"));
        let html = html_resp.text().await.unwrap();
        assert!(html.contains(&csrf_token));

        // 3. Valid GET /api/status
        let st: NodeLocalStatus = client
            .get(format!("{base}/api/status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(st.accepting_deploys);
        assert!(st.control_connected);
        assert!(st.tunnel_connected);
        assert_eq!(st.policy_trust, ImagePolicyTrust::CuratedTrusted);
        assert_eq!(st.containers.len(), 1);

        // 4. POST /api/drain without CSRF token -> 403
        let no_csrf = client
            .post(format!("{base}/api/drain"))
            .json(&json!({ "draining": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

        // 5. POST /api/drain with wrong CSRF token -> 403
        let bad_csrf = client
            .post(format!("{base}/api/drain"))
            .header(CSRF_HEADER, "deadbeef")
            .json(&json!({ "draining": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);

        // 6. POST /api/drain with cross-origin or mismatched-port loopback Origin -> 403 even with valid CSRF
        let bad_origin = client
            .post(format!("{base}/api/drain"))
            .header(CSRF_HEADER, &csrf_token)
            .header(header::ORIGIN, "https://evil.example.com")
            .json(&json!({ "draining": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

        let other_port = if addr.port() == 65535 {
            addr.port() - 1
        } else {
            addr.port() + 1
        };
        let wrong_loopback_port_origin = client
            .post(format!("{base}/api/drain"))
            .header(CSRF_HEADER, &csrf_token)
            .header(header::ORIGIN, format!("http://127.0.0.1:{other_port}"))
            .json(&json!({ "draining": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_loopback_port_origin.status(), StatusCode::FORBIDDEN);

        let wrong_loopback_host_origin = client
            .post(format!("{base}/api/containers/abcdef0123456789/stop"))
            .header(CSRF_HEADER, &csrf_token)
            .header(header::ORIGIN, format!("http://localhost:{}", addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_loopback_host_origin.status(), StatusCode::FORBIDDEN);

        // 7. Valid POST /api/drain toggles accepting_deploys AND wakes heartbeat_notify!
        let notified = daemon.heartbeat_notify.notified();
        tokio::pin!(notified);
        let ok_drain = client
            .post(format!("{base}/api/drain"))
            .header(CSRF_HEADER, &csrf_token)
            .header(header::ORIGIN, format!("http://{addr}"))
            .json(&json!({ "draining": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_drain.status(), StatusCode::OK);
        assert!(!backend.is_accepting_deploys());
        tokio::time::timeout(Duration::from_secs(1), notified)
            .await
            .expect("toggling drain must wake heartbeat_notify immediately");

        // 8. Emergency stop enforces unmanaged -> 403, missing -> 404, managed -> 200
        let unmanaged = client
            .post(format!("{base}/api/containers/unmanaged-cid/stop"))
            .header(CSRF_HEADER, &csrf_token)
            .send()
            .await
            .unwrap();
        assert_eq!(unmanaged.status(), StatusCode::FORBIDDEN);

        let missing = client
            .post(format!("{base}/api/containers/missing-cid/stop"))
            .header(CSRF_HEADER, &csrf_token)
            .send()
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);

        let managed = client
            .post(format!("{base}/api/containers/abcdef0123456789/stop"))
            .header(CSRF_HEADER, &csrf_token)
            .send()
            .await
            .unwrap();
        assert_eq!(managed.status(), StatusCode::OK);
        assert_eq!(
            backend.stopped_ids.read().unwrap().as_slice(),
            &["abcdef0123456789".to_string()]
        );

        server.abort();
    }
}
