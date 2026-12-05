mod ui;

use anyhow::{anyhow, Context, Result};
use berth_common::{
    classify_image_policy, parse_allowed_images_csv, parse_tunnel_target, read_datagram,
    write_datagram, AgentToControl, AllowedPort, ControlToAgent, ImagePolicyTrust, TunnelMux,
    TunnelProto, TunnelStream, DEFAULT_ALLOWED_IMAGES_CSV,
};
use berth_runtime::{
    inspect_local_containers_standalone, LocalManagedContainer, LocalNode, LocalNodeConfig,
    RouteTable, DEFAULT_MAX_IMAGE_SIZE_MB,
};
use bytes::Bytes;
use clap::{Parser, Subcommand};
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::split;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch, RwLock};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tracing::{info, warn};
use ui::{
    bind_and_spawn_ui, is_loopback_http_url, local_hostname, parse_ui_listen_addr, NodeDaemonState,
    NodeLocalStatus,
};

const MAX_CONTROL_WS_BYTES: usize = 4 * 1024 * 1024;
const MAX_TUNNEL_WS_BYTES: usize = 256 * 1024;
const UDP_SESSION_IDLE: Duration = Duration::from_secs(65);

#[derive(Parser)]
#[command(
    name = "berth-node",
    version,
    about = "Berth Compute Node — Pure OCI gVisor (runsc) container runtime, loopback operator GUI & reverse tunnel"
)]
struct Args {
    #[command(subcommand)]
    command: Option<CliSubcommand>,
    /// berth-hub URL (e.g. https://hub.example.com or http://127.0.0.1:8081)
    #[arg(long, env = "BERTH_HUB_URL")]
    hub_url: Option<String>,
    /// Path to a chmod 600 file containing the server join token (alternative to BERTH_JOIN_TOKEN env var)
    #[arg(long, env = "BERTH_JOIN_TOKEN_FILE")]
    join_token_file: Option<PathBuf>,
    /// Read the server join token from stdin (avoids shell history and process argv exposure)
    #[arg(long, default_value_t = false)]
    join_token_stdin: bool,
    /// Allow falling back to standard runc when gVisor is unavailable (development only)
    #[arg(long, default_value_t = false, env = "BERTH_ALLOW_RUNC")]
    allow_runc: bool,
    /// Maximum uncompressed OCI image size in MiB (0 = unlimited)
    #[arg(long, default_value_t = DEFAULT_MAX_IMAGE_SIZE_MB, env = "BERTH_MAX_IMAGE_SIZE_MB")]
    max_image_size_mb: u64,
    /// Comma-separated remote OCI image allowlist (empty or 'none' = local berth:// push only; default: curated trusted public registries)
    #[arg(long, default_value = DEFAULT_ALLOWED_IMAGES_CSV, env = "BERTH_ALLOWED_IMAGES")]
    allowed_images: String,
    /// Loopback-only bind address for the embedded Node Operator GUI ('off' or 'none' to disable)
    #[arg(long, default_value = "127.0.0.1:8083", env = "BERTH_NODE_UI_LISTEN")]
    ui_listen: String,
    /// Start in local drain mode (pause accepting new deployments until unpaused in Node GUI)
    #[arg(long, default_value_t = false, env = "BERTH_NODE_DRAIN")]
    drain: bool,
}

#[derive(Subcommand)]
enum CliSubcommand {
    /// Inspect local Berth-managed containers and node status directly from Docker (works even if Hub/daemon is offline)
    Status {
        /// Optional local Docker socket/pipe path override
        #[arg(long, env = "BERTH_DOCKER_SOCKET")]
        docker_socket: Option<String>,
        /// Loopback URL of the running berth-node operator GUI for live daemon state
        #[arg(
            long,
            default_value = "http://127.0.0.1:8083",
            env = "BERTH_NODE_UI_URL"
        )]
        ui_url: String,
        /// Output machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Serialize)]
struct CliStatusReport {
    hostname: String,
    docker_version: String,
    os: String,
    arch: String,
    gvisor_available: bool,
    total_memory_mb: u64,
    cpu_cores: u32,
    daemon_running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hub_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    control_connected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tunnel_connected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    accepting_deploys: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    configured_runtime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    runtime_enforced_sandbox: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_trust: Option<ImagePolicyTrust>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allowed_images: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_image_size_mb: Option<u64>,
    containers: Vec<LocalManagedContainer>,
}

struct ActiveTask {
    cancel_tx: watch::Sender<bool>,
    handle: tokio::task::JoinHandle<()>,
}

fn build_http_base_url(hub_url: &str) -> Result<String> {
    let trimmed = hub_url.trim().trim_end_matches('/');
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        Ok(trimmed.to_string())
    } else if let Some(rest) = trimmed.strip_prefix("wss://") {
        Ok(format!("https://{rest}"))
    } else if let Some(rest) = trimmed.strip_prefix("ws://") {
        Ok(format!("http://{rest}"))
    } else {
        Err(anyhow!(
            "Invalid hub URL '{hub_url}': expected http(s):// or ws(s)://"
        ))
    }
}

fn resolve_join_token_with<F>(
    token_file: Option<&Path>,
    from_stdin: bool,
    env_token: Option<&str>,
    read_stdin: F,
) -> Result<String>
where
    F: FnOnce() -> Result<String>,
{
    if token_file.is_some() && from_stdin {
        return Err(anyhow!(
            "Specify only one of --join-token-file or --join-token-stdin."
        ));
    }

    let raw = if let Some(path) = token_file {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(path) {
                if (meta.permissions().mode() & 0o077) != 0 {
                    warn!(
                        path = %path.display(),
                        "join token file is accessible to group/others; recommend chmod 600"
                    );
                }
            }
        }
        std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read join token file '{}'", path.display()))?
    } else if from_stdin {
        read_stdin().context("Failed to read join token from stdin")?
    } else if let Some(env_val) = env_token {
        env_val.to_string()
    } else {
        return Err(anyhow!(
            "Missing server join token. Set BERTH_JOIN_TOKEN (via chmod 600 env file), pass --join-token-file <PATH>, or pipe it via --join-token-stdin."
        ));
    };

    let token = raw.trim().to_string();
    if token.is_empty() {
        return Err(anyhow!("Server join token cannot be empty."));
    }
    if token.chars().any(|c| c.is_control()) {
        return Err(anyhow!(
            "Server join token contains invalid control characters."
        ));
    }
    Ok(token)
}

fn resolve_join_token(args: &Args) -> Result<String> {
    let env_token = std::env::var("BERTH_JOIN_TOKEN").ok();
    resolve_join_token_with(
        args.join_token_file.as_deref(),
        args.join_token_stdin,
        env_token.as_deref(),
        || {
            let mut buf = String::new();
            std::io::stdin().read_to_string(&mut buf)?;
            Ok(buf)
        },
    )
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn is_cleartext_non_loopback_ws(ws_url: &str) -> bool {
    let trimmed = ws_url.trim();
    let Some(rest) = trimmed
        .get(..5)
        .filter(|prefix| prefix.eq_ignore_ascii_case("ws://"))
        .map(|_| &trimmed[5..])
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(after_bracket) = host_port.strip_prefix('[') {
        let Some((v6_str, _)) = after_bracket.split_once(']') else {
            return true;
        };
        return !v6_str
            .parse::<Ipv6Addr>()
            .is_ok_and(|v6| is_loopback_ip(IpAddr::V6(v6)));
    }
    let host = host_port
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host == "localhost" {
        return false;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return !is_loopback_ip(ip);
    }
    true
}

fn build_ws_endpoint(hub_url: &str, path: &str) -> Result<String> {
    let trimmed = hub_url.trim().trim_end_matches('/');
    let ws_base = if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if trimmed.starts_with("wss://") || trimmed.starts_with("ws://") {
        trimmed.to_string()
    } else {
        return Err(anyhow!(
            "Invalid hub URL '{hub_url}': expected http(s):// or ws(s)://"
        ));
    };
    Ok(format!("{ws_base}{path}"))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

async fn fetch_local_daemon_status(ui_url: &str) -> Option<NodeLocalStatus> {
    if !is_loopback_http_url(ui_url) {
        return None;
    }
    let endpoint = format!("{}/api/status", ui_url.trim().trim_end_matches('/'));
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(1))
        .build()
        .ok()?;
    let resp = client.get(&endpoint).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<NodeLocalStatus>().await.ok()
}

async fn run_status_command(
    docker_socket: Option<&str>,
    ui_url: &str,
    json_output: bool,
) -> Result<()> {
    let snap = inspect_local_containers_standalone(docker_socket).await?;
    let daemon_opt = fetch_local_daemon_status(ui_url).await;

    let report = if let Some(daemon) = daemon_opt {
        CliStatusReport {
            hostname: daemon.hostname,
            docker_version: snap.docker_version,
            os: snap.os,
            arch: snap.arch,
            gvisor_available: snap.gvisor_available,
            total_memory_mb: snap.total_memory_mb,
            cpu_cores: snap.cpu_cores,
            daemon_running: true,
            node_id: daemon.node_id,
            hub_url: Some(daemon.hub_url),
            control_connected: Some(daemon.control_connected),
            tunnel_connected: Some(daemon.tunnel_connected),
            accepting_deploys: Some(daemon.accepting_deploys),
            configured_runtime: Some(daemon.configured_runtime),
            runtime_enforced_sandbox: Some(daemon.runtime_enforced_sandbox),
            policy_trust: Some(daemon.policy_trust),
            allowed_images: Some(daemon.allowed_images),
            max_image_size_mb: Some(daemon.max_image_size_mb),
            containers: daemon.containers,
        }
    } else {
        CliStatusReport {
            hostname: local_hostname(),
            docker_version: snap.docker_version,
            os: snap.os,
            arch: snap.arch,
            gvisor_available: snap.gvisor_available,
            total_memory_mb: snap.total_memory_mb,
            cpu_cores: snap.cpu_cores,
            daemon_running: false,
            node_id: None,
            hub_url: None,
            control_connected: None,
            tunnel_connected: None,
            accepting_deploys: None,
            configured_runtime: None,
            runtime_enforced_sandbox: None,
            policy_trust: None,
            allowed_images: None,
            max_image_size_mb: None,
            containers: snap.containers,
        }
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!(
        "Berth Node: {} ({}/{} · Docker {} · {} vCPU / {} MiB)",
        report.hostname,
        report.os,
        report.arch,
        report.docker_version,
        report.cpu_cores,
        report.total_memory_mb
    );
    println!(
        "gVisor (runsc): {}",
        if report.gvisor_available {
            "available"
        } else {
            "unavailable"
        }
    );
    if report.daemon_running {
        let deploy_mode = if report.accepting_deploys.unwrap_or(true) {
            "accepting deploys"
        } else {
            "DRAINING (paused)"
        };
        let policy_desc = match report.policy_trust {
            Some(ImagePolicyTrust::LocalOnly) => "local push only (berth://)".to_string(),
            Some(ImagePolicyTrust::CuratedTrusted) => format!(
                "trusted registries ({})",
                report.allowed_images.as_deref().unwrap_or(&[]).join(", ")
            ),
            Some(ImagePolicyTrust::CustomOrWildcard) => format!(
                "custom/wildcard ({})",
                report.allowed_images.as_deref().unwrap_or(&[]).join(", ")
            ),
            None => "unknown".to_string(),
        };
        println!(
            "Daemon:     running · {} · runtime={} · control={} · tunnel={}",
            deploy_mode,
            report.configured_runtime.as_deref().unwrap_or("unknown"),
            if report.control_connected.unwrap_or(false) {
                "connected"
            } else {
                "disconnected"
            },
            if report.tunnel_connected.unwrap_or(false) {
                "connected"
            } else {
                "disconnected"
            }
        );
        println!(
            "Hub:        {}",
            report.hub_url.as_deref().unwrap_or("unknown")
        );
        println!(
            "Policy:     {} · max_image_size={} MiB",
            policy_desc,
            report.max_image_size_mb.unwrap_or(0)
        );
    } else {
        println!("Daemon:     not reachable at {ui_url} (showing direct Docker inspection)");
    }

    println!();
    if report.containers.is_empty() {
        println!("Managed containers: none");
    } else {
        println!(
            "{:<20} {:<18} {:<14} {:<11} {:<7} {:<16} {:<9} IMAGE",
            "APP", "RELEASE", "CONTAINER", "STATE", "CPU%", "MEM", "EGRESS"
        );
        for c in &report.containers {
            let mem = if c.memory_limit_mb > 0 {
                format!("{:.1}/{}M", c.memory_usage_mb, c.memory_limit_mb)
            } else {
                format!("{:.1}M", c.memory_usage_mb)
            };
            let egress = if c.egress_disabled {
                "isolated"
            } else {
                "allowed"
            };
            println!(
                "{:<20} {:<18} {:<14} {:<11} {:<7.1} {:<16} {:<9} {}",
                c.app_name,
                if c.release_id.is_empty() {
                    "-"
                } else {
                    c.release_id.as_str()
                },
                c.short_id,
                c.state,
                c.cpu_percent,
                mem,
                egress,
                c.image
            );
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    if let Some(CliSubcommand::Status {
        docker_socket,
        ui_url,
        json,
    }) = args.command
    {
        return run_status_command(docker_socket.as_deref(), &ui_url, json).await;
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "berth_node=info,berth_runtime=info".into()),
        )
        .init();

    let hub_url = args
        .hub_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("Missing required --hub-url (or BERTH_HUB_URL env var)."))?
        .to_string();
    let ui_listen_addr = parse_ui_listen_addr(&args.ui_listen)?;
    let join_token = resolve_join_token(&args)?;
    let hub_http_url = build_http_base_url(&hub_url)?;
    let allowed_images = parse_allowed_images_csv(&args.allowed_images);
    let policy_trust = classify_image_policy(&allowed_images);
    let node_config = LocalNodeConfig {
        allow_runc: args.allow_runc,
        max_image_size_mb: args.max_image_size_mb,
        allowed_images,
        hub_http_url: hub_http_url.clone(),
        node_token: join_token.clone(),
        accepting_deploys: !args.drain,
    };

    let routes = RouteTable::new();
    let (local_node, initial_caps) =
        LocalNode::connect(node_config.clone(), routes.clone()).await?;
    let local_node = Arc::new(local_node);
    let daemon_state = Arc::new(NodeDaemonState::new(&hub_http_url));

    info!(
        runtime = %initial_caps.configured_runtime,
        sandbox = initial_caps.runtime_enforced_sandbox,
        os = %initial_caps.os,
        arch = %initial_caps.arch,
        accepting_deploys = initial_caps.accepting_deploys,
        policy_trust = ?policy_trust,
        allowed_images = ?node_config.allowed_images,
        max_image_size_mb = node_config.max_image_size_mb,
        "berth-node initialized local container runtime"
    );
    if args.drain {
        warn!("berth-node started in local drain mode (--drain); new deployments will be rejected until resumed");
    }
    if policy_trust == ImagePolicyTrust::CustomOrWildcard {
        warn!(
            allowed_images = ?node_config.allowed_images,
            "custom or wildcard remote OCI registries configured; this explicitly opts out of Berth's default curated trusted-registry host-SSRF guarantee"
        );
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        info!("shutdown signal received; closing berth-node connections");
        let _ = shutdown_tx.send(true);
    });

    let ui_task = if let Some(ui_addr) = ui_listen_addr {
        Some(
            bind_and_spawn_ui(
                ui_addr,
                local_node.clone(),
                daemon_state.clone(),
                shutdown_rx.clone(),
            )
            .await?,
        )
    } else {
        info!("local Node Operator GUI disabled (--ui-listen off)");
        None
    };

    let control_ws_url = build_ws_endpoint(&hub_url, "/api/v1/node/connect")?;
    let tunnel_ws_url = build_ws_endpoint(&hub_url, "/api/v1/node/tunnel")?;
    if is_cleartext_non_loopback_ws(&control_ws_url) {
        warn!(
            url = %control_ws_url,
            "connecting to berth-hub over unencrypted ws:// to a non-loopback host; join token and container environment secrets travel in cleartext unless wrapped in TLS or an encrypted VPN (e.g. Tailscale/WireGuard)"
        );
    }

    let tunnel_token = join_token.clone();
    let tunnel_routes = routes.clone();
    let tunnel_daemon = daemon_state.clone();
    let tunnel_shutdown = shutdown_rx.clone();
    let tunnel_task = tokio::spawn(async move {
        run_tunnel_loop(
            &tunnel_ws_url,
            &tunnel_token,
            tunnel_routes,
            tunnel_daemon,
            tunnel_shutdown,
        )
        .await;
    });

    let mut ctrl_shutdown = shutdown_rx.clone();
    let mut backoff_secs = 1u64;
    loop {
        if *ctrl_shutdown.borrow() {
            break;
        }
        info!(url = %control_ws_url, "connecting to berth-hub");
        let started = Instant::now();
        match connect_and_serve(
            &control_ws_url,
            &join_token,
            local_node.clone(),
            daemon_state.clone(),
            ctrl_shutdown.clone(),
        )
        .await
        {
            Ok(()) => {
                if *ctrl_shutdown.borrow() {
                    break;
                }
                warn!("hub connection closed cleanly; reconnecting...");
                backoff_secs = 1;
            }
            Err(err) => {
                if *ctrl_shutdown.borrow() {
                    break;
                }
                if started.elapsed() > Duration::from_secs(10) {
                    backoff_secs = 1;
                }
                warn!(error = %err, retry_in_secs = backoff_secs, "hub connection error");
            }
        }
        tokio::select! {
            _ = ctrl_shutdown.changed() => break,
            _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
        }
        backoff_secs = (backoff_secs * 2).min(30);
    }

    let _ = tokio::time::timeout(Duration::from_secs(5), tunnel_task).await;
    if let Some(task) = ui_task {
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    }
    Ok(())
}

async fn run_tunnel_loop(
    ws_url: &str,
    join_token: &str,
    routes: RouteTable,
    daemon: Arc<NodeDaemonState>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut backoff_secs = 1u64;
    loop {
        if *shutdown.borrow() {
            return;
        }
        let started = Instant::now();
        match connect_and_serve_tunnel(
            ws_url,
            join_token,
            routes.clone(),
            daemon.clone(),
            shutdown.clone(),
        )
        .await
        {
            Ok(()) => {
                if *shutdown.borrow() {
                    return;
                }
                warn!("reverse tunnel closed cleanly; reconnecting...");
                backoff_secs = 1;
            }
            Err(err) => {
                if *shutdown.borrow() {
                    return;
                }
                if started.elapsed() > Duration::from_secs(10) {
                    backoff_secs = 1;
                }
                warn!(error = %err, retry_in_secs = backoff_secs, "reverse tunnel error");
            }
        }
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
        }
        backoff_secs = (backoff_secs * 2).min(15);
    }
}

async fn connect_and_serve_tunnel(
    ws_url: &str,
    join_token: &str,
    routes: RouteTable,
    daemon: Arc<NodeDaemonState>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut req = ws_url
        .into_client_request()
        .context("Invalid hub tunnel WS URL")?;
    let auth_val = HeaderValue::from_str(&format!("Bearer {join_token}"))
        .context("Invalid join token characters")?;
    req.headers_mut().insert("Authorization", auth_val);

    let mut ws_config = WebSocketConfig::default();
    ws_config.max_message_size = Some(MAX_TUNNEL_WS_BYTES);
    ws_config.max_frame_size = Some(MAX_TUNNEL_WS_BYTES);
    // Disable Nagle's algorithm so multiplexed HTTP/TCP/UDP tunnel frames don't stall on delayed ACKs.
    let (ws_stream, _) = tokio_tungstenite::connect_async_with_config(req, Some(ws_config), true)
        .await
        .context("Tunnel WebSocket handshake failed")?;
    daemon.tunnel_connected.store(true, Ordering::Relaxed);
    info!(url = %ws_url, "reverse tunnel connected to berth-hub");

    let (mut ws_sink, mut ws_rx) = ws_stream.split();
    let (mux, mut out_rx) = TunnelMux::new(false);

    let mut writer = tokio::spawn(async move {
        let mut ping_interval = tokio::time::interval(Duration::from_secs(25));
        ping_interval.tick().await;
        loop {
            tokio::select! {
                maybe_frame = out_rx.recv() => {
                    match maybe_frame {
                        Some(frame) => {
                            if ws_sink.send(Message::Binary(frame)).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                _ = ping_interval.tick() => {
                    if ws_sink.send(Message::Ping(Bytes::new())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut exit_err: Option<anyhow::Error> = None;
    loop {
        let frame = tokio::select! {
            _ = shutdown.changed() => break,
            _ = &mut writer => {
                exit_err = Some(anyhow!("Tunnel WebSocket writer closed"));
                break;
            }
            next = tokio::time::timeout(Duration::from_secs(75), ws_rx.next()) => match next {
                Ok(Some(Ok(m))) => m,
                Ok(Some(Err(e))) => {
                    exit_err = Some(anyhow!("Tunnel WebSocket read error: {e}"));
                    break;
                }
                Ok(None) => break,
                Err(_) => {
                    exit_err = Some(anyhow!("Tunnel WebSocket timed out"));
                    break;
                }
            }
        };
        match frame {
            Message::Binary(data) => {
                if let Some((target, mut tunnel_stream)) = mux.handle_frame(&data) {
                    let routes = routes.clone();
                    tokio::spawn(async move {
                        let Some(parsed) = parse_tunnel_target(&target) else {
                            warn!(target = %target, "reverse tunnel open with malformed target");
                            return;
                        };
                        let Some(upstream) = resolve_container_endpoint(
                            &routes,
                            parsed.app_name,
                            parsed.protocol,
                            parsed.port,
                        ) else {
                            warn!(target = %target, "reverse tunnel open for unknown or disallowed app route");
                            return;
                        };
                        if parsed.protocol == TunnelProto::Udp {
                            let Ok(upstream_addr) = upstream.parse::<SocketAddr>() else {
                                warn!(app = %parsed.app_name, upstream = %upstream, "invalid UDP container endpoint");
                                return;
                            };
                            let bind_addr = if upstream_addr.is_ipv6() {
                                "[::]:0"
                            } else {
                                "0.0.0.0:0"
                            };
                            let udp = match UdpSocket::bind(bind_addr).await {
                                Ok(socket) => socket,
                                Err(e) => {
                                    warn!(app = %parsed.app_name, error = %e, "failed to bind UDP socket");
                                    return;
                                }
                            };
                            serve_udp_tunnel(tunnel_stream, udp, upstream_addr).await;
                            return;
                        }

                        match tokio::time::timeout(
                            Duration::from_secs(5),
                            TcpStream::connect(&upstream),
                        )
                        .await
                        {
                            Ok(Ok(mut tcp)) => {
                                let _ = tcp.set_nodelay(true);
                                let _ = tokio::io::copy_bidirectional(&mut tunnel_stream, &mut tcp)
                                    .await;
                            }
                            Ok(Err(e)) => {
                                warn!(
                                    app = %parsed.app_name,
                                    upstream = %upstream,
                                    error = %e,
                                    "reverse tunnel failed to connect to container"
                                );
                            }
                            Err(_) => {
                                warn!(
                                    app = %parsed.app_name,
                                    upstream = %upstream,
                                    "reverse tunnel timed out connecting to container"
                                );
                            }
                        }
                    });
                }
            }
            Message::Close(_) => break,
            Message::Ping(_) | Message::Pong(_) | Message::Text(_) | Message::Frame(_) => {}
        }
    }

    daemon.tunnel_connected.store(false, Ordering::Relaxed);
    mux.close_all();
    writer.abort();
    if let Some(err) = exit_err {
        return Err(err);
    }
    Ok(())
}

/// Resolves an app name + `(protocol, port)` strictly to that app's local Docker-verified IP
/// and explicitly declared `allowed_ports`. Apps with `routes: []` have an empty allowlist
/// and can never be dialed via the reverse tunnel.
fn resolve_container_endpoint(
    routes: &RouteTable,
    app_name: &str,
    protocol: TunnelProto,
    port: u16,
) -> Option<String> {
    let entry = routes.lookup_by_app(app_name)?;
    if entry.upstream_ip.is_empty() || port == 0 {
        return None;
    }
    let requested = AllowedPort { protocol, port };
    if !entry.allowed_ports.contains(&requested) {
        warn!(
            app = %app_name,
            ?protocol,
            port,
            allowed = ?entry.allowed_ports,
            "blocked tunnel request to undeclared container port/protocol"
        );
        return None;
    }
    if entry.upstream_ip.contains(':') && !entry.upstream_ip.starts_with('[') {
        Some(format!("[{}]:{port}", entry.upstream_ip))
    } else {
        Some(format!("{}:{port}", entry.upstream_ip))
    }
}

async fn serve_udp_tunnel(tunnel: TunnelStream, udp: UdpSocket, upstream: SocketAddr) {
    let (mut tunnel_rx, mut tunnel_tx) = split(tunnel);
    let started = Instant::now();
    let last_activity_ms = AtomicU64::new(0);

    // Run both directions inline inside one `select!` so cancelling or finishing the session
    // synchronously drops both tunnel halves and `UdpSocket` without detached subtasks.
    let to_udp = async {
        let mut buf = Vec::new();
        while let Ok(Some(n)) = read_datagram(&mut tunnel_rx, &mut buf).await {
            last_activity_ms.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
            if udp.send_to(&buf[..n], upstream).await.is_err() {
                break;
            }
        }
    };

    let to_tunnel = async {
        let mut buf = vec![0u8; 65_535];
        loop {
            let Ok((n, src)) = udp.recv_from(&mut buf).await else {
                break;
            };
            if src != upstream {
                continue;
            }
            last_activity_ms.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
            if write_datagram(&mut tunnel_tx, &buf[..n]).await.is_err() {
                break;
            }
        }
    };

    // Expire only when BOTH directions have been idle for `UDP_SESSION_IDLE` so unidirectional
    // UDP streams (telemetry, syslog, server-push) stay alive while packets flow.
    let idle_watchdog = async {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tick.tick().await;
            let now_ms = started.elapsed().as_millis() as u64;
            let last_ms = last_activity_ms.load(Ordering::Relaxed);
            if now_ms.saturating_sub(last_ms) >= UDP_SESSION_IDLE.as_millis() as u64 {
                break;
            }
        }
    };

    tokio::select! {
        _ = to_udp => {}
        _ = to_tunnel => {}
        _ = idle_watchdog => {}
    }
}

async fn connect_and_serve(
    ws_url: &str,
    join_token: &str,
    local_node: Arc<LocalNode>,
    daemon: Arc<NodeDaemonState>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut req = ws_url.into_client_request().context("Invalid hub WS URL")?;
    let auth_val = HeaderValue::from_str(&format!("Bearer {join_token}"))
        .context("Invalid join token characters")?;
    req.headers_mut().insert("Authorization", auth_val);

    let mut ws_config = WebSocketConfig::default();
    ws_config.max_message_size = Some(MAX_CONTROL_WS_BYTES);
    ws_config.max_frame_size = Some(MAX_CONTROL_WS_BYTES);
    let (ws_stream, _) = tokio_tungstenite::connect_async_with_config(req, Some(ws_config), true)
        .await
        .context("WebSocket handshake failed")?;
    daemon.control_connected.store(true, Ordering::Relaxed);
    let (mut ws_sink, mut ws_rx) = ws_stream.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<AgentToControl>();

    let (caps, _) = local_node.probe_capabilities().await?;
    let _ = out_tx.send(AgentToControl::Hello { capabilities: caps });

    let mut writer = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if let Ok(text) = serde_json::to_string(&msg) {
                if ws_sink.send(Message::Text(text.into())).await.is_err() {
                    break;
                }
            }
        }
    });

    let hb_node = local_node.clone();
    let hb_daemon = daemon.clone();
    let hb_tx = out_tx.clone();
    let heartbeat = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(10));
        loop {
            tokio::select! {
                _ = interval.tick() => {}
                _ = hb_daemon.heartbeat_notify.notified() => {}
            }
            if let Ok((caps, metrics)) = hb_node.probe_capabilities().await {
                if hb_tx
                    .send(AgentToControl::Heartbeat {
                        capabilities: caps,
                        metrics,
                    })
                    .is_err()
                {
                    break;
                }
            }
        }
    });

    let active_tasks: Arc<RwLock<HashMap<String, ActiveTask>>> =
        Arc::new(RwLock::new(HashMap::new()));

    let mut exit_err: Option<anyhow::Error> = None;
    loop {
        let msg = tokio::select! {
            _ = shutdown.changed() => break,
            _ = &mut writer => {
                exit_err = Some(anyhow!("WebSocket control writer closed"));
                break;
            }
            next = tokio::time::timeout(Duration::from_secs(45), ws_rx.next()) => match next {
                Ok(Some(Ok(m))) => m,
                Ok(Some(Err(e))) => {
                    exit_err = Some(anyhow!("WebSocket read error: {e}"));
                    break;
                }
                Ok(None) => break,
                Err(_) => {
                    exit_err = Some(anyhow!("WebSocket control channel timed out"));
                    break;
                }
            }
        };

        let text = match msg {
            Message::Text(t) => t.to_string(),
            Message::Ping(_) => continue,
            Message::Close(_) => break,
            _ => continue,
        };

        let ctrl: ControlToAgent = match serde_json::from_str(&text) {
            Ok(c) => c,
            Err(e) => {
                warn!(error = %e, "ignoring malformed hub frame");
                continue;
            }
        };

        match ctrl {
            ControlToAgent::Welcome {
                node_id,
                routes,
                known_apps,
                purge_volume_app_ids,
            } => {
                daemon.set_node_id(node_id.clone());
                info!(
                    %node_id,
                    route_count = routes.len(),
                    known_apps = known_apps.len(),
                    pending_volume_purges = purge_volume_app_ids.len(),
                    "connected and registered with berth-hub"
                );
                // Reap orphans, zombie non-active release containers, and deferred volume purges
                // BEFORE reconciling live routes and accepting new commands so no race occurs.
                let purged_app_ids = local_node
                    .reconcile_orphans(&known_apps, &purge_volume_app_ids)
                    .await;
                if !purged_app_ids.is_empty() {
                    let _ = out_tx.send(AgentToControl::VolumesPurged {
                        app_ids: purged_app_ids,
                    });
                }
                local_node.reconcile_routes(routes).await;
            }
            ControlToAgent::SyncRoutes { routes } => {
                local_node.reconcile_routes(routes).await;
            }
            ControlToAgent::Cancel { request_id } => {
                if let Some(task) = active_tasks.write().await.remove(&request_id) {
                    let _ = task.cancel_tx.send(true);
                    tokio::spawn(async move {
                        let mut handle = task.handle;
                        if tokio::time::timeout(Duration::from_secs(10), &mut handle)
                            .await
                            .is_err()
                        {
                            handle.abort();
                        }
                    });
                }
            }
            ControlToAgent::Execute {
                request_id,
                command,
            } => {
                let node = local_node.clone();
                let resp_tx = out_tx.clone();
                let tasks_ref = active_tasks.clone();
                let rid = request_id.clone();
                let (ready_tx, ready_rx) = oneshot::channel::<()>();
                let (cancel_tx, cancel_rx) = watch::channel(false);

                let handle = tokio::spawn(async move {
                    // Wait until task is inserted into `active_tasks` so fast commands never leak entries.
                    let _ = ready_rx.await;
                    let (log_tx, mut log_rx) = mpsc::unbounded_channel::<String>();
                    let log_fwd_tx = resp_tx.clone();
                    let log_rid = rid.clone();
                    let log_fwd = tokio::spawn(async move {
                        while let Some(line) = log_rx.recv().await {
                            if log_fwd_tx
                                .send(AgentToControl::LogLine {
                                    request_id: log_rid.clone(),
                                    line,
                                })
                                .is_err()
                            {
                                break;
                            }
                        }
                    });

                    let outcome = node.execute_cancellable(*command, log_tx, cancel_rx).await;
                    let _ = log_fwd.await;
                    let _ = resp_tx.send(AgentToControl::Result {
                        request_id: rid.clone(),
                        outcome,
                    });
                    tasks_ref.write().await.remove(&rid);
                });

                active_tasks
                    .write()
                    .await
                    .insert(request_id, ActiveTask { cancel_tx, handle });
                let _ = ready_tx.send(());
            }
        }
    }

    daemon.control_connected.store(false, Ordering::Relaxed);
    cancel_active_tasks(&active_tasks).await;
    heartbeat.abort();
    writer.abort();
    if let Some(err) = exit_err {
        return Err(err);
    }
    Ok(())
}

async fn cancel_active_tasks(tasks: &RwLock<HashMap<String, ActiveTask>>) {
    let drained: Vec<ActiveTask> = {
        let mut guard = tasks.write().await;
        guard.drain().map(|(_, v)| v).collect()
    };
    for task in &drained {
        let _ = task.cancel_tx.send(true);
    }
    for task in drained {
        let mut handle = task.handle;
        if tokio::time::timeout(Duration::from_secs(5), &mut handle)
            .await
            .is_err()
        {
            handle.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use berth_common::RouteEntry;

    #[test]
    fn strict_protocol_and_port_allowlist_enforcement() {
        let routes = RouteTable::new();
        routes.upsert(RouteEntry {
            app_id: "app-1".into(),
            app_name: "multi".into(),
            release_id: "rel-1".into(),
            upstream_ip: "172.20.0.2".into(),
            allowed_ports: vec![
                AllowedPort {
                    protocol: TunnelProto::Tcp,
                    port: 8080,
                },
                AllowedPort {
                    protocol: TunnelProto::Tcp,
                    port: 6379,
                },
                AllowedPort {
                    protocol: TunnelProto::Udp,
                    port: 5353,
                },
            ],
        });
        assert_eq!(
            resolve_container_endpoint(&routes, "multi", TunnelProto::Tcp, 8080),
            Some("172.20.0.2:8080".into())
        );
        assert_eq!(
            resolve_container_endpoint(&routes, "multi", TunnelProto::Tcp, 6379),
            Some("172.20.0.2:6379".into())
        );
        assert_eq!(
            resolve_container_endpoint(&routes, "multi", TunnelProto::Udp, 5353),
            Some("172.20.0.2:5353".into())
        );
        // Protocol mismatch on an otherwise allowed port must be blocked.
        assert_eq!(
            resolve_container_endpoint(&routes, "multi", TunnelProto::Udp, 8080),
            None
        );
        assert_eq!(
            resolve_container_endpoint(&routes, "multi", TunnelProto::Tcp, 5353),
            None
        );
        // Undeclared container port must be blocked.
        assert_eq!(
            resolve_container_endpoint(&routes, "multi", TunnelProto::Tcp, 22),
            None
        );

        // Background worker (`routes: []` -> empty `allowed_ports`) must NEVER be dialable!
        routes.upsert(RouteEntry {
            app_id: "app-worker".into(),
            app_name: "worker".into(),
            release_id: "rel-w".into(),
            upstream_ip: "172.20.0.9".into(),
            allowed_ports: vec![],
        });
        assert_eq!(
            resolve_container_endpoint(&routes, "worker", TunnelProto::Tcp, 8080),
            None
        );

        routes.upsert(RouteEntry {
            app_id: "app-2".into(),
            app_name: "v6-app".into(),
            release_id: "rel-2".into(),
            upstream_ip: "fd00::2".into(),
            allowed_ports: vec![AllowedPort {
                protocol: TunnelProto::Tcp,
                port: 3000,
            }],
        });
        assert_eq!(
            resolve_container_endpoint(&routes, "v6-app", TunnelProto::Tcp, 3000),
            Some("[fd00::2]:3000".into())
        );
    }

    #[test]
    fn join_token_resolution_precedence_and_validation() {
        // Stdin takes precedence over env var
        let tok = resolve_join_token_with(None, true, Some("bn_env"), || Ok(" bn_stdin \n".into()))
            .unwrap();
        assert_eq!(tok, "bn_stdin");

        // Env var fallback works when file and stdin are unset
        let tok = resolve_join_token_with(None, false, Some("  bn_from_env  "), || unreachable!())
            .unwrap();
        assert_eq!(tok, "bn_from_env");

        // File takes precedence over env var
        let tmp_path =
            std::env::temp_dir().join(format!("berth-join-token-test-{}.txt", std::process::id()));
        std::fs::write(&tmp_path, "bn_from_file\n").unwrap();
        let tok =
            resolve_join_token_with(Some(&tmp_path), false, Some("bn_env"), || unreachable!())
                .unwrap();
        let _ = std::fs::remove_file(&tmp_path);
        assert_eq!(tok, "bn_from_file");

        // Both file and stdin rejected
        assert!(
            resolve_join_token_with(Some(Path::new("x")), true, None, || Ok("x".into())).is_err()
        );
        // Missing token rejected
        assert!(resolve_join_token_with(None, false, None, || unreachable!()).is_err());
        // Empty or control-char token rejected
        assert!(resolve_join_token_with(None, false, Some("   "), || unreachable!()).is_err());
        assert!(
            resolve_join_token_with(None, false, Some("bn_bad\nline"), || unreachable!()).is_err()
        );
    }

    #[test]
    fn cleartext_ws_warning_detects_non_loopback_hosts() {
        assert!(!is_cleartext_non_loopback_ws(
            "wss://console.example.com/api/v1/node/connect"
        ));
        assert!(!is_cleartext_non_loopback_ws(
            "ws://127.0.0.1:8081/api/v1/node/connect"
        ));
        assert!(!is_cleartext_non_loopback_ws(
            "ws://localhost:8081/api/v1/node/connect"
        ));
        assert!(!is_cleartext_non_loopback_ws(
            "ws://[::1]:8081/api/v1/node/connect"
        ));
        assert!(!is_cleartext_non_loopback_ws(
            "ws://[::ffff:127.0.0.1]:8081/api/v1/node/connect"
        ));
        assert!(is_cleartext_non_loopback_ws(
            "ws://console.example.com:8081/api/v1/node/connect"
        ));
        assert!(is_cleartext_non_loopback_ws(
            "ws://100.64.0.1:8081/api/v1/node/connect"
        ));
        assert!(is_cleartext_non_loopback_ws(
            "ws://[fd7a:115c:a1e0::1]:8081/api/v1/node/connect"
        ));
    }

    #[test]
    fn cli_defaults_and_removed_legacy_flags() {
        let parsed = Args::try_parse_from(["berth-node", "--hub-url", "https://hub.example.com"])
            .expect("minimal args should parse");
        assert!(parsed.command.is_none());
        assert_eq!(parsed.hub_url.as_deref(), Some("https://hub.example.com"));
        assert_eq!(parsed.allowed_images, DEFAULT_ALLOWED_IMAGES_CSV);
        assert_eq!(
            classify_image_policy(&parse_allowed_images_csv(&parsed.allowed_images)),
            ImagePolicyTrust::CuratedTrusted
        );
        assert_eq!(parsed.max_image_size_mb, 2048);
        assert!(!parsed.allow_runc);
        assert!(!parsed.join_token_stdin);
        assert!(parsed.join_token_file.is_none());
        assert_eq!(parsed.ui_listen, "127.0.0.1:8083");
        assert!(!parsed.drain);

        // Drain + loopback UI flags parse cleanly.
        let drained = Args::try_parse_from([
            "berth-node",
            "--hub-url",
            "https://hub.example.com",
            "--drain",
            "--ui-listen",
            "off",
        ])
        .unwrap();
        assert!(drained.drain);
        assert_eq!(parse_ui_listen_addr(&drained.ui_listen).unwrap(), None);

        // `berth-node status` default ui-url is 127.0.0.1:8083 and parses without --hub-url.
        let status_default = Args::try_parse_from(["berth-node", "status"]).unwrap();
        match status_default.command {
            Some(CliSubcommand::Status { ui_url, json, .. }) => {
                assert_eq!(ui_url, "http://127.0.0.1:8083");
                assert!(!json);
            }
            None => panic!("expected Status subcommand"),
        }

        // `berth-node status` explicit overrides parse cleanly.
        let status_cmd = Args::try_parse_from([
            "berth-node",
            "status",
            "--docker-socket",
            "/var/run/docker.sock",
            "--ui-url",
            "http://127.0.0.1:8090",
            "--json",
        ])
        .expect("status subcommand should parse cleanly");
        match status_cmd.command {
            Some(CliSubcommand::Status {
                docker_socket,
                ui_url,
                json,
            }) => {
                assert_eq!(docker_socket.as_deref(), Some("/var/run/docker.sock"));
                assert_eq!(ui_url, "http://127.0.0.1:8090");
                assert!(json);
            }
            None => panic!("expected Status subcommand"),
        }

        // Empty or "none" cleanly enables local-push-only mode.
        let push_only = Args::try_parse_from([
            "berth-node",
            "--hub-url",
            "https://hub.example.com",
            "--allowed-images",
            "",
        ])
        .unwrap();
        assert!(parse_allowed_images_csv(&push_only.allowed_images).is_empty());
        assert_eq!(
            classify_image_policy(&parse_allowed_images_csv(&push_only.allowed_images)),
            ImagePolicyTrust::LocalOnly
        );
        assert!(parse_allowed_images_csv("none").is_empty());

        // HTTP base URL derivation from http/https/ws/wss hub URLs.
        assert_eq!(
            build_http_base_url("https://hub.example.com/").unwrap(),
            "https://hub.example.com"
        );
        assert_eq!(
            build_http_base_url("http://127.0.0.1:8081/").unwrap(),
            "http://127.0.0.1:8081"
        );
        assert_eq!(
            build_http_base_url("wss://hub.example.com/").unwrap(),
            "https://hub.example.com"
        );
        assert_eq!(
            build_http_base_url("ws://127.0.0.1:8081").unwrap(),
            "http://127.0.0.1:8081"
        );
        assert!(build_http_base_url("ftp://hub.example.com").is_err());

        // Legacy raw argv token and pull tuning knobs must not exist.
        assert!(Args::try_parse_from([
            "berth-node",
            "--hub-url",
            "https://hub.example.com",
            "--join-token",
            "bn_secret"
        ])
        .is_err());
        assert!(Args::try_parse_from([
            "berth-node",
            "--hub-url",
            "https://hub.example.com",
            "--max-concurrent-pulls",
            "8"
        ])
        .is_err());
        assert!(Args::try_parse_from([
            "berth-node",
            "--hub-url",
            "https://hub.example.com",
            "--pull-timeout-secs",
            "60"
        ])
        .is_err());
    }
}
