use anyhow::{anyhow, Context, Result};
use berth_common::{
    classify_image_policy, parse_allowed_images_csv, parse_tunnel_target, AgentToControl,
    ControlToAgent, EnrollNodeResponse, ImagePolicyTrust, NodeCommand, OrphanVolumeView, TunnelMux,
    DEFAULT_ALLOWED_IMAGES_CSV,
};
use berth_runtime::{
    inspect_local_containers_standalone, prune_orphan_volumes_standalone, LocalManagedContainer,
    LocalNode, LocalNodeConfig, RouteTable, DEFAULT_MAX_IMAGE_SIZE_MB,
};
use bytes::Bytes;
use clap::{Parser, Subcommand};
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch, Notify, RwLock};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tracing::{info, warn};

const MAX_CONTROL_WS_BYTES: usize = 4 * 1024 * 1024;
const MAX_TUNNEL_WS_BYTES: usize = 256 * 1024;

#[derive(Parser)]
#[command(
    name = "berth-node",
    version,
    about = "Berth Compute Node — Isolated container runtime (gVisor runsc / hardened Docker runc) & reverse tunnel daemon"
)]
struct Args {
    #[command(subcommand)]
    command: Option<CliSubcommand>,
    /// berth-hub URL (e.g. https://console.example.com or http://127.0.0.1:8081)
    #[arg(long, env = "BERTH_HUB_URL")]
    hub_url: Option<String>,
    /// Path to a chmod 600 file containing the persistent node credential (alternative to BERTH_NODE_TOKEN env var)
    #[arg(long, env = "BERTH_NODE_TOKEN_FILE")]
    node_token_file: Option<PathBuf>,
    /// Read the persistent node credential from stdin (avoids shell history and process argv exposure)
    #[arg(long, default_value_t = false)]
    node_token_stdin: bool,
    /// Path to a chmod 600 file containing a single-use join token (exchanged once on startup; alternative to BERTH_JOIN_TOKEN env var)
    #[arg(long, env = "BERTH_JOIN_TOKEN_FILE")]
    join_token_file: Option<PathBuf>,
    /// Read a single-use server join token from stdin (exchanged once on startup; avoids shell history and argv exposure)
    #[arg(long, default_value_t = false)]
    join_token_stdin: bool,
    /// Allow falling back to standard runc when gVisor is unavailable
    #[arg(long, default_value_t = false, env = "BERTH_ALLOW_RUNC")]
    allow_runc: bool,
    /// Maximum uncompressed OCI image size in MiB (0 = unlimited)
    #[arg(long, default_value_t = DEFAULT_MAX_IMAGE_SIZE_MB, env = "BERTH_MAX_IMAGE_SIZE_MB")]
    max_image_size_mb: u64,
    /// Comma-separated remote OCI image allowlist (empty or 'none' = local berth:// push only; default: curated trusted public registries)
    #[arg(long, default_value = DEFAULT_ALLOWED_IMAGES_CSV, env = "BERTH_ALLOWED_IMAGES")]
    allowed_images: String,
    /// Force host-level drain mode on startup (rejects remote Hub resume until restarted without --drain)
    #[arg(long, default_value_t = false, env = "BERTH_NODE_DRAIN")]
    drain: bool,
}

#[derive(Subcommand)]
enum CliSubcommand {
    /// Exchange a single-use server join token for a persistent node credential (internal installer helper)
    #[command(hide = true)]
    Enroll {
        /// berth-hub URL (e.g. https://console.example.com or http://127.0.0.1:8081)
        #[arg(long, env = "BERTH_HUB_URL")]
        hub_url: String,
        /// Path to a chmod 600 file containing the single-use join token (alternative to BERTH_JOIN_TOKEN env var)
        #[arg(long, env = "BERTH_JOIN_TOKEN_FILE")]
        join_token_file: Option<PathBuf>,
        /// Read the single-use join token from stdin (avoids shell history and process argv exposure)
        #[arg(long, default_value_t = false)]
        join_token_stdin: bool,
    },
    /// Inspect local Berth-managed containers and orphaned /data volumes directly from Docker
    Status {
        /// Optional local Docker socket/pipe path override
        #[arg(long, env = "BERTH_DOCKER_SOCKET")]
        docker_socket: Option<String>,
        /// Output machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Safely prune orphaned Berth-managed /data Docker volumes not attached to any container
    PruneVolumes {
        /// Optional local Docker socket/pipe path override
        #[arg(long, env = "BERTH_DOCKER_SOCKET")]
        docker_socket: Option<String>,
        /// Remove all orphaned Berth-managed volumes
        #[arg(long, default_value_t = false)]
        all: bool,
        /// Specific orphaned volume names to remove
        volumes: Vec<String>,
    },
    /// Completely uninstall berth-node (service, binary, configuration, and Berth-managed Docker resources)
    Uninstall {
        /// Optional local Docker socket/pipe path override
        #[arg(long, env = "BERTH_DOCKER_SOCKET")]
        docker_socket: Option<String>,
        /// Skip the interactive confirmation prompt
        #[arg(short = 'y', long, default_value_t = false)]
        yes: bool,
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
    containers: Vec<LocalManagedContainer>,
    orphan_volumes: Vec<OrphanVolumeView>,
}

struct ActiveTask {
    cancel_tx: watch::Sender<bool>,
    handle: tokio::task::JoinHandle<()>,
}

fn local_hostname() -> String {
    if let Ok(raw) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".to_string())
}

fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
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

#[derive(Debug, PartialEq, Eq)]
enum NodeCredential {
    Persistent(String),
    OneTimeJoin(String),
}

fn validate_secret_token(label: &str, raw: &str) -> Result<String> {
    let token = raw.trim().to_string();
    if token.is_empty() {
        return Err(anyhow!("{label} cannot be empty."));
    }
    if token
        .chars()
        .any(|c| c.is_control() || c.is_ascii_whitespace())
    {
        return Err(anyhow!(
            "{label} contains invalid whitespace or control characters."
        ));
    }
    Ok(token)
}

fn read_token_file(label: &str, path: &Path) -> Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            if (meta.permissions().mode() & 0o077) != 0 {
                warn!(
                    path = %path.display(),
                    "{label} file is accessible to group/others; recommend chmod 600"
                );
            }
        }
    }
    std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read {label} file '{}'", path.display()))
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
        read_token_file("join token", path)?
    } else if from_stdin {
        read_stdin().context("Failed to read join token from stdin")?
    } else if let Some(env_val) = env_token {
        env_val.to_string()
    } else {
        return Err(anyhow!(
            "Missing server join token. Pass --join-token-file <PATH>, pipe via --join-token-stdin, or set BERTH_JOIN_TOKEN."
        ));
    };

    validate_secret_token("Server join token", &raw)
}

fn resolve_node_credential_with<F>(
    node_token_file: Option<&Path>,
    node_token_stdin: bool,
    node_token_env: Option<&str>,
    join_token_file: Option<&Path>,
    join_token_stdin: bool,
    join_token_env: Option<&str>,
    read_stdin: F,
) -> Result<NodeCredential>
where
    F: FnOnce() -> Result<String>,
{
    let has_explicit_node = node_token_file.is_some() || node_token_stdin;
    let has_explicit_join = join_token_file.is_some() || join_token_stdin;
    if has_explicit_node && has_explicit_join {
        return Err(anyhow!(
            "Specify either a persistent node credential (--node-token-*) or a single-use join token (--join-token-*), not both."
        ));
    }
    if node_token_file.is_some() && node_token_stdin {
        return Err(anyhow!(
            "Specify only one of --node-token-file or --node-token-stdin."
        ));
    }
    if join_token_file.is_some() && join_token_stdin {
        return Err(anyhow!(
            "Specify only one of --join-token-file or --join-token-stdin."
        ));
    }

    if let Some(path) = node_token_file {
        let raw = read_token_file("node credential", path)?;
        return Ok(NodeCredential::Persistent(validate_secret_token(
            "Server credential",
            &raw,
        )?));
    }
    if node_token_stdin {
        let raw = read_stdin().context("Failed to read node credential from stdin")?;
        return Ok(NodeCredential::Persistent(validate_secret_token(
            "Server credential",
            &raw,
        )?));
    }
    if has_explicit_join {
        let tok = resolve_join_token_with(join_token_file, join_token_stdin, None, read_stdin)?;
        return Ok(NodeCredential::OneTimeJoin(tok));
    }

    let env_node = node_token_env.filter(|v| !v.trim().is_empty());
    let env_join = join_token_env.filter(|v| !v.trim().is_empty());
    if env_node.is_some() && env_join.is_some() {
        return Err(anyhow!(
            "Both BERTH_NODE_TOKEN and BERTH_JOIN_TOKEN are set. Remove BERTH_JOIN_TOKEN once the node is enrolled."
        ));
    }
    if let Some(raw) = env_node {
        return Ok(NodeCredential::Persistent(validate_secret_token(
            "Server credential",
            raw,
        )?));
    }
    if let Some(raw) = env_join {
        return Ok(NodeCredential::OneTimeJoin(validate_secret_token(
            "Server join token",
            raw,
        )?));
    }

    Err(anyhow!(
        "Missing server credential. Set BERTH_NODE_TOKEN (via chmod 600 /etc/berth/node.env after `berth-node enroll`), or provide a single-use join token via --join-token-stdin, --join-token-file, or BERTH_JOIN_TOKEN."
    ))
}

fn resolve_node_credential(args: &Args) -> Result<NodeCredential> {
    let node_env = std::env::var("BERTH_NODE_TOKEN").ok();
    let join_env = std::env::var("BERTH_JOIN_TOKEN").ok();
    resolve_node_credential_with(
        args.node_token_file.as_deref(),
        args.node_token_stdin,
        node_env.as_deref(),
        args.join_token_file.as_deref(),
        args.join_token_stdin,
        join_env.as_deref(),
        || {
            let mut buf = String::new();
            std::io::stdin().read_to_string(&mut buf)?;
            Ok(buf)
        },
    )
}

fn format_enroll_http_error(
    status: reqwest::StatusCode,
    content_type: Option<&str>,
    cf_mitigated: bool,
    body: &str,
) -> String {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(msg) = v.get("error").and_then(|e| e.as_str()) {
            return format!("Hub rejected enrollment (HTTP {}): {msg}", status.as_u16());
        }
    }
    let ct = content_type.unwrap_or("").to_ascii_lowercase();
    let trimmed = body.trim();
    let lower = trimmed.to_ascii_lowercase();
    let is_html = ct.contains("text/html")
        || lower.starts_with("<!doctype html")
        || lower.starts_with("<html");
    if cf_mitigated
        || lower.contains("/cdn-cgi/challenge-platform")
        || lower.contains("cf-mitigated")
    {
        return format!(
            "Enrollment blocked by a Cloudflare / WAF security challenge (HTTP {}). Bypass WAF challenges for /api/v1/node/* or enroll over the internal Hub URL.",
            status.as_u16()
        );
    }
    if is_html {
        return format!(
            "Hub returned an unexpected HTML page (HTTP {}). Verify --hub-url points to berth-hub.",
            status.as_u16()
        );
    }
    let snippet: String = trimmed.chars().take(200).collect();
    if snippet.is_empty() {
        format!("Hub rejected enrollment (HTTP {}).", status.as_u16())
    } else {
        format!(
            "Hub rejected enrollment (HTTP {}): {snippet}",
            status.as_u16()
        )
    }
}

async fn enroll_with_hub(hub_http_url: &str, join_token: &str) -> Result<EnrollNodeResponse> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("Failed to initialize HTTP client for node enrollment")?;
    let endpoint = format!("{}/api/v1/node/enroll", hub_http_url.trim_end_matches('/'));
    let resp = client
        .post(&endpoint)
        .bearer_auth(join_token)
        .send()
        .await
        .with_context(|| format!("Failed to reach berth-hub enrollment endpoint at {endpoint}"))?;
    let status = resp.status();
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let cf_mitigated = resp.headers().contains_key("cf-mitigated");
    let body = resp
        .text()
        .await
        .context("Failed to read enrollment response from berth-hub")?;
    if !status.is_success() {
        return Err(anyhow!(format_enroll_http_error(
            status,
            content_type.as_deref(),
            cf_mitigated,
            &body,
        )));
    }
    let enrolled: EnrollNodeResponse = serde_json::from_str(&body).map_err(|_| {
        anyhow!(format_enroll_http_error(
            status,
            content_type.as_deref(),
            cf_mitigated,
            &body,
        ))
    })?;
    let _ = validate_secret_token("Server credential", &enrolled.node_token)?;
    Ok(enrolled)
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

async fn run_status_command(docker_socket: Option<&str>, json_output: bool) -> Result<()> {
    let snap = inspect_local_containers_standalone(docker_socket).await?;
    let report = CliStatusReport {
        hostname: local_hostname(),
        docker_version: snap.docker_version,
        os: snap.os,
        arch: snap.arch,
        gvisor_available: snap.gvisor_available,
        total_memory_mb: snap.total_memory_mb,
        cpu_cores: snap.cpu_cores,
        containers: snap.containers,
        orphan_volumes: snap.orphan_volumes,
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

    println!();
    if report.containers.is_empty() {
        println!("Managed containers: none");
    } else {
        println!(
            "{:<20} {:<24} {:<14} {:<11} {:<7} {:<16} {:<11} IMAGE",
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
                "ssrf-proxy"
            };
            println!(
                "{:<20} {:<24} {:<14} {:<11} {:<7.1} {:<16} {:<11} {}",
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

    println!();
    if report.orphan_volumes.is_empty() {
        println!("Orphaned /data volumes: none");
    } else {
        println!(
            "{:<48} {:<20} {:<12} CREATED",
            "ORPHAN VOLUME", "FORMER APP", "SIZE"
        );
        for v in &report.orphan_volumes {
            let sz = v
                .size_bytes
                .map(format_bytes_human)
                .unwrap_or_else(|| "-".to_string());
            println!(
                "{:<48} {:<20} {:<12} {}",
                v.name,
                v.app_name,
                sz,
                if v.created_at.is_empty() {
                    "-"
                } else {
                    v.created_at.as_str()
                }
            );
        }
        println!("Tip: remove orphaned volumes from Berth Hub Console or `berth-node prune-volumes --all`.");
    }
    Ok(())
}

async fn run_prune_volumes_command(
    docker_socket: Option<&str>,
    all: bool,
    volumes: &[String],
) -> Result<()> {
    if !all && volumes.is_empty() {
        return Err(anyhow!(
            "Specify --all or one or more orphaned volume names (run `berth-node status` to list them)."
        ));
    }
    let (removed, failed) = prune_orphan_volumes_standalone(docker_socket, volumes, all).await?;
    if removed.is_empty() && failed.is_empty() {
        println!("No matching orphaned Berth-managed volumes found.");
        return Ok(());
    }
    for name in &removed {
        println!("Removed orphan volume: {name}");
    }
    for err in &failed {
        eprintln!("Failed to remove volume: {err}");
    }
    if !failed.is_empty() {
        return Err(anyhow!("{} volume(s) could not be removed.", failed.len()));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn run_uninstall_command(docker_socket: Option<&str>, yes: bool) -> Result<()> {
    use berth_common::uninstall::linux::{
        is_root, remove_berth_system_user_interactive, stop_and_remove_systemd_service,
    };
    use berth_common::uninstall::{confirm_uninstall, remove_empty_dir, remove_path_if_exists};
    use berth_runtime::purge_managed_docker_resources_standalone;
    use std::process::Command;

    let root = is_root();
    let system_paths = [
        "/etc/systemd/system/berth-node.service",
        "/opt/berth/bin/berth-node",
        "/usr/local/bin/berth-node",
        "/etc/berth/node.env",
    ];
    let has_system_install = system_paths
        .iter()
        .any(|p| std::fs::symlink_metadata(p).is_ok());

    if !root && has_system_install {
        return Err(anyhow!(
            "berth-node is installed system-wide; re-run with sudo."
        ));
    }

    let hub_present = [
        "/opt/berth/bin/berth-hub",
        "/usr/local/bin/berth-hub",
        "/etc/systemd/system/berth-hub.service",
        "/etc/berth/hub.env",
        "/var/lib/berth-hub",
    ]
    .iter()
    .any(|p| std::fs::symlink_metadata(p).is_ok());

    let user_bin = std::env::var_os("HOME").map(|h| {
        PathBuf::from(h)
            .join(".local")
            .join("bin")
            .join("berth-node")
    });
    let user_cfg_dir = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .map(|base| base.join("berth"));
    let user_node_env = user_cfg_dir.as_ref().map(|d| d.join("node.env"));

    let mut items = Vec::new();
    if root {
        if std::fs::symlink_metadata("/etc/systemd/system/berth-node.service").is_ok()
            || std::fs::symlink_metadata(
                "/etc/systemd/system/multi-user.target.wants/berth-node.service",
            )
            .is_ok()
        {
            items.push("systemd service: berth-node.service".to_string());
        }
        if std::fs::symlink_metadata("/opt/berth/bin/berth-node").is_ok() {
            items.push("binary: /opt/berth/bin/berth-node".to_string());
        }
        if std::fs::symlink_metadata("/usr/local/bin/berth-node").is_ok() {
            items.push("binary link: /usr/local/bin/berth-node".to_string());
        }
        if std::fs::symlink_metadata("/etc/berth/node.env").is_ok() {
            items.push("config: /etc/berth/node.env".to_string());
        }
    }
    if let Some(ref ub) = user_bin {
        if std::fs::symlink_metadata(ub).is_ok() {
            items.push(format!("binary: {}", ub.display()));
        }
    }
    if !root {
        if let Some(ref ue) = user_node_env {
            if std::fs::symlink_metadata(ue).is_ok() {
                items.push(format!("config: {}", ue.display()));
            }
        }
    }
    items.push(
        "Berth-managed Docker containers, isolated networks, /data volumes, and cached images"
            .to_string(),
    );
    if root
        && !hub_present
        && Command::new("id")
            .args(["-u", "berth"])
            .output()
            .is_ok_and(|o| o.status.success())
    {
        items.push("system user: berth".to_string());
    }

    if !confirm_uninstall(yes, "berth-node", &items).map_err(|e| anyhow!(e))? {
        return Ok(());
    }

    if root {
        stop_and_remove_systemd_service("berth-node");
    }

    match purge_managed_docker_resources_standalone(docker_socket).await {
        Ok(report) => {
            println!(
                "Removed Berth Docker resources: {} container(s), {} network(s), {} volume(s), {} image tag(s).",
                report.removed_containers.len(),
                report.removed_networks.len(),
                report.removed_volumes.len(),
                report.removed_images.len(),
            );
            for err in &report.errors {
                eprintln!("WARN: Failed to remove Docker resource: {err}");
            }
        }
        Err(err) => {
            eprintln!("WARN: Could not connect to Docker to remove Berth-managed resources: {err}");
        }
    }

    if root {
        let _ = remove_path_if_exists(Path::new("/usr/local/bin/berth-node"));
        let _ = remove_path_if_exists(Path::new("/opt/berth/bin/berth-node"));
        remove_empty_dir(Path::new("/opt/berth/bin"));
        remove_empty_dir(Path::new("/opt/berth"));
        let _ = remove_path_if_exists(Path::new("/etc/berth/node.env"));
        remove_empty_dir(Path::new("/etc/berth"));
    } else if let (Some(ref dir), Some(ref env_file)) = (&user_cfg_dir, &user_node_env) {
        let _ = remove_path_if_exists(env_file);
        remove_empty_dir(dir);
    }

    if let Some(ref ub) = user_bin {
        let _ = remove_path_if_exists(ub);
    }

    if root {
        println!("Removed berth-node binary, configuration, and systemd service.");
        if hub_present {
            println!("Kept system user 'berth' because berth-hub is still present on this host.");
        } else {
            remove_berth_system_user_interactive();
        }
    } else {
        println!("Removed user berth-node binary and configuration.");
    }

    Ok(())
}

#[cfg(not(target_os = "linux"))]
async fn run_uninstall_command(_docker_socket: Option<&str>, _yes: bool) -> Result<()> {
    Err(anyhow!(
        "berth-node uninstall is only supported on Linux hosts."
    ))
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    match args.command {
        Some(CliSubcommand::Enroll {
            hub_url,
            join_token_file,
            join_token_stdin,
        }) => {
            let env_token = std::env::var("BERTH_JOIN_TOKEN").ok();
            let join_token = resolve_join_token_with(
                join_token_file.as_deref(),
                join_token_stdin,
                env_token.as_deref(),
                || {
                    let mut buf = String::new();
                    std::io::stdin().read_to_string(&mut buf)?;
                    Ok(buf)
                },
            )?;
            let hub_http_url = build_http_base_url(&hub_url)?;
            let enrolled = enroll_with_hub(&hub_http_url, &join_token).await?;
            println!("{}", enrolled.node_token);
            return Ok(());
        }
        Some(CliSubcommand::Status {
            docker_socket,
            json,
        }) => {
            return run_status_command(docker_socket.as_deref(), json).await;
        }
        Some(CliSubcommand::PruneVolumes {
            docker_socket,
            all,
            volumes,
        }) => {
            return run_prune_volumes_command(docker_socket.as_deref(), all, &volumes).await;
        }
        Some(CliSubcommand::Uninstall { docker_socket, yes }) => {
            return run_uninstall_command(docker_socket.as_deref(), yes).await;
        }
        None => {}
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
    let hub_http_url = build_http_base_url(&hub_url)?;
    let control_ws_url = build_ws_endpoint(&hub_url, "/api/v1/node/connect")?;
    let tunnel_ws_url = build_ws_endpoint(&hub_url, "/api/v1/node/tunnel")?;
    let credential = resolve_node_credential(&args)?;
    let initial_node_token = match &credential {
        NodeCredential::Persistent(tok) => tok.clone(),
        NodeCredential::OneTimeJoin(_) => String::new(),
    };
    let allowed_images = parse_allowed_images_csv(&args.allowed_images);
    let policy_trust = classify_image_policy(&allowed_images);
    let node_config = LocalNodeConfig {
        allow_runc: args.allow_runc,
        max_image_size_mb: args.max_image_size_mb,
        allowed_images,
        hub_http_url: hub_http_url.clone(),
        node_token: initial_node_token,
        accepting_deploys: !args.drain,
    };

    // Validate Docker Engine and runtime (gVisor / runc) readiness BEFORE consuming a
    // single-use join token on berth-hub so local startup failures never strand the token.
    let routes = RouteTable::new();
    let (mut local_node, initial_caps) =
        LocalNode::connect(node_config.clone(), routes.clone()).await?;

    let node_token = match credential {
        NodeCredential::Persistent(tok) => tok,
        NodeCredential::OneTimeJoin(join_token) => {
            let enrolled = enroll_with_hub(&hub_http_url, &join_token).await?;
            info!(
                server = %enrolled.node_name,
                id = %enrolled.node_id,
                "enrolled with berth-hub; single-use join token invalidated"
            );
            local_node.set_hub_credentials(hub_http_url.clone(), enrolled.node_token.clone())?;
            enrolled.node_token
        }
    };
    let local_node = Arc::new(local_node);

    info!(
        runtime = %initial_caps.configured_runtime,
        sandbox = initial_caps.runtime_enforced_sandbox,
        os = %initial_caps.os,
        arch = %initial_caps.arch,
        accepting_deploys = initial_caps.accepting_deploys,
        policy_trust = ?policy_trust,
        allowed_images = ?node_config.allowed_images,
        max_image_size_mb = node_config.max_image_size_mb,
        "berth-node initialized local container runtime (zero listening ports)"
    );
    if args.drain {
        warn!("berth-node started in host-level drain mode (--drain); new deployments will be rejected and remote Hub resume will be refused until restarted without --drain");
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

    if is_cleartext_non_loopback_ws(&control_ws_url) {
        warn!(
            url = %control_ws_url,
            "connecting to berth-hub over unencrypted ws:// to a non-loopback host; node credential and container environment secrets travel in cleartext unless wrapped in TLS or an encrypted VPN (e.g. Tailscale/WireGuard)"
        );
    }

    let tunnel_token = node_token.clone();
    let tunnel_routes = routes.clone();
    let tunnel_shutdown = shutdown_rx.clone();
    let tunnel_task = tokio::spawn(async move {
        run_tunnel_loop(
            &tunnel_ws_url,
            &tunnel_token,
            tunnel_routes,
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
            &node_token,
            local_node.clone(),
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
    Ok(())
}

async fn run_tunnel_loop(
    ws_url: &str,
    node_token: &str,
    routes: RouteTable,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut backoff_secs = 1u64;
    loop {
        if *shutdown.borrow() {
            return;
        }
        let started = Instant::now();
        match connect_and_serve_tunnel(ws_url, node_token, routes.clone(), shutdown.clone()).await {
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
    node_token: &str,
    routes: RouteTable,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut req = ws_url
        .into_client_request()
        .context("Invalid hub tunnel WS URL")?;
    let auth_val = HeaderValue::from_str(&format!("Bearer {node_token}"))
        .context("Invalid node credential characters")?;
    req.headers_mut().insert("Authorization", auth_val);

    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(MAX_TUNNEL_WS_BYTES))
        .max_frame_size(Some(MAX_TUNNEL_WS_BYTES));
    let (ws_stream, _) = tokio_tungstenite::connect_async_with_config(req, Some(ws_config), true)
        .await
        .context("Tunnel WebSocket handshake failed")?;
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
                        let Some(upstream) =
                            resolve_container_endpoint(&routes, parsed.app_name, parsed.port)
                        else {
                            warn!(target = %target, "reverse tunnel open for unknown or disallowed app route");
                            return;
                        };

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

    mux.close_all();
    writer.abort();
    if let Some(err) = exit_err {
        return Err(err);
    }
    Ok(())
}

/// Resolves an app name + container port strictly to that app's local Docker-verified IP
/// and explicitly declared `allowed_ports`. Apps with `routes: []` have an empty allowlist
/// and can never be dialed via the reverse tunnel.
fn resolve_container_endpoint(routes: &RouteTable, app_name: &str, port: u16) -> Option<String> {
    let entry = routes.lookup_by_app(app_name)?;
    if entry.upstream_ip.is_empty() || port == 0 {
        return None;
    }
    if !entry.allowed_ports.contains(&port) {
        warn!(
            app = %app_name,
            port,
            allowed = ?entry.allowed_ports,
            "blocked tunnel request to undeclared container port"
        );
        return None;
    }
    if entry.upstream_ip.contains(':') && !entry.upstream_ip.starts_with('[') {
        Some(format!("[{}]:{port}", entry.upstream_ip))
    } else {
        Some(format!("{}:{port}", entry.upstream_ip))
    }
}

async fn connect_and_serve(
    ws_url: &str,
    node_token: &str,
    local_node: Arc<LocalNode>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut req = ws_url.into_client_request().context("Invalid hub WS URL")?;
    let auth_val = HeaderValue::from_str(&format!("Bearer {node_token}"))
        .context("Invalid node credential characters")?;
    req.headers_mut().insert("Authorization", auth_val);

    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(MAX_CONTROL_WS_BYTES))
        .max_frame_size(Some(MAX_CONTROL_WS_BYTES));
    let (ws_stream, _) = tokio_tungstenite::connect_async_with_config(req, Some(ws_config), true)
        .await
        .context("WebSocket handshake failed")?;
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

    let heartbeat_notify = Arc::new(Notify::new());
    let (welcome_tx, mut welcome_rx) = watch::channel(false);
    let hb_node = local_node.clone();
    let hb_notify = heartbeat_notify.clone();
    let hb_tx = out_tx.clone();
    let heartbeat = tokio::spawn(async move {
        // Wait until Hub's Welcome frame applies persisted drain state before emitting any Heartbeat.
        if welcome_rx.wait_for(|ready| *ready).await.is_err() {
            return;
        }
        let mut interval = tokio::time::interval(Duration::from_secs(10));
        // Consume the immediate t=0 tick; Welcome signals `hb_notify` once right after applying drain state.
        interval.tick().await;
        loop {
            tokio::select! {
                _ = interval.tick() => {}
                _ = hb_notify.notified() => {}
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
                accepting_deploys,
            } => {
                local_node.apply_hub_welcome_drain(accepting_deploys);
                let _ = welcome_tx.send(true);
                heartbeat_notify.notify_one();
                info!(
                    %node_id,
                    route_count = routes.len(),
                    known_apps = known_apps.len(),
                    pending_volume_purges = purge_volume_app_ids.len(),
                    accepting_deploys = local_node.is_accepting_deploys(),
                    "connected and registered with berth-hub"
                );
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
                let is_drain_cmd = matches!(*command, NodeCommand::SetAcceptingDeploys { .. });
                let node = local_node.clone();
                let resp_tx = out_tx.clone();
                let tasks_ref = active_tasks.clone();
                let hb_kick = heartbeat_notify.clone();
                let rid = request_id.clone();
                let (ready_tx, ready_rx) = oneshot::channel::<()>();
                let (cancel_tx, cancel_rx) = watch::channel(false);

                let handle = tokio::spawn(async move {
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
                    if is_drain_cmd {
                        hb_kick.notify_one();
                    }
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
    fn strict_port_allowlist_enforcement() {
        let routes = RouteTable::new();
        routes.upsert(RouteEntry {
            app_id: "app-1".into(),
            app_name: "multi".into(),
            release_id: "rel-1".into(),
            upstream_ip: "172.20.0.2".into(),
            allowed_ports: vec![8080, 3000],
        });
        assert_eq!(
            resolve_container_endpoint(&routes, "multi", 8080),
            Some("172.20.0.2:8080".into())
        );
        assert_eq!(
            resolve_container_endpoint(&routes, "multi", 3000),
            Some("172.20.0.2:3000".into())
        );
        assert_eq!(resolve_container_endpoint(&routes, "multi", 22), None);

        routes.upsert(RouteEntry {
            app_id: "app-worker".into(),
            app_name: "worker".into(),
            release_id: "rel-w".into(),
            upstream_ip: "172.20.0.9".into(),
            allowed_ports: vec![],
        });
        assert_eq!(resolve_container_endpoint(&routes, "worker", 8080), None);

        routes.upsert(RouteEntry {
            app_id: "app-2".into(),
            app_name: "v6-app".into(),
            release_id: "rel-2".into(),
            upstream_ip: "fd00::2".into(),
            allowed_ports: vec![3000],
        });
        assert_eq!(
            resolve_container_endpoint(&routes, "v6-app", 3000),
            Some("[fd00::2]:3000".into())
        );
    }

    #[test]
    fn join_token_resolution_precedence_and_validation() {
        let tok = resolve_join_token_with(None, true, Some("bn_env"), || Ok(" bn_stdin \n".into()))
            .unwrap();
        assert_eq!(tok, "bn_stdin");

        let tok = resolve_join_token_with(None, false, Some("  bn_from_env  "), || unreachable!())
            .unwrap();
        assert_eq!(tok, "bn_from_env");

        let tmp_path =
            std::env::temp_dir().join(format!("berth-join-token-test-{}.txt", std::process::id()));
        std::fs::write(&tmp_path, "bn_from_file\n").unwrap();
        let tok =
            resolve_join_token_with(Some(&tmp_path), false, Some("bn_env"), || unreachable!())
                .unwrap();
        let _ = std::fs::remove_file(&tmp_path);
        assert_eq!(tok, "bn_from_file");

        assert!(
            resolve_join_token_with(Some(Path::new("x")), true, None, || Ok("x".into())).is_err()
        );
        assert!(resolve_join_token_with(None, false, None, || unreachable!()).is_err());
        assert!(resolve_join_token_with(None, false, Some("   "), || unreachable!()).is_err());
        assert!(
            resolve_join_token_with(None, false, Some("bn_bad\nline"), || unreachable!()).is_err()
        );
        assert!(
            resolve_join_token_with(None, false, Some("bn bad space"), || unreachable!()).is_err()
        );
    }

    #[test]
    fn node_credential_resolution_and_enroll_error_formatting() {
        assert_eq!(
            resolve_node_credential_with(None, false, Some("bns_pers"), None, false, None, || {
                unreachable!()
            })
            .unwrap(),
            NodeCredential::Persistent("bns_pers".into())
        );
        assert_eq!(
            resolve_node_credential_with(None, false, None, None, true, None, || {
                Ok(" bn_once \n".into())
            })
            .unwrap(),
            NodeCredential::OneTimeJoin("bn_once".into())
        );
        // Reject mixing persistent node token and one-time join token.
        assert!(resolve_node_credential_with(
            None,
            false,
            Some("bns_a"),
            None,
            false,
            Some("bn_b"),
            || unreachable!()
        )
        .is_err());
        assert!(resolve_node_credential_with(
            None,
            true,
            None,
            None,
            true,
            None,
            || Ok("x".into())
        )
        .is_err());

        let json_err = format_enroll_http_error(
            reqwest::StatusCode::UNAUTHORIZED,
            Some("application/json"),
            false,
            r#"{"error":"Invalid or already used server join token."}"#,
        );
        assert!(json_err.contains("Invalid or already used server join token."));

        let waf_err = format_enroll_http_error(
            reqwest::StatusCode::FORBIDDEN,
            Some("text/html; charset=UTF-8"),
            true,
            "<!DOCTYPE html><html><body>/cdn-cgi/challenge-platform</body></html>",
        );
        assert!(waf_err.contains("Cloudflare / WAF"));
        assert!(!waf_err.contains("<html"));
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
    fn cli_defaults_and_subcommands() {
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
        assert!(!parsed.drain);

        let drained = Args::try_parse_from([
            "berth-node",
            "--hub-url",
            "https://hub.example.com",
            "--drain",
        ])
        .unwrap();
        assert!(drained.drain);

        let with_token_file = Args::try_parse_from([
            "berth-node",
            "--hub-url",
            "https://hub.example.com",
            "--join-token-file",
            "/etc/berth/join.token",
            "--max-image-size-mb",
            "4096",
            "--allow-runc",
        ])
        .unwrap();
        assert_eq!(
            with_token_file.join_token_file,
            Some(PathBuf::from("/etc/berth/join.token"))
        );
        assert_eq!(with_token_file.max_image_size_mb, 4096);
        assert!(with_token_file.allow_runc);

        let enroll_cmd = Args::try_parse_from([
            "berth-node",
            "enroll",
            "--hub-url",
            "https://hub.example.com",
            "--join-token-stdin",
        ])
        .expect("enroll subcommand should parse cleanly");
        match enroll_cmd.command {
            Some(CliSubcommand::Enroll {
                hub_url,
                join_token_file,
                join_token_stdin,
            }) => {
                assert_eq!(hub_url, "https://hub.example.com");
                assert!(join_token_file.is_none());
                assert!(join_token_stdin);
            }
            _ => panic!("expected Enroll subcommand"),
        }

        let status_cmd = Args::try_parse_from([
            "berth-node",
            "status",
            "--docker-socket",
            "/var/run/docker.sock",
            "--json",
        ])
        .expect("status subcommand should parse cleanly");
        match status_cmd.command {
            Some(CliSubcommand::Status {
                docker_socket,
                json,
            }) => {
                assert_eq!(docker_socket.as_deref(), Some("/var/run/docker.sock"));
                assert!(json);
            }
            _ => panic!("expected Status subcommand"),
        }

        let prune_cmd = Args::try_parse_from(["berth-node", "prune-volumes", "--all"]).unwrap();
        match prune_cmd.command {
            Some(CliSubcommand::PruneVolumes { all, volumes, .. }) => {
                assert!(all);
                assert!(volumes.is_empty());
            }
            _ => panic!("expected PruneVolumes subcommand"),
        }

        let help_text = <Args as clap::CommandFactory>::command()
            .render_help()
            .to_string();
        assert!(
            !help_text.contains("\n  enroll"),
            "internal enroll subcommand should be hidden from --help"
        );

        let uninstall_cmd = Args::try_parse_from(["berth-node", "uninstall"]).unwrap();
        match uninstall_cmd.command {
            Some(CliSubcommand::Uninstall { docker_socket, yes }) => {
                assert!(docker_socket.is_none());
                assert!(!yes);
            }
            _ => panic!("expected Uninstall subcommand"),
        }

        let uninstall_yes = Args::try_parse_from([
            "berth-node",
            "uninstall",
            "-y",
            "--docker-socket",
            "/var/run/docker.sock",
        ])
        .unwrap();
        match uninstall_yes.command {
            Some(CliSubcommand::Uninstall { docker_socket, yes }) => {
                assert_eq!(docker_socket.as_deref(), Some("/var/run/docker.sock"));
                assert!(yes);
            }
            _ => panic!("expected Uninstall subcommand"),
        }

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

        // Passing join tokens directly on the command line is intentionally disallowed to prevent
        // leaking secrets into shell history or process argv.
        assert!(Args::try_parse_from([
            "berth-node",
            "--hub-url",
            "https://hub.example.com",
            "--join-token",
            "bn_secret",
        ])
        .is_err());
    }
}
