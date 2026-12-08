mod push;

use anyhow::{anyhow, Context, Result};
use berth_common::{
    classify_image_policy, is_berth_image_ref, validate_app_name, validate_image_ref,
    validate_port, AppManifest, AppRouteSpec, AppView, DeployRequest, EnvListResponse,
    EnvUnsetRequest, EnvUpdateRequest, HealthMode, IdentityView, ImagePolicyTrust, NodeView,
    ReleaseView, RemoveAppRequest, RollbackRequest, StreamEvent,
};
use clap::{Parser, Subcommand, ValueEnum};
use futures_util::StreamExt;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Serialize, Deserialize, Default)]
pub(crate) struct CliConfig {
    pub(crate) url: String,
    pub(crate) token: String,
}

fn config_path() -> Result<PathBuf> {
    let home = dirs::home_dir().ok_or_else(|| anyhow!("Cannot determine user home directory"))?;
    Ok(home.join(".config").join("berth").join("config.toml"))
}

fn load_config(url_flag: Option<String>, token_flag: Option<String>) -> Result<CliConfig> {
    let file_cfg = config_path()
        .and_then(|p| {
            if p.exists() {
                Ok(toml::from_str::<CliConfig>(&fs::read_to_string(p)?)?)
            } else {
                Ok(CliConfig::default())
            }
        })
        .unwrap_or_default();

    let url = url_flag
        .or_else(|| std::env::var("BERTH_URL").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(file_cfg.url);
    let token = token_flag
        .or_else(|| std::env::var("BERTH_TOKEN").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(file_cfg.token);

    if url.is_empty() || token.is_empty() {
        return Err(anyhow!(
            "Missing Berth credentials. Configure ~/.config/berth/config.toml via the Berth Hub Console Connect guide (or set BERTH_URL and BERTH_TOKEN)."
        ));
    }
    Ok(CliConfig {
        url: url.trim_end_matches('/').to_string(),
        token,
    })
}

/// Drains all complete `\n`-delimited lines from a raw byte buffer without splitting multi-byte UTF-8 sequences.
fn drain_utf8_lines(buf: &mut Vec<u8>) -> Vec<String> {
    let mut out = Vec::new();
    while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
        let raw: Vec<u8> = buf.drain(..=pos).collect();
        let slice = raw.strip_suffix(b"\n").unwrap_or(&raw);
        let slice = slice.strip_suffix(b"\r").unwrap_or(slice);
        out.push(String::from_utf8_lossy(slice).into_owned());
    }
    out
}

/// Parses one `.env`-style line (`KEY=VALUE`, optional leading `export `, optional matching
/// single or double quotes around `VALUE`, skipping blank lines and `#` comments).
fn parse_env_line(line: &str) -> Result<Option<(String, String)>> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }
    let body = trimmed
        .strip_prefix("export")
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_whitespace()))
        .map(str::trim_start)
        .unwrap_or(trimmed);
    let (raw_k, raw_v) = body
        .split_once('=')
        .ok_or_else(|| anyhow!("Expected KEY=VALUE, got '{trimmed}'"))?;
    let k = raw_k.trim();
    if k.is_empty() {
        return Err(anyhow!("Expected KEY=VALUE, got '{trimmed}'"));
    }
    let v_trimmed = raw_v.trim();
    let v = if v_trimmed.len() >= 2
        && ((v_trimmed.starts_with('"') && v_trimmed.ends_with('"'))
            || (v_trimmed.starts_with('\'') && v_trimmed.ends_with('\'')))
    {
        &v_trimmed[1..v_trimmed.len() - 1]
    } else {
        v_trimmed
    };
    Ok(Some((k.to_string(), v.to_string())))
}

fn effective_app_status(a: &AppView) -> &str {
    if a.status == "stopped" {
        return "stopped";
    }
    if !a.live_state.is_empty() && a.live_state != "running" {
        return &a.live_state;
    }
    &a.status
}

fn format_health_summary(a: &AppView) -> String {
    match a.health_mode {
        HealthMode::Http => format!("http :{} {}", a.port, a.health_path),
        HealthMode::Tcp => format!("tcp :{}", a.port),
        HealthMode::None => "none".to_string(),
    }
}

fn format_node_platform(n: &NodeView) -> String {
    let os = n.os.trim();
    let arch = n.arch.trim();
    if os.is_empty() && arch.is_empty() {
        return "-".to_string();
    }
    let os = if os.is_empty() { "linux" } else { os };
    let arch = if arch.is_empty() { "unknown" } else { arch };
    format!("{os}/{arch}")
}

fn format_node_image_policy(n: &NodeView) -> String {
    let policy = match classify_image_policy(&n.allowed_images) {
        ImagePolicyTrust::LocalOnly => "Remote pull off",
        ImagePolicyTrust::CuratedTrusted => "Trusted registries",
        ImagePolicyTrust::CustomOrWildcard => "Custom / *",
    };
    if n.max_image_size_mb > 0 {
        format!("{policy} (<={}MB)", n.max_image_size_mb)
    } else {
        policy.to_string()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum CliHealthMode {
    Http,
    Tcp,
    None,
}

impl From<CliHealthMode> for HealthMode {
    fn from(mode: CliHealthMode) -> Self {
        match mode {
            CliHealthMode::Http => HealthMode::Http,
            CliHealthMode::Tcp => HealthMode::Tcp,
            CliHealthMode::None => HealthMode::None,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "berth",
    version,
    about = "Berth CLI — Deploy and manage sandboxed OCI container apps"
)]
struct Cli {
    #[arg(long, global = true)]
    url: Option<String>,
    #[arg(long, global = true)]
    token: Option<String>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(clap::Args)]
struct DeployArgs {
    /// Application slug (lowercase letters, digits, hyphens)
    app: String,
    /// Prebuilt OCI image, berth:// ref, or local Docker image tag (with --local)
    image: String,
    /// Push a local Docker image directly to Berth Hub before deploying (no external registry required)
    #[arg(short = 'L', long)]
    local: bool,
    /// Optional path to a berth.json manifest file for default settings
    #[arg(long)]
    manifest: Option<PathBuf>,
    /// Target compute server name (auto-selects least-loaded if omitted)
    #[arg(long, alias = "server")]
    node: Option<String>,
    /// Primary container listening port (default: 8080)
    #[arg(long)]
    port: Option<u16>,
    /// HTTP healthcheck path (default: /)
    #[arg(long)]
    health_path: Option<String>,
    /// Healthcheck protocol: http, tcp, or none
    #[arg(long, value_enum, ignore_case = true)]
    health_mode: Option<CliHealthMode>,
    /// Healthcheck timeout in seconds (5-300)
    #[arg(long)]
    health_timeout: Option<u32>,
    /// Memory cap in MB within Harness key guardrails
    #[arg(long)]
    memory_mb: Option<u32>,
    /// CPU limit within Harness key guardrails
    #[arg(long)]
    cpus: Option<f64>,
    /// Max process/thread count (default: 256, max: 1024 for Harness keys)
    #[arg(long)]
    pids_limit: Option<u32>,
    /// Mount container root filesystem read-only (optional hardening; writable by default)
    #[arg(long, conflicts_with = "writable_rootfs")]
    readonly_rootfs: bool,
    /// Mount container root filesystem writable (default)
    #[arg(long, conflicts_with = "readonly_rootfs")]
    writable_rootfs: bool,
    /// Block outbound internet access from the container (default; air-gapped)
    #[arg(long, conflicts_with = "allow_egress")]
    no_egress: bool,
    /// Enable public HTTP/HTTPS (80/443) outbound via node's built-in SSRF-filtering proxy
    #[arg(long, conflicts_with = "no_egress")]
    allow_egress: bool,
    /// Mount a persistent Docker volume at /data for stateful apps
    #[arg(long, conflicts_with = "no_persistent_data")]
    persistent_data: bool,
    /// Disable persistent /data volume
    #[arg(long, conflicts_with = "persistent_data")]
    no_persistent_data: bool,
    /// Container HTTP/WebSocket port to expose via wildcard HTTPS domain (e.g. --expose 8080)
    #[arg(
        long = "expose",
        value_name = "CONTAINER_PORT",
        conflicts_with = "no_expose"
    )]
    expose: Option<u16>,
    /// Deploy as an internal background worker with no public exposure
    #[arg(long = "no-expose", conflicts_with = "expose")]
    no_expose: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Show authenticated Harness key identity and resource guardrails.
    Whoami,
    /// List available compute servers and their sandbox status.
    #[command(alias = "servers")]
    Nodes,
    /// Push a local Docker image directly to Berth Hub (prints canonical berth:// ref to stdout).
    Push {
        /// Local Docker image tag or ID to upload (e.g. my-app:dev)
        local_image: String,
        /// Optional Berth image name override (defaults to sanitized local image name)
        #[arg(long)]
        name: Option<String>,
        /// Target compute server name for platform and size preflight
        #[arg(long, alias = "server")]
        node: Option<String>,
    },
    /// Deploy an OCI or local Docker image into an isolated container sandbox.
    Deploy(Box<DeployArgs>),
    /// List applications.
    Ps,
    /// Show detailed status for an application.
    Status { app: String },
    /// List deployment releases for an application.
    Releases { app: String },
    /// Stream container logs for an application.
    Logs {
        app: String,
        #[arg(short = 'n', long, default_value_t = 100)]
        tail: u32,
        #[arg(short = 'f', long)]
        follow: bool,
    },
    /// Manage encrypted per-app environment variables.
    Env {
        #[command(subcommand)]
        action: EnvAction,
    },
    /// Roll back an application to its previous or specified release.
    Rollback {
        app: String,
        release_id: Option<String>,
    },
    /// Start a stopped application.
    Start { app: String },
    /// Stop a running application and remove its route.
    Stop { app: String },
    /// Zero-downtime restart of an application.
    Restart { app: String },
    /// Remove an application (preserves /data volume unless --purge-data is passed).
    Rm {
        app: String,
        #[arg(long)]
        purge_data: bool,
    },
}

#[derive(Subcommand)]
enum EnvAction {
    List {
        app: String,
    },
    Set {
        app: String,
        pairs: Vec<String>,
        #[arg(long)]
        stdin: bool,
        #[arg(long)]
        no_restart: bool,
    },
    Unset {
        app: String,
        #[arg(required = true)]
        keys: Vec<String>,
        #[arg(long)]
        no_restart: bool,
    },
}

/// Incremental SSE parser for `/api/v1/apps/{app}/logs` that distinguishes normal log
/// `data:` frames from `event: error` frames so `berth logs` fails with a non-zero exit code
/// when container log streaming encounters an error.
#[derive(Default)]
struct SseLogParser {
    current_event: String,
    pending_error: Vec<String>,
}

impl SseLogParser {
    fn feed_line(&mut self, line: &str) -> Result<Option<String>> {
        if line.is_empty() {
            self.current_event.clear();
            self.flush_error()?;
            return Ok(None);
        }
        if line.starts_with(':') {
            return Ok(None);
        }
        if let Some(ev) = line.strip_prefix("event:") {
            self.current_event = ev.trim().to_string();
            return Ok(None);
        }
        if let Some(data) = line.strip_prefix("data:") {
            let payload = data.strip_prefix(' ').unwrap_or(data);
            if self.current_event == "error" {
                self.pending_error.push(payload.to_string());
                return Ok(None);
            }
            return Ok(Some(payload.to_string()));
        }
        Ok(None)
    }

    fn flush_error(&mut self) -> Result<()> {
        if !self.pending_error.is_empty() {
            let msg = self.pending_error.join("\n");
            self.pending_error.clear();
            return Err(anyhow!("{msg}"));
        }
        Ok(())
    }
}

fn format_http_error(
    status: reqwest::StatusCode,
    content_type: Option<&str>,
    cf_mitigated: Option<&str>,
    body: &str,
) -> String {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(msg) = val
            .get("error")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return format!("HTTP {status}: {msg}");
        }
    }
    let ct_lower = content_type.unwrap_or("").to_ascii_lowercase();
    let trimmed = body.trim_start();
    let looks_html = ct_lower.contains("text/html")
        || trimmed
            .get(..15)
            .is_some_and(|p| p.to_ascii_lowercase().starts_with("<!doctype html"))
        || trimmed
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("<html"));
    let is_cf_challenge = cf_mitigated.is_some_and(|v| v.eq_ignore_ascii_case("challenge"))
        || (looks_html
            && (body.contains("cf_chl_opt") || body.contains("/cdn-cgi/challenge-platform/")));
    if is_cf_challenge {
        return format!(
            "HTTP {status}: Blocked by Cloudflare WAF challenge (add a WAF skip rule for /api/v1/* on your Berth Hub domain)."
        );
    }
    if looks_html {
        return format!(
            "HTTP {status}: Received an HTML error page from the server or reverse proxy."
        );
    }
    let compact: String = body.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.is_empty() {
        format!("HTTP {status}")
    } else if compact.chars().count() > 300 {
        let truncated: String = compact.chars().take(297).collect();
        format!("HTTP {status}: {truncated}...")
    } else {
        format!("HTTP {status}: {compact}")
    }
}

fn is_html_or_waf_response(content_type: Option<&str>, cf_mitigated: Option<&str>) -> bool {
    cf_mitigated.is_some_and(|v| v.eq_ignore_ascii_case("challenge"))
        || content_type.is_some_and(|ct| ct.to_ascii_lowercase().contains("text/html"))
}

pub(crate) async fn check_error(resp: reqwest::Response) -> Result<reqwest::Response> {
    let status = resp.status();
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let cf_mitigated = resp
        .headers()
        .get("cf-mitigated")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if status.is_success()
        && !is_html_or_waf_response(content_type.as_deref(), cf_mitigated.as_deref())
    {
        return Ok(resp);
    }
    let text = resp.text().await.unwrap_or_default();
    Err(anyhow!(format_http_error(
        status,
        content_type.as_deref(),
        cf_mitigated.as_deref(),
        &text
    )))
}

fn app_endpoint_summary(a: &AppView) -> String {
    if !a.public_url.is_empty() {
        a.public_url.clone()
    } else if let Some(first) = a.routes.first() {
        if !first.domain.is_empty() {
            first.domain.clone()
        } else {
            "(no public exposure)".into()
        }
    } else {
        "(no public exposure)".into()
    }
}

fn parse_expose_port(cport_raw: u16) -> Result<Vec<AppRouteSpec>> {
    let cport = validate_port(cport_raw)
        .map_err(|_| anyhow!("Container port must be 1-65535 in --expose {cport_raw}"))?;
    Ok(vec![AppRouteSpec {
        container_port: cport,
    }])
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let http = Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .build()?;

    let cfg = load_config(cli.url, cli.token)?;

    match cli.command {
        Commands::Whoami => {
            let id: IdentityView = check_error(
                http.get(format!("{}/api/v1/me", cfg.url))
                    .bearer_auth(&cfg.token)
                    .send()
                    .await?,
            )
            .await?
            .json()
            .await?;
            let display_name = id.agent_name.as_deref().unwrap_or(&id.username);
            println!(
                "Principal:    {} ({}, access={})",
                display_name,
                id.principal_type,
                id.access.as_str()
            );
            println!("Owner:        {}", id.username);
            println!(
                "Servers:      {}",
                if id.allowed_nodes.is_empty() {
                    "all".to_string()
                } else {
                    id.allowed_nodes.join(", ")
                }
            );
            if !id.shared_apps.is_empty() {
                println!("Shared Apps:  {}", id.shared_apps.join(", "));
            }
            if let Some(ref g) = id.guardrails {
                println!("Apps:         {} / {}", id.app_count, g.max_apps);
                println!(
                    "Memory Pool:  {} / {} MB (max {} MB/app)",
                    id.allocated_memory_mb, g.max_total_memory_mb, g.max_memory_mb
                );
                println!("Compute Caps: {} CPU/app (default 256 PIDs)", g.max_cpus);
            } else {
                println!("Apps:         {} (owner)", id.app_count);
                println!(
                    "Memory Pool:  {} MB allocated (owner)",
                    id.allocated_memory_mb
                );
            }
            if !id.gateway.domain_pattern.is_empty() {
                let port_note = if id.gateway.gateway_public_port > 0 {
                    format!(":{}", id.gateway.gateway_public_port)
                } else {
                    String::new()
                };
                println!(
                    "Network:      {}://{}{} (DNS: {})",
                    id.gateway.gateway_public_scheme,
                    id.gateway.domain_pattern,
                    port_note,
                    id.gateway.wildcard_domain
                );
            }
        }
        Commands::Nodes => {
            let nodes: Vec<NodeView> = check_error(
                http.get(format!("{}/api/v1/nodes", cfg.url))
                    .bearer_auth(&cfg.token)
                    .send()
                    .await?,
            )
            .await?
            .json()
            .await?;
            if nodes.is_empty() {
                println!("No compute servers registered.");
                return Ok(());
            }
            println!(
                "{:<16} {:<10} {:<16} {:<13} {:<9} {:<24} REMOTE PULL",
                "NODE", "LABEL", "STATUS", "PLATFORM", "RUNTIME", "CPU / RAM"
            );
            for n in nodes {
                let st = if !n.online {
                    if n.last_seen_at.is_none() {
                        "pending"
                    } else {
                        "offline"
                    }
                } else if !n.accepting_deploys {
                    if n.tunnel_connected {
                        "draining"
                    } else {
                        "draining(no-tun)"
                    }
                } else if n.tunnel_connected {
                    "online"
                } else {
                    "online(no-tun)"
                };
                let platform = format_node_platform(&n);
                let runtime = if n.configured_runtime.trim().is_empty() {
                    "-"
                } else {
                    n.configured_runtime.trim()
                };
                let cap = if n.cpu_cores == 0 && n.total_memory_mb == 0 {
                    "-".to_string()
                } else if !n.online {
                    format!("-/{}c · -/{}MB", n.cpu_cores, n.total_memory_mb)
                } else {
                    format!(
                        "{:.1}%/{}c · {}M/{}MB",
                        n.used_cpu_percent, n.cpu_cores, n.used_memory_mb, n.total_memory_mb
                    )
                };
                let policy = format_node_image_policy(&n);
                println!(
                    "{:<16} {:<10} {:<16} {:<13} {:<9} {:<24} {}",
                    n.name, n.region, st, platform, runtime, cap, policy
                );
            }
        }
        Commands::Push {
            local_image,
            name,
            node,
        } => {
            let summary = push::push_local_image(
                &http,
                &cfg,
                push::PushOptions {
                    local_image,
                    name_override: name,
                    target_node: node,
                    app_name: None,
                    emit_stderr: true,
                },
            )
            .await?;
            // Print ONLY the canonical berth:// reference to stdout for script composability.
            println!("{}", summary.image_ref);
        }
        Commands::Deploy(args) => {
            let DeployArgs {
                app,
                image,
                local,
                manifest: manifest_path,
                node,
                port,
                health_path,
                health_mode,
                health_timeout,
                memory_mb,
                cpus,
                pids_limit,
                readonly_rootfs,
                writable_rootfs,
                no_egress,
                allow_egress,
                persistent_data,
                no_persistent_data,
                expose,
                no_expose,
            } = *args;
            let app_name = validate_app_name(&app)?;
            let clean_image = if local {
                if is_berth_image_ref(&image) {
                    return Err(anyhow!(
                        "Image '{image}' is already a Berth image reference; omit --local."
                    ));
                }
                let summary = push::push_local_image(
                    &http,
                    &cfg,
                    push::PushOptions {
                        local_image: image,
                        name_override: None,
                        target_node: node.clone(),
                        app_name: Some(app_name.clone()),
                        emit_stderr: true,
                    },
                )
                .await?;
                summary.image_ref
            } else {
                // Accepts both remote OCI refs and canonical berth://<name>@sha256:<hex> refs.
                validate_image_ref(&image)?
            };
            let mut manifest = if let Some(path) = manifest_path {
                let raw = fs::read_to_string(&path)
                    .with_context(|| format!("Failed to read {}", path.display()))?;
                serde_json::from_str::<AppManifest>(&raw)
                    .with_context(|| format!("Invalid {}", path.display()))?
            } else {
                AppManifest::default()
            };

            if let Some(p) = port {
                manifest.port = Some(validate_port(p)?);
            }
            if let Some(hp) = health_path {
                manifest.health_path = Some(hp);
            }
            if let Some(hm) = health_mode {
                manifest.health_mode = Some(hm.into());
            }
            if let Some(ht) = health_timeout {
                manifest.health_timeout = Some(ht);
            }
            if let Some(m) = memory_mb {
                manifest.memory_mb = Some(m);
            }
            if let Some(c) = cpus {
                manifest.cpus = Some(c);
            }
            if let Some(pids) = pids_limit {
                manifest.pids_limit = Some(pids);
            }
            if readonly_rootfs {
                manifest.readonly_rootfs = Some(true);
            } else if writable_rootfs {
                manifest.readonly_rootfs = Some(false);
            }
            if no_egress {
                manifest.egress_disabled = Some(true);
            } else if allow_egress {
                manifest.egress_disabled = Some(false);
            }
            if persistent_data {
                manifest.persistent_data = Some(true);
            } else if no_persistent_data {
                manifest.persistent_data = Some(false);
            }
            if no_expose {
                manifest.routes = Some(Vec::new());
            } else if let Some(cport) = expose {
                manifest.routes = Some(parse_expose_port(cport)?);
            }

            let req = DeployRequest {
                node,
                image: clean_image,
                manifest,
            };

            let resp = check_error(
                http.post(format!("{}/api/v1/apps/{}/deploy", cfg.url, app_name))
                    .bearer_auth(&cfg.token)
                    .json(&req)
                    .send()
                    .await?,
            )
            .await?;

            let mut stream = resp.bytes_stream();
            let mut buf: Vec<u8> = Vec::new();
            let mut done = false;
            let mut failed: Option<String> = None;

            let handle_line = |line: &str, done: &mut bool, failed: &mut Option<String>| {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    return;
                }
                if let Ok(ev) = serde_json::from_str::<StreamEvent>(trimmed) {
                    match ev {
                        StreamEvent::Log { line } => println!("{line}"),
                        StreamEvent::Done { app, release } => {
                            *done = true;
                            println!(
                                "==> Deployed '{}' release {} on node '{}'",
                                app.name, release.id, app.node_name
                            );
                            if let Some(r) = app.routes.first() {
                                let addr = if !r.public_url.is_empty() {
                                    r.public_url.as_str()
                                } else {
                                    r.domain.as_str()
                                };
                                println!(
                                    "    Public URL: {addr} (container :{})",
                                    r.container_port
                                );
                            } else {
                                println!("    Endpoint:   (none — internal background worker)");
                            }
                        }
                        StreamEvent::Error { message } => {
                            eprintln!("Error: {message}");
                            *failed = Some(message);
                        }
                    }
                }
            };

            while let Some(chunk) = stream.next().await {
                let bytes = chunk?;
                buf.extend_from_slice(&bytes);
                for line in drain_utf8_lines(&mut buf) {
                    handle_line(&line, &mut done, &mut failed);
                }
            }
            if !buf.is_empty() {
                let tail = String::from_utf8_lossy(&buf).into_owned();
                handle_line(&tail, &mut done, &mut failed);
            }

            if let Some(msg) = failed {
                return Err(anyhow!(msg));
            }
            if !done {
                return Err(anyhow!(
                    "Deploy stream ended unexpectedly before completion."
                ));
            }
        }
        Commands::Ps => {
            let apps: Vec<AppView> = check_error(
                http.get(format!("{}/api/v1/apps", cfg.url))
                    .bearer_auth(&cfg.token)
                    .send()
                    .await?,
            )
            .await?
            .json()
            .await?;
            if apps.is_empty() {
                println!("No applications deployed.");
                return Ok(());
            }
            println!(
                "{:<18} {:<12} {:<12} {:<24} URL",
                "APP", "STATUS", "NODE", "RELEASE"
            );
            for a in apps {
                let endpoint = app_endpoint_summary(&a);
                let st = effective_app_status(&a).to_string();
                println!(
                    "{:<18} {:<12} {:<12} {:<24} {}",
                    a.name,
                    st,
                    a.node_name,
                    a.active_release.unwrap_or_else(|| "-".into()),
                    endpoint
                );
            }
        }
        Commands::Status { app } => {
            let app = validate_app_name(&app)?;
            let a: AppView = check_error(
                http.get(format!("{}/api/v1/apps/{}", cfg.url, app))
                    .bearer_auth(&cfg.token)
                    .send()
                    .await?,
            )
            .await?
            .json()
            .await?;
            let eff_status = effective_app_status(&a);
            println!("App:              {}", a.name);
            if eff_status != a.status {
                println!("Status:           {eff_status} (desired: {})", a.status);
            } else {
                println!("Status:           {eff_status}");
            }
            println!("Node:             {}", a.node_name);
            println!(
                "Active release:   {}",
                a.active_release.as_deref().unwrap_or("-")
            );
            println!(
                "Previous release: {}",
                a.previous_release.as_deref().unwrap_or("-")
            );
            println!("Health:           {}", format_health_summary(&a));
            println!(
                "Limits:           {} MB, {} CPU, {} PIDs (readonly_rootfs={}, egress={}, persistent_data={})",
                a.memory_mb,
                a.cpus,
                a.pids_limit,
                a.readonly_rootfs,
                if a.egress_disabled {
                    "disabled"
                } else {
                    "http-proxy"
                },
                a.persistent_data
            );
            if let Some(r) = a.routes.first() {
                let addr = if !r.public_url.is_empty() {
                    r.public_url.as_str()
                } else {
                    r.domain.as_str()
                };
                println!(
                    "Endpoint:         {addr} -> container :{}",
                    r.container_port
                );
            } else {
                println!("Endpoint:         (none — internal background worker)");
            }
        }
        Commands::Releases { app } => {
            let app = validate_app_name(&app)?;
            let rels: Vec<ReleaseView> = check_error(
                http.get(format!("{}/api/v1/apps/{}/releases", cfg.url, app))
                    .bearer_auth(&cfg.token)
                    .send()
                    .await?,
            )
            .await?
            .json()
            .await?;
            if rels.is_empty() {
                println!("No releases found.");
                return Ok(());
            }
            println!(
                "{:<24} {:<14} {:<10} {:<8} {:<22} IMAGE",
                "RELEASE", "KIND", "STATUS", "CACHE", "CREATED"
            );
            for r in rels {
                let cache = if r.status == "failed" {
                    "-"
                } else if r.image_cached {
                    "cached"
                } else {
                    "pruned"
                };
                println!(
                    "{:<24} {:<14} {:<10} {:<8} {:<22} {}",
                    r.id, r.kind, r.status, cache, r.created_at, r.image
                );
            }
        }
        Commands::Logs { app, tail, follow } => {
            let app = validate_app_name(&app)?;
            let resp = check_error(
                http.get(format!(
                    "{}/api/v1/apps/{}/logs?tail={}&follow={}",
                    cfg.url, app, tail, follow
                ))
                .bearer_auth(&cfg.token)
                .send()
                .await?,
            )
            .await?;
            let mut stream = resp.bytes_stream();
            let mut buf: Vec<u8> = Vec::new();
            let mut parser = SseLogParser::default();
            while let Some(chunk) = stream.next().await {
                let bytes = chunk?;
                buf.extend_from_slice(&bytes);
                for line in drain_utf8_lines(&mut buf) {
                    if let Some(text) = parser.feed_line(&line)? {
                        println!("{text}");
                    }
                }
            }
            if !buf.is_empty() {
                let tail_line = String::from_utf8_lossy(&buf);
                if let Some(text) = parser.feed_line(tail_line.trim_end_matches('\r'))? {
                    println!("{text}");
                }
            }
            parser.flush_error()?;
        }
        Commands::Env { action } => match action {
            EnvAction::List { app } => {
                let app = validate_app_name(&app)?;
                let env_res: EnvListResponse = check_error(
                    http.get(format!("{}/api/v1/apps/{}/env", cfg.url, app))
                        .bearer_auth(&cfg.token)
                        .send()
                        .await?,
                )
                .await?
                .json()
                .await?;
                if env_res.entries.is_empty() {
                    println!("(no environment variables set)");
                } else {
                    for entry in env_res.entries {
                        println!("{}", entry.key);
                    }
                }
            }
            EnvAction::Set {
                app,
                pairs,
                stdin,
                no_restart,
            } => {
                let app = validate_app_name(&app)?;
                let mut set = BTreeMap::new();
                for item in pairs {
                    let (k, v) = item
                        .split_once('=')
                        .ok_or_else(|| anyhow!("Expected KEY=VALUE, got '{item}'"))?;
                    set.insert(k.trim().to_string(), v.to_string());
                }
                if stdin {
                    for line in io::stdin().lock().lines() {
                        if let Some((k, v)) = parse_env_line(&line?)? {
                            set.insert(k, v);
                        }
                    }
                }
                if set.is_empty() {
                    return Err(anyhow!("No KEY=VALUE pairs provided."));
                }
                check_error(
                    http.put(format!("{}/api/v1/apps/{}/env", cfg.url, app))
                        .bearer_auth(&cfg.token)
                        .json(&EnvUpdateRequest {
                            set,
                            restart: !no_restart,
                        })
                        .send()
                        .await?,
                )
                .await?;
                println!("Updated environment variables for '{app}'.");
            }
            EnvAction::Unset {
                app,
                keys,
                no_restart,
            } => {
                let app = validate_app_name(&app)?;
                check_error(
                    http.delete(format!("{}/api/v1/apps/{}/env", cfg.url, app))
                        .bearer_auth(&cfg.token)
                        .json(&EnvUnsetRequest {
                            keys,
                            restart: !no_restart,
                        })
                        .send()
                        .await?,
                )
                .await?;
                println!("Unset environment variables for '{app}'.");
            }
        },
        Commands::Rollback { app, release_id } => {
            let app = validate_app_name(&app)?;
            let view: AppView = check_error(
                http.post(format!("{}/api/v1/apps/{}/rollback", cfg.url, app))
                    .bearer_auth(&cfg.token)
                    .json(&RollbackRequest { release_id })
                    .send()
                    .await?,
            )
            .await?
            .json()
            .await?;
            let summary = app_endpoint_summary(&view);
            println!(
                "Rolled back '{}' -> release {} ({})",
                view.name,
                view.active_release.unwrap_or_default(),
                summary
            );
        }
        Commands::Start { app } => {
            let app = validate_app_name(&app)?;
            check_error(
                http.post(format!("{}/api/v1/apps/{}/start", cfg.url, app))
                    .bearer_auth(&cfg.token)
                    .send()
                    .await?,
            )
            .await?;
            println!("Started '{app}'.");
        }
        Commands::Stop { app } => {
            let app = validate_app_name(&app)?;
            check_error(
                http.post(format!("{}/api/v1/apps/{}/stop", cfg.url, app))
                    .bearer_auth(&cfg.token)
                    .send()
                    .await?,
            )
            .await?;
            println!("Stopped '{app}'.");
        }
        Commands::Restart { app } => {
            let app = validate_app_name(&app)?;
            check_error(
                http.post(format!("{}/api/v1/apps/{}/restart", cfg.url, app))
                    .bearer_auth(&cfg.token)
                    .send()
                    .await?,
            )
            .await?;
            println!("Restarted '{app}'.");
        }
        Commands::Rm { app, purge_data } => {
            let app = validate_app_name(&app)?;
            check_error(
                http.delete(format!("{}/api/v1/apps/{}", cfg.url, app))
                    .bearer_auth(&cfg.token)
                    .json(&RemoveAppRequest { purge_data })
                    .send()
                    .await?,
            )
            .await?;
            println!("Removed '{app}'.");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_path_is_unified_under_home_config_berth() {
        let path = config_path().unwrap();
        assert!(
            path.ends_with(
                std::path::Path::new(".config")
                    .join("berth")
                    .join("config.toml")
            ),
            "unexpected config path: {}",
            path.display()
        );
    }

    #[test]
    fn parse_expose_port_validates_container_port() {
        let specs = parse_expose_port(8080).unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].container_port, 8080);

        assert!(parse_expose_port(0).is_err());
    }

    #[test]
    fn parse_env_line_strips_export_and_matching_quotes() {
        assert_eq!(parse_env_line("   ").unwrap(), None);
        assert_eq!(parse_env_line("# comment").unwrap(), None);
        assert_eq!(
            parse_env_line("export API_KEY=\"sk-123=456\"").unwrap(),
            Some(("API_KEY".into(), "sk-123=456".into()))
        );
        assert_eq!(
            parse_env_line("  export\tDB='postgres://u:p@h/db' ").unwrap(),
            Some(("DB".into(), "postgres://u:p@h/db".into()))
        );
        assert_eq!(
            parse_env_line("PLAIN=hello world").unwrap(),
            Some(("PLAIN".into(), "hello world".into()))
        );
        // Key literally named `exported` must not have `export` stripped.
        assert_eq!(
            parse_env_line("exported=yes").unwrap(),
            Some(("exported".into(), "yes".into()))
        );
        assert!(parse_env_line("MISSING_EQUALS").is_err());
    }

    #[test]
    fn deploy_cli_accepts_server_alias_local_flag_and_berth_refs() {
        let cli = Cli::try_parse_from([
            "berth",
            "deploy",
            "my-app",
            "192.168.1.10:5000/team/app:v1",
            "--server",
            "homelab-1",
        ])
        .unwrap();
        match cli.command {
            Commands::Deploy(args) => {
                assert!(!args.local);
                assert_eq!(args.node.as_deref(), Some("homelab-1"));
                let canonical = validate_image_ref(&args.image).unwrap();
                assert_eq!(canonical, "192.168.1.10:5000/team/app:v1");
            }
            _ => panic!("expected Deploy subcommand"),
        }

        let local_cli = Cli::try_parse_from([
            "berth",
            "deploy",
            "my-app",
            "my-app:dev",
            "-L",
            "--node",
            "prod-1",
        ])
        .unwrap();
        match local_cli.command {
            Commands::Deploy(args) => {
                assert!(args.local);
                assert_eq!(args.image, "my-app:dev");
                assert_eq!(args.node.as_deref(), Some("prod-1"));
            }
            _ => panic!("expected Deploy subcommand"),
        }

        let push_cli = Cli::try_parse_from([
            "berth",
            "push",
            "my-app:dev",
            "--name",
            "custom-api",
            "--server",
            "prod-1",
        ])
        .unwrap();
        match push_cli.command {
            Commands::Push {
                local_image,
                name,
                node,
            } => {
                assert_eq!(local_image, "my-app:dev");
                assert_eq!(name.as_deref(), Some("custom-api"));
                assert_eq!(node.as_deref(), Some("prod-1"));
            }
            _ => panic!("expected Push subcommand"),
        }

        let berth_ref = format!("berth://my-app@sha256:{}", "a".repeat(64));
        assert_eq!(validate_image_ref(&berth_ref).unwrap(), berth_ref);
    }

    #[test]
    fn drain_utf8_lines_handles_split_multibyte_characters() {
        let msg = "部署完成 🚀\n第二行\r\n";
        let raw = msg.as_bytes();
        let mut buf = Vec::new();
        // Split right in the middle of a multi-byte UTF-8 character
        buf.extend_from_slice(&raw[..4]);
        assert!(drain_utf8_lines(&mut buf).is_empty());
        buf.extend_from_slice(&raw[4..]);
        assert_eq!(drain_utf8_lines(&mut buf), vec!["部署完成 🚀", "第二行"]);
        assert!(buf.is_empty());
    }

    #[test]
    fn sse_log_parser_surfaces_error_events_and_keeps_normal_lines() {
        let mut p = SseLogParser::default();
        assert_eq!(p.feed_line(": keepalive").unwrap(), None);
        assert_eq!(
            p.feed_line("data: hello world").unwrap(),
            Some("hello world".to_string())
        );
        assert_eq!(p.feed_line("").unwrap(), None);
        assert_eq!(p.feed_line("event: error").unwrap(), None);
        assert_eq!(p.feed_line("data: container not found").unwrap(), None);
        let err = p.feed_line("").unwrap_err();
        assert!(err.to_string().contains("container not found"));

        // Trailing error frame without final blank line still errors on flush_error()
        let mut p2 = SseLogParser::default();
        p2.feed_line("event: error").unwrap();
        p2.feed_line("data: stream aborted").unwrap();
        assert!(p2
            .flush_error()
            .unwrap_err()
            .to_string()
            .contains("stream aborted"));
    }

    #[test]
    fn health_mode_value_enum_parses_valid_modes_and_rejects_invalid() {
        let tcp_cli = Cli::try_parse_from([
            "berth",
            "deploy",
            "demo",
            "nginx:alpine",
            "--health-mode",
            "TCP",
        ])
        .unwrap();
        match tcp_cli.command {
            Commands::Deploy(args) => {
                assert_eq!(args.health_mode, Some(CliHealthMode::Tcp));
                assert_eq!(HealthMode::from(args.health_mode.unwrap()), HealthMode::Tcp);
            }
            _ => panic!("expected Deploy"),
        }

        assert!(Cli::try_parse_from([
            "berth",
            "deploy",
            "demo",
            "nginx:alpine",
            "--health-mode",
            "grpc",
        ])
        .is_err());
    }

    #[test]
    fn format_http_error_handles_json_cloudflare_waf_html_and_long_text() {
        let json_msg = format_http_error(
            reqwest::StatusCode::FORBIDDEN,
            Some("application/json"),
            None,
            r#"{"error":"key expired"}"#,
        );
        assert_eq!(json_msg, "HTTP 403 Forbidden: key expired");

        let cf_msg = format_http_error(
            reqwest::StatusCode::FORBIDDEN,
            Some("text/html; charset=UTF-8"),
            Some("challenge"),
            "<!DOCTYPE html><html><script>window._cf_chl_opt={}</script></html>",
        );
        assert!(cf_msg.contains("Cloudflare WAF"));
        assert!(!cf_msg.contains("<html"));

        let cf_body_msg = format_http_error(
            reqwest::StatusCode::FORBIDDEN,
            Some("text/html"),
            None,
            "<!DOCTYPE html><html><body>/cdn-cgi/challenge-platform/h/b/</body></html>",
        );
        assert!(cf_body_msg.contains("Cloudflare WAF"));

        let html_msg = format_http_error(
            reqwest::StatusCode::BAD_GATEWAY,
            Some("text/html"),
            None,
            "<html><body>502 Bad Gateway</body></html>",
        );
        assert!(html_msg.contains("HTML error page"));
        assert!(!html_msg.contains("<body>"));

        let long_plain = format_http_error(
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            Some("text/plain"),
            None,
            &"x".repeat(500),
        );
        assert!(long_plain.ends_with("..."));
        assert!(long_plain.len() < 340);

        assert!(is_html_or_waf_response(
            Some("text/html; charset=utf-8"),
            None
        ));
        assert!(is_html_or_waf_response(None, Some("challenge")));
        assert!(!is_html_or_waf_response(Some("application/json"), None));
    }
}
