mod auth;
mod crypto;
mod db;
mod gateway;
mod hub;
mod mcp;
mod routes;
mod state;
mod tcp_gateway;
mod udp_gateway;

use crate::crypto::MasterKey;
use crate::db::Store;
use crate::gateway::serve_gateway_listener;
use crate::hub::NodeHub;
use crate::routes::build_hub_router;
use crate::state::AppState;
use crate::tcp_gateway::TcpGateway;
use crate::udp_gateway::UdpGateway;
use anyhow::{anyhow, Context, Result};
use berth_common::{validate_password, validate_username, TrustedProxies, DEFAULT_IMAGE_CACHE_MB};
use clap::{Parser, Subcommand};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{error, info};

#[derive(Parser)]
#[command(
    name = "berth-hub",
    version,
    about = "Berth Hub — Zero-Docker Control Plane, Built-in HTTP MCP Server & Multi-Node Orchestrator"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Pre-initialize SQLite database, master encryption key, and initial admin account (optional; `serve` also supports Web UI first-run setup).
    Init {
        #[arg(long, default_value = "/var/lib/berth-hub", env = "BERTH_DATA_DIR")]
        data_dir: PathBuf,
        #[arg(long, default_value = "admin", env = "BERTH_USERNAME")]
        username: String,
        #[arg(long, env = "BERTH_PASSWORD")]
        password: String,
    },
    /// Reset a user's password (defaults to the primary admin if --username is omitted) and invalidate their sessions.
    ResetPassword {
        #[arg(long, default_value = "/var/lib/berth-hub", env = "BERTH_DATA_DIR")]
        data_dir: PathBuf,
        #[arg(long, env = "BERTH_USERNAME")]
        username: Option<String>,
        #[arg(long, env = "BERTH_PASSWORD")]
        password: String,
    },
    /// Run berth-hub (Web Console, built-in HTTP MCP `/mcp`, REST API, gateway, and berth-node WebSocket hub).
    Serve {
        #[arg(long, default_value = "/var/lib/berth-hub", env = "BERTH_DATA_DIR")]
        data_dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8081", env = "BERTH_LISTEN")]
        listen: String,
        /// Set 'http' for plain-HTTP local development (disables `Secure` flag on session cookies).
        #[arg(long, default_value = "https", env = "BERTH_PUBLIC_SCHEME")]
        public_scheme: String,
        /// Data-plane listener for domain-mode apps (set to 0.0.0.0:8082 to expose behind a remote edge proxy).
        #[arg(long, default_value = "127.0.0.1:8082", env = "BERTH_GATEWAY_LISTEN")]
        gateway_listen: String,
        /// Comma-separated trusted reverse-proxy IPs/CIDRs allowed to supply X-Forwarded-* headers (loopback is always trusted).
        #[arg(long, default_value = "", env = "BERTH_TRUSTED_PROXIES")]
        trusted_proxies: String,
        /// Maximum compressed disk cache for built-in local image pushes in MiB (0 disables local image push).
        #[arg(long, default_value_t = DEFAULT_IMAGE_CACHE_MB, env = "BERTH_IMAGE_CACHE_MB")]
        image_cache_mb: u64,
    },
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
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

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "berth_hub=info".into()),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Init {
            data_dir,
            username,
            password,
        } => {
            let clean_user = validate_username(&username)?;
            validate_password(&password)?;
            ensure_private_dir(&data_dir)?;
            let master_key = MasterKey::load_or_create(&data_dir.join("master.key"))?;
            let store = Store::open(&data_dir.join("berth.db"), master_key)?;
            if store.init_admin_if_empty(&clean_user, &password)?.is_none() {
                return Err(anyhow!("berth-hub is already initialized."));
            }
            println!(
                "Initialized berth-hub at {} (admin user: '{clean_user}')",
                data_dir.display()
            );
            println!(
                "Master encryption key: {}",
                data_dir.join("master.key").display()
            );
        }
        Commands::ResetPassword {
            data_dir,
            username,
            password,
        } => {
            validate_password(&password)?;
            let clean_user = match username {
                Some(raw) => Some(validate_username(&raw)?),
                None => None,
            };
            let master_key = MasterKey::load(&data_dir.join("master.key"))?;
            let store = Store::open(&data_dir.join("berth.db"), master_key)?;
            let reset_name =
                store.reset_user_password_by_username(clean_user.as_deref(), &password)?;
            println!(
                "Updated password for user '{reset_name}' and invalidated existing sessions at {}",
                data_dir.display()
            );
        }
        Commands::Serve {
            data_dir,
            listen,
            public_scheme,
            gateway_listen,
            trusted_proxies,
            image_cache_mb,
        } => {
            ensure_private_dir(&data_dir)?;
            let trusted_proxies = TrustedProxies::parse_csv(&trusted_proxies)
                .context("Invalid --trusted-proxies value")?;
            let master_key = MasterKey::load_or_create(&data_dir.join("master.key"))?;
            let store = Store::open(&data_dir.join("berth.db"), master_key)?;
            let secure_cookies = !public_scheme.eq_ignore_ascii_case("http");
            store.seed_default_public_scheme(if secure_cookies { "https" } else { "http" })?;
            let initialized = store.has_any_user()?;

            let addr: SocketAddr = listen
                .parse()
                .with_context(|| format!("Invalid listen address '{listen}'"))?;
            let listener = TcpListener::bind(addr)
                .await
                .with_context(|| format!("Failed to bind control plane on {addr}"))?;

            let gw_listener = if !gateway_listen.trim().is_empty() {
                let gw_addr: SocketAddr = gateway_listen.parse().with_context(|| {
                    format!("Invalid gateway listen address '{gateway_listen}'")
                })?;
                let l = TcpListener::bind(gw_addr)
                    .await
                    .with_context(|| format!("Failed to bind HTTP gateway on {gw_addr}"))?;
                info!(addr = %gw_addr, "hub gateway listening");
                Some(l)
            } else {
                None
            };

            let hub = NodeHub::new();
            let reserved_ports: Vec<u16> = [listen.as_str(), gateway_listen.as_str()]
                .into_iter()
                .filter_map(|raw| raw.parse::<SocketAddr>().ok())
                .map(|sa| sa.port())
                .collect();
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let blobs_dir = data_dir.join("blobs");
            let image_cache_bytes = image_cache_mb.saturating_mul(1024 * 1024);
            let app_state = AppState::new(
                store.clone(),
                hub.clone(),
                secure_cookies,
                listen.clone(),
                gateway_listen.clone(),
                reserved_ports.clone(),
                trusted_proxies.clone(),
                blobs_dir,
                image_cache_bytes,
                shutdown_rx.clone(),
            );

            let hub_for_shutdown = hub.clone();
            tokio::spawn(async move {
                shutdown_signal().await;
                info!("shutdown signal received; stopping berth-hub gracefully");
                let _ = shutdown_tx.send(true);
                hub_for_shutdown.kick_all().await;
            });

            let tcp_task = tokio::spawn(TcpGateway::run(
                store.clone(),
                hub.clone(),
                reserved_ports,
                app_state.port_registry.clone(),
                app_state.subscribe_port_notify(),
                app_state.events_tx.clone(),
                shutdown_rx.clone(),
            ));
            let udp_task = tokio::spawn(UdpGateway::run(
                store.clone(),
                hub.clone(),
                app_state.port_registry.clone(),
                app_state.subscribe_port_notify(),
                app_state.events_tx.clone(),
                shutdown_rx.clone(),
            ));

            let gw_task = gw_listener.map(|gw_listener| {
                let gw_routes = app_state.domain_routes.clone();
                let gw_hub = hub.clone();
                let gw_proxies = trusted_proxies.clone();
                let gw_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    if let Err(err) = serve_gateway_listener(
                        gw_listener,
                        gw_routes,
                        gw_hub,
                        gw_proxies,
                        gw_shutdown,
                    )
                    .await
                    {
                        error!(error = %err, "hub gateway exited");
                    }
                })
            });

            let router = build_hub_router(app_state);
            if initialized {
                info!(%addr, "berth-hub v{} listening (Web Console + /mcp + Node Hub)", env!("CARGO_PKG_VERSION"));
            } else {
                info!(%addr, "berth-hub v{} listening (first-run setup ready in Web Console)", env!("CARGO_PKG_VERSION"));
            }
            let mut ctrl_shutdown = shutdown_rx.clone();
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                if !*ctrl_shutdown.borrow_and_update() {
                    let _ = ctrl_shutdown.changed().await;
                }
            })
            .await?;

            // Await background gateways cleanly so port-pool sockets and domain listeners stop gracefully.
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                let _ = tcp_task.await;
                let _ = udp_task.await;
                if let Some(t) = gw_task {
                    let _ = t.await;
                }
            })
            .await;
        }
    }
    Ok(())
}
