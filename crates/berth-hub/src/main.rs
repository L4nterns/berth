mod auth;
mod crypto;
mod db;
mod gateway;
mod hub;
mod routes;
mod state;

use crate::crypto::MasterKey;
use crate::db::Store;
use crate::gateway::serve_gateway_listener;
use crate::hub::NodeHub;
use crate::routes::build_hub_router;
use crate::state::AppState;
use anyhow::{anyhow, Context, Result};
use berth_common::uninstall::{
    confirm_uninstall, remove_empty_dir, remove_hub_data, validate_uninstall_data_dir,
};
use berth_common::{
    validate_hub_public_url, validate_password, validate_username, TrustedProxies,
    DEFAULT_GATEWAY_TIMEOUT_SECS, DEFAULT_IMAGE_CACHE_MB, MAX_GATEWAY_TIMEOUT_SECS,
    MIN_GATEWAY_TIMEOUT_SECS,
};
use clap::{Parser, Subcommand, ValueEnum};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{error, info};

#[derive(Parser)]
#[command(
    name = "berth-hub",
    version,
    about = "Berth Hub — Zero-Docker Control Plane & Multi-Node Orchestrator"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum PublicScheme {
    Http,
    Https,
}

#[derive(Subcommand)]
enum Commands {
    /// Pre-initialize SQLite database, master encryption key, and initial admin account (optional; `serve` also supports Web UI first-run setup).
    Init {
        /// Data directory (default: /var/lib/berth-hub on Linux, ~/.local/share/berth-hub on macOS, %LOCALAPPDATA%\Berth\hub-data on Windows).
        #[arg(long, env = "BERTH_DATA_DIR")]
        data_dir: Option<PathBuf>,
        #[arg(long, default_value = "admin", env = "BERTH_USERNAME")]
        username: String,
        /// Console public origin that Harness clients use (e.g. https://console.example.com).
        #[arg(long, env = "BERTH_HUB_PUBLIC_URL")]
        hub_public_url: String,
    },
    /// Reset the owner account password and invalidate all active sessions.
    ResetPassword {
        /// Data directory (default: /var/lib/berth-hub on Linux, ~/.local/share/berth-hub on macOS, %LOCALAPPDATA%\Berth\hub-data on Windows).
        #[arg(long, env = "BERTH_DATA_DIR")]
        data_dir: Option<PathBuf>,
    },
    /// Run berth-hub (Web Console, REST API, gateway, and berth-node WebSocket hub).
    Serve {
        /// Data directory (default: /var/lib/berth-hub on Linux, ~/.local/share/berth-hub on macOS, %LOCALAPPDATA%\Berth\hub-data on Windows).
        #[arg(long, env = "BERTH_DATA_DIR")]
        data_dir: Option<PathBuf>,
        #[arg(long, default_value = "127.0.0.1:8081", env = "BERTH_LISTEN")]
        listen: String,
        /// Set 'http' for plain-HTTP local development (disables `Secure` flag on session cookies).
        #[arg(
            long,
            value_enum,
            ignore_case = true,
            default_value_t = PublicScheme::Https,
            env = "BERTH_PUBLIC_SCHEME"
        )]
        public_scheme: PublicScheme,
        /// Data-plane listener for wildcard HTTP/WebSocket apps (set to 0.0.0.0:8082 to expose behind a remote edge proxy).
        #[arg(long, default_value = "127.0.0.1:8082", env = "BERTH_GATEWAY_LISTEN")]
        gateway_listen: String,
        /// Upstream first-byte timeout in seconds for the reverse-proxy gateway (10-3600, default: 120).
        #[arg(
            long,
            default_value_t = DEFAULT_GATEWAY_TIMEOUT_SECS,
            env = "BERTH_GATEWAY_TIMEOUT_SECS"
        )]
        gateway_timeout_secs: u64,
        /// Comma-separated trusted reverse-proxy IPs/CIDRs allowed to supply X-Forwarded-* headers (loopback is always trusted).
        #[arg(long, default_value = "", env = "BERTH_TRUSTED_PROXIES")]
        trusted_proxies: String,
        /// Maximum compressed disk cache for built-in local image pushes in MiB (0 disables local image push).
        #[arg(long, default_value_t = DEFAULT_IMAGE_CACHE_MB, env = "BERTH_IMAGE_CACHE_MB")]
        image_cache_mb: u64,
    },
    /// Completely uninstall berth-hub (service, binary, configuration, and data directory).
    Uninstall {
        /// Data directory to remove (default: /var/lib/berth-hub on Linux, ~/.local/share/berth-hub on macOS, %LOCALAPPDATA%\Berth\hub-data on Windows).
        #[arg(long, env = "BERTH_DATA_DIR")]
        data_dir: Option<PathBuf>,
        /// Skip the interactive confirmation prompt.
        #[arg(short = 'y', long, default_value_t = false)]
        yes: bool,
    },
}

fn default_data_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .map(|h| {
                PathBuf::from(h)
                    .join(".local")
                    .join("share")
                    .join("berth-hub")
            })
            .unwrap_or_else(|| PathBuf::from("/var/lib/berth-hub"))
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("LOCALAPPDATA")
            .map(|d| PathBuf::from(d).join("Berth").join("hub-data"))
            .or_else(|| {
                std::env::var_os("USERPROFILE").map(|h| PathBuf::from(h).join(".berth-hub"))
            })
            .unwrap_or_else(|| PathBuf::from("berth-hub-data"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        PathBuf::from("/var/lib/berth-hub")
    }
}

fn resolve_data_dir(arg: Option<PathBuf>) -> PathBuf {
    arg.filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(default_data_dir)
}

#[cfg(target_os = "linux")]
fn run_uninstall(data_dir: &Path, yes: bool) -> Result<()> {
    use berth_common::uninstall::linux::{
        is_root, remove_hub_user, stop_and_remove_systemd_service, HUB_USER_MARKER,
    };
    use berth_common::uninstall::remove_path_if_exists;

    if !is_root() {
        return Err(anyhow!(
            "berth-hub uninstall must be run as root (re-run with sudo)."
        ));
    }
    validate_uninstall_data_dir(data_dir).map_err(|e| anyhow!(e))?;

    let mut items = Vec::new();
    if std::fs::symlink_metadata("/etc/systemd/system/berth-hub.service").is_ok()
        || std::fs::symlink_metadata(
            "/etc/systemd/system/multi-user.target.wants/berth-hub.service",
        )
        .is_ok()
    {
        items.push("systemd service: berth-hub.service".to_string());
    }
    if std::fs::symlink_metadata("/opt/berth/bin/berth-hub").is_ok() {
        items.push("binary: /opt/berth/bin/berth-hub".to_string());
    }
    if std::fs::symlink_metadata("/usr/local/bin/berth-hub").is_ok() {
        items.push("binary link: /usr/local/bin/berth-hub".to_string());
    }
    if std::fs::symlink_metadata("/etc/berth/hub.env").is_ok() {
        items.push("config: /etc/berth/hub.env".to_string());
    }
    if std::fs::symlink_metadata(data_dir).is_ok() {
        items.push(format!("Hub data in {}", data_dir.display()));
    }
    let managed_user = Path::new(HUB_USER_MARKER).try_exists()?;
    if managed_user {
        items.push("system user: berth".to_string());
    }

    if !confirm_uninstall(yes, "berth-hub", &items).map_err(|e| anyhow!(e))? {
        return Ok(());
    }

    stop_and_remove_systemd_service("berth-hub").map_err(anyhow::Error::msg)?;
    remove_path_if_exists(Path::new("/usr/local/bin/berth-hub")).map_err(anyhow::Error::msg)?;
    remove_path_if_exists(Path::new("/opt/berth/bin/berth-hub")).map_err(anyhow::Error::msg)?;
    remove_empty_dir(Path::new("/opt/berth/bin"));
    remove_empty_dir(Path::new("/opt/berth"));
    remove_path_if_exists(Path::new("/etc/berth/hub.env")).map_err(anyhow::Error::msg)?;
    println!("Removed berth-hub binary, configuration, and systemd service.");

    remove_hub_data(data_dir).map_err(anyhow::Error::msg)?;

    if managed_user {
        remove_hub_user().map_err(anyhow::Error::msg)?;
    }
    remove_empty_dir(Path::new("/etc/berth"));

    Ok(())
}

#[cfg(target_os = "macos")]
fn run_uninstall(data_dir: &Path, yes: bool) -> Result<()> {
    use berth_common::uninstall::remove_path_if_exists;
    use std::process::Command;

    extern "C" {
        fn getuid() -> u32;
    }

    validate_uninstall_data_dir(data_dir).map_err(|e| anyhow!(e))?;

    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow!("Cannot determine HOME directory."))?;
    let plist = home
        .join("Library")
        .join("LaunchAgents")
        .join("io.berth.hub.plist");
    let log_file = home.join("Library").join("Logs").join("berth-hub.log");
    let local_bin = home.join(".local").join("bin").join("berth-hub");
    let sys_bin = Path::new("/usr/local/bin/berth-hub");
    let self_exe = std::env::current_exe().ok().filter(|exe| {
        let is_hub = exe
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s == "berth-hub");
        if !is_hub {
            return false;
        }
        let canon = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.clone());
        let same_as_local = std::fs::canonicalize(&local_bin)
            .map(|p| p == canon)
            .unwrap_or(exe == &local_bin);
        let same_as_sys = std::fs::canonicalize(sys_bin)
            .map(|p| p == canon)
            .unwrap_or(exe.as_path() == sys_bin);
        !same_as_local && !same_as_sys
    });
    let cfg_dir = home.join(".config").join("berth");
    let hub_env = cfg_dir.join("hub.env");

    let mut items = Vec::new();
    if std::fs::symlink_metadata(&plist).is_ok() {
        items.push(format!("LaunchAgent: {}", plist.display()));
    }
    if std::fs::symlink_metadata(&log_file).is_ok() {
        items.push(format!("log file: {}", log_file.display()));
    }
    if std::fs::symlink_metadata(&local_bin).is_ok() {
        items.push(format!("binary: {}", local_bin.display()));
    }
    if std::fs::symlink_metadata(sys_bin).is_ok() {
        items.push(format!("binary: {}", sys_bin.display()));
    }
    if let Some(ref exe) = self_exe {
        if std::fs::symlink_metadata(exe).is_ok() {
            items.push(format!("binary: {}", exe.display()));
        }
    }
    if std::fs::symlink_metadata(&hub_env).is_ok() {
        items.push(format!("config: {}", hub_env.display()));
    }
    if std::fs::symlink_metadata(data_dir).is_ok() {
        items.push(format!("Hub data in {}", data_dir.display()));
    }

    if !confirm_uninstall(yes, "berth-hub", &items).map_err(|e| anyhow!(e))? {
        return Ok(());
    }

    if std::fs::symlink_metadata(&plist).is_ok() {
        let domain = format!("gui/{}", unsafe { getuid() });
        let _ = Command::new("launchctl")
            .args(["bootout", domain.as_str()])
            .arg(&plist)
            .output();
        remove_path_if_exists(&plist).map_err(anyhow::Error::msg)?;
    }
    remove_path_if_exists(&log_file).map_err(anyhow::Error::msg)?;
    remove_path_if_exists(&local_bin).map_err(anyhow::Error::msg)?;
    if std::fs::symlink_metadata(sys_bin).is_ok() {
        if let Err(err) = remove_path_if_exists(sys_bin) {
            eprintln!("WARN: {err} (run `sudo rm -f /usr/local/bin/berth-hub` if needed).");
        }
    }
    if let Some(ref exe) = self_exe {
        if std::fs::symlink_metadata(exe).is_ok() {
            if let Err(err) = remove_path_if_exists(exe) {
                eprintln!(
                    "WARN: {err} (run `sudo rm -f '{}'` if needed).",
                    exe.display()
                );
            }
        }
    }
    remove_path_if_exists(&hub_env).map_err(anyhow::Error::msg)?;
    remove_empty_dir(&cfg_dir);
    println!("Removed berth-hub binary, configuration, and LaunchAgent.");

    remove_hub_data(data_dir).map_err(anyhow::Error::msg)?;

    Ok(())
}

#[cfg(target_os = "windows")]
fn run_uninstall(data_dir: &Path, yes: bool) -> Result<()> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    validate_uninstall_data_dir(data_dir).map_err(|e| anyhow!(e))?;

    let berth_root = std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("Berth"));
    let self_exe = std::env::current_exe().ok().filter(|p| {
        p.file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("berth-hub"))
    });

    let mut items = Vec::new();
    if let Some(ref exe) = self_exe {
        items.push(format!(
            "running berth-hub processes and binary: {}",
            exe.display()
        ));
    }
    if std::fs::symlink_metadata(data_dir).is_ok() {
        items.push(format!("Hub data in {}", data_dir.display()));
    }

    if !confirm_uninstall(yes, "berth-hub", &items).map_err(|e| anyhow!(e))? {
        return Ok(());
    }

    let self_pid = std::process::id();
    let stopped = Command::new("powershell")
        .env("BERTH_UNINSTALL_EXE", std::env::current_exe()?)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!(
                "$p = @(Get-Process -Name 'berth-hub' -ErrorAction SilentlyContinue | Where-Object {{ $_.Id -ne {self_pid} -and $_.Path -eq $env:BERTH_UNINSTALL_EXE }}); \
                 if ($p.Count -gt 0) {{ \
                   $p | Stop-Process -Force -ErrorAction SilentlyContinue; \
                   $p | Wait-Process -Timeout 5 -ErrorAction SilentlyContinue \
                 }}"
            ),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status()?;
    anyhow::ensure!(stopped.success(), "Failed to stop berth-hub.");

    remove_hub_data(data_dir).map_err(anyhow::Error::msg)?;
    if let Some(ref root) = berth_root {
        remove_empty_dir(root);
    }

    if let Some(exe) = self_exe {
        Command::new("powershell")
            .env("BERTH_UNINSTALL_PID", self_pid.to_string())
            .env("BERTH_UNINSTALL_EXE", &exe)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Wait-Process -Id ([int]$env:BERTH_UNINSTALL_PID) -Timeout 10 -ErrorAction SilentlyContinue; \
                 Start-Sleep -Milliseconds 200; \
                 Remove-Item -LiteralPath $env:BERTH_UNINSTALL_EXE -Force -ErrorAction SilentlyContinue",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()?;
        println!("Scheduled removal of {} after exit.", exe.display());
    }

    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn run_uninstall(_data_dir: &Path, _yes: bool) -> Result<()> {
    Err(anyhow!(
        "berth-hub uninstall is not supported on this platform."
    ))
}

fn owner_password() -> Result<String> {
    let password = match std::env::var("BERTH_PASSWORD") {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => {
            rpassword::prompt_password("New Berth owner password: ")?
        }
        Err(_) => return Err(anyhow!("BERTH_PASSWORD must be valid UTF-8.")),
    };
    validate_password(&password)?;
    Ok(password)
}

fn open_hub_store(data_dir: &Path) -> Result<Store> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(data_dir)?;
    validate_store_paths(data_dir)?;
    let db = data_dir.join("berth.db");
    let key = data_dir.join("master.key");
    let master_key = if db.try_exists()? {
        MasterKey::load(&key).context("Existing Hub database requires its original master.key")?
    } else {
        MasterKey::load_or_create(&key)?
    };
    Store::open(&db, master_key)
}

fn validate_store_paths(dir: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(dir)?;
    if !meta.is_dir() {
        return Err(anyhow!("Expected a dedicated Hub data directory."));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(anyhow!("Hub data directory must be private (chmod 700)."));
        }
    }
    for name in [
        "master.key",
        "berth.db",
        "berth.db-wal",
        "berth.db-shm",
        "berth.db-journal",
    ] {
        match std::fs::symlink_metadata(dir.join(name)) {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => return Err(anyhow!("Expected a regular file for {name}.")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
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
            hub_public_url,
        } => {
            let data_dir = resolve_data_dir(data_dir);
            let clean_user = validate_username(&username)?;
            let password = owner_password()?;
            let hub_public_url = validate_hub_public_url(&hub_public_url)?;
            let store = open_hub_store(&data_dir)?;
            if store
                .init_admin_if_empty(&clean_user, &password, &hub_public_url)?
                .is_none()
            {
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
        Commands::ResetPassword { data_dir } => {
            let data_dir = resolve_data_dir(data_dir);
            validate_store_paths(&data_dir)?;
            if !data_dir.join("berth.db").try_exists()? {
                return Err(anyhow!(
                    "Cannot reset the password without an existing Hub database."
                ));
            }
            let password = owner_password()?;
            let master_key = MasterKey::load(&data_dir.join("master.key"))?;
            let store = Store::open(&data_dir.join("berth.db"), master_key)?;
            let reset_name = store.reset_owner_password(&password)?;
            println!(
                "Updated password for owner '{reset_name}' and invalidated existing sessions at {}",
                data_dir.display()
            );
        }
        Commands::Uninstall { data_dir, yes } => {
            let data_dir = resolve_data_dir(data_dir);
            run_uninstall(&data_dir, yes)?;
        }
        Commands::Serve {
            data_dir,
            listen,
            public_scheme,
            gateway_listen,
            gateway_timeout_secs,
            trusted_proxies,
            image_cache_mb,
        } => {
            let data_dir = resolve_data_dir(data_dir);
            let gateway_timeout_secs =
                gateway_timeout_secs.clamp(MIN_GATEWAY_TIMEOUT_SECS, MAX_GATEWAY_TIMEOUT_SECS);
            let trusted_proxies = TrustedProxies::parse_csv(&trusted_proxies)
                .context("Invalid --trusted-proxies value")?;
            let store = open_hub_store(&data_dir)?;
            let secure_cookies = public_scheme == PublicScheme::Https;
            let initialized = store.has_owner()?;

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
                info!(addr = %gw_addr, timeout_secs = gateway_timeout_secs, "hub gateway listening");
                Some(l)
            } else {
                None
            };

            let hub = NodeHub::new();
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let blobs_dir = data_dir.join("blobs");
            let image_cache_bytes = image_cache_mb.saturating_mul(1024 * 1024);
            let app_state = AppState::new(
                store.clone(),
                hub.clone(),
                secure_cookies,
                listen.clone(),
                gateway_listen.clone(),
                gateway_timeout_secs,
                trusted_proxies.clone(),
                blobs_dir,
                image_cache_bytes,
                shutdown_rx.clone(),
            )?;

            let hub_for_shutdown = hub.clone();
            tokio::spawn(async move {
                shutdown_signal().await;
                info!("shutdown signal received; stopping berth-hub gracefully");
                let _ = shutdown_tx.send(true);
                hub_for_shutdown.kick_all().await;
            });

            let gw_task = gw_listener.map(|gw_listener| {
                let gw_routes = app_state.domain_routes.clone();
                let gw_hub = hub.clone();
                let gw_proxies = trusted_proxies.clone();
                let gw_timeout = std::time::Duration::from_secs(gateway_timeout_secs);
                let gw_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    if let Err(err) = serve_gateway_listener(
                        gw_listener,
                        gw_routes,
                        gw_hub,
                        gw_proxies,
                        gw_timeout,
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
                info!(%addr, "berth-hub v{} listening (Web Console + Node Hub)", env!("CARGO_PKG_VERSION"));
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

            // Await background HTTP gateway cleanly.
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                if let Some(t) = gw_task {
                    let _ = t.await;
                }
            })
            .await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_scheme_value_enum_accepts_http_https_and_rejects_other_values() {
        let default_cli = Cli::try_parse_from(["berth-hub", "serve"]).unwrap();
        match default_cli.command {
            Commands::Serve { public_scheme, .. } => assert_eq!(public_scheme, PublicScheme::Https),
            _ => panic!("expected Serve"),
        }

        let http_cli =
            Cli::try_parse_from(["berth-hub", "serve", "--public-scheme", "HTTP"]).unwrap();
        match http_cli.command {
            Commands::Serve { public_scheme, .. } => assert_eq!(public_scheme, PublicScheme::Http),
            _ => panic!("expected Serve"),
        }

        assert!(Cli::try_parse_from(["berth-hub", "serve", "--public-scheme", "ftp"]).is_err());
    }

    #[test]
    fn uninstall_subcommand_parses_defaults_and_yes() {
        let basic = Cli::try_parse_from(["berth-hub", "uninstall"]).unwrap();
        match basic.command {
            Commands::Uninstall { data_dir, yes } => {
                assert!(data_dir.is_none());
                assert!(!yes);
            }
            _ => panic!("expected Uninstall"),
        }

        let confirmed = Cli::try_parse_from([
            "berth-hub",
            "uninstall",
            "-y",
            "--data-dir",
            "/var/lib/berth-hub",
        ])
        .unwrap();
        match confirmed.command {
            Commands::Uninstall { data_dir, yes } => {
                assert_eq!(data_dir, Some(PathBuf::from("/var/lib/berth-hub")));
                assert!(yes);
            }
            _ => panic!("expected Uninstall"),
        }

        assert!(!resolve_data_dir(None).as_os_str().is_empty());
        assert_eq!(
            resolve_data_dir(Some(PathBuf::from("/srv/berth-hub"))),
            PathBuf::from("/srv/berth-hub")
        );
    }
}
