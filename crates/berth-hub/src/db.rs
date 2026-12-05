use crate::crypto::{constant_time_eq, hash_password, random_token, sha256_hex, MasterKey};
use anyhow::{anyhow, Context, Result};
use berth_common::{
    format_app_domain, format_port_url, format_public_url, normalize_oci_arch, normalize_oci_os,
    validate_base_domain, validate_hostname, AccessLevel, AgentGuardrails, AgentKeyView,
    AllowedPort, AppEnvEntry, AppProtocol, AppRouteView, AppView, AuditLogView, BlobKind,
    GatewayPublicSummary, HealthMode, KnownAppState, NodeCapabilities, NodeImageLayer,
    NodeImageManifest, NodeView, ReleaseView, RouteEntry, RouteKind, TunnelProto, UserRole,
    UserView, BERTH_IMAGE_PREFIX, DEFAULT_ALLOWED_IMAGES, DEFAULT_PORT_POOL_END,
    DEFAULT_PORT_POOL_START, NO_ALLOWED_NODES_SENTINEL,
};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, Connection, ErrorCode, OptionalExtension};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

const MAX_RELEASES_PER_APP_DB: i64 = 20;
const MAX_AUDIT_LOGS_DB: i64 = 10_000;

pub fn now_iso() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn protocol_str(protocol: AppProtocol) -> &'static str {
    match protocol {
        AppProtocol::Http => "http",
        AppProtocol::Tcp => "tcp",
        AppProtocol::Udp => "udp",
    }
}

fn parse_protocol(value: &str) -> AppProtocol {
    match value {
        "tcp" => AppProtocol::Tcp,
        "udp" => AppProtocol::Udp,
        _ => AppProtocol::Http,
    }
}

fn health_mode_str(mode: HealthMode) -> &'static str {
    match mode {
        HealthMode::Http => "http",
        HealthMode::Tcp => "tcp",
        HealthMode::None => "none",
    }
}

fn parse_health_mode(value: &str) -> HealthMode {
    match value {
        "tcp" => HealthMode::Tcp,
        "none" => HealthMode::None,
        _ => HealthMode::Http,
    }
}

fn route_kind_str(kind: RouteKind) -> &'static str {
    match kind {
        RouteKind::Domain => "domain",
        RouteKind::Port => "port",
    }
}

fn parse_route_kind(value: &str) -> RouteKind {
    match value {
        "port" => RouteKind::Port,
        _ => RouteKind::Domain,
    }
}

#[derive(Debug)]
pub enum StoreMutationError {
    BadRequest(String),
    NotFound(String),
    Conflict(String),
    Internal(anyhow::Error),
}

impl From<rusqlite::Error> for StoreMutationError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Internal(err.into())
    }
}

impl From<anyhow::Error> for StoreMutationError {
    fn from(err: anyhow::Error) -> Self {
        Self::Internal(err)
    }
}

impl From<serde_json::Error> for StoreMutationError {
    fn from(err: serde_json::Error) -> Self {
        Self::Internal(err.into())
    }
}

fn is_unique_violation(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(f, _)
            if f.code == ErrorCode::ConstraintViolation
                && f.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
    )
}

fn generated_domain(
    base_domain: &str,
    app_name: &str,
    extra_port: Option<u16>,
) -> std::result::Result<String, StoreMutationError> {
    let domain = format_app_domain(base_domain, app_name, extra_port);
    validate_hostname(&domain).map_err(|e| {
        StoreMutationError::BadRequest(format!("Cannot generate domain for '{app_name}': {e}"))
    })
}

fn rewrite_app_domains(
    conn: &Connection,
    base_domain: &str,
) -> std::result::Result<(), StoreMutationError> {
    let routes: Vec<(String, String, u16)> = {
        let mut stmt = conn.prepare(
            "SELECT r.id, a.name, r.container_port
             FROM app_routes r
             JOIN apps a ON a.id = r.app_id
             WHERE r.kind = 'domain'
             ORDER BY a.name ASC, r.created_at ASC, r.rowid ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? as u16))
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()?
    };
    if routes.is_empty() {
        return Ok(());
    }

    conn.execute(
        "UPDATE app_routes SET domain = NULL WHERE kind = 'domain'",
        [],
    )?;

    let mut seen_apps = HashSet::new();
    for (route_id, app_name, cport) in routes {
        let extra_port = if seen_apps.insert(app_name.clone()) {
            None
        } else {
            Some(cport)
        };
        let domain = generated_domain(base_domain, &app_name, extra_port)?;
        conn.execute(
            "UPDATE app_routes SET domain = ?1 WHERE id = ?2",
            params![domain, route_id],
        )
        .map_err(|e| {
            if is_unique_violation(&e) {
                StoreMutationError::Conflict(format!(
                    "Generated domain '{domain}' for app '{app_name}' collides with another route."
                ))
            } else {
                StoreMutationError::Internal(anyhow!(
                    "Cannot update route domain for app '{app_name}': {e}"
                ))
            }
        })?;
    }
    Ok(())
}

/// Computes `allowed_ports` (with transport protocol) strictly from an app's declared `routes`.
/// Background workers (`routes: []`) intentionally receive an empty `allowed_ports` list
/// so `berth-node` refuses any reverse-tunnel connection to them.
pub fn routing_from_records(routes: &[AppRouteDbRecord]) -> Vec<AllowedPort> {
    let mut allowed_ports = Vec::new();
    for r in routes {
        if r.container_port > 0 {
            let protocol = match r.protocol {
                AppProtocol::Udp => TunnelProto::Udp,
                AppProtocol::Http | AppProtocol::Tcp => TunnelProto::Tcp,
            };
            let ap = AllowedPort {
                protocol,
                port: r.container_port,
            };
            if !allowed_ports.contains(&ap) {
                allowed_ports.push(ap);
            }
        }
    }
    allowed_ports
}

fn prune_release_rows(conn: &Connection, app_id: &str) -> Result<()> {
    let _ = conn.execute(
        "DELETE FROM releases
         WHERE app_id = ?1
           AND id NOT IN (
               SELECT id FROM releases
               WHERE app_id = ?1
               ORDER BY created_at DESC, rowid DESC
               LIMIT ?2
           )
           AND id NOT IN (
               SELECT active_release FROM apps WHERE id = ?1 AND active_release IS NOT NULL
           )
           AND id NOT IN (
               SELECT previous_release FROM apps WHERE id = ?1 AND previous_release IS NOT NULL
           )",
        params![app_id, MAX_RELEASES_PER_APP_DB],
    )?;
    Ok(())
}

#[derive(Debug, Clone, Copy)]
pub enum ExpiryUpdate {
    Keep,
    Clear,
    Days(u64),
}

pub struct AgentKeyUpdate<'a> {
    pub name: &'a str,
    pub access: AccessLevel,
    pub shared_apps: &'a [String],
    pub allowed_nodes: &'a [String],
    pub guardrails: &'a AgentGuardrails,
    pub expiry: ExpiryUpdate,
}

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    master_key: MasterKey,
}

#[derive(Debug, Clone)]
pub struct UserRecord {
    pub id: String,
    pub username: String,
    pub role: UserRole,
    pub guardrails: AgentGuardrails,
    pub allowed_nodes: Vec<String>,
    pub disabled: bool,
    pub created_at: String,
    pub last_login_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AgentKeyRecord {
    pub id: String,
    pub owner_user_id: String,
    pub name: String,
    pub token_hash: String,
    pub access: AccessLevel,
    pub shared_apps: Vec<String>,
    pub allowed_nodes: Vec<String>,
    pub guardrails: AgentGuardrails,
    pub expires_at: Option<String>,
    pub revoked: bool,
}

#[derive(Debug, Clone)]
pub struct NodeRecord {
    pub id: String,
    pub name: String,
    pub region: String,
    pub configured_runtime: String,
    pub gvisor_available: bool,
    pub runtime_enforced_sandbox: bool,
    pub accepting_deploys: bool,
    pub os: String,
    pub arch: String,
    pub docker_version: String,
    pub total_memory_mb: u64,
    pub used_memory_mb: u64,
    pub cpu_cores: u32,
    pub allowed_images: Vec<String>,
    pub max_image_size_mb: u64,
    pub last_seen_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct ImageBlobRecord {
    pub digest: String,
    pub kind: BlobKind,
    pub size_bytes: u64,
    pub diff_id: Option<String>,
    pub uncompressed_size: u64,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct ImageManifestRecord {
    pub digest: String,
    pub name: String,
    pub config_digest: String,
    pub config_size: u64,
    pub os: String,
    pub arch: String,
    pub compressed_size_bytes: u64,
    pub uncompressed_size_bytes: u64,
    pub layers: Vec<NodeImageLayer>,
    pub created_at: String,
}

impl ImageManifestRecord {
    pub fn image_ref(&self) -> String {
        format!("{BERTH_IMAGE_PREFIX}{}@{}", self.name, self.digest)
    }

    pub fn all_blob_digests(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.layers.len() + 1);
        out.push(self.config_digest.clone());
        let mut seen = HashSet::new();
        seen.insert(self.config_digest.as_str());
        for layer in &self.layers {
            if seen.insert(layer.digest.as_str()) {
                out.push(layer.digest.clone());
            }
        }
        out
    }

    pub fn to_node_manifest(&self) -> NodeImageManifest {
        NodeImageManifest {
            digest: self.digest.clone(),
            name: self.name.clone(),
            config_digest: self.config_digest.clone(),
            config_size: self.config_size,
            os: self.os.clone(),
            arch: self.arch.clone(),
            uncompressed_size_bytes: self.uncompressed_size_bytes,
            layers: self.layers.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct GatewaySettings {
    pub base_domain: String,
    pub public_host: String,
    pub public_scheme: String,
    pub public_port: u16,
    pub port_pool_start: u16,
    pub port_pool_end: u16,
}

impl GatewaySettings {
    pub fn to_public_summary(&self) -> GatewayPublicSummary {
        GatewayPublicSummary {
            base_domain: self.base_domain.clone(),
            gateway_public_host: self.public_host.clone(),
            gateway_public_scheme: self.public_scheme.clone(),
            gateway_public_port: self.public_port,
            port_pool_start: self.port_pool_start,
            port_pool_end: self.port_pool_end,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PortAllocItem {
    pub protocol: AppProtocol,
    pub container_port: u16,
    pub requested_port: u16,
}

#[derive(Debug, Clone)]
pub enum PortAllocError {
    BadRequest(String),
    Conflict(String),
}

#[derive(Debug, Clone)]
pub struct GatewayTarget {
    pub node_id: String,
    pub app_name: String,
    pub container_port: u16,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct PortAppBinding {
    pub public_port: u16,
    pub container_port: u16,
    pub protocol: AppProtocol,
    pub node_id: String,
    pub app_name: String,
}

#[derive(Debug, Clone)]
pub struct AppRouteDbRecord {
    pub id: String,
    pub app_id: String,
    pub kind: RouteKind,
    pub protocol: AppProtocol,
    pub domain: Option<String>,
    pub public_port: u16,
    pub container_port: u16,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct AppDbRecord {
    pub id: String,
    pub name: String,
    pub owner_user_id: String,
    pub agent_key_id: Option<String>,
    pub deployed_by: String,
    pub node_id: String,
    pub status: String,
    pub active_release: Option<String>,
    pub previous_release: Option<String>,
    pub port: u16,
    pub health_mode: HealthMode,
    pub health_path: String,
    pub health_timeout: u32,
    pub memory_mb: u32,
    pub cpus: f64,
    pub pids_limit: u32,
    pub readonly_rootfs: bool,
    pub egress_disabled: bool,
    pub persistent_data: bool,
    pub upstream_ip: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

const SCHEMA_SQL: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA user_version = 1;

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
    guardrails_json TEXT NOT NULL,
    allowed_nodes_json TEXT NOT NULL DEFAULT '[]',
    disabled INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);

CREATE TABLE IF NOT EXISTS agent_keys (
    id TEXT PRIMARY KEY,
    owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    token_enc TEXT NOT NULL,
    access TEXT NOT NULL DEFAULT 'read',
    shared_apps_json TEXT NOT NULL DEFAULT '[]',
    allowed_nodes_json TEXT NOT NULL DEFAULT '[]',
    guardrails_json TEXT NOT NULL,
    expires_at TEXT,
    last_used_at TEXT,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_keys_owner_user_id ON agent_keys(owner_user_id);

CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    region TEXT NOT NULL,
    join_token_hash TEXT UNIQUE,
    configured_runtime TEXT NOT NULL DEFAULT '',
    gvisor_available INTEGER NOT NULL DEFAULT 0,
    runtime_enforced_sandbox INTEGER NOT NULL DEFAULT 0,
    accepting_deploys INTEGER NOT NULL DEFAULT 1,
    os TEXT NOT NULL DEFAULT '',
    arch TEXT NOT NULL DEFAULT '',
    docker_version TEXT NOT NULL DEFAULT '',
    total_memory_mb INTEGER NOT NULL DEFAULT 0,
    used_memory_mb INTEGER NOT NULL DEFAULT 0,
    cpu_cores INTEGER NOT NULL DEFAULT 0,
    allowed_images_json TEXT NOT NULL DEFAULT '["docker.io","ghcr.io","quay.io","gcr.io","mcr.microsoft.com","public.ecr.aws"]',
    max_image_size_mb INTEGER NOT NULL DEFAULT 2048,
    last_seen_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS apps (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    agent_key_id TEXT REFERENCES agent_keys(id) ON DELETE SET NULL,
    deployed_by TEXT NOT NULL DEFAULT 'admin',
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    status TEXT NOT NULL DEFAULT 'stopped',
    active_release TEXT,
    previous_release TEXT,
    port INTEGER NOT NULL DEFAULT 8080,
    health_mode TEXT NOT NULL DEFAULT 'http',
    health_path TEXT NOT NULL DEFAULT '/',
    health_timeout INTEGER NOT NULL DEFAULT 45,
    memory_mb INTEGER NOT NULL DEFAULT 512,
    cpus REAL NOT NULL DEFAULT 1.0,
    pids_limit INTEGER NOT NULL DEFAULT 256,
    readonly_rootfs INTEGER NOT NULL DEFAULT 1,
    egress_disabled INTEGER NOT NULL DEFAULT 1,
    persistent_data INTEGER NOT NULL DEFAULT 0,
    upstream_ip TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_apps_node_id ON apps(node_id);
CREATE INDEX IF NOT EXISTS idx_apps_owner_user_id ON apps(owner_user_id);
CREATE INDEX IF NOT EXISTS idx_apps_agent_key_id ON apps(agent_key_id);

CREATE TABLE IF NOT EXISTS app_routes (
    id TEXT PRIMARY KEY,
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'http',
    domain TEXT,
    public_port INTEGER NOT NULL DEFAULT 0,
    container_port INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_app_routes_domain
ON app_routes(domain)
WHERE domain IS NOT NULL AND domain != '';

CREATE UNIQUE INDEX IF NOT EXISTS idx_app_routes_public_port
ON app_routes(public_port, CASE WHEN protocol = 'udp' THEN 'udp' ELSE 'tcp' END)
WHERE kind = 'port' AND public_port > 0;

CREATE TABLE IF NOT EXISTS releases (
    id TEXT PRIMARY KEY,
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    image TEXT NOT NULL,
    image_tag TEXT NOT NULL,
    status TEXT NOT NULL,
    image_cached INTEGER NOT NULL DEFAULT 1,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    deploy_log TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_releases_app_created ON releases(app_id, created_at DESC);

CREATE TABLE IF NOT EXISTS pending_volume_purges (
    app_id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pending_volume_purges_node_id ON pending_volume_purges(node_id);

CREATE TABLE IF NOT EXISTS app_env (
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    env_key TEXT NOT NULL,
    value_enc TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (app_id, env_key)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT NOT NULL,
    remote_ip TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hub_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    base_domain TEXT NOT NULL DEFAULT '',
    gateway_public_host TEXT NOT NULL DEFAULT '',
    gateway_public_scheme TEXT NOT NULL DEFAULT 'https',
    gateway_public_port INTEGER NOT NULL DEFAULT 0,
    port_pool_start INTEGER NOT NULL DEFAULT 20000,
    port_pool_end INTEGER NOT NULL DEFAULT 29999,
    updated_at TEXT NOT NULL DEFAULT ''
);

INSERT OR IGNORE INTO hub_settings (id, base_domain, gateway_public_host, gateway_public_scheme, gateway_public_port, updated_at)
VALUES (1, '', '', 'https', 0, '');

CREATE TABLE IF NOT EXISTS image_blobs (
    digest TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    diff_id TEXT,
    uncompressed_size INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    last_accessed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS image_blob_owners (
    digest TEXT NOT NULL REFERENCES image_blobs(digest) ON DELETE CASCADE,
    owner_key_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (digest, owner_key_id)
);

CREATE INDEX IF NOT EXISTS idx_image_blob_owners_owner ON image_blob_owners(owner_key_id);

CREATE TABLE IF NOT EXISTS image_manifests (
    digest TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    config_digest TEXT NOT NULL,
    config_size INTEGER NOT NULL,
    os TEXT NOT NULL,
    arch TEXT NOT NULL,
    compressed_size_bytes INTEGER NOT NULL,
    uncompressed_size_bytes INTEGER NOT NULL,
    layers_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_accessed_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_image_manifests_config ON image_manifests(config_digest);

CREATE TABLE IF NOT EXISTS image_manifest_blobs (
    manifest_digest TEXT NOT NULL REFERENCES image_manifests(digest) ON DELETE CASCADE,
    blob_digest TEXT NOT NULL REFERENCES image_blobs(digest) ON DELETE CASCADE,
    PRIMARY KEY (manifest_digest, blob_digest)
);

CREATE INDEX IF NOT EXISTS idx_image_manifest_blobs_blob ON image_manifest_blobs(blob_digest);

CREATE TABLE IF NOT EXISTS image_manifest_owners (
    manifest_digest TEXT NOT NULL REFERENCES image_manifests(digest) ON DELETE CASCADE,
    owner_key_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (manifest_digest, owner_key_id)
);

CREATE INDEX IF NOT EXISTS idx_image_manifest_owners_owner ON image_manifest_owners(owner_key_id);
"#;

impl Store {
    pub fn open(db_path: &Path, master_key: MasterKey) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path)
            .with_context(|| format!("Failed to open SQLite database at {}", db_path.display()))?;
        conn.execute_batch(SCHEMA_SQL)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::Permissions::from_mode(0o600);
            let _ = std::fs::set_permissions(db_path, mode.clone());
            for suffix in ["-wal", "-shm"] {
                let mut sidecar = db_path.as_os_str().to_os_string();
                sidecar.push(suffix);
                let sidecar_path = std::path::PathBuf::from(sidecar);
                if sidecar_path.exists() {
                    let _ = std::fs::set_permissions(&sidecar_path, mode.clone());
                }
            }
        }
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            master_key,
        })
    }

    #[cfg(test)]
    pub fn open_in_memory(master_key: MasterKey) -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA_SQL)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            master_key,
        })
    }

    #[cfg(test)]
    pub fn ensure_test_admin(&self) -> UserRecord {
        if let Ok(Some(u)) = self.get_user_for_login("admin") {
            return u.0;
        }
        self.init_admin_if_empty("admin", "admin-test-pass-123")
            .unwrap()
            .unwrap()
    }

    // -- Users & Sessions -----------------------------------------------------

    pub fn has_any_user(&self) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        Ok(count > 0)
    }

    /// Atomically creates the initial Admin account if and only if the `users` table is empty.
    pub fn init_admin_if_empty(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<UserRecord>> {
        let password_hash = hash_password(password)?;
        let id = Uuid::new_v4().to_string();
        let created_at = now_iso();
        let guardrails = AgentGuardrails::owner_defaults();
        let guardrails_json = serde_json::to_string(&guardrails)?;
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let existing: i64 = tx.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        if existing > 0 {
            return Ok(None);
        }
        tx.execute(
            "INSERT INTO users (
                id, username, password_hash, role, guardrails_json, allowed_nodes_json,
                disabled, created_at, last_login_at
             ) VALUES (?1, ?2, ?3, 'admin', ?4, '[]', 0, ?5, NULL)",
            params![id, username, password_hash, guardrails_json, created_at],
        )?;
        tx.commit()?;
        Ok(Some(UserRecord {
            id,
            username: username.to_string(),
            role: UserRole::Admin,
            guardrails,
            allowed_nodes: Vec::new(),
            disabled: false,
            created_at,
            last_login_at: None,
        }))
    }

    pub fn create_user(
        &self,
        username: &str,
        password_hash: &str,
        role: UserRole,
        guardrails: &AgentGuardrails,
        allowed_nodes: &[String],
    ) -> std::result::Result<UserView, StoreMutationError> {
        let id = Uuid::new_v4().to_string();
        let created_at = now_iso();
        let guardrails_json = serde_json::to_string(guardrails)?;
        let nodes_json = serde_json::to_string(allowed_nodes)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO users (
                id, username, password_hash, role, guardrails_json, allowed_nodes_json,
                disabled, created_at, last_login_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, NULL)",
            params![
                id,
                username,
                password_hash,
                role.as_str(),
                guardrails_json,
                nodes_json,
                created_at
            ],
        )
        .map_err(|e| {
            if is_unique_violation(&e) {
                StoreMutationError::Conflict(format!("Username '{username}' is already taken."))
            } else {
                StoreMutationError::Internal(anyhow!("Failed to create user '{username}': {e}"))
            }
        })?;
        Ok(UserView {
            id,
            username: username.to_string(),
            role,
            guardrails: guardrails.clone(),
            allowed_nodes: allowed_nodes.to_vec(),
            disabled: false,
            app_count: 0,
            key_count: 0,
            created_at,
            last_login_at: None,
        })
    }

    pub fn list_users(&self) -> Result<Vec<UserView>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT u.id, u.username, u.role, u.guardrails_json, u.allowed_nodes_json,
                    u.disabled, u.created_at, u.last_login_at,
                    (SELECT COUNT(*) FROM apps a WHERE a.owner_user_id = u.id) AS app_count,
                    (SELECT COUNT(*) FROM agent_keys k WHERE k.owner_user_id = u.id AND k.revoked = 0) AS key_count
             FROM users u
             ORDER BY CASE WHEN u.role = 'admin' THEN 0 ELSE 1 END ASC, u.username ASC",
        )?;
        let rows = stmt.query_map([], row_to_user_view)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn get_user_by_id(&self, id: &str) -> Result<Option<UserRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, username, role, guardrails_json, allowed_nodes_json,
                    disabled, created_at, last_login_at
             FROM users WHERE id = ?1",
            params![id],
            row_to_user,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn get_user_for_login(&self, username: &str) -> Result<Option<(UserRecord, String)>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, username, role, guardrails_json, allowed_nodes_json,
                    disabled, created_at, last_login_at, password_hash
             FROM users WHERE username = ?1",
            params![username],
            |r| Ok((row_to_user(r)?, r.get(8)?)),
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn get_user_password_hash(&self, user_id: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT password_hash FROM users WHERE id = ?1",
            params![user_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn touch_user_last_login(&self, user_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE users SET last_login_at = ?1 WHERE id = ?2",
            params![now_iso(), user_id],
        )?;
        Ok(())
    }

    /// Updates a user's pre-hashed password and atomically revokes all active sessions for that user.
    pub fn set_user_password_hash(&self, user_id: &str, password_hash: &str) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let updated = tx.execute(
            "UPDATE users SET password_hash = ?1 WHERE id = ?2",
            params![password_hash, user_id],
        )?;
        if updated == 0 {
            return Err(anyhow!("User not found."));
        }
        tx.execute("DELETE FROM sessions WHERE user_id = ?1", params![user_id])?;
        tx.commit()?;
        Ok(())
    }

    #[cfg(test)]
    pub fn set_user_password(&self, user_id: &str, password: &str) -> Result<()> {
        let password_hash = hash_password(password)?;
        self.set_user_password_hash(user_id, &password_hash)
    }

    /// CLI password reset: resets the specified username, or the primary admin when `username` is `None`.
    pub fn reset_user_password_by_username(
        &self,
        username: Option<&str>,
        password: &str,
    ) -> Result<String> {
        let password_hash = hash_password(password)?;
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let target: Option<(String, String)> = match username {
            Some(name) => tx
                .query_row(
                    "SELECT id, username FROM users WHERE username = ?1",
                    params![name],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?,
            None => tx
                .query_row(
                    "SELECT id, username FROM users WHERE role = 'admin' ORDER BY created_at ASC LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?,
        };
        let Some((user_id, resolved_name)) = target else {
            return Err(match username {
                Some(name) => anyhow!("User '{name}' not found."),
                None => anyhow!("No admin user found. Run `berth-hub init` or complete Web Console setup first."),
            });
        };
        tx.execute(
            "UPDATE users SET password_hash = ?1 WHERE id = ?2",
            params![password_hash, user_id],
        )?;
        tx.execute("DELETE FROM sessions WHERE user_id = ?1", params![user_id])?;
        tx.commit()?;
        Ok(resolved_name)
    }

    pub fn update_user(
        &self,
        id: &str,
        guardrails: Option<&AgentGuardrails>,
        allowed_nodes: Option<&[String]>,
        disabled: Option<bool>,
        password_hash: Option<&str>,
    ) -> std::result::Result<UserView, StoreMutationError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let existing: Option<UserRecord> = tx
            .query_row(
                "SELECT id, username, role, guardrails_json, allowed_nodes_json,
                        disabled, created_at, last_login_at
                 FROM users WHERE id = ?1",
                params![id],
                row_to_user,
            )
            .optional()?;
        let Some(user) = existing else {
            return Err(StoreMutationError::NotFound("User not found.".into()));
        };

        let next_disabled = disabled.unwrap_or(user.disabled);
        if user.role.is_admin() && !user.disabled && next_disabled {
            let other_active_admins: i64 = tx.query_row(
                "SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0 AND id != ?1",
                params![id],
                |r| r.get(0),
            )?;
            if other_active_admins == 0 {
                return Err(StoreMutationError::Conflict(
                    "Cannot disable the last active admin user.".into(),
                ));
            }
        }

        let next_guardrails = if user.role.is_admin() {
            AgentGuardrails::owner_defaults()
        } else {
            guardrails.cloned().unwrap_or(user.guardrails)
        };
        let next_nodes = if user.role.is_admin() {
            Vec::new()
        } else {
            allowed_nodes
                .map(|v| v.to_vec())
                .unwrap_or(user.allowed_nodes)
        };

        let guardrails_json = serde_json::to_string(&next_guardrails)?;
        let nodes_json = serde_json::to_string(&next_nodes)?;

        if let Some(pw_hash) = password_hash {
            tx.execute(
                "UPDATE users
                 SET guardrails_json = ?1, allowed_nodes_json = ?2, disabled = ?3, password_hash = ?4
                 WHERE id = ?5",
                params![
                    guardrails_json,
                    nodes_json,
                    if next_disabled { 1 } else { 0 },
                    pw_hash,
                    id
                ],
            )?;
        } else {
            tx.execute(
                "UPDATE users
                 SET guardrails_json = ?1, allowed_nodes_json = ?2, disabled = ?3
                 WHERE id = ?4",
                params![
                    guardrails_json,
                    nodes_json,
                    if next_disabled { 1 } else { 0 },
                    id
                ],
            )?;
        }

        if next_disabled || password_hash.is_some() {
            tx.execute("DELETE FROM sessions WHERE user_id = ?1", params![id])?;
        }

        let view = tx.query_row(
            "SELECT u.id, u.username, u.role, u.guardrails_json, u.allowed_nodes_json,
                    u.disabled, u.created_at, u.last_login_at,
                    (SELECT COUNT(*) FROM apps a WHERE a.owner_user_id = u.id) AS app_count,
                    (SELECT COUNT(*) FROM agent_keys k WHERE k.owner_user_id = u.id AND k.revoked = 0) AS key_count
             FROM users u
             WHERE u.id = ?1",
            params![id],
            row_to_user_view,
        )?;
        tx.commit()?;
        Ok(view)
    }

    pub fn delete_user(
        &self,
        target_id: &str,
        actor_user_id: &str,
    ) -> std::result::Result<String, StoreMutationError> {
        if target_id == actor_user_id {
            return Err(StoreMutationError::BadRequest(
                "You cannot delete your own account.".into(),
            ));
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let existing: Option<(String, String, bool)> = tx
            .query_row(
                "SELECT username, role, disabled FROM users WHERE id = ?1",
                params![target_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0)),
            )
            .optional()?;
        let Some((username, role_s, disabled)) = existing else {
            return Err(StoreMutationError::NotFound("User not found.".into()));
        };
        let role = UserRole::parse(&role_s).unwrap_or(UserRole::User);
        if role.is_admin() && !disabled {
            let other_active_admins: i64 = tx.query_row(
                "SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0 AND id != ?1",
                params![target_id],
                |r| r.get(0),
            )?;
            if other_active_admins == 0 {
                return Err(StoreMutationError::Conflict(
                    "Cannot delete the last active admin user.".into(),
                ));
            }
        }
        let app_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM apps WHERE owner_user_id = ?1",
            params![target_id],
            |r| r.get(0),
        )?;
        if app_count > 0 {
            return Err(StoreMutationError::Conflict(format!(
                "Cannot delete user '{username}' with {app_count} active app(s); remove those apps first."
            )));
        }

        let key_ids: Vec<String> = {
            let mut stmt = tx.prepare("SELECT id FROM agent_keys WHERE owner_user_id = ?1")?;
            let rows = stmt.query_map(params![target_id], |r| r.get::<_, String>(0))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        let user_scope = format!("user:{target_id}");
        tx.execute(
            "DELETE FROM image_blob_owners WHERE owner_key_id = ?1",
            params![user_scope],
        )?;
        tx.execute(
            "DELETE FROM image_manifest_owners WHERE owner_key_id = ?1",
            params![user_scope],
        )?;
        for kid in key_ids {
            let key_scope = format!("key:{kid}");
            tx.execute(
                "DELETE FROM image_blob_owners WHERE owner_key_id = ?1",
                params![key_scope],
            )?;
            tx.execute(
                "DELETE FROM image_manifest_owners WHERE owner_key_id = ?1",
                params![key_scope],
            )?;
        }

        tx.execute("DELETE FROM users WHERE id = ?1", params![target_id])?;
        tx.commit()?;
        Ok(username)
    }

    pub fn create_session(&self, user_id: &str, ttl_hours: i64) -> Result<String> {
        let plaintext = random_token("bs_", 32);
        let hash = sha256_hex(&plaintext);
        let now = Utc::now();
        let created_at = now.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let expires_at = (now + Duration::hours(ttl_hours))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();

        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "DELETE FROM sessions WHERE expires_at <= ?1",
            params![created_at],
        );
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![hash, user_id, expires_at, created_at],
        )?;
        Ok(plaintext)
    }

    pub fn authenticate_session(&self, plaintext: &str) -> Result<Option<UserRecord>> {
        let hash = sha256_hex(plaintext);
        let now = now_iso();
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT u.id, u.username, u.role, u.guardrails_json, u.allowed_nodes_json,
                    u.disabled, u.created_at, u.last_login_at
             FROM sessions s
             JOIN users u ON u.id = s.user_id
             WHERE s.token_hash = ?1 AND s.expires_at > ?2 AND u.disabled = 0",
            params![hash, now],
            row_to_user,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn delete_session(&self, plaintext: &str) -> Result<()> {
        let hash = sha256_hex(plaintext);
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM sessions WHERE token_hash = ?1", params![hash])?;
        Ok(())
    }

    // -- Guardrailed Agent Keys -----------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn create_agent_key(
        &self,
        owner_user_id: &str,
        owner_username: &str,
        name: &str,
        access: AccessLevel,
        shared_apps: &[String],
        allowed_nodes: &[String],
        guardrails: &AgentGuardrails,
        expires_in_days: Option<u64>,
    ) -> Result<(AgentKeyView, String)> {
        let id = Uuid::new_v4().to_string();
        let plaintext = random_token("bt_", 32);
        let prefix = plaintext.chars().take(12).collect::<String>();
        let hash = sha256_hex(&plaintext);
        let token_enc = self.master_key.encrypt(&plaintext)?;
        let apps_json = serde_json::to_string(shared_apps)?;
        let nodes_json = serde_json::to_string(allowed_nodes)?;
        let guardrails_json = serde_json::to_string(guardrails)?;
        let now = Utc::now();
        let created_at = now.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let expires_at = expires_in_days.map(|d| {
            (now + Duration::days(d as i64))
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string()
        });

        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO agent_keys (
                id, owner_user_id, name, prefix, token_hash, token_enc, access, shared_apps_json,
                allowed_nodes_json, guardrails_json, expires_at, revoked, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 0, ?12)",
            params![
                id,
                owner_user_id,
                name,
                prefix,
                hash,
                token_enc,
                access.as_str(),
                apps_json,
                nodes_json,
                guardrails_json,
                expires_at,
                created_at
            ],
        )?;

        let view = AgentKeyView {
            id,
            owner_user_id: owner_user_id.to_string(),
            owner_username: owner_username.to_string(),
            name: name.to_string(),
            prefix,
            access,
            shared_apps: shared_apps.to_vec(),
            allowed_nodes: allowed_nodes.to_vec(),
            guardrails: guardrails.clone(),
            app_count: 0,
            allocated_memory_mb: 0,
            expires_at,
            last_used_at: None,
            revoked: false,
            created_at,
        };
        Ok((view, plaintext))
    }

    pub fn authenticate_agent_key(
        &self,
        plaintext: &str,
    ) -> Result<Option<(AgentKeyRecord, UserRecord)>> {
        let hash = sha256_hex(plaintext);
        let now_dt = Utc::now();
        let now = now_dt.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let conn = self.conn.lock().unwrap();
        let found: Option<(AgentKeyRecord, UserRecord, Option<String>)> = conn
            .query_row(
                "SELECT k.id, k.owner_user_id, k.name, k.token_hash, k.access,
                        k.shared_apps_json, k.allowed_nodes_json, k.guardrails_json,
                        k.expires_at, k.revoked,
                        u.id, u.username, u.role, u.guardrails_json, u.allowed_nodes_json,
                        u.disabled, u.created_at, u.last_login_at,
                        k.last_used_at
                 FROM agent_keys k
                 JOIN users u ON u.id = k.owner_user_id
                 WHERE k.token_hash = ?1",
                params![hash],
                |r| Ok((row_to_agent_key(r)?, row_to_user_at(r, 10)?, r.get(18)?)),
            )
            .optional()?;

        let Some((agent, owner_user, last_used_at)) = found else {
            return Ok(None);
        };
        if agent.revoked || owner_user.disabled {
            return Ok(None);
        }
        if let Some(ref exp) = agent.expires_at {
            if exp <= &now {
                return Ok(None);
            }
        }

        let should_touch = match last_used_at
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        {
            Some(prev) => (now_dt - prev.with_timezone(&Utc)) >= Duration::seconds(60),
            None => true,
        };
        if should_touch {
            let _ = conn.execute(
                "UPDATE agent_keys SET last_used_at = ?1 WHERE id = ?2",
                params![now, agent.id],
            );
        }

        Ok(Some((agent, owner_user)))
    }

    /// Loads a fresh active (non-revoked, non-expired, non-disabled owner) AgentKeyRecord + UserRecord
    /// matching BOTH `id` and `token_hash`, so token rotation or user disabling immediately invalidates
    /// active SSE streams and in-flight deploys.
    pub fn get_active_agent_key_for_token(
        &self,
        id: &str,
        token_hash: &str,
    ) -> Result<Option<(AgentKeyRecord, UserRecord)>> {
        let now = now_iso();
        let conn = self.conn.lock().unwrap();
        let rec: Option<(AgentKeyRecord, UserRecord)> = conn
            .query_row(
                "SELECT k.id, k.owner_user_id, k.name, k.token_hash, k.access,
                        k.shared_apps_json, k.allowed_nodes_json, k.guardrails_json,
                        k.expires_at, k.revoked,
                        u.id, u.username, u.role, u.guardrails_json, u.allowed_nodes_json,
                        u.disabled, u.created_at, u.last_login_at
                 FROM agent_keys k
                 JOIN users u ON u.id = k.owner_user_id
                 WHERE k.id = ?1 AND k.token_hash = ?2",
                params![id, token_hash],
                |r| Ok((row_to_agent_key(r)?, row_to_user_at(r, 10)?)),
            )
            .optional()?;
        let Some((agent, owner_user)) = rec else {
            return Ok(None);
        };
        if agent.revoked || owner_user.disabled {
            return Ok(None);
        }
        if let Some(ref exp) = agent.expires_at {
            if exp <= &now {
                return Ok(None);
            }
        }
        Ok(Some((agent, owner_user)))
    }

    /// Loads an AgentKeyRecord by ID without filtering on revocation or expiry, so guardrails on
    /// apps owned by a revoked or expired key remain enforced against collaborating agents.
    pub fn get_agent_key_by_id(&self, id: &str) -> Result<Option<AgentKeyRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, owner_user_id, name, token_hash, access,
                    shared_apps_json, allowed_nodes_json, guardrails_json,
                    expires_at, revoked
             FROM agent_keys
             WHERE id = ?1",
            params![id],
            row_to_agent_key,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn list_agent_keys(&self, owner_user_id: Option<&str>) -> Result<Vec<AgentKeyView>> {
        let conn = self.conn.lock().unwrap();
        let sql = if owner_user_id.is_some() {
            "SELECT k.id, k.owner_user_id, u.username, k.name, k.prefix, k.access,
                    k.shared_apps_json, k.allowed_nodes_json, k.guardrails_json,
                    k.expires_at, k.last_used_at, k.revoked, k.created_at,
                    COUNT(a.id) AS app_count,
                    COALESCE(SUM(a.memory_mb), 0) AS alloc_mem
             FROM agent_keys k
             JOIN users u ON u.id = k.owner_user_id
             LEFT JOIN apps a ON a.agent_key_id = k.id
             WHERE k.owner_user_id = ?1
             GROUP BY k.id
             ORDER BY k.created_at DESC, k.name ASC, k.id ASC"
        } else {
            "SELECT k.id, k.owner_user_id, u.username, k.name, k.prefix, k.access,
                    k.shared_apps_json, k.allowed_nodes_json, k.guardrails_json,
                    k.expires_at, k.last_used_at, k.revoked, k.created_at,
                    COUNT(a.id) AS app_count,
                    COALESCE(SUM(a.memory_mb), 0) AS alloc_mem
             FROM agent_keys k
             JOIN users u ON u.id = k.owner_user_id
             LEFT JOIN apps a ON a.agent_key_id = k.id
             GROUP BY k.id
             ORDER BY k.created_at DESC, k.name ASC, k.id ASC"
        };
        let mut stmt = conn.prepare(sql)?;
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<AgentKeyView> {
            let access_s: String = r.get(5)?;
            let apps_s: String = r.get(6)?;
            let nodes_s: String = r.get(7)?;
            let guard_s: String = r.get(8)?;
            Ok(AgentKeyView {
                id: r.get(0)?,
                owner_user_id: r.get(1)?,
                owner_username: r.get(2)?,
                name: r.get(3)?,
                prefix: r.get(4)?,
                access: AccessLevel::parse(&access_s).unwrap_or(AccessLevel::Read),
                shared_apps: serde_json::from_str(&apps_s).unwrap_or_default(),
                allowed_nodes: serde_json::from_str(&nodes_s).unwrap_or_default(),
                guardrails: serde_json::from_str(&guard_s).unwrap_or_default(),
                expires_at: r.get(9)?,
                last_used_at: r.get(10)?,
                revoked: r.get::<_, i64>(11)? != 0,
                created_at: r.get(12)?,
                app_count: r.get::<_, i64>(13)? as u32,
                allocated_memory_mb: r.get::<_, i64>(14)? as u32,
            })
        };
        let out = if let Some(uid) = owner_user_id {
            stmt.query_map(params![uid], map_row)?
                .collect::<std::result::Result<Vec<_>, _>>()?
        } else {
            stmt.query_map([], map_row)?
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        Ok(out)
    }

    pub fn update_agent_key_metadata(&self, id: &str, update: &AgentKeyUpdate<'_>) -> Result<bool> {
        let apps_json = serde_json::to_string(update.shared_apps)?;
        let nodes_json = serde_json::to_string(update.allowed_nodes)?;
        let guardrails_json = serde_json::to_string(update.guardrails)?;
        let conn = self.conn.lock().unwrap();
        let n = match update.expiry {
            ExpiryUpdate::Keep => conn.execute(
                "UPDATE agent_keys SET name = ?1, access = ?2, shared_apps_json = ?3,
                    allowed_nodes_json = ?4, guardrails_json = ?5
                 WHERE id = ?6 AND revoked = 0",
                params![
                    update.name,
                    update.access.as_str(),
                    apps_json,
                    nodes_json,
                    guardrails_json,
                    id
                ],
            )?,
            ExpiryUpdate::Clear => conn.execute(
                "UPDATE agent_keys SET name = ?1, access = ?2, shared_apps_json = ?3,
                    allowed_nodes_json = ?4, guardrails_json = ?5, expires_at = NULL
                 WHERE id = ?6 AND revoked = 0",
                params![
                    update.name,
                    update.access.as_str(),
                    apps_json,
                    nodes_json,
                    guardrails_json,
                    id
                ],
            )?,
            ExpiryUpdate::Days(days) => {
                let expires_at = (Utc::now() + Duration::days(days as i64))
                    .format("%Y-%m-%dT%H:%M:%SZ")
                    .to_string();
                conn.execute(
                    "UPDATE agent_keys SET name = ?1, access = ?2, shared_apps_json = ?3,
                        allowed_nodes_json = ?4, guardrails_json = ?5, expires_at = ?6
                     WHERE id = ?7 AND revoked = 0",
                    params![
                        update.name,
                        update.access.as_str(),
                        apps_json,
                        nodes_json,
                        guardrails_json,
                        expires_at,
                        id
                    ],
                )?
            }
        };
        Ok(n > 0)
    }

    pub fn revoke_agent_key(&self, id: &str) -> Result<bool> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let n = tx.execute(
            "UPDATE agent_keys SET revoked = 1, token_enc = '' WHERE id = ?1",
            params![id],
        )?;
        let key_scope = format!("key:{id}");
        tx.execute(
            "DELETE FROM image_blob_owners WHERE owner_key_id = ?1",
            params![key_scope],
        )?;
        tx.execute(
            "DELETE FROM image_manifest_owners WHERE owner_key_id = ?1",
            params![key_scope],
        )?;
        tx.commit()?;
        Ok(n > 0)
    }

    pub fn agent_key_token(&self, id: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        let stored: Option<String> = conn
            .query_row(
                "SELECT token_enc FROM agent_keys WHERE id = ?1 AND revoked = 0",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        drop(conn);
        match stored {
            Some(enc) => Ok(Some(self.master_key.decrypt(&enc)?)),
            None => Ok(None),
        }
    }

    pub fn rotate_agent_key_token(&self, id: &str) -> Result<Option<String>> {
        let plaintext = random_token("bt_", 32);
        let prefix = plaintext.chars().take(12).collect::<String>();
        let hash = sha256_hex(&plaintext);
        let token_enc = self.master_key.encrypt(&plaintext)?;
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "UPDATE agent_keys SET token_hash = ?1, token_enc = ?2, prefix = ?3
             WHERE id = ?4 AND revoked = 0",
            params![hash, token_enc, prefix, id],
        )?;
        Ok(if n > 0 { Some(plaintext) } else { None })
    }

    pub fn resource_usage(
        &self,
        agent_key_id: Option<&str>,
        exclude_app_id: Option<&str>,
    ) -> Result<(u32, u32)> {
        let conn = self.conn.lock().unwrap();
        let (count, mem): (i64, i64) = match (agent_key_id, exclude_app_id) {
            (Some(aid), Some(excl)) => conn.query_row(
                "SELECT COUNT(*), COALESCE(SUM(memory_mb), 0) FROM apps WHERE agent_key_id = ?1 AND id != ?2",
                params![aid, excl],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?,
            (Some(aid), None) => conn.query_row(
                "SELECT COUNT(*), COALESCE(SUM(memory_mb), 0) FROM apps WHERE agent_key_id = ?1",
                params![aid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?,
            (None, Some(excl)) => conn.query_row(
                "SELECT COUNT(*), COALESCE(SUM(memory_mb), 0) FROM apps WHERE id != ?1",
                params![excl],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?,
            (None, None) => conn.query_row(
                "SELECT COUNT(*), COALESCE(SUM(memory_mb), 0) FROM apps",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?,
        };
        Ok((count as u32, mem as u32))
    }

    pub fn user_resource_usage(
        &self,
        owner_user_id: &str,
        exclude_app_id: Option<&str>,
    ) -> Result<(u32, u32)> {
        let conn = self.conn.lock().unwrap();
        let (count, mem): (i64, i64) = match exclude_app_id {
            Some(excl) => conn.query_row(
                "SELECT COUNT(*), COALESCE(SUM(memory_mb), 0) FROM apps WHERE owner_user_id = ?1 AND id != ?2",
                params![owner_user_id, excl],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?,
            None => conn.query_row(
                "SELECT COUNT(*), COALESCE(SUM(memory_mb), 0) FROM apps WHERE owner_user_id = ?1",
                params![owner_user_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?,
        };
        Ok((count as u32, mem as u32))
    }

    pub fn count_agent_public_ports(
        &self,
        agent_key_id: &str,
        exclude_app_id: Option<&str>,
    ) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        let count: i64 = match exclude_app_id {
            Some(excl) => conn.query_row(
                "SELECT COUNT(*) FROM app_routes r
                 JOIN apps a ON a.id = r.app_id
                 WHERE a.agent_key_id = ?1 AND a.id != ?2 AND r.kind = 'port'",
                params![agent_key_id, excl],
                |r| r.get(0),
            )?,
            None => conn.query_row(
                "SELECT COUNT(*) FROM app_routes r
                 JOIN apps a ON a.id = r.app_id
                 WHERE a.agent_key_id = ?1 AND r.kind = 'port'",
                params![agent_key_id],
                |r| r.get(0),
            )?,
        };
        Ok(count.max(0) as usize)
    }

    pub fn count_user_public_ports(
        &self,
        owner_user_id: &str,
        exclude_app_id: Option<&str>,
    ) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        let count: i64 = match exclude_app_id {
            Some(excl) => conn.query_row(
                "SELECT COUNT(*) FROM app_routes r
                 JOIN apps a ON a.id = r.app_id
                 WHERE a.owner_user_id = ?1 AND a.id != ?2 AND r.kind = 'port'",
                params![owner_user_id, excl],
                |r| r.get(0),
            )?,
            None => conn.query_row(
                "SELECT COUNT(*) FROM app_routes r
                 JOIN apps a ON a.id = r.app_id
                 WHERE a.owner_user_id = ?1 AND r.kind = 'port'",
                params![owner_user_id],
                |r| r.get(0),
            )?,
        };
        Ok(count.max(0) as usize)
    }

    /// Computes `(total_memory_mb, total_public_ports)` across all apps accessible to an agent key
    /// (both apps owned by `agent_key_id` and apps explicitly listed in `shared_apps`), optionally
    /// excluding `exclude_app_id`. Prevents sequential memory/port escalation across shared apps.
    pub fn accessible_resource_usage(
        &self,
        agent_key_id: &str,
        shared_apps: &[String],
        exclude_app_id: Option<&str>,
    ) -> Result<(u32, usize)> {
        let shared_set: HashSet<&str> = shared_apps.iter().map(String::as_str).collect();
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT a.id, a.name, a.agent_key_id, a.memory_mb,
                    (SELECT COUNT(*) FROM app_routes r WHERE r.app_id = a.id AND r.kind = 'port')
             FROM apps a",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?;
        let mut total_mem = 0u32;
        let mut total_ports = 0usize;
        for row in rows {
            let (id, name, owner_id, mem_mb, port_count) = row?;
            if exclude_app_id == Some(id.as_str()) {
                continue;
            }
            if owner_id.as_deref() == Some(agent_key_id) || shared_set.contains(name.as_str()) {
                total_mem = total_mem.saturating_add(mem_mb.max(0) as u32);
                total_ports = total_ports.saturating_add(port_count.max(0) as usize);
            }
        }
        Ok((total_mem, total_ports))
    }

    // -- Servers (berth-node instances) ---------------------------------------

    pub fn create_node(
        &self,
        name: &str,
        region: &str,
    ) -> std::result::Result<(NodeRecord, String), StoreMutationError> {
        let id = Uuid::new_v4().to_string();
        let join_token = random_token("bn_", 32);
        let token_hash = sha256_hex(&join_token);
        let created_at = now_iso();

        let default_allowed_json = serde_json::to_string(DEFAULT_ALLOWED_IMAGES)
            .map_err(|e| StoreMutationError::Internal(anyhow!(e)))?;
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO nodes (id, name, region, join_token_hash, allowed_images_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![id, name, region, token_hash, default_allowed_json, created_at],
            )
            .map_err(|e| {
                if is_unique_violation(&e) {
                    StoreMutationError::Conflict(format!("Server name '{name}' is already in use."))
                } else {
                    StoreMutationError::Internal(anyhow!("Failed to create server '{name}': {e}"))
                }
            })?;
        }

        let rec = self
            .get_node_by_id(&id)?
            .ok_or_else(|| StoreMutationError::Internal(anyhow!("Server missing after insert")))?;
        Ok((rec, join_token))
    }

    pub fn rotate_node_join_token(&self, node_id: &str) -> Result<Option<(NodeRecord, String)>> {
        let join_token = random_token("bn_", 32);
        let token_hash = sha256_hex(&join_token);
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE nodes SET join_token_hash = ?1 WHERE id = ?2",
            params![token_hash, node_id],
        )?;
        if updated == 0 {
            return Ok(None);
        }
        drop(conn);
        let node = self
            .get_node_by_id(node_id)?
            .ok_or_else(|| anyhow!("Server missing after join token rotation"))?;
        Ok(Some((node, join_token)))
    }

    pub fn authenticate_node_token(&self, join_token: &str) -> Result<Option<NodeRecord>> {
        let hash = sha256_hex(join_token);
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, name, region, configured_runtime,
                    gvisor_available, runtime_enforced_sandbox, accepting_deploys,
                    os, arch, docker_version,
                    total_memory_mb, used_memory_mb, cpu_cores, allowed_images_json,
                    max_image_size_mb, last_seen_at, created_at
             FROM nodes WHERE join_token_hash = ?1",
            params![hash],
            row_to_node,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Verifies that `node_id` still exists and its current `join_token_hash` matches
    /// `token_hash` using constant-time byte comparison.
    pub fn verify_node_token_hash(&self, node_id: &str, token_hash: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let stored: Option<Option<String>> = conn
            .query_row(
                "SELECT join_token_hash FROM nodes WHERE id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(match stored.flatten() {
            Some(current_hash) => constant_time_eq(current_hash.as_bytes(), token_hash.as_bytes()),
            None => false,
        })
    }

    /// Updates a node's heartbeat capabilities in a single lock acquisition and returns
    /// `(capabilities_changed, current_node_name)`.
    pub fn update_node_heartbeat(
        &self,
        node_id: &str,
        caps: &NodeCapabilities,
    ) -> Result<(bool, Option<String>)> {
        let now = now_iso();
        let os = normalize_oci_os(&caps.os);
        let arch = normalize_oci_arch(&caps.arch);
        let allowed_images_json = serde_json::to_string(&caps.allowed_images)?;
        let conn = self.conn.lock().unwrap();
        let prev: Option<NodeRecord> = conn
            .query_row(
                "SELECT id, name, region, configured_runtime,
                        gvisor_available, runtime_enforced_sandbox, accepting_deploys,
                        os, arch, docker_version,
                        total_memory_mb, used_memory_mb, cpu_cores, allowed_images_json,
                        max_image_size_mb, last_seen_at, created_at
                 FROM nodes WHERE id = ?1",
                params![node_id],
                row_to_node,
            )
            .optional()?;
        let changed = prev
            .as_ref()
            .map(|p| {
                p.configured_runtime != caps.configured_runtime
                    || p.runtime_enforced_sandbox != caps.runtime_enforced_sandbox
                    || p.gvisor_available != caps.gvisor_available
                    || p.accepting_deploys != caps.accepting_deploys
                    || p.os != os
                    || p.arch != arch
                    || p.docker_version != caps.docker_version
                    || p.cpu_cores != caps.cpu_cores
                    || p.total_memory_mb != caps.total_memory_mb
                    || p.allowed_images != caps.allowed_images
                    || p.max_image_size_mb != caps.max_image_size_mb
            })
            .unwrap_or(false);
        let current_name = prev.map(|p| p.name);
        conn.execute(
            "UPDATE nodes SET
                configured_runtime = ?1,
                gvisor_available = ?2,
                runtime_enforced_sandbox = ?3,
                accepting_deploys = ?4,
                os = ?5,
                arch = ?6,
                docker_version = ?7,
                total_memory_mb = ?8,
                used_memory_mb = ?9,
                cpu_cores = ?10,
                allowed_images_json = ?11,
                max_image_size_mb = ?12,
                last_seen_at = ?13
             WHERE id = ?14",
            params![
                caps.configured_runtime,
                if caps.gvisor_available { 1 } else { 0 },
                if caps.runtime_enforced_sandbox { 1 } else { 0 },
                if caps.accepting_deploys { 1 } else { 0 },
                os,
                arch,
                caps.docker_version,
                caps.total_memory_mb as i64,
                caps.used_memory_mb as i64,
                caps.cpu_cores as i64,
                allowed_images_json,
                caps.max_image_size_mb as i64,
                now,
                node_id
            ],
        )?;
        Ok((changed, current_name))
    }

    pub fn get_node_by_id(&self, id: &str) -> Result<Option<NodeRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, name, region, configured_runtime,
                    gvisor_available, runtime_enforced_sandbox, accepting_deploys,
                    os, arch, docker_version,
                    total_memory_mb, used_memory_mb, cpu_cores, allowed_images_json,
                    max_image_size_mb, last_seen_at, created_at
             FROM nodes WHERE id = ?1",
            params![id],
            row_to_node,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn get_node_by_name(&self, name: &str) -> Result<Option<NodeRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, name, region, configured_runtime,
                    gvisor_available, runtime_enforced_sandbox, accepting_deploys,
                    os, arch, docker_version,
                    total_memory_mb, used_memory_mb, cpu_cores, allowed_images_json,
                    max_image_size_mb, last_seen_at, created_at
             FROM nodes WHERE name = ?1",
            params![name],
            row_to_node,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn list_nodes(&self) -> Result<Vec<(NodeRecord, u32)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT n.id, n.name, n.region, n.configured_runtime, n.gvisor_available,
                    n.runtime_enforced_sandbox, n.accepting_deploys,
                    n.os, n.arch, n.docker_version, n.total_memory_mb,
                    n.used_memory_mb, n.cpu_cores, n.allowed_images_json, n.max_image_size_mb,
                    n.last_seen_at, n.created_at,
                    COUNT(a.id) AS app_count
             FROM nodes n
             LEFT JOIN apps a ON a.node_id = n.id
             GROUP BY n.id
             ORDER BY n.name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let rec = row_to_node(r)?;
            let count = r.get::<_, i64>(17)? as u32;
            Ok((rec, count))
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn list_pending_volume_purges(&self, node_id: &str) -> Result<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT app_id FROM pending_volume_purges WHERE node_id = ?1 ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map(params![node_id], |r| r.get::<_, String>(0))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn clear_pending_volume_purges(&self, node_id: &str, app_ids: &[String]) -> Result<()> {
        if app_ids.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        for app_id in app_ids {
            tx.execute(
                "DELETE FROM pending_volume_purges WHERE node_id = ?1 AND app_id = ?2",
                params![node_id, app_id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_node_known_apps(&self, node_id: &str) -> Result<Vec<KnownAppState>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt =
            conn.prepare("SELECT id, name, active_release, status FROM apps WHERE node_id = ?1")?;
        let rows = stmt.query_map(params![node_id], |r| {
            let status: String = r.get(3)?;
            Ok(KnownAppState {
                app_id: r.get(0)?,
                app_name: r.get(1)?,
                active_release_id: r.get(2)?,
                running: status == "running",
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn update_node_meta(
        &self,
        node_id: &str,
        name: &str,
        region: &str,
    ) -> std::result::Result<(), StoreMutationError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let previous: Option<String> = tx
            .query_row(
                "SELECT name FROM nodes WHERE id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .optional()?;
        let old_name =
            previous.ok_or_else(|| StoreMutationError::NotFound("Server not found.".into()))?;

        if old_name != name {
            let conflict: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM nodes WHERE name = ?1 AND id <> ?2",
                    params![name, node_id],
                    |r| r.get(0),
                )
                .optional()?;
            if conflict.is_some() {
                return Err(StoreMutationError::Conflict(format!(
                    "Server name '{name}' is already in use."
                )));
            }
        }

        tx.execute(
            "UPDATE nodes SET name = ?1, region = ?2 WHERE id = ?3",
            params![name, region, node_id],
        )?;

        if old_name != name {
            for (table, col) in [
                ("agent_keys", "allowed_nodes_json"),
                ("users", "allowed_nodes_json"),
            ] {
                let rows_data: Vec<(String, String)> = {
                    let sql = format!("SELECT id, {col} FROM {table}");
                    let mut stmt = tx.prepare(&sql)?;
                    let rows = stmt
                        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
                    rows.collect::<std::result::Result<Vec<_>, _>>()?
                };
                for (row_id, raw) in rows_data {
                    let mut allowed: Vec<String> = serde_json::from_str(&raw).unwrap_or_default();
                    let mut changed = false;
                    for entry in &mut allowed {
                        if !entry.eq_ignore_ascii_case(NO_ALLOWED_NODES_SENTINEL)
                            && entry == &old_name
                        {
                            *entry = name.to_string();
                            changed = true;
                        }
                    }
                    if changed {
                        let sql = format!("UPDATE {table} SET {col} = ?1 WHERE id = ?2");
                        tx.execute(&sql, params![serde_json::to_string(&allowed)?, row_id])?;
                    }
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    // -- Gateway & Route Allocations ------------------------------------------

    /// Seeds `gateway_public_scheme` from Hub CLI `--public-scheme` on a fresh, untouched DB.
    pub fn seed_default_public_scheme(&self, scheme: &str) -> Result<()> {
        let clean = if scheme.eq_ignore_ascii_case("http") {
            "http"
        } else {
            "https"
        };
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE hub_settings SET gateway_public_scheme = ?1 WHERE id = 1 AND updated_at = ''",
            params![clean],
        )?;
        Ok(())
    }

    pub fn gateway_settings(&self) -> Result<GatewaySettings> {
        let conn = self.conn.lock().unwrap();
        let (base_domain, public_host, scheme, port, pool_start, pool_end): (
            String,
            String,
            String,
            u16,
            u16,
            u16,
        ) = conn.query_row(
            "SELECT COALESCE(base_domain, ''),
                        COALESCE(gateway_public_host, ''),
                        COALESCE(gateway_public_scheme, 'https'), COALESCE(gateway_public_port, 0),
                        COALESCE(port_pool_start, 20000), COALESCE(port_pool_end, 29999)
                 FROM hub_settings WHERE id = 1",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get::<_, i64>(3)? as u16,
                    r.get::<_, i64>(4)? as u16,
                    r.get::<_, i64>(5)? as u16,
                ))
            },
        )?;
        let port_pool_start = if pool_start >= 1024 {
            pool_start
        } else {
            DEFAULT_PORT_POOL_START
        };
        let port_pool_end = if pool_end >= port_pool_start {
            pool_end
        } else {
            DEFAULT_PORT_POOL_END.max(port_pool_start)
        };

        let base_domain = if base_domain.trim().is_empty() {
            String::new()
        } else {
            validate_base_domain(&base_domain)?
        };
        Ok(GatewaySettings {
            base_domain,
            public_host,
            public_scheme: scheme,
            public_port: port,
            port_pool_start,
            port_pool_end,
        })
    }

    pub fn domain_route_count(&self) -> Result<u32> {
        let conn = self.conn.lock().unwrap();
        let route_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM app_routes WHERE kind = 'domain'",
            [],
            |r| r.get(0),
        )?;
        Ok(route_count as u32)
    }

    pub fn ports_outside_pool(&self, start: u16, end: u16) -> Result<Vec<(String, u16)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT a.name, r.public_port
             FROM app_routes r
             JOIN apps a ON a.id = r.app_id
             WHERE r.kind = 'port' AND r.public_port > 0
               AND (r.public_port < ?1 OR r.public_port > ?2)
             ORDER BY r.public_port ASC",
        )?;
        let rows = stmt.query_map(params![start as i64, end as i64], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u16))
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn update_gateway_settings(
        &self,
        base_domain: Option<&str>,
        public_host: &str,
        public_scheme: &str,
        public_port: u16,
        port_pool_start: u16,
        port_pool_end: u16,
    ) -> std::result::Result<(), StoreMutationError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let base_str = base_domain.unwrap_or("");
        tx.execute(
            "UPDATE hub_settings
             SET base_domain = ?1, gateway_public_host = ?2,
                 gateway_public_scheme = ?3, gateway_public_port = ?4,
                 port_pool_start = ?5, port_pool_end = ?6, updated_at = ?7
             WHERE id = 1",
            params![
                base_str,
                public_host,
                public_scheme,
                public_port as i64,
                port_pool_start as i64,
                port_pool_end as i64,
                now_iso()
            ],
        )?;
        if let Some(dom) = base_domain {
            rewrite_app_domains(&tx, dom)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Snapshots all domain routes into an in-memory map for lock-free HTTP gateway routing.
    pub fn list_domain_targets(&self) -> Result<HashMap<String, GatewayTarget>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT r.domain, a.node_id, a.name, r.container_port, a.status
             FROM app_routes r
             JOIN apps a ON a.id = r.app_id
             WHERE r.kind = 'domain' AND r.domain IS NOT NULL AND r.domain != ''",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                GatewayTarget {
                    node_id: r.get(1)?,
                    app_name: r.get(2)?,
                    container_port: r.get::<_, i64>(3)? as u16,
                    status: r.get(4)?,
                },
            ))
        })?;
        let mut out = HashMap::new();
        for item in rows {
            let (domain, target) = item?;
            out.insert(
                domain.trim().trim_end_matches('.').to_ascii_lowercase(),
                target,
            );
        }
        Ok(out)
    }

    /// Batched 3-phase public port planner eliminating N+1 queries and port stealing on
    /// prepended/reordered routes while preserving original `items` order:
    /// 1. Validate & reserve all explicitly requested `requested_port > 0` routes.
    /// 2. Reuse this app's existing stable `(container_port, is_udp) -> public_port` bindings.
    /// 3. Allocate the lowest free port in `[port_pool_start..=port_pool_end]` for remaining routes.
    pub fn plan_public_ports(
        &self,
        app_id: &str,
        items: &[PortAllocItem],
        reserved_ports: &[u16],
        inflight_ports: &HashSet<(u16, bool)>,
    ) -> std::result::Result<Vec<u16>, PortAllocError> {
        if items.is_empty() {
            return Ok(Vec::new());
        }

        let conn = self.conn.lock().unwrap();
        let (pool_start, pool_end): (u16, u16) = conn
            .query_row(
                "SELECT COALESCE(port_pool_start, 20000), COALESCE(port_pool_end, 29999)
                 FROM hub_settings WHERE id = 1",
                [],
                |r| Ok((r.get::<_, i64>(0)? as u16, r.get::<_, i64>(1)? as u16)),
            )
            .map_err(|e| PortAllocError::BadRequest(e.to_string()))?;
        let start = if pool_start >= 1024 {
            pool_start
        } else {
            DEFAULT_PORT_POOL_START
        };
        let end = if pool_end >= start {
            pool_end
        } else {
            DEFAULT_PORT_POOL_END.max(start)
        };

        let mut other_used: HashSet<(u16, bool)> = HashSet::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT public_port, protocol FROM app_routes
                     WHERE kind = 'port' AND public_port > 0 AND app_id <> ?1",
                )
                .map_err(|e| PortAllocError::BadRequest(e.to_string()))?;
            let rows = stmt
                .query_map(params![app_id], |r| {
                    let port = r.get::<_, i64>(0)? as u16;
                    let proto: String = r.get(1)?;
                    Ok((port, proto == "udp"))
                })
                .map_err(|e| PortAllocError::BadRequest(e.to_string()))?;
            for entry in rows.flatten() {
                other_used.insert(entry);
            }
        }

        let mut existing_stable: HashMap<(u16, bool), u16> = HashMap::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT container_port, protocol, public_port FROM app_routes
                     WHERE kind = 'port' AND public_port > 0 AND app_id = ?1
                     ORDER BY created_at ASC, rowid ASC",
                )
                .map_err(|e| PortAllocError::BadRequest(e.to_string()))?;
            let rows = stmt
                .query_map(params![app_id], |r| {
                    let cport = r.get::<_, i64>(0)? as u16;
                    let proto: String = r.get(1)?;
                    let pport = r.get::<_, i64>(2)? as u16;
                    Ok((cport, proto == "udp", pport))
                })
                .map_err(|e| PortAllocError::BadRequest(e.to_string()))?;
            for (cport, is_udp, pport) in rows.flatten() {
                existing_stable.entry((cport, is_udp)).or_insert(pport);
            }
        }
        drop(conn);

        let mut assigned: Vec<Option<u16>> = vec![None; items.len()];
        let mut claimed: HashSet<(u16, bool)> = HashSet::new();
        let is_blocked = |p: u16, is_udp: bool, claimed: &HashSet<(u16, bool)>| -> bool {
            other_used.contains(&(p, is_udp))
                || inflight_ports.contains(&(p, is_udp))
                || claimed.contains(&(p, is_udp))
                || (!is_udp && reserved_ports.contains(&p))
        };

        // Phase 1: explicit public_port requests first.
        for (idx, item) in items.iter().enumerate() {
            if item.requested_port == 0 {
                continue;
            }
            let is_udp = item.protocol == AppProtocol::Udp;
            let req = item.requested_port;
            if req < start || req > end {
                return Err(PortAllocError::BadRequest(format!(
                    "Requested public port {req} is outside the configured port pool ({start}-{end})."
                )));
            }
            if !is_udp && reserved_ports.contains(&req) {
                return Err(PortAllocError::BadRequest(format!(
                    "Port {req} is reserved by the hub."
                )));
            }
            if is_blocked(req, is_udp, &claimed) {
                return Err(PortAllocError::Conflict(format!(
                    "Public port {req} is already allocated to another app or route."
                )));
            }
            claimed.insert((req, is_udp));
            assigned[idx] = Some(req);
        }

        // Phase 2: stable reuse of this app's existing (container_port, is_udp) bindings.
        for (idx, item) in items.iter().enumerate() {
            if assigned[idx].is_some() {
                continue;
            }
            let is_udp = item.protocol == AppProtocol::Udp;
            if let Some(&prev_port) = existing_stable.get(&(item.container_port, is_udp)) {
                if prev_port >= start
                    && prev_port <= end
                    && !is_blocked(prev_port, is_udp, &claimed)
                {
                    claimed.insert((prev_port, is_udp));
                    assigned[idx] = Some(prev_port);
                }
            }
        }

        // Phase 3: lowest free port in the configured pool for genuinely new/relocated routes.
        for (idx, item) in items.iter().enumerate() {
            if assigned[idx].is_some() {
                continue;
            }
            let is_udp = item.protocol == AppProtocol::Udp;
            let mut found = None;
            for candidate in start..=end {
                if !is_blocked(candidate, is_udp, &claimed) {
                    found = Some(candidate);
                    break;
                }
            }
            let port = found.ok_or_else(|| {
                PortAllocError::Conflict(format!(
                    "No free public ports available in the configured port pool ({start}-{end})."
                ))
            })?;
            claimed.insert((port, is_udp));
            assigned[idx] = Some(port);
        }

        Ok(assigned.into_iter().map(Option::unwrap).collect())
    }

    pub fn allocate_public_port(
        &self,
        protocol: AppProtocol,
        app_id: &str,
        container_port: u16,
        requested_port: u16,
        reserved_ports: &[u16],
        extra_used: &HashSet<(u16, bool)>,
    ) -> std::result::Result<u16, PortAllocError> {
        let ports = self.plan_public_ports(
            app_id,
            &[PortAllocItem {
                protocol,
                container_port,
                requested_port,
            }],
            reserved_ports,
            extra_used,
        )?;
        Ok(ports[0])
    }

    pub fn list_app_route_records(&self, app_id: &str) -> Result<Vec<AppRouteDbRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, app_id, kind, protocol, domain, public_port, container_port, created_at
             FROM app_routes
             WHERE app_id = ?1
             ORDER BY created_at ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![app_id], |r| {
            Ok(AppRouteDbRecord {
                id: r.get(0)?,
                app_id: r.get(1)?,
                kind: parse_route_kind(&r.get::<_, String>(2)?),
                protocol: parse_protocol(&r.get::<_, String>(3)?),
                domain: r.get(4)?,
                public_port: r.get::<_, i64>(5)? as u16,
                container_port: r.get::<_, i64>(6)? as u16,
                created_at: r.get(7)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn list_routes(&self, app_id: Option<&str>) -> Result<Vec<AppRouteView>> {
        let conn = self.conn.lock().unwrap();
        let sql = if app_id.is_some() {
            "SELECT r.id, r.app_id, a.name, a.node_id, n.name, a.status,
                    r.kind, r.protocol, COALESCE(r.domain, ''),
                    r.public_port, r.container_port, r.created_at,
                    COALESCE((SELECT gateway_public_scheme FROM hub_settings WHERE id = 1), 'https'),
                    COALESCE((SELECT gateway_public_port FROM hub_settings WHERE id = 1), 0),
                    COALESCE((SELECT gateway_public_host FROM hub_settings WHERE id = 1), ''),
                    COALESCE((SELECT base_domain FROM hub_settings WHERE id = 1), '')
             FROM app_routes r
             JOIN apps a ON a.id = r.app_id
             JOIN nodes n ON n.id = a.node_id
             WHERE r.app_id = ?1
             ORDER BY r.created_at ASC, r.rowid ASC"
        } else {
            "SELECT r.id, r.app_id, a.name, a.node_id, n.name, a.status,
                    r.kind, r.protocol, COALESCE(r.domain, ''),
                    r.public_port, r.container_port, r.created_at,
                    COALESCE((SELECT gateway_public_scheme FROM hub_settings WHERE id = 1), 'https'),
                    COALESCE((SELECT gateway_public_port FROM hub_settings WHERE id = 1), 0),
                    COALESCE((SELECT gateway_public_host FROM hub_settings WHERE id = 1), ''),
                    COALESCE((SELECT base_domain FROM hub_settings WHERE id = 1), '')
             FROM app_routes r
             JOIN apps a ON a.id = r.app_id
             JOIN nodes n ON n.id = a.node_id
             ORDER BY a.name ASC, r.created_at ASC, r.rowid ASC"
        };
        let mut stmt = conn.prepare(sql)?;
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<AppRouteView> {
            let kind = parse_route_kind(&r.get::<_, String>(6)?);
            let protocol = parse_protocol(&r.get::<_, String>(7)?);
            let domain: String = r.get(8)?;
            let public_port = r.get::<_, i64>(9)? as u16;
            let container_port = r.get::<_, i64>(10)? as u16;
            let scheme: String = r.get(12)?;
            let gateway_port = r.get::<_, i64>(13)? as u16;
            let gateway_host: String = r.get(14)?;
            let base_domain: String = r.get(15)?;
            let public_host = if gateway_host.is_empty() {
                base_domain
            } else {
                gateway_host
            };
            let public_url = match kind {
                RouteKind::Domain => {
                    if domain.is_empty() {
                        String::new()
                    } else {
                        format_public_url(&scheme, &domain, gateway_port)
                    }
                }
                RouteKind::Port => format_port_url(protocol, &public_host, public_port),
            };
            Ok(AppRouteView {
                id: r.get(0)?,
                app_id: r.get(1)?,
                app_name: r.get(2)?,
                node_id: r.get(3)?,
                node_name: r.get(4)?,
                app_status: r.get(5)?,
                kind,
                protocol,
                domain,
                public_port,
                container_port,
                public_url,
                bound: None,
                error: None,
                created_at: r.get(11)?,
            })
        };
        let out = if let Some(aid) = app_id {
            stmt.query_map(params![aid], map_row)?
                .collect::<std::result::Result<Vec<_>, _>>()?
        } else {
            stmt.query_map([], map_row)?
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        Ok(out)
    }

    #[cfg(test)]
    pub fn create_route(&self, rec: &AppRouteDbRecord) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO app_routes
             (id, app_id, kind, protocol, domain, public_port, container_port, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                rec.id,
                rec.app_id,
                route_kind_str(rec.kind),
                protocol_str(rec.protocol),
                rec.domain,
                rec.public_port as i64,
                rec.container_port as i64,
                rec.created_at,
            ],
        )?;
        Ok(())
    }

    #[cfg(test)]
    pub fn replace_app_routes(&self, app_id: &str, routes: &[AppRouteDbRecord]) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM app_routes WHERE app_id = ?1", params![app_id])?;
        for rec in routes {
            tx.execute(
                "INSERT INTO app_routes
                 (id, app_id, kind, protocol, domain, public_port, container_port, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    rec.id,
                    rec.app_id,
                    route_kind_str(rec.kind),
                    protocol_str(rec.protocol),
                    rec.domain,
                    rec.public_port as i64,
                    rec.container_port as i64,
                    rec.created_at,
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn commit_deploy(
        &self,
        rec: &AppDbRecord,
        routes: &[AppRouteDbRecord],
        rel: &ReleaseView,
    ) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        upsert_app_on(&tx, rec)?;
        tx.execute("DELETE FROM app_routes WHERE app_id = ?1", params![rec.id])?;
        for route in routes {
            tx.execute(
                "INSERT INTO app_routes
                 (id, app_id, kind, protocol, domain, public_port, container_port, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    route.id,
                    route.app_id,
                    route_kind_str(route.kind),
                    protocol_str(route.protocol),
                    route.domain,
                    route.public_port as i64,
                    route.container_port as i64,
                    route.created_at,
                ],
            )?;
        }
        tx.execute(
            "UPDATE releases SET status = 'superseded' WHERE app_id = ?1 AND status = 'active'",
            params![rec.id],
        )?;
        tx.execute(
            "INSERT INTO releases (id, app_id, kind, image, image_tag, status, image_cached, duration_ms, deploy_log, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                rel.id,
                rel.app_id,
                rel.kind,
                rel.image,
                rel.image_tag,
                rel.status,
                if rel.image_cached { 1 } else { 0 },
                rel.duration_ms as i64,
                rel.deploy_log,
                rel.created_at
            ],
        )?;
        prune_release_rows(&tx, &rec.id)?;
        tx.commit()?;
        Ok(())
    }

    pub fn commit_release_activation(&self, rec: &AppDbRecord, rel: &ReleaseView) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        upsert_app_on(&tx, rec)?;
        tx.execute(
            "UPDATE releases SET status = 'superseded' WHERE app_id = ?1 AND status = 'active'",
            params![rec.id],
        )?;
        tx.execute(
            "INSERT INTO releases (id, app_id, kind, image, image_tag, status, image_cached, duration_ms, deploy_log, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                rel.id,
                rel.app_id,
                rel.kind,
                rel.image,
                rel.image_tag,
                rel.status,
                if rel.image_cached { 1 } else { 0 },
                rel.duration_ms as i64,
                rel.deploy_log,
                rel.created_at
            ],
        )?;
        prune_release_rows(&tx, &rec.id)?;
        tx.commit()?;
        Ok(())
    }

    #[cfg(test)]
    pub fn public_port_in_use(
        &self,
        port: u16,
        protocol: AppProtocol,
        exclude_app_id: Option<&str>,
    ) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let sql = if protocol == AppProtocol::Udp {
            "SELECT 1 FROM app_routes WHERE kind = 'port' AND public_port = ?1 AND app_id <> COALESCE(?2, '') AND protocol = 'udp'"
        } else {
            "SELECT 1 FROM app_routes WHERE kind = 'port' AND public_port = ?1 AND app_id <> COALESCE(?2, '') AND protocol <> 'udp'"
        };
        let found: Option<i64> = conn
            .query_row(sql, params![port as i64, exclude_app_id], |r| r.get(0))
            .optional()?;
        Ok(found.is_some())
    }

    pub fn domain_in_use_by_other(&self, domain: &str, exclude_app_id: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM app_routes WHERE kind = 'domain' AND domain = ?1 AND app_id <> ?2",
                params![domain, exclude_app_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn node_app_count(&self, node_id: &str) -> Result<u32> {
        let conn = self.conn.lock().unwrap();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM apps WHERE node_id = ?1",
            params![node_id],
            |r| r.get(0),
        )?;
        Ok(count as u32)
    }

    pub fn delete_node(&self, node_id: &str) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let deleted_name: Option<String> = tx
            .query_row(
                "SELECT name FROM nodes WHERE id = ?1",
                params![node_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(deleted_name) = deleted_name else {
            return Err(anyhow!("Server not found."));
        };
        let app_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM apps WHERE node_id = ?1",
            params![node_id],
            |r| r.get(0),
        )?;
        if app_count > 0 {
            return Err(anyhow!(
                "Cannot remove server with {app_count} active app(s); remove those apps first."
            ));
        }
        tx.execute("DELETE FROM nodes WHERE id = ?1", params![node_id])?;

        // Prune the deleted server name from every User and AgentKey allowlist so recreating a
        // server with the same name never resurrects access and multi-server allowlists remain valid.
        // Never collapse a previously restricted allowlist to `[]` (which means "all servers");
        // replace with the fail-closed sentinel `["(none)"]`.
        for (table, col) in [
            ("users", "allowed_nodes_json"),
            ("agent_keys", "allowed_nodes_json"),
        ] {
            let rows_data: Vec<(String, String)> = {
                let sql = format!("SELECT id, {col} FROM {table}");
                let mut stmt = tx.prepare(&sql)?;
                let rows =
                    stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };
            for (row_id, raw) in rows_data {
                let allowed: Vec<String> = serde_json::from_str(&raw).unwrap_or_default();
                if allowed.is_empty() || !allowed.iter().any(|n| n == &deleted_name) {
                    continue;
                }
                let mut pruned: Vec<String> =
                    allowed.into_iter().filter(|n| n != &deleted_name).collect();
                if pruned.is_empty() {
                    pruned.push(NO_ALLOWED_NODES_SENTINEL.to_string());
                }
                let sql = format!("UPDATE {table} SET {col} = ?1 WHERE id = ?2");
                tx.execute(&sql, params![serde_json::to_string(&pruned)?, row_id])?;
            }
        }

        tx.commit()?;
        Ok(())
    }

    // -- Apps & Releases ------------------------------------------------------

    pub fn get_app_by_name(&self, name: &str) -> Result<Option<AppDbRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, name, owner_user_id, agent_key_id, deployed_by, node_id,
                    status, active_release, previous_release, port, health_mode, health_path,
                    health_timeout, memory_mb, cpus, pids_limit, readonly_rootfs,
                    egress_disabled, persistent_data, upstream_ip, created_at, updated_at
             FROM apps WHERE name = ?1",
            params![name],
            row_to_app,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn update_app_upstream_ip(
        &self,
        node_id: &str,
        app_name: &str,
        release_id: &str,
        new_ip: &str,
    ) -> Result<bool> {
        if new_ip.is_empty() {
            return Ok(false);
        }
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE apps SET upstream_ip = ?1
             WHERE node_id = ?2 AND name = ?3 AND status = 'running'
               AND (?4 = '' OR active_release = ?4)
               AND COALESCE(upstream_ip, '') <> ?1",
            params![new_ip, node_id, app_name, release_id],
        )?;
        Ok(updated > 0)
    }

    pub fn list_apps(&self, agent_key_id: Option<&str>) -> Result<Vec<AppView>> {
        let conn = self.conn.lock().unwrap();
        let sql = if agent_key_id.is_some() {
            "SELECT a.id, a.name, a.owner_user_id, u.username, a.agent_key_id, a.deployed_by,
                    a.node_id, n.name, a.status, a.active_release, a.previous_release, a.port,
                    a.health_mode, a.health_path, a.health_timeout, a.memory_mb, a.cpus,
                    a.pids_limit, a.readonly_rootfs, a.egress_disabled, a.persistent_data,
                    a.created_at, a.updated_at
             FROM apps a
             JOIN users u ON u.id = a.owner_user_id
             JOIN nodes n ON n.id = a.node_id
             WHERE a.agent_key_id = ?1
             ORDER BY a.updated_at DESC, a.name ASC"
        } else {
            "SELECT a.id, a.name, a.owner_user_id, u.username, a.agent_key_id, a.deployed_by,
                    a.node_id, n.name, a.status, a.active_release, a.previous_release, a.port,
                    a.health_mode, a.health_path, a.health_timeout, a.memory_mb, a.cpus,
                    a.pids_limit, a.readonly_rootfs, a.egress_disabled, a.persistent_data,
                    a.created_at, a.updated_at
             FROM apps a
             JOIN users u ON u.id = a.owner_user_id
             JOIN nodes n ON n.id = a.node_id
             ORDER BY a.updated_at DESC, a.name ASC"
        };
        let mut stmt = conn.prepare(sql)?;
        let mut out = if let Some(aid) = agent_key_id {
            stmt.query_map(params![aid], row_to_app_view)?
                .collect::<std::result::Result<Vec<_>, _>>()?
        } else {
            stmt.query_map([], row_to_app_view)?
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        drop(stmt);
        drop(conn);

        let all_routes = self.list_routes(None)?;
        let mut by_app: HashMap<String, Vec<AppRouteView>> = HashMap::new();
        for route in all_routes {
            by_app.entry(route.app_id.clone()).or_default().push(route);
        }
        for app in &mut out {
            let routes = by_app.remove(&app.id).unwrap_or_default();
            app.public_url = routes
                .first()
                .map(|r| r.public_url.clone())
                .unwrap_or_default();
            app.routes = routes;
        }
        Ok(out)
    }

    pub fn list_app_records_by_agent(&self, agent_key_id: &str) -> Result<Vec<AppDbRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, name, owner_user_id, agent_key_id, deployed_by, node_id,
                    status, active_release, previous_release, port, health_mode, health_path,
                    health_timeout, memory_mb, cpus, pids_limit, readonly_rootfs,
                    egress_disabled, persistent_data, upstream_ip, created_at, updated_at
             FROM apps WHERE agent_key_id = ?1",
        )?;
        let rows = stmt.query_map(params![agent_key_id], row_to_app)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Direct indexed single-app lookup (no full-table scan).
    pub fn get_app_view(&self, name: &str) -> Result<Option<AppView>> {
        let app_opt = {
            let conn = self.conn.lock().unwrap();
            conn.query_row(
                "SELECT a.id, a.name, a.owner_user_id, u.username, a.agent_key_id, a.deployed_by,
                        a.node_id, n.name, a.status, a.active_release, a.previous_release, a.port,
                        a.health_mode, a.health_path, a.health_timeout, a.memory_mb, a.cpus,
                        a.pids_limit, a.readonly_rootfs, a.egress_disabled, a.persistent_data,
                        a.created_at, a.updated_at
                 FROM apps a
                 JOIN users u ON u.id = a.owner_user_id
                 JOIN nodes n ON n.id = a.node_id
                 WHERE a.name = ?1",
                params![name],
                row_to_app_view,
            )
            .optional()?
        };
        let Some(mut app) = app_opt else {
            return Ok(None);
        };
        let routes = self.list_routes(Some(&app.id))?;
        app.public_url = routes
            .first()
            .map(|r| r.public_url.clone())
            .unwrap_or_default();
        app.routes = routes;
        Ok(Some(app))
    }

    pub fn upsert_app(&self, rec: &AppDbRecord) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        upsert_app_on(&conn, rec)
    }

    /// Atomically deletes an app, strips it from every agent key's `shared_apps_json`,
    /// optionally enqueues a deferred volume purge tombstone for an offline node, and returns
    /// the list of `agent_key_id`s that previously had shared access (for scoped SSE notifications).
    pub fn delete_app(&self, app_id: &str, queue_volume_purge: bool) -> Result<Vec<String>> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT name, node_id FROM apps WHERE id = ?1",
                params![app_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((app_name, node_id)) = row else {
            return Ok(Vec::new());
        };
        tx.execute("DELETE FROM apps WHERE id = ?1", params![app_id])?;
        if queue_volume_purge {
            tx.execute(
                "INSERT OR REPLACE INTO pending_volume_purges (app_id, node_id, created_at)
                 VALUES (?1, ?2, ?3)",
                params![app_id, node_id, now_iso()],
            )?;
        }
        let keys: Vec<(String, String)> = {
            let mut stmt = tx.prepare("SELECT id, shared_apps_json FROM agent_keys")?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        let mut affected_shared_agents = Vec::new();
        for (key_id, raw) in keys {
            let mut shared: Vec<String> = serde_json::from_str(&raw).unwrap_or_default();
            let before = shared.len();
            shared.retain(|name| name != &app_name);
            if shared.len() != before {
                tx.execute(
                    "UPDATE agent_keys SET shared_apps_json = ?1 WHERE id = ?2",
                    params![serde_json::to_string(&shared)?, key_id],
                )?;
                affected_shared_agents.push(key_id);
            }
        }
        tx.commit()?;
        Ok(affected_shared_agents)
    }

    pub fn list_port_apps(&self) -> Result<Vec<PortAppBinding>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT r.public_port, r.container_port, r.protocol, a.node_id, a.name
             FROM app_routes r
             JOIN apps a ON a.id = r.app_id
             WHERE r.kind = 'port' AND a.status = 'running' AND r.public_port > 0",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(PortAppBinding {
                public_port: r.get::<_, i64>(0)? as u16,
                container_port: r.get::<_, i64>(1)? as u16,
                protocol: parse_protocol(&r.get::<_, String>(2)?),
                node_id: r.get(3)?,
                app_name: r.get(4)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn routes_for_node(&self, node_id: &str) -> Result<Vec<RouteEntry>> {
        let conn = self.conn.lock().unwrap();
        let mut route_ports: HashMap<String, Vec<AllowedPort>> = HashMap::new();
        {
            let mut rstmt = conn.prepare(
                "SELECT r.app_id, r.protocol, r.container_port
                 FROM app_routes r
                 JOIN apps a ON a.id = r.app_id
                 WHERE a.node_id = ?1 AND a.status = 'running'
                 ORDER BY r.created_at ASC, r.rowid ASC",
            )?;
            let rrows = rstmt.query_map(params![node_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)? as u16,
                ))
            })?;
            for item in rrows {
                let (aid, proto_raw, cport) = item?;
                if cport > 0 {
                    let protocol = match parse_protocol(&proto_raw) {
                        AppProtocol::Udp => TunnelProto::Udp,
                        AppProtocol::Http | AppProtocol::Tcp => TunnelProto::Tcp,
                    };
                    let ap = AllowedPort {
                        protocol,
                        port: cport,
                    };
                    let list = route_ports.entry(aid).or_default();
                    if !list.contains(&ap) {
                        list.push(ap);
                    }
                }
            }
        }
        let mut stmt = conn.prepare(
            "SELECT id, name, upstream_ip, active_release FROM apps
             WHERE node_id = ?1 AND status = 'running' AND upstream_ip IS NOT NULL",
        )?;
        let rows = stmt.query_map(params![node_id], |r| {
            let app_id: String = r.get(0)?;
            let app_name: String = r.get(1)?;
            let upstream_ip: String = r.get(2)?;
            let release_id: Option<String> = r.get(3)?;
            let allowed_ports = route_ports.remove(&app_id).unwrap_or_default();
            Ok(RouteEntry {
                app_id,
                app_name,
                release_id: release_id.unwrap_or_default(),
                upstream_ip,
                allowed_ports,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn record_release(&self, rel: &ReleaseView) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO releases (id, app_id, kind, image, image_tag, status, image_cached, duration_ms, deploy_log, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                rel.id,
                rel.app_id,
                rel.kind,
                rel.image,
                rel.image_tag,
                rel.status,
                if rel.image_cached { 1 } else { 0 },
                rel.duration_ms as i64,
                rel.deploy_log,
                rel.created_at
            ],
        )?;
        prune_release_rows(&tx, &rel.app_id)?;
        tx.commit()?;
        Ok(())
    }

    pub fn mark_image_tags_pruned(&self, app_id: &str, tags: &[String]) -> Result<()> {
        if tags.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        for tag in tags {
            if !tag.is_empty() {
                tx.execute(
                    "UPDATE releases SET image_cached = 0 WHERE app_id = ?1 AND image_tag = ?2",
                    params![app_id, tag],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn mark_release_image_uncached(&self, app_id: &str, release_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let tag: Option<String> = conn
            .query_row(
                "SELECT image_tag FROM releases WHERE app_id = ?1 AND id = ?2",
                params![app_id, release_id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(t) = tag.filter(|s| !s.is_empty()) {
            conn.execute(
                "UPDATE releases SET image_cached = 0 WHERE app_id = ?1 AND image_tag = ?2",
                params![app_id, t],
            )?;
        } else {
            conn.execute(
                "UPDATE releases SET image_cached = 0 WHERE app_id = ?1 AND id = ?2",
                params![app_id, release_id],
            )?;
        }
        Ok(())
    }

    pub fn list_releases(&self, app_id: &str) -> Result<Vec<ReleaseView>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, app_id, kind, image, image_tag, status, image_cached, duration_ms, deploy_log, created_at
             FROM releases WHERE app_id = ?1 ORDER BY created_at DESC, rowid DESC",
        )?;
        let rows = stmt.query_map(params![app_id], |r| {
            Ok(ReleaseView {
                id: r.get(0)?,
                app_id: r.get(1)?,
                kind: r.get(2)?,
                image: r.get(3)?,
                image_tag: r.get(4)?,
                status: r.get(5)?,
                image_cached: r.get::<_, i64>(6)? != 0,
                duration_ms: r.get::<_, i64>(7)? as u64,
                deploy_log: r.get(8)?,
                created_at: r.get(9)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn get_release(&self, app_id: &str, release_id: &str) -> Result<Option<ReleaseView>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, app_id, kind, image, image_tag, status, image_cached, duration_ms, deploy_log, created_at
             FROM releases WHERE app_id = ?1 AND id = ?2",
            params![app_id, release_id],
            |r| {
                Ok(ReleaseView {
                    id: r.get(0)?,
                    app_id: r.get(1)?,
                    kind: r.get(2)?,
                    image: r.get(3)?,
                    image_tag: r.get(4)?,
                    status: r.get(5)?,
                    image_cached: r.get::<_, i64>(6)? != 0,
                    duration_ms: r.get::<_, i64>(7)? as u64,
                    deploy_log: r.get(8)?,
                    created_at: r.get(9)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    // -- Encrypted Per-App Environment Variables ------------------------------

    pub fn list_env_entries(&self, app_id: &str) -> Result<Vec<AppEnvEntry>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT env_key, updated_at FROM app_env WHERE app_id = ?1 ORDER BY env_key ASC",
        )?;
        let rows = stmt.query_map(params![app_id], |r| {
            Ok(AppEnvEntry {
                key: r.get(0)?,
                updated_at: r.get(1)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn get_decrypted_env(&self, app_id: &str) -> Result<BTreeMap<String, String>> {
        let pairs: Vec<(String, String)> = {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn.prepare(
                "SELECT env_key, value_enc FROM app_env WHERE app_id = ?1 ORDER BY env_key ASC",
            )?;
            let rows = stmt.query_map(params![app_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        let mut map = BTreeMap::new();
        for (k, enc) in pairs {
            map.insert(k, self.master_key.decrypt(&enc)?);
        }
        Ok(map)
    }

    pub fn set_env_vars(&self, app_id: &str, vars: &BTreeMap<String, String>) -> Result<()> {
        let now = now_iso();
        let mut encrypted = Vec::with_capacity(vars.len());
        for (k, v) in vars {
            encrypted.push((k.clone(), self.master_key.encrypt(v)?));
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        for (k, enc) in encrypted {
            tx.execute(
                "INSERT INTO app_env (app_id, env_key, value_enc, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(app_id, env_key) DO UPDATE SET value_enc = excluded.value_enc, updated_at = excluded.updated_at",
                params![app_id, k, enc, now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn unset_env_vars(&self, app_id: &str, keys: &[String]) -> Result<usize> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let mut removed = 0usize;
        for k in keys {
            removed += tx.execute(
                "DELETE FROM app_env WHERE app_id = ?1 AND env_key = ?2",
                params![app_id, k],
            )?;
        }
        tx.commit()?;
        Ok(removed)
    }

    // -- Audit Log ------------------------------------------------------------

    pub fn record_audit(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail: &str,
        remote_ip: &str,
    ) {
        let created_at = now_iso();
        if let Ok(conn) = self.conn.lock() {
            if conn
                .execute(
                    "INSERT INTO audit_logs (actor, action, target, detail, remote_ip, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![actor, action, target, detail, remote_ip, created_at],
                )
                .is_ok()
            {
                let last_id = conn.last_insert_rowid();
                if last_id > MAX_AUDIT_LOGS_DB && last_id % 256 == 0 {
                    let cutoff = last_id - MAX_AUDIT_LOGS_DB;
                    let _ = conn.execute("DELETE FROM audit_logs WHERE id <= ?1", params![cutoff]);
                }
            }
        }
    }

    pub fn list_audit_logs(&self, limit: u32) -> Result<Vec<AuditLogView>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, actor, action, target, detail, remote_ip, created_at
             FROM audit_logs ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.min(500) as i64], |r| {
            Ok(AuditLogView {
                id: r.get(0)?,
                actor: r.get(1)?,
                action: r.get(2)?,
                target: r.get(3)?,
                detail: r.get(4)?,
                remote_ip: r.get(5)?,
                created_at: r.get(6)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    // -- Content-Addressed Local Image Store (Option Y1) ----------------------

    pub fn owner_has_blob(&self, digest: &str, owner_key_id: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM image_blob_owners o
                 JOIN image_blobs b ON b.digest = o.digest
                 WHERE o.digest = ?1 AND o.owner_key_id = ?2",
                params![digest, owner_key_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(exists.is_some())
    }

    pub fn get_image_blob(&self, digest: &str) -> Result<Option<ImageBlobRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT digest, kind, size_bytes, diff_id, uncompressed_size, created_at, last_accessed_at
             FROM image_blobs WHERE digest = ?1",
            params![digest],
            row_to_image_blob,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn touch_image_blobs(&self, digests: &[String]) -> Result<()> {
        if digests.is_empty() {
            return Ok(());
        }
        let now = now_iso();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        for d in digests {
            tx.execute(
                "UPDATE image_blobs SET last_accessed_at = ?1 WHERE digest = ?2",
                params![now, d],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn upsert_image_blob_and_owner(
        &self,
        blob: &ImageBlobRecord,
        owner_key_id: &str,
    ) -> Result<()> {
        let now = now_iso();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO image_blobs (digest, kind, size_bytes, diff_id, uncompressed_size, created_at, last_accessed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(digest) DO UPDATE SET
                last_accessed_at = excluded.last_accessed_at",
            params![
                blob.digest,
                blob.kind.as_str(),
                blob.size_bytes as i64,
                blob.diff_id,
                blob.uncompressed_size as i64,
                blob.created_at,
                now,
            ],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO image_blob_owners (digest, owner_key_id, created_at)
             VALUES (?1, ?2, ?3)",
            params![blob.digest, owner_key_id, now],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Removes a newly inserted blob if cache capacity check fails after commit.
    pub fn remove_image_blob_by_digest(&self, digest: &str) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM image_manifests WHERE digest IN (
                SELECT manifest_digest FROM image_manifest_blobs WHERE blob_digest = ?1
             )",
            params![digest],
        )?;
        tx.execute("DELETE FROM image_blobs WHERE digest = ?1", params![digest])?;
        tx.commit()?;
        Ok(())
    }

    /// Computes total compressed bytes of blobs owned by `owner_key_id` that are NOT yet
    /// referenced by any manifest owned by `owner_key_id`.
    pub fn dangling_blob_bytes_for_owner(&self, owner_key_id: &str) -> Result<u64> {
        let conn = self.conn.lock().unwrap();
        let total: i64 = conn.query_row(
            "SELECT COALESCE(SUM(b.size_bytes), 0)
             FROM image_blob_owners o
             JOIN image_blobs b ON b.digest = o.digest
             WHERE o.owner_key_id = ?1
               AND NOT EXISTS (
                   SELECT 1 FROM image_manifest_blobs mb
                   JOIN image_manifest_owners mo ON mo.manifest_digest = mb.manifest_digest
                   WHERE mb.blob_digest = o.digest AND mo.owner_key_id = ?1
               )",
            params![owner_key_id],
            |r| r.get(0),
        )?;
        Ok(total.max(0) as u64)
    }

    /// Computes total compressed bytes of distinct uncommitted blobs across ALL credentials
    /// belonging to `owner_user_id` (`user:<uid>` plus every `key:<kid>` owned by that user).
    pub fn dangling_blob_bytes_for_user(&self, owner_user_id: &str) -> Result<u64> {
        let conn = self.conn.lock().unwrap();
        let total: i64 = conn.query_row(
            "SELECT COALESCE(SUM(b.size_bytes), 0)
             FROM image_blobs b
             WHERE EXISTS (
                 SELECT 1 FROM image_blob_owners o
                 WHERE o.digest = b.digest
                   AND (
                       o.owner_key_id = 'user:' || ?1
                       OR EXISTS (
                           SELECT 1 FROM agent_keys k
                           WHERE k.owner_user_id = ?1 AND o.owner_key_id = 'key:' || k.id
                       )
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM image_manifest_blobs mb
                       JOIN image_manifest_owners mo ON mo.manifest_digest = mb.manifest_digest
                       WHERE mb.blob_digest = o.digest AND mo.owner_key_id = o.owner_key_id
                   )
             )",
            params![owner_user_id],
            |r| r.get(0),
        )?;
        Ok(total.max(0) as u64)
    }

    pub fn upsert_image_manifest_and_owner(
        &self,
        rec: &ImageManifestRecord,
        owner_key_id: &str,
    ) -> Result<()> {
        let now = now_iso();
        let layers_json = serde_json::to_string(&rec.layers)?;
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO image_manifests (
                digest, name, config_digest, config_size, os, arch,
                compressed_size_bytes, uncompressed_size_bytes, layers_json,
                created_at, last_accessed_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(digest) DO UPDATE SET
                last_accessed_at = excluded.last_accessed_at",
            params![
                rec.digest,
                rec.name,
                rec.config_digest,
                rec.config_size as i64,
                rec.os,
                rec.arch,
                rec.compressed_size_bytes as i64,
                rec.uncompressed_size_bytes as i64,
                layers_json,
                rec.created_at,
                now,
            ],
        )?;
        for blob_digest in rec.all_blob_digests() {
            tx.execute(
                "INSERT OR IGNORE INTO image_manifest_blobs (manifest_digest, blob_digest)
                 VALUES (?1, ?2)",
                params![rec.digest, blob_digest],
            )?;
            tx.execute(
                "UPDATE image_blobs SET last_accessed_at = ?1 WHERE digest = ?2",
                params![now, blob_digest],
            )?;
        }
        tx.execute(
            "INSERT OR IGNORE INTO image_manifest_owners (manifest_digest, owner_key_id, created_at)
             VALUES (?1, ?2, ?3)",
            params![rec.digest, owner_key_id, now],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_image_manifest(&self, digest: &str) -> Result<Option<ImageManifestRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT digest, name, config_digest, config_size, os, arch,
                    compressed_size_bytes, uncompressed_size_bytes, layers_json,
                    created_at, last_accessed_at
             FROM image_manifests WHERE digest = ?1",
            params![digest],
            row_to_image_manifest,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn find_existing_manifest_by_config(
        &self,
        config_digest: &str,
        owner_key_id: &str,
    ) -> Result<Option<ImageManifestRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT m.digest, m.name, m.config_digest, m.config_size, m.os, m.arch,
                    m.compressed_size_bytes, m.uncompressed_size_bytes, m.layers_json,
                    m.created_at, m.last_accessed_at
             FROM image_manifests m
             JOIN image_manifest_owners mo ON mo.manifest_digest = m.digest
             WHERE m.config_digest = ?1 AND mo.owner_key_id = ?2
             ORDER BY m.last_accessed_at DESC
             LIMIT 1",
            params![config_digest, owner_key_id],
            row_to_image_manifest,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Checks whether a principal is authorized to deploy a Hub-stored `berth://` manifest.
    pub fn principal_can_use_manifest(
        &self,
        manifest_digest: &str,
        is_admin_session: bool,
        owner_user_id: &str,
        owner_is_admin: bool,
        agent_key_id: Option<&str>,
        shared_apps: &[String],
    ) -> Result<bool> {
        if is_admin_session {
            return Ok(true);
        }
        let conn = self.conn.lock().unwrap();
        let suffix = format!("@{manifest_digest}");
        if let Some(aid) = agent_key_id {
            let key_scope = format!("key:{aid}");
            let owns: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM image_manifest_owners
                     WHERE manifest_digest = ?1 AND owner_key_id = ?2",
                    params![manifest_digest, key_scope],
                    |r| r.get(0),
                )
                .optional()?;
            if owns.is_some() {
                return Ok(true);
            }
            let mut stmt = conn.prepare(
                "SELECT DISTINCT a.owner_user_id, a.agent_key_id, a.name
                 FROM releases r
                 JOIN apps a ON a.id = r.app_id
                 WHERE r.image LIKE 'berth://%' AND substr(r.image, -length(?1)) = ?1",
            )?;
            let rows = stmt.query_map(params![suffix], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for row in rows {
                let (app_user_id, app_key_id, app_name) = row?;
                if !owner_is_admin && app_user_id != owner_user_id {
                    continue;
                }
                if app_key_id.as_deref() == Some(aid) || shared_apps.iter().any(|s| s == &app_name)
                {
                    return Ok(true);
                }
            }
            return Ok(false);
        }

        // UserSession: may deploy manifests uploaded directly by this user, by any of this user's
        // Harness Keys, or already referenced by one of this user's apps.
        let user_scope = format!("user:{owner_user_id}");
        let owns_direct: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM image_manifest_owners
                 WHERE manifest_digest = ?1 AND owner_key_id = ?2",
                params![manifest_digest, user_scope],
                |r| r.get(0),
            )
            .optional()?;
        if owns_direct.is_some() {
            return Ok(true);
        }
        let owns_via_key: Option<i64> = conn
            .query_row(
                "SELECT 1
                 FROM image_manifest_owners mo
                 JOIN agent_keys k ON mo.owner_key_id = 'key:' || k.id
                 WHERE mo.manifest_digest = ?1 AND k.owner_user_id = ?2
                 LIMIT 1",
                params![manifest_digest, owner_user_id],
                |r| r.get(0),
            )
            .optional()?;
        if owns_via_key.is_some() {
            return Ok(true);
        }
        let used_by_own_app: Option<i64> = conn
            .query_row(
                "SELECT 1
                 FROM releases r
                 JOIN apps a ON a.id = r.app_id
                 WHERE a.owner_user_id = ?1
                   AND r.image LIKE 'berth://%'
                   AND substr(r.image, -length(?2)) = ?2
                 LIMIT 1",
                params![owner_user_id, suffix],
                |r| r.get(0),
            )
            .optional()?;
        Ok(used_by_own_app.is_some())
    }

    pub fn touch_image_manifest_and_blobs(&self, manifest_digest: &str) -> Result<()> {
        let now = now_iso();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE image_manifests SET last_accessed_at = ?1 WHERE digest = ?2",
            params![now, manifest_digest],
        )?;
        tx.execute(
            "UPDATE image_blobs SET last_accessed_at = ?1
             WHERE digest IN (
                SELECT blob_digest FROM image_manifest_blobs WHERE manifest_digest = ?2
             )",
            params![now, manifest_digest],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn is_manifest_referenced_by_node(
        &self,
        node_id: &str,
        manifest_digest: &str,
    ) -> Result<bool> {
        let suffix = format!("@{manifest_digest}");
        let conn = self.conn.lock().unwrap();
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM releases r
                 JOIN apps a ON a.id = r.app_id
                 WHERE a.node_id = ?1
                   AND r.image LIKE 'berth://%'
                   AND substr(r.image, -length(?2)) = ?2
                 LIMIT 1",
                params![node_id, suffix],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn is_blob_referenced_by_node(&self, node_id: &str, blob_digest: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1
                 FROM image_manifest_blobs mb
                 JOIN releases r ON r.image LIKE 'berth://%'
                                AND substr(r.image, -length('@' || mb.manifest_digest)) = '@' || mb.manifest_digest
                 JOIN apps a ON a.id = r.app_id
                 WHERE a.node_id = ?1 AND mb.blob_digest = ?2
                 LIMIT 1",
                params![node_id, blob_digest],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Evicts LRU unpinned blobs when total cache size exceeds `max_bytes`.
    /// Never evicts blobs in `pinned_digests`, and protects uncommitted owner-held blobs
    /// created within `min_age_secs` so active pushes cannot race with GC.
    /// Returns `(evicted_blob_digests, remaining_total_bytes)`.
    pub fn evict_lru_image_blobs(
        &self,
        max_bytes: u64,
        pinned_digests: &HashSet<String>,
        min_age_secs: i64,
    ) -> Result<(Vec<String>, u64)> {
        let cutoff = (Utc::now() - Duration::seconds(min_age_secs))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;

        let mut total: i64 = tx.query_row(
            "SELECT COALESCE(SUM(size_bytes), 0) FROM image_blobs",
            [],
            |r| r.get(0),
        )?;
        if (total.max(0) as u64) <= max_bytes {
            tx.commit()?;
            return Ok((Vec::new(), total.max(0) as u64));
        }

        // Order candidates:
        // 0: zero-owner orphan blobs (e.g. after revoke_agent_key)
        // 1: uncommitted dangling blobs older than cutoff
        // 2: committed blobs not referenced by active/previous releases, oldest last_accessed_at first
        // 3: committed blobs referenced by active/previous releases (still safe since nodes keep local copies)
        let candidates: Vec<(String, i64, String, i64, i64)> = {
            let mut stmt = tx.prepare(
                "SELECT b.digest, b.size_bytes, b.created_at,
                        (SELECT COUNT(*) FROM image_blob_owners o WHERE o.digest = b.digest) AS owner_cnt,
                        (SELECT COUNT(*) FROM image_manifest_blobs mb WHERE mb.blob_digest = b.digest) AS manifest_cnt
                 FROM image_blobs b
                 ORDER BY
                    CASE
                        WHEN NOT EXISTS (SELECT 1 FROM image_blob_owners o WHERE o.digest = b.digest) THEN 0
                        WHEN NOT EXISTS (SELECT 1 FROM image_manifest_blobs mb WHERE mb.blob_digest = b.digest) THEN 1
                        ELSE 2
                    END ASC,
                    b.last_accessed_at ASC,
                    b.rowid ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };

        let mut evicted = Vec::new();
        let mut evicted_set = HashSet::new();
        for (digest, size_bytes, created_at, owner_cnt, manifest_cnt) in &candidates {
            if (total.max(0) as u64) <= max_bytes {
                break;
            }
            if pinned_digests.contains(digest) {
                continue;
            }
            // Protect freshly uploaded uncommitted blobs (owner_cnt > 0 && manifest_cnt == 0)
            // during the grace window while the client finishes uploading remaining layers.
            if *owner_cnt > 0 && *manifest_cnt == 0 && min_age_secs > 0 && created_at > &cutoff {
                continue;
            }
            // If a blob is committed to an older manifest and we're over cache budget, it MUST be
            // evictable once unpinned so new pushes succeed; pinning a manifest pins ALL of its blobs.
            tx.execute(
                "DELETE FROM image_manifests WHERE digest IN (
                    SELECT manifest_digest FROM image_manifest_blobs WHERE blob_digest = ?1
                 )",
                params![digest],
            )?;
            tx.execute("DELETE FROM image_blobs WHERE digest = ?1", params![digest])?;
            total = (total - *size_bytes).max(0);
            evicted_set.insert(digest.clone());
            evicted.push(digest.clone());
        }

        // Fallback eviction pass: if the cache is STILL over budget because recent uncommitted
        // blobs filled the grace window, evict the oldest unpinned uncommitted blobs first so
        // multi-key churn cannot lock out the Hub cache with 507 for 10 minutes.
        if (total.max(0) as u64) > max_bytes {
            for (digest, size_bytes, _created_at, owner_cnt, manifest_cnt) in &candidates {
                if (total.max(0) as u64) <= max_bytes {
                    break;
                }
                if pinned_digests.contains(digest) || evicted_set.contains(digest) {
                    continue;
                }
                if *owner_cnt > 0 && *manifest_cnt == 0 {
                    tx.execute("DELETE FROM image_blobs WHERE digest = ?1", params![digest])?;
                    total = (total - *size_bytes).max(0);
                    evicted.push(digest.clone());
                }
            }
        }

        tx.commit()?;
        Ok((evicted, total.max(0) as u64))
    }

    pub fn node_to_view(
        &self,
        node: &NodeRecord,
        app_count: u32,
        online: bool,
        tunnel_connected: bool,
    ) -> NodeView {
        NodeView {
            id: node.id.clone(),
            name: node.name.clone(),
            region: node.region.clone(),
            online,
            tunnel_connected,
            configured_runtime: node.configured_runtime.clone(),
            gvisor_available: node.gvisor_available,
            runtime_enforced_sandbox: node.runtime_enforced_sandbox,
            accepting_deploys: node.accepting_deploys,
            os: node.os.clone(),
            arch: node.arch.clone(),
            docker_version: node.docker_version.clone(),
            total_memory_mb: node.total_memory_mb,
            used_memory_mb: node.used_memory_mb,
            cpu_cores: node.cpu_cores,
            allowed_images: node.allowed_images.clone(),
            max_image_size_mb: node.max_image_size_mb,
            app_count,
            last_seen_at: node.last_seen_at.clone(),
            created_at: node.created_at.clone(),
        }
    }
}

fn upsert_app_on(conn: &Connection, rec: &AppDbRecord) -> Result<()> {
    conn.execute(
        "INSERT INTO apps (
            id, name, owner_user_id, agent_key_id, deployed_by, node_id, status, active_release, previous_release,
            port, health_mode, health_path, health_timeout, memory_mb, cpus,
            pids_limit, readonly_rootfs, egress_disabled, persistent_data, upstream_ip,
            created_at, updated_at
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22)
         ON CONFLICT(id) DO UPDATE SET
            deployed_by = excluded.deployed_by,
            status = excluded.status,
            active_release = excluded.active_release,
            previous_release = excluded.previous_release,
            port = excluded.port,
            health_mode = excluded.health_mode,
            health_path = excluded.health_path,
            health_timeout = excluded.health_timeout,
            memory_mb = excluded.memory_mb,
            cpus = excluded.cpus,
            pids_limit = excluded.pids_limit,
            readonly_rootfs = excluded.readonly_rootfs,
            egress_disabled = excluded.egress_disabled,
            persistent_data = excluded.persistent_data,
            upstream_ip = excluded.upstream_ip,
            updated_at = excluded.updated_at",
        params![
            rec.id,
            rec.name,
            rec.owner_user_id,
            rec.agent_key_id,
            rec.deployed_by,
            rec.node_id,
            rec.status,
            rec.active_release,
            rec.previous_release,
            rec.port as i64,
            health_mode_str(rec.health_mode),
            rec.health_path,
            rec.health_timeout as i64,
            rec.memory_mb as i64,
            rec.cpus,
            rec.pids_limit as i64,
            if rec.readonly_rootfs { 1 } else { 0 },
            if rec.egress_disabled { 1 } else { 0 },
            if rec.persistent_data { 1 } else { 0 },
            rec.upstream_ip,
            rec.created_at,
            rec.updated_at,
        ],
    )?;
    Ok(())
}

fn row_to_user_at(r: &rusqlite::Row<'_>, offset: usize) -> rusqlite::Result<UserRecord> {
    let role_s: String = r.get(offset + 2)?;
    let guard_s: String = r.get(offset + 3)?;
    let nodes_s: String = r.get(offset + 4)?;
    let role = UserRole::parse(&role_s).unwrap_or(UserRole::User);
    Ok(UserRecord {
        id: r.get(offset)?,
        username: r.get(offset + 1)?,
        role,
        guardrails: serde_json::from_str(&guard_s).unwrap_or_else(|_| {
            if role.is_admin() {
                AgentGuardrails::owner_defaults()
            } else {
                AgentGuardrails::default()
            }
        }),
        allowed_nodes: serde_json::from_str(&nodes_s).unwrap_or_default(),
        disabled: r.get::<_, i64>(offset + 5)? != 0,
        created_at: r.get(offset + 6)?,
        last_login_at: r.get(offset + 7)?,
    })
}

fn row_to_user(r: &rusqlite::Row<'_>) -> rusqlite::Result<UserRecord> {
    row_to_user_at(r, 0)
}

fn row_to_user_view(r: &rusqlite::Row<'_>) -> rusqlite::Result<UserView> {
    let rec = row_to_user(r)?;
    Ok(UserView {
        id: rec.id,
        username: rec.username,
        role: rec.role,
        guardrails: rec.guardrails,
        allowed_nodes: rec.allowed_nodes,
        disabled: rec.disabled,
        app_count: r.get::<_, i64>(8)?.max(0) as usize,
        key_count: r.get::<_, i64>(9)?.max(0) as usize,
        created_at: rec.created_at,
        last_login_at: rec.last_login_at,
    })
}

fn row_to_agent_key(r: &rusqlite::Row<'_>) -> rusqlite::Result<AgentKeyRecord> {
    let access_s: String = r.get(4)?;
    let apps_s: String = r.get(5)?;
    let nodes_s: String = r.get(6)?;
    let guard_s: String = r.get(7)?;
    Ok(AgentKeyRecord {
        id: r.get(0)?,
        owner_user_id: r.get(1)?,
        name: r.get(2)?,
        token_hash: r.get(3)?,
        access: AccessLevel::parse(&access_s).unwrap_or(AccessLevel::Read),
        shared_apps: serde_json::from_str(&apps_s).unwrap_or_default(),
        allowed_nodes: serde_json::from_str(&nodes_s).unwrap_or_default(),
        guardrails: serde_json::from_str(&guard_s).unwrap_or_default(),
        expires_at: r.get(8)?,
        revoked: r.get::<_, i64>(9)? != 0,
    })
}

fn row_to_node(r: &rusqlite::Row<'_>) -> rusqlite::Result<NodeRecord> {
    let allowed_raw: String = r.get(13)?;
    Ok(NodeRecord {
        id: r.get(0)?,
        name: r.get(1)?,
        region: r.get(2)?,
        configured_runtime: r.get(3)?,
        gvisor_available: r.get::<_, i64>(4)? != 0,
        runtime_enforced_sandbox: r.get::<_, i64>(5)? != 0,
        accepting_deploys: r.get::<_, i64>(6)? != 0,
        os: r.get(7)?,
        arch: r.get(8)?,
        docker_version: r.get(9)?,
        total_memory_mb: r.get::<_, i64>(10)? as u64,
        used_memory_mb: r.get::<_, i64>(11)? as u64,
        cpu_cores: r.get::<_, i64>(12)? as u32,
        allowed_images: serde_json::from_str(&allowed_raw).unwrap_or_else(|_| {
            DEFAULT_ALLOWED_IMAGES
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        }),
        max_image_size_mb: r.get::<_, i64>(14)?.max(0) as u64,
        last_seen_at: r.get(15)?,
        created_at: r.get(16)?,
    })
}

fn row_to_image_blob(r: &rusqlite::Row<'_>) -> rusqlite::Result<ImageBlobRecord> {
    let kind_s: String = r.get(1)?;
    Ok(ImageBlobRecord {
        digest: r.get(0)?,
        kind: BlobKind::parse(&kind_s).unwrap_or(BlobKind::Layer),
        size_bytes: r.get::<_, i64>(2)?.max(0) as u64,
        diff_id: r.get(3)?,
        uncompressed_size: r.get::<_, i64>(4)?.max(0) as u64,
        created_at: r.get(5)?,
    })
}

fn row_to_image_manifest(r: &rusqlite::Row<'_>) -> rusqlite::Result<ImageManifestRecord> {
    let layers_raw: String = r.get(8)?;
    Ok(ImageManifestRecord {
        digest: r.get(0)?,
        name: r.get(1)?,
        config_digest: r.get(2)?,
        config_size: r.get::<_, i64>(3)?.max(0) as u64,
        os: r.get(4)?,
        arch: r.get(5)?,
        compressed_size_bytes: r.get::<_, i64>(6)?.max(0) as u64,
        uncompressed_size_bytes: r.get::<_, i64>(7)?.max(0) as u64,
        layers: serde_json::from_str(&layers_raw).unwrap_or_default(),
        created_at: r.get(9)?,
    })
}

fn row_to_app(r: &rusqlite::Row<'_>) -> rusqlite::Result<AppDbRecord> {
    let hm: String = r.get(10)?;
    Ok(AppDbRecord {
        id: r.get(0)?,
        name: r.get(1)?,
        owner_user_id: r.get(2)?,
        agent_key_id: r.get(3)?,
        deployed_by: r.get(4)?,
        node_id: r.get(5)?,
        status: r.get(6)?,
        active_release: r.get(7)?,
        previous_release: r.get(8)?,
        port: r.get::<_, i64>(9)? as u16,
        health_mode: parse_health_mode(&hm),
        health_path: r.get(11)?,
        health_timeout: r.get::<_, i64>(12)? as u32,
        memory_mb: r.get::<_, i64>(13)? as u32,
        cpus: r.get(14)?,
        pids_limit: r.get::<_, i64>(15)? as u32,
        readonly_rootfs: r.get::<_, i64>(16)? != 0,
        egress_disabled: r.get::<_, i64>(17)? != 0,
        persistent_data: r.get::<_, i64>(18)? != 0,
        upstream_ip: r.get(19)?,
        created_at: r.get(20)?,
        updated_at: r.get(21)?,
    })
}

fn row_to_app_view(r: &rusqlite::Row<'_>) -> rusqlite::Result<AppView> {
    let hm: String = r.get(12)?;
    Ok(AppView {
        id: r.get(0)?,
        name: r.get(1)?,
        owner_user_id: r.get(2)?,
        owner_username: r.get(3)?,
        agent_key_id: r.get(4)?,
        deployed_by: r.get(5)?,
        node_id: r.get(6)?,
        node_name: r.get(7)?,
        public_url: String::new(),
        status: r.get(8)?,
        active_release: r.get(9)?,
        previous_release: r.get(10)?,
        port: r.get::<_, i64>(11)? as u16,
        health_mode: parse_health_mode(&hm),
        health_path: r.get(13)?,
        health_timeout: r.get::<_, i64>(14)? as u32,
        memory_mb: r.get::<_, i64>(15)? as u32,
        cpus: r.get(16)?,
        pids_limit: r.get::<_, i64>(17)? as u32,
        readonly_rootfs: r.get::<_, i64>(18)? != 0,
        egress_disabled: r.get::<_, i64>(19)? != 0,
        persistent_data: r.get::<_, i64>(20)? != 0,
        routes: Vec::new(),
        live_state: String::new(),
        live_cpu_percent: 0.0,
        live_memory_mb: 0.0,
        created_at: r.get(21)?,
        updated_at: r.get(22)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_app(
        id: &str,
        name: &str,
        owner_user_id: &str,
        node_id: &str,
        port: u16,
        now: &str,
    ) -> AppDbRecord {
        AppDbRecord {
            id: id.into(),
            name: name.into(),
            owner_user_id: owner_user_id.into(),
            agent_key_id: None,
            deployed_by: "admin".into(),
            node_id: node_id.into(),
            status: "running".into(),
            active_release: Some("rel-1".into()),
            previous_release: None,
            port,
            health_mode: HealthMode::Http,
            health_path: "/".into(),
            health_timeout: 30,
            memory_mb: 128,
            cpus: 0.25,
            pids_limit: 64,
            readonly_rootfs: true,
            egress_disabled: true,
            persistent_data: false,
            upstream_ip: Some("172.18.0.2".into()),
            created_at: now.into(),
            updated_at: now.into(),
        }
    }

    #[test]
    fn agent_key_can_be_revealed_rotated_and_preserves_expiry_on_edit() {
        let store = Store::open_in_memory(MasterKey::from_bytes([9u8; 32])).unwrap();
        let admin = store.ensure_test_admin();
        let (view, token) = store
            .create_agent_key(
                &admin.id,
                &admin.username,
                "test-agent",
                AccessLevel::Read,
                &[],
                &[],
                &AgentGuardrails::default(),
                Some(30),
            )
            .unwrap();
        assert!(view.expires_at.is_some());
        assert_eq!(view.owner_user_id, admin.id);
        assert_eq!(view.owner_username, "admin");

        store
            .update_agent_key_metadata(
                &view.id,
                &AgentKeyUpdate {
                    name: "renamed-agent",
                    access: AccessLevel::Read,
                    shared_apps: &[],
                    allowed_nodes: &[],
                    guardrails: &AgentGuardrails::default(),
                    expiry: ExpiryUpdate::Keep,
                },
            )
            .unwrap();
        let after_keep = store
            .list_agent_keys(None)
            .unwrap()
            .into_iter()
            .find(|a| a.id == view.id)
            .unwrap();
        assert_eq!(after_keep.name, "renamed-agent");
        assert_eq!(after_keep.expires_at, view.expires_at);

        store
            .update_agent_key_metadata(
                &view.id,
                &AgentKeyUpdate {
                    name: "renamed-agent",
                    access: AccessLevel::Read,
                    shared_apps: &[],
                    allowed_nodes: &[],
                    guardrails: &AgentGuardrails::default(),
                    expiry: ExpiryUpdate::Clear,
                },
            )
            .unwrap();
        let after_clear = store
            .list_agent_keys(None)
            .unwrap()
            .into_iter()
            .find(|a| a.id == view.id)
            .unwrap();
        assert!(after_clear.expires_at.is_none());

        assert_eq!(
            store.agent_key_token(&view.id).unwrap().as_deref(),
            Some(token.as_str())
        );
        let (orig_rec, orig_owner) = store.authenticate_agent_key(&token).unwrap().unwrap();
        assert_eq!(orig_owner.id, admin.id);
        assert!(store
            .get_active_agent_key_for_token(&view.id, &orig_rec.token_hash)
            .unwrap()
            .is_some());

        let rotated = store.rotate_agent_key_token(&view.id).unwrap().unwrap();
        assert_ne!(rotated, token);
        assert!(store.authenticate_agent_key(&token).unwrap().is_none());
        assert!(store
            .get_active_agent_key_for_token(&view.id, &orig_rec.token_hash)
            .unwrap()
            .is_none());
        let (rot_rec, _) = store.authenticate_agent_key(&rotated).unwrap().unwrap();
        assert!(store
            .get_active_agent_key_for_token(&view.id, &rot_rec.token_hash)
            .unwrap()
            .is_some());

        store.revoke_agent_key(&view.id).unwrap();
        assert!(store.agent_key_token(&view.id).unwrap().is_none());
        // Verify revoked ciphertext is scrubbed at rest.
        let enc_after: String = store
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT token_enc FROM agent_keys WHERE id = ?1",
                params![view.id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(enc_after.is_empty());
        assert!(store
            .get_active_agent_key_for_token(&view.id, &rot_rec.token_hash)
            .unwrap()
            .is_none());
        assert!(
            store
                .get_agent_key_by_id(&view.id)
                .unwrap()
                .unwrap()
                .revoked
        );
    }

    #[test]
    fn renaming_server_updates_user_and_key_scopes_and_rejects_duplicate_names() {
        let store = Store::open_in_memory(MasterKey::from_bytes([11u8; 32])).unwrap();
        let admin = store.ensure_test_admin();
        let (node, _) = store.create_node("node-old", "lab").unwrap();
        let (_other, _) = store.create_node("node-taken", "lab").unwrap();
        assert!(matches!(
            store.create_node("node-old", "lab"),
            Err(StoreMutationError::Conflict(_))
        ));
        assert!(matches!(
            store.update_node_meta(&node.id, "node-taken", "lab"),
            Err(StoreMutationError::Conflict(_))
        ));

        let pw_hash = hash_password("alice-pass-123").unwrap();
        let alice = store
            .create_user(
                "alice",
                &pw_hash,
                UserRole::User,
                &AgentGuardrails::default(),
                &["node-old".to_string()],
            )
            .unwrap();

        let (agent, _) = store
            .create_agent_key(
                &admin.id,
                &admin.username,
                "test-agent",
                AccessLevel::Read,
                &[],
                &["node-old".to_string()],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();

        store.update_node_meta(&node.id, "node-new", "lab").unwrap();

        let updated = store
            .list_agent_keys(None)
            .unwrap()
            .into_iter()
            .find(|a| a.id == agent.id)
            .unwrap();
        assert_eq!(updated.allowed_nodes, vec!["node-new".to_string()]);
        let updated_alice = store.get_user_by_id(&alice.id).unwrap().unwrap();
        assert_eq!(updated_alice.allowed_nodes, vec!["node-new".to_string()]);
        let renamed = store.get_node_by_id(&node.id).unwrap().unwrap();
        assert_eq!(renamed.name, "node-new");
    }

    #[test]
    fn gateway_settings_rewrite_multi_domain_routes_and_workers_have_empty_allowed_ports() {
        let store = Store::open_in_memory(MasterKey::from_bytes([23u8; 32])).unwrap();
        let admin = store.ensure_test_admin();
        store.seed_default_public_scheme("http").unwrap();
        assert_eq!(store.gateway_settings().unwrap().public_scheme, "http");
        let base1 = validate_base_domain("apps.example.test").unwrap();
        store
            .update_gateway_settings(Some(&base1), "", "https", 0, 21000, 21999)
            .unwrap();
        // Once saved by admin, seed_default_public_scheme must not clobber saved scheme.
        store.seed_default_public_scheme("http").unwrap();
        assert_eq!(store.gateway_settings().unwrap().public_scheme, "https");

        let (node, _) = store.create_node("home-node", "home").unwrap();
        let now = now_iso();
        store
            .upsert_app(&sample_app(
                "app-multi",
                "demo",
                &admin.id,
                &node.id,
                8080,
                &now,
            ))
            .unwrap();
        store
            .upsert_app(&sample_app(
                "app-worker",
                "worker",
                &admin.id,
                &node.id,
                8080,
                &now,
            ))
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
                        domain: Some("demo.apps.example.test".into()),
                        public_port: 0,
                        container_port: 8080,
                        created_at: now.clone(),
                    },
                    AppRouteDbRecord {
                        id: "r2".into(),
                        app_id: "app-multi".into(),
                        kind: RouteKind::Domain,
                        protocol: AppProtocol::Http,
                        domain: Some("demo-3000.apps.example.test".into()),
                        public_port: 0,
                        container_port: 3000,
                        created_at: now,
                    },
                ],
            )
            .unwrap();

        let base2 = validate_base_domain("a.b.apps.new.test").unwrap();
        store
            .update_gateway_settings(Some(&base2), "example.test", "http", 8082, 21000, 21999)
            .unwrap();

        let node_routes = store.routes_for_node(&node.id).unwrap();
        let demo = node_routes.iter().find(|r| r.app_name == "demo").unwrap();
        assert_eq!(
            demo.allowed_ports,
            vec![
                AllowedPort {
                    protocol: TunnelProto::Tcp,
                    port: 8080,
                },
                AllowedPort {
                    protocol: TunnelProto::Tcp,
                    port: 3000,
                },
            ]
        );
        let worker = node_routes.iter().find(|r| r.app_name == "worker").unwrap();
        assert!(worker.allowed_ports.is_empty());

        let targets = store.list_domain_targets().unwrap();
        assert!(targets.contains_key("demo.a.b.apps.new.test"));
        assert!(targets.contains_key("demo-3000.a.b.apps.new.test"));

        let view = store.get_app_view("demo").unwrap().unwrap();
        assert_eq!(view.routes.len(), 2);
        assert_eq!(view.public_url, "http://demo.a.b.apps.new.test:8082");
        assert_eq!(view.owner_username, "admin");
    }

    #[test]
    fn public_ports_are_scoped_by_transport_and_reused_stably() {
        let store = Store::open_in_memory(MasterKey::from_bytes([42u8; 32])).unwrap();
        let admin = store.ensure_test_admin();
        store
            .update_gateway_settings(None, "203.0.113.10", "https", 0, 25000, 25002)
            .unwrap();
        let (node, _) = store.create_node("node-ports", "lab").unwrap();
        let now = now_iso();
        store
            .upsert_app(&sample_app(
                "a1", "app-one", &admin.id, &node.id, 8080, &now,
            ))
            .unwrap();
        store
            .upsert_app(&sample_app(
                "a2", "app-two", &admin.id, &node.id, 8080, &now,
            ))
            .unwrap();

        let extra = HashSet::new();
        let p1 = store
            .allocate_public_port(AppProtocol::Tcp, "a1", 8080, 0, &[25001], &extra)
            .unwrap();
        assert_eq!(p1, 25000);
        store
            .replace_app_routes(
                "a1",
                &[AppRouteDbRecord {
                    id: "r1".into(),
                    app_id: "a1".into(),
                    kind: RouteKind::Port,
                    protocol: AppProtocol::Tcp,
                    domain: None,
                    public_port: p1,
                    container_port: 8080,
                    created_at: now,
                }],
            )
            .unwrap();

        assert_eq!(
            store
                .allocate_public_port(AppProtocol::Tcp, "a1", 8080, 0, &[25001], &extra)
                .unwrap(),
            25000
        );
        assert_eq!(
            store
                .allocate_public_port(AppProtocol::Tcp, "a2", 8080, 0, &[25001], &extra)
                .unwrap(),
            25002
        );
        assert_eq!(
            store
                .allocate_public_port(AppProtocol::Udp, "a2", 19132, 0, &[25001], &extra)
                .unwrap(),
            25000
        );
        assert!(store
            .public_port_in_use(25000, AppProtocol::Tcp, None)
            .unwrap());
        assert!(!store
            .public_port_in_use(25000, AppProtocol::Udp, None)
            .unwrap());
    }

    #[test]
    fn three_phase_port_planner_preserves_stable_ports_when_prepending_or_requesting_explicit() {
        let store = Store::open_in_memory(MasterKey::from_bytes([43u8; 32])).unwrap();
        let admin = store.ensure_test_admin();
        store
            .update_gateway_settings(None, "203.0.113.10", "https", 0, 25000, 25010)
            .unwrap();
        let (node, _) = store.create_node("node-3p", "lab").unwrap();
        let now = now_iso();
        store
            .upsert_app(&sample_app(
                "a1",
                "multi-port",
                &admin.id,
                &node.id,
                8080,
                &now,
            ))
            .unwrap();
        store
            .replace_app_routes(
                "a1",
                &[
                    AppRouteDbRecord {
                        id: "r1".into(),
                        app_id: "a1".into(),
                        kind: RouteKind::Port,
                        protocol: AppProtocol::Tcp,
                        domain: None,
                        public_port: 25000,
                        container_port: 8080,
                        created_at: now.clone(),
                    },
                    AppRouteDbRecord {
                        id: "r2".into(),
                        app_id: "a1".into(),
                        kind: RouteKind::Port,
                        protocol: AppProtocol::Tcp,
                        domain: None,
                        public_port: 25001,
                        container_port: 9090,
                        created_at: now,
                    },
                ],
            )
            .unwrap();

        let extra = HashSet::new();
        // Prepending new route (cport=3000) before existing (8080, 9090) MUST NOT steal 25000/25001!
        let planned = store
            .plan_public_ports(
                "a1",
                &[
                    PortAllocItem {
                        protocol: AppProtocol::Tcp,
                        container_port: 3000,
                        requested_port: 0,
                    },
                    PortAllocItem {
                        protocol: AppProtocol::Tcp,
                        container_port: 8080,
                        requested_port: 0,
                    },
                    PortAllocItem {
                        protocol: AppProtocol::Tcp,
                        container_port: 9090,
                        requested_port: 0,
                    },
                ],
                &[],
                &extra,
            )
            .unwrap();
        assert_eq!(planned, vec![25002, 25000, 25001]);

        // Placing an auto route before an explicit requested_port=25000 route MUST NOT cause a false conflict!
        let explicit_last = store
            .plan_public_ports(
                "a1",
                &[
                    PortAllocItem {
                        protocol: AppProtocol::Tcp,
                        container_port: 3000,
                        requested_port: 0,
                    },
                    PortAllocItem {
                        protocol: AppProtocol::Tcp,
                        container_port: 9090,
                        requested_port: 25000,
                    },
                ],
                &[],
                &extra,
            )
            .unwrap();
        assert_eq!(explicit_last, vec![25001, 25000]);
    }

    #[test]
    fn deleting_app_cleans_shared_apps_queues_volume_purge_and_ownership_is_immutable() {
        let store = Store::open_in_memory(MasterKey::from_bytes([24u8; 32])).unwrap();
        let admin = store.ensure_test_admin();
        let (node, _) = store.create_node("node-share", "lab").unwrap();
        let (agent, _) = store
            .create_agent_key(
                &admin.id,
                &admin.username,
                "reader",
                AccessLevel::Read,
                &["demo".to_string()],
                &["node-share".to_string()],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let now = now_iso();
        let mut owner_app = sample_app("app-share", "demo", &admin.id, &node.id, 8080, &now);
        store.upsert_app(&owner_app).unwrap();

        // Attempting to upsert with a non-None agent_key_id must never overwrite existing ownership.
        owner_app.agent_key_id = Some(agent.id.clone());
        store.upsert_app(&owner_app).unwrap();
        assert_eq!(
            store.get_app_by_name("demo").unwrap().unwrap().agent_key_id,
            None
        );

        let affected = store.delete_app("app-share", true).unwrap();
        assert_eq!(affected, vec![agent.id.clone()]);
        assert_eq!(
            store.list_pending_volume_purges(&node.id).unwrap(),
            vec!["app-share".to_string()]
        );
        store
            .clear_pending_volume_purges(&node.id, &["app-share".to_string()])
            .unwrap();
        assert!(store
            .list_pending_volume_purges(&node.id)
            .unwrap()
            .is_empty());
        let reader = store
            .list_agent_keys(None)
            .unwrap()
            .into_iter()
            .find(|key| key.id == agent.id)
            .unwrap();
        assert!(reader.shared_apps.is_empty());
    }

    #[test]
    fn atomic_admin_init_password_reset_and_last_admin_guards() {
        let store = Store::open_in_memory(MasterKey::from_bytes([33u8; 32])).unwrap();
        assert!(!store.has_any_user().unwrap());
        let admin = store
            .init_admin_if_empty("admin", "first-password-123")
            .unwrap()
            .unwrap();
        assert!(store.has_any_user().unwrap());
        assert!(store
            .init_admin_if_empty("admin2", "second-password-456")
            .unwrap()
            .is_none());

        let sess = store.create_session(&admin.id, 168).unwrap();
        assert_eq!(
            store.authenticate_session(&sess).unwrap().unwrap().id,
            admin.id
        );

        // Cannot disable the last active admin
        assert!(matches!(
            store.update_user(&admin.id, None, None, Some(true), None),
            Err(StoreMutationError::Conflict(_))
        ));

        store
            .set_user_password(&admin.id, "reset-password-789")
            .unwrap();
        assert!(store.authenticate_session(&sess).unwrap().is_none());
    }

    #[test]
    fn update_node_meta_never_rewrites_reserved_none_sentinel() {
        let store = Store::open_in_memory(MasterKey::from_bytes([130u8; 32])).unwrap();
        let _admin = store.ensure_test_admin();
        // Hypothetical corrupted DB row named `(none)` — renaming it must NEVER rewrite
        // stored `["(none)"]` fail-closed sentinels on users or agent keys!
        let (corrupt_node, _) = store.create_node(NO_ALLOWED_NODES_SENTINEL, "sg").unwrap();
        let pw = hash_password("alice-sentinel-123").unwrap();
        let alice = store
            .create_user(
                "alice",
                &pw,
                UserRole::User,
                &AgentGuardrails::default(),
                &[NO_ALLOWED_NODES_SENTINEL.to_string()],
            )
            .unwrap();
        let (key, _) = store
            .create_agent_key(
                &alice.id,
                &alice.username,
                "k1",
                AccessLevel::Full,
                &[],
                &[NO_ALLOWED_NODES_SENTINEL.to_string()],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();

        store
            .update_node_meta(&corrupt_node.id, "prod-1", "sg")
            .unwrap();

        assert_eq!(
            store
                .get_user_by_id(&alice.id)
                .unwrap()
                .unwrap()
                .allowed_nodes,
            vec![NO_ALLOWED_NODES_SENTINEL.to_string()]
        );
        assert_eq!(
            store
                .get_agent_key_by_id(&key.id)
                .unwrap()
                .unwrap()
                .allowed_nodes,
            vec![NO_ALLOWED_NODES_SENTINEL.to_string()]
        );
    }
}
